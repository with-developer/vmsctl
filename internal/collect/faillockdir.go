package collect

import (
	"context"
	"errors"
	"fmt"
	"path"
	"reflect"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

const faillockConf = "/etc/security/faillock.conf"

// Faillock are the `faillock` facts: the directory of pam_faillock that /etc/security/faillock.conf names, where it counts failed logins. The `pam`
// facts say whether the module is used, and whether a PAM line names another directory.
type Faillock struct {
	// Directory is the last value of dir that pam_faillock takes, "" when no line sets one: it is /var/run/faillock then.
	Directory string `json:"directory"`
	// Settings say more of that directory, or of the default one:
	//   - kept: "yes" when the failures are still there after a restart, otherwise "no", with why as the source. "no" is a directory in /run or
	//     another file system in memory, one in /tmp or /var/tmp, where systemd-tmpfiles removes old files, one that is mounted read-only on a
	//     running host, and one that is not there and that pam_faillock does not make, which it does when only the last directory of the path is
	//     missing.
	//   - selinux_type: the type in the SELinux label of the directory, "" when it has none or is not there. Absent for an image.
	Settings map[string]facts.Setting `json:"settings"`
}

type faillockCollector struct{}

func (faillockCollector) Name() string          { return "faillock" }
func (faillockCollector) Version() int          { return 1 }
func (faillockCollector) Access() engine.Access { return engine.AccessFilesystem }
func (faillockCollector) Type() reflect.Type    { return reflect.TypeFor[Faillock]() }

func (faillockCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	const kept, label = "kept", "selinux_type"
	out := &Faillock{Settings: map[string]facts.Setting{}}
	f := engine.Facts{Value: out, Complete: true}
	data, err := h.FS.ReadFile(faillockConf)
	if err != nil && !hostfs.IsMissing(err) {
		return engine.Facts{}, err
	}
	pam := &pamReader{ctx: ctx, fsys: h.FS, unknown: map[string]bool{}}
	set := map[string]facts.Setting{}
	pam.eachConfLine(faillockConf, data, func(line int, key, value string) bool {
		if key == "dir" {
			faillockSet(set, key, value, fmt.Sprintf("%s:%d", faillockConf, line))
		}
		return true
	})
	f.Skipped = pam.skipped
	f.Complete = len(f.Skipped) == 0
	out.Directory = set["dir"].Value
	dir := path.Clean("/var/run/faillock")
	if out.Directory != "" {
		dir = path.Clean(out.Directory)
	}
	unknown := func(key string, err error) {
		f.Unknown = append(f.Unknown, "settings."+key)
		if !slices.Contains(f.Skipped, err.Error()) {
			f.Skipped = append(f.Skipped, err.Error())
		}
	}

	r := &mountReader{fsys: h.FS, live: h.Live}
	if h.Live {
		mounts, err := liveMounts(h.FS)
		if err != nil {
			unknown(kept, err)
			unknown(label, err)
			return f, nil
		}
		r.table = hostfs.NewMountTable(mounts)
	}
	if !h.Image {
		r.readBoot()
	}
	at, err := r.follow(dir)
	if err != nil {
		unknown(kept, err)
		unknown(label, err)
		return f, nil
	}
	before := len(pam.skipped)
	yes, why, err := r.keepsTallies(h, pam, dir, at)
	switch {
	case err != nil:
		unknown(kept, err)
		f.Skipped = append(f.Skipped, pam.skipped[before:]...) // why the module cannot be read
	case yes:
		out.Settings[kept] = facts.Setting{Value: "yes", Explicit: true, Source: at + ": " + why}
	default:
		out.Settings[kept] = facts.Setting{Value: "no", Explicit: true, Source: at + ": " + why}
	}
	if h.Image {
		return f, nil
	}
	switch typ, err := hostfs.ReadLabelType(h.FS, at); {
	case hostfs.IsMissing(err):
		if why := maybeUnmounted(h, at); why != "" {
			unknown(label, errors.New(why))
			break
		}
		out.Settings[label] = facts.Setting{Source: at + " is not there"}
	case err != nil:
		unknown(label, err)
	default:
		out.Settings[label] = facts.Setting{Value: typ, Explicit: true, Source: at}
	}
	return f, nil
}

// keepsTallies says whether what pam_faillock writes into the directory of its option is there after a restart, and why; dir is that directory with
// its links followed.
func (r *mountReader) keepsTallies(h *hostfs.Host, pam *pamReader, named, dir string) (yes bool, why string, err error) {
	if why, err := r.losesFiles(dir, 0); why != "" || err != nil {
		return false, why, err
	}
	return r.takesTallies(h, pam, named, dir)
}

// takesTallies says whether pam_faillock can write into the directory of its option, and why; dir is that directory with its links followed.
func (r *mountReader) takesTallies(h *hostfs.Host, pam *pamReader, named, dir string) (yes bool, why string, err error) {
	if strings.HasPrefix(dir+"/", "/proc/") || strings.HasPrefix(dir+"/", "/sys/") {
		return false, "the kernel has no files of others there, so pam_faillock cannot count failures", nil
	}
	if r.readOnly(dir) {
		return false, "it is mounted read-only, so pam_faillock cannot count failures", nil
	}
	fi, err := r.fsys.Stat(dir)
	switch {
	case err == nil && fi.IsDir():
		return true, "a directory on a disk", nil
	case err == nil:
		return false, "not a directory, so pam_faillock cannot write there", nil
	case !hostfs.IsMissing(err):
		return false, "", err
	}
	if why := maybeUnmounted(h, dir); why != "" {
		return false, "", errors.New(why)
	}
	if fi, err := r.fsys.Lstat(named); err == nil && fi.IsSymlink() {
		return false, "it is a link that leads nowhere, which pam_faillock does not make a directory of", nil
	}
	if fi, err := r.fsys.Stat(path.Dir(dir)); hostfs.IsMissing(err) || err == nil && !fi.IsDir() {
		return false, "the directory above it is not there, so pam_faillock cannot count failures", nil
	} else if err != nil {
		return false, "", err
	}
	switch makes, found := pam.moduleReads("pam_faillock.so", "mkdir"); {
	case !found:
		return false, "", errors.New(dir + " is not there, and vmsctl did not find or could not read pam_faillock.so, so whether it makes the directory is not known")
	case !makes:
		return false, "it is not there, and this version of pam_faillock does not make it", nil
	}
	return true, "not there yet, pam_faillock makes it at the first failure", nil
}

// memoryTypes are the file systems that are empty after a restart.
var memoryTypes = []string{"tmpfs", "ramfs", "devtmpfs"}

// networkTypes are the file systems of a server.
var networkTypes = []string{"nfs", "nfs4", "cifs", "smb3", "ceph", "9p", "afs", "glusterfs", "fuse.glusterfs", "fuse.sshfs"}

// mounted returns what is mounted at a path of a running host, false when it is no mount point.
func (r *mountReader) mounted(at string) (hostfs.Mount, bool) {
	if !r.live {
		return hostfs.Mount{}, false
	}
	m, ok := r.table.Of(at)
	return m, ok && m.Path == at
}

// readOnly reports whether a path of a running host is on a mount that nothing can be written to.
func (r *mountReader) readOnly(at string) bool {
	if !r.live {
		return false
	}
	m, _ := r.table.Of(at)
	return m.ReadOnly || slices.Contains(m.Options, "ro")
}

// losesFiles says why the files in a directory are gone after a restart, or sooner, "" when they stay.
func (r *mountReader) losesFiles(dir string, depth int) (string, error) {
	below := func(dirs ...string) bool {
		return slices.ContainsFunc(dirs, func(top string) bool { return dir == top || strings.HasPrefix(dir, top+"/") })
	}
	switch {
	case below("/run", "/var/run", "/dev", "/proc", "/sys"):
		return "a restart empties it", nil
	case below("/tmp", "/var/tmp"):
		return "systemd-tmpfiles removes old files there", nil
	}
	if r.live {
		if m, ok := r.table.Of(dir); ok && slices.Contains(memoryTypes, m.Type) {
			return "a " + m.Type + " is mounted at " + m.Path + ", which a restart empties", nil
		}
	}
	if r.unread != nil {
		return "", fmt.Errorf("what a boot mounts is not known: %w", r.unread)
	}
	for at := dir; ; at = path.Dir(at) {
		for _, b := range slices.Backward(r.boot) {
			if b.Path != at || b.problem != "" || b.Options.NoAuto && !b.Options.Automount {
				continue
			}
			switch {
			case b.unsure != "":
				return "", errors.New(b.unsure)
			case slices.Contains(memoryTypes, b.Type):
				return "a boot mounts a " + b.Type + " at " + at + " (" + b.Source + ")", nil
			case b.BindFrom != "" && depth == maxPAMDepth:
				return "", errors.New(b.Source + ": the bind mounts are too many to follow")
			case b.BindFrom != "":
				from, err := r.follow(path.Join(b.BindFrom, strings.TrimPrefix(dir, at)))
				if err != nil {
					return "", err
				}
				return r.losesFiles(from, depth+1)
			}
			return "", nil
		}
		if at == "/" {
			return "", nil
		}
	}
}
