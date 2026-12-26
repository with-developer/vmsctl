package collect

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// MAC are the `mac` facts: the configuration of mandatory access control where a package or a unit alone does not say it, and what
// the running kernel has of it. SELinux starts in the mode that is the SELINUX of /etc/selinux/config. (AppArmor has no such file
// for it: it is on when its package is installed and its unit is enabled, which are the `packages` and `services` facts, and it
// confines something when it has a profile that is enforced.) The file says what the next boot does, not what the running kernel does.
type MAC struct {
	Selinux  Selinux   `json:"selinux"`
	Apparmor Apparmor  `json:"apparmor"`
	Kernel   MACKernel `json:"kernel"`
}

// Apparmor is what the profiles of AppArmor do.
type Apparmor struct {
	// Enforcing is true when one profile or more is enforced. On a live target with AppArmor in the kernel those are the loaded ones
	// (/sys/kernel/security/apparmor/profiles). Without root, in a container and for a mounted root they are the ones in /etc/apparmor.d,
	// which apparmor.service loads: not those with a link in its directories "disable" or "force-complain" or with the flags complain
	// or unconfined, and not those of another namespace. A file that apparmor_parser refuses is not told apart. It is unknown when those files
	// have none and there may be others: those of snapd, a container engine or libvirt, one that is included, and any on a running host without root.
	Enforcing bool `json:"enforcing"`
}

// MACKernel is what the running kernel has: a container has the kernel of its host, and a boot parameter can leave a module out.
type MACKernel struct {
	// Known is false for an image and a mounted root, which have no running kernel; the other fields say nothing then.
	Known bool `json:"known"`
	// Apparmor is true when AppArmor is in the kernel and on (/sys/module/apparmor/parameters/enabled).
	Apparmor bool `json:"apparmor"`
	// Selinux is true when SELinux is in the kernel and on (selinuxfs in /proc/filesystems).
	Selinux bool `json:"selinux"`
	// SelinuxPermissive is true when SELinux only logs at the moment (/sys/fs/selinux/enforce is 0, as after `setenforce 0`).
	SelinuxPermissive bool `json:"selinux_permissive"`
}

// Selinux is /etc/selinux/config.
type Selinux struct {
	// Present is true when the file exists.
	Present bool `json:"present"`
	// Settings has "mode", what SELinux starts in as libselinux reads the file ("enforcing", "permissive" or "disabled"), and
	// "type", its SELINUXTYPE ("targeted", "minimum", "mls"), absent when the file does not set it. The first SELINUX= at the start
	// of a line with one of the three modes counts, in any case and without quotes. When there is none, SELinux starts permissive,
	// which "mode" then is with explicit false. Blanks after the "=" are read by some versions of libselinux only: "mode" is
	// unknown when they decide whether it is enforcing, and "type" keeps them.
	Settings map[string]facts.Setting `json:"settings"`
}

type macCollector struct{}

func (macCollector) Name() string { return "mac" }

// Version 5 reads parser.conf, links to /dev/null and the names of the profiles as apparmor_parser and the kernel do (#745).
func (macCollector) Version() int          { return 5 }
func (macCollector) Access() engine.Access { return engine.AccessFilesystem }
func (macCollector) Type() reflect.Type    { return reflect.TypeFor[MAC]() }

const selinuxConfig = "/etc/selinux/config"

func (macCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	f := &MAC{Selinux: Selinux{Settings: map[string]facts.Setting{}}}
	out := engine.Facts{Value: f, Complete: true}
	if h.Live {
		var err error
		if f.Kernel, err = macKernel(h.FS); err != nil {
			out.Unknown = append(out.Unknown, "kernel")
			out.Skipped = append(out.Skipped, err.Error())
		}
	}
	var err error
	if f.Apparmor.Enforcing, err = apparmorEnforcing(ctx, h, f.Kernel); err != nil {
		out.Unknown = append(out.Unknown, "apparmor.enforcing")
		out.Skipped = append(out.Skipped, "whether AppArmor enforces a profile is not known: "+err.Error())
	}
	data, err := h.FS.ReadFile(selinuxConfig)
	switch {
	case hostfs.IsMissing(err):
		return out, nil
	case err != nil:
		out.Unknown = append(out.Unknown, "selinux")
		out.Skipped = append(out.Skipped, err.Error())
		return out, nil
	}
	f.Selinux.Present = true
	mode := selinuxMode(data, true)
	if older := selinuxMode(data, false); (older.Value == "enforcing") != (mode.Value == "enforcing") {
		out.Unknown = append(out.Unknown, "selinux.settings.mode")
		out.Skipped = append(out.Skipped, mode.Source+": blanks after SELINUX=, which only newer versions of libselinux read")
	}
	f.Selinux.Settings["mode"] = mode
	if v, ok := selinuxType(data); ok {
		f.Selinux.Settings["type"] = v
	}
	if mode.Value == "enforcing" && f.Kernel.Selinux && !hasEnforce(h.FS) {
		out.Unknown = append(out.Unknown, "kernel.selinux_permissive")
		out.Skipped = append(out.Skipped, selinuxEnforce+" is not there, as in a container: whether SELinux only logs at the moment is not known")
	}
	return out, nil
}

const selinuxEnforce = "/sys/fs/selinux/enforce"

func hasEnforce(fsys hostfs.FS) bool {
	_, err := fsys.Stat(selinuxEnforce)
	return err == nil
}

// macKernel asks the running kernel. An error means that it does not tell.
func macKernel(fsys hostfs.FS) (MACKernel, error) {
	k := MACKernel{Known: true}
	filesystems, err := fsys.ReadFile("/proc/filesystems")
	if err != nil {
		return MACKernel{}, err
	}
	k.Selinux = slices.Contains(strings.Fields(string(filesystems)), "selinuxfs")
	switch enforce, err := fsys.ReadFile(selinuxEnforce); {
	case err == nil:
		k.SelinuxPermissive = strings.TrimSpace(string(enforce)) == "0"
	case !hostfs.IsMissing(err):
		return MACKernel{}, err
	}
	switch enabled, err := fsys.ReadFile("/sys/module/apparmor/parameters/enabled"); {
	case err == nil:
		k.Apparmor = strings.TrimSpace(string(enabled)) == "Y"
	case !hostfs.IsMissing(err):
		return MACKernel{}, err
	default:
		// No AppArmor in the kernel, unless there is no sysfs to tell.
		if _, err := fsys.Stat("/sys/module"); err != nil {
			return MACKernel{}, err
		}
	}
	return k, nil
}

// selinuxMode reads the mode as selinux_getenforcemode of libselinux does, which systemd loads the policy with: SELINUX= at the
// start of a line, and the first line of these with a mode counts, whatever follows the mode. With none, SELinux starts
// permissive. libselinux skips blanks before the mode since version 3.4 (2.9 of Enterprise Linux 8 does too).
func selinuxMode(data []byte, skipBlanks bool) facts.Setting {
	for i, line := range strings.Split(string(data), "\n") {
		value, ok := strings.CutPrefix(line, "SELINUX=")
		if !ok {
			continue
		}
		if skipBlanks {
			value = strings.TrimLeft(value, asciiSpace)
		}
		for _, mode := range []string{"enforcing", "permissive", "disabled"} {
			if len(value) >= len(mode) && strings.EqualFold(value[:len(mode)], mode) {
				return facts.Setting{Value: mode, Explicit: true, Source: fmt.Sprintf("%s:%d", selinuxConfig, i+1)}
			}
		}
	}
	return facts.Setting{Value: "permissive", Source: "default (no SELINUX= line that libselinux reads)"}
}

// selinuxType reads the name of the policy as libselinux does: the last line counts, which may start with blanks, and quotes are a
// part of the name. So are blanks after the "=", to the versions that selinuxMode does not skip them for.
func selinuxType(data []byte) (out facts.Setting, found bool) {
	const key = "SELINUXTYPE="
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.Trim(line, asciiSpace)
		if len(line) >= len(key) && strings.EqualFold(line[:len(key)], key) {
			out = facts.Setting{Value: line[len(key):], Explicit: true, Source: fmt.Sprintf("%s:%d", selinuxConfig, i+1)}
			found = true
		}
	}
	return out, found
}
