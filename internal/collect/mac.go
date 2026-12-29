package collect

import (
	"context"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// MAC are the `mac` facts: the configuration of mandatory access control where a package or a unit alone does not say it, and what
// the running kernel has of it. SELinux starts in the mode that is the SELINUX of /etc/selinux/config. (AppArmor has no such file
// for it: it is on when its package is installed and its unit is enabled, which are the `packages` and `services` facts, and it
// confines something when it has a profile that is enforced.) The file says what the next boot does, not what the running kernel does.
// For a mounted root, which has no running kernel to ask, the arguments of the kernel in the boot menu are read too.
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
	// SelinuxPolicy is true when the kernel has a policy of SELinux loaded (/sys/fs/selinux/enforce is there). With SELINUX=disabled at boot
	// it has none. It is not known when the file is missing and /etc/selinux/config does not say disabled, as in a container.
	SelinuxPolicy bool `json:"selinux_policy"`
}

// Selinux is /etc/selinux/config.
type Selinux struct {
	// Present is true when the file exists.
	Present bool `json:"present"`
	// Settings has "mode", what SELinux starts in as libselinux reads the file ("enforcing", "permissive" or "disabled"), and
	// "type", its SELINUXTYPE ("targeted", "minimum", "mls"), absent when the file does not set it. The first SELINUX= at the start
	// of a line with one of the three modes counts, in any case and without quotes. When there is none, SELinux starts permissive,
	// which "mode" then is with explicit false. Blanks after the "=" are read by some versions of libselinux only: "mode" is
	// unknown when they decide whether it is enforcing, and "type" keeps them. Where the file of a mounted root says enforcing and an
	// entry of its boot menu has selinux=0 or enforcing=0, which count more, "mode" is "disabled" or "permissive" and its source is the
	// entry. It is unknown when an entry cannot be read, and that of the file when there are none, as where /boot is not mounted.
	// "off_at_boot", of a mounted root whose file does not say disabled, is "yes" when an entry of the boot menu has selinux=0, an
	// lsm= without selinux, or without lsm= a security= for another module.
	Settings map[string]facts.Setting `json:"settings"`
}

type macCollector struct{}

func (macCollector) Name() string { return "mac" }

// Version 6 reads the arguments of SELinux in the boot menu of a mounted root (#723).
// Version 7 says whether the kernel has a policy (#701).
func (macCollector) Version() int          { return 7 }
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
	mode, unsure := selinuxMode(data, true), false
	if older := selinuxMode(data, false); (older.Value == "enforcing") != (mode.Value == "enforcing") {
		out.Unknown = append(out.Unknown, "selinux.settings.mode")
		out.Skipped = append(out.Skipped, mode.Source+": blanks after SELINUX=, which only newer versions of libselinux read")
		unsure = true
	}
	if mode.Value != "disabled" && !h.Live && !h.Image {
		boot, off, err, offErr := selinuxAtBoot(h.FS)
		switch {
		case mode.Value != "enforcing" || unsure: // the boot menu matters to mode only for enforcing
		case err != nil:
			out.Unknown = append(out.Unknown, "selinux.settings.mode")
			out.Skipped = append(out.Skipped, "whether the kernel is started with SELinux enforcing is not known: "+err.Error())
		case boot.Value != "":
			mode = boot
		}
		if offErr == nil {
			f.Selinux.Settings["off_at_boot"] = off
		} else {
			if out.Unknown = append(out.Unknown, "selinux.settings.off_at_boot"); !slices.Contains(out.Unknown, "selinux.settings.mode") {
				out.Skipped = append(out.Skipped, "whether the kernel is started with SELinux is not known: "+offErr.Error())
			}
		}
	}
	f.Selinux.Settings["mode"] = mode
	if v, ok := selinuxType(data); ok {
		f.Selinux.Settings["type"] = v
	}
	if mode.Value != "disabled" && f.Kernel.Selinux && !f.Kernel.SelinuxPolicy {
		what := "SELinux has a policy"
		if out.Unknown = append(out.Unknown, "kernel.selinux_policy"); mode.Value == "enforcing" {
			out.Unknown = append(out.Unknown, "kernel.selinux_permissive")
			what = "SELinux has a policy and only logs at the moment"
		}
		out.Skipped = append(out.Skipped, selinuxEnforce+" is not there, as in a container: whether "+what+" is not known")
	}
	return out, nil
}

const selinuxEnforce = "/sys/fs/selinux/enforce"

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
		k.SelinuxPolicy = true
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

// atoiNotZeroRe is a number other than 0 to atoi of C, which takes what is no number for 0.
var atoiNotZeroRe = regexp.MustCompile(`^[+-]?0*[1-9]`)

// withoutSelinux returns the argument that keeps the kernel from starting SELinux: a list of modules without it, or the name of another large module. unsure
// is true for a list with another large module before it: the kernel takes the first one that it was built with.
func withoutSelinux(said map[string]string) (by string, unsure bool) {
	if n, err := strconv.ParseUint(said[selinuxOn], 0, 64); err == nil && n == 0 {
		return selinuxOn + "=0", false
	}
	if list, ok := said[securityModules]; ok {
		modules := strings.Split(list, ",")
		at := slices.Index(modules, "selinux")
		if at < 0 {
			return securityModules + "= without selinux", false
		}
		return "", slices.Contains(modules[:at], "apparmor") || slices.Contains(modules[:at], "smack")
	}
	if module, ok := said[securityModule]; ok && module != "selinux" {
		return securityModule + "= with another module", false
	}
	return "", false
}

// selinuxAtBoot looks in the boot menu for an entry that starts the kernel without SELinux, or with SELinux only logging, whatever
// /etc/selinux/config says. The mode is "" when no entry does.
func selinuxAtBoot(fsys hostfs.FS) (mode, off facts.Setting, err, offErr error) {
	off = facts.Setting{Value: "no", Source: "the boot menu"}
	r := &bootReader{fsys: fsys}
	r.read()
	const debian = "/boot/grub/grub.cfg" // has its entries written out
	if data, err := readBig(fsys, debian); err == nil {
		r.grubConfig(debian, data)
	} else if !hostfs.IsMissing(err) {
		r.none, r.problems = false, []string{err.Error()}
	}
	if !r.none && len(r.problems) > 0 {
		err = undecided(r.problems[0])
		offErr = err
	}
	for _, e := range r.entries {
		ways, disabled, permissive, without, open, why := r.arguments(e), 0, 0, 0, 0, ""
		for _, said := range ways {
			if by, unsure := withoutSelinux(said); by != "" {
				without, why = without+1, by
			} else if unsure {
				open++
			}
			if n, err := strconv.ParseUint(said[selinuxOn], 0, 64); err == nil && n == 0 {
				disabled++
			} else if value, ok := said[selinuxEnforcing]; ok && !atoiNotZeroRe.MatchString(value) {
				permissive++
			}
			if value, ok := said[selinuxOn]; ok && value == "" { // also what stands for arguments that nobody knows
				open++
			}
		}
		unsure := undecided(e.source + ": what a variable of GRUB in the arguments stands for is not known")
		offUnsure := unsure
		if len(ways) == 1 {
			offUnsure = undecided(e.source + ": which security modules the arguments let the kernel start is not known")
		}
		switch {
		case without == len(ways):
			off = facts.Setting{Value: "yes", Explicit: true, Source: why + " in " + e.source}
		case without+open > 0 && offErr == nil:
			offErr = offUnsure
		}
		switch {
		case mode.Value != "": // of an entry before it
		case disabled == len(ways):
			mode = facts.Setting{Value: "disabled", Explicit: true, Source: selinuxOn + "=0 in " + e.source}
		case disabled+permissive == len(ways):
			mode = facts.Setting{Value: "permissive", Explicit: true, Source: selinuxEnforcing + "=0 in " + e.source}
		case disabled+permissive > 0 && err == nil:
			err = unsure
		}
	}
	if mode.Value != "" {
		err = nil
	}
	if off.Value == "yes" {
		offErr = nil
	}
	return mode, off, err, offErr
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
