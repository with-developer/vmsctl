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
// for it: it is on when its package is installed and its unit is enabled, which are the `packages` and `services` facts.) The file
// says what the next boot does, not what the running kernel does.
type MAC struct {
	Selinux Selinux   `json:"selinux"`
	Kernel  MACKernel `json:"kernel"`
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
	// Settings has "mode", the SELINUX of the file ("enforcing", "permissive" or "disabled": case and quotes do not matter) and
	// "type", its SELINUXTYPE ("targeted", "minimum", "mls"); a key the file does not set is absent.
	Settings map[string]facts.Setting `json:"settings"`
}

type macCollector struct{}

func (macCollector) Name() string          { return "mac" }
func (macCollector) Version() int          { return 2 }
func (macCollector) Access() engine.Access { return engine.AccessFilesystem }
func (macCollector) Type() reflect.Type    { return reflect.TypeFor[MAC]() }

const selinuxConfig = "/etc/selinux/config"

func (macCollector) Collect(_ context.Context, h *hostfs.Host) (engine.Facts, error) {
	f := &MAC{Selinux: Selinux{Settings: map[string]facts.Setting{}}}
	out := engine.Facts{Value: f, Complete: true}
	if h.Live {
		var err error
		if f.Kernel, err = macKernel(h.FS); err != nil {
			out.Unknown = append(out.Unknown, "kernel")
			out.Skipped = append(out.Skipped, err.Error())
		}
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
	if v, ok := shellAssignment(selinuxConfig, data, "SELINUX"); ok {
		f.Selinux.Settings["mode"] = v
	}
	if v, ok := shellAssignment(selinuxConfig, data, "SELINUXTYPE"); ok {
		f.Selinux.Settings["type"] = v
	}
	if enforcing := f.Selinux.Settings["mode"].Value == "enforcing"; enforcing && f.Kernel.Selinux && !hasEnforce(h.FS) {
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

// shellAssignment reads KEY=value from a file a shell sources: "#" comments, the last line of the key wins, quotes and case do
// not matter (the value is lower case). A value is kept as it is when it is not one a check expects, so a check does not take it
// for another.
func shellAssignment(file string, data []byte, key string) (facts.Setting, bool) {
	var out facts.Setting
	found := false
	for i, line := range strings.Split(string(data), "\n") {
		text := strings.TrimSpace(line)
		if text == "" || text[0] == '#' {
			continue
		}
		k, value, ok := strings.Cut(text, "=")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		value = strings.ToLower(strings.Trim(strings.TrimSpace(stripInlineComment(value)), `"'`))
		out = facts.Setting{Value: value, Explicit: true, Source: fmt.Sprintf("%s:%d", file, i+1)}
		found = true
	}
	return out, found
}
