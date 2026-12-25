package collect

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

func macOf(t *testing.T, m *hostfs.MemFS) (*MAC, bool, []string) {
	t.Helper()
	got, err := macCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	return got.Value.(*MAC), got.Complete, got.Skipped
}

// The /etc/selinux/config that the selinux-policy package of each distribution installs (taken from the packages in a
// container): the mode it starts in differs, and Amazon Linux 2023 ships SELinux in permissive mode.
func TestSelinuxConfigOfRealDistributions(t *testing.T) {
	for name, want := range map[string]string{"rocky-9": "enforcing", "almalinux-9": "enforcing", "centos-7": "enforcing", "amazonlinux-2023": "permissive"} {
		f, complete, skipped := macOf(t, fixtureFS(t, "mac/"+name))
		if !complete {
			t.Fatalf("%s incomplete: %v", name, skipped)
		}
		s := f.Selinux
		if !s.Present || s.Settings["mode"].Value != want || !s.Settings["mode"].Explicit || s.Settings["type"].Value != "targeted" {
			t.Errorf("%s: %+v, want mode %s", name, s, want)
		}
		if !strings.HasPrefix(s.Settings["mode"].Source, "/etc/selinux/config:") {
			t.Errorf("%s source: %q", name, s.Settings["mode"].Source)
		}
	}
}

// A host without the file (Debian, Ubuntu, a container image) has no SELinux: absent, and complete.
func TestNoSelinuxConfig(t *testing.T) {
	f, complete, skipped := macOf(t, hostfs.NewMemFS())
	if !complete || len(skipped) != 0 || f.Selinux.Present || len(f.Selinux.Settings) != 0 {
		t.Errorf("no file: %+v complete %v %v", f.Selinux, complete, skipped)
	}
}

// What selinux_getenforcemode and selinux_getpolicytype of libselinux read, tried on all supported distributions: the same on
// all, but for blanks after the "=", which CentOS 7 and Ubuntu 22.04 do not skip.
func TestSelinuxConfigSyntax(t *testing.T) {
	for name, tc := range map[string]struct {
		text, mode, typ string // the mode is "" when SELinux starts permissive without one, "?" when it depends on the version
	}{
		"the first line counts":            {"SELINUX=permissive\nSELINUX=enforcing\n", "permissive", ""},
		"the first line, enforcing":        {"SELINUX=enforcing\nSELINUX=disabled\n", "enforcing", ""},
		"case":                             {"SELINUX=Enforcing\n", "enforcing", ""},
		"case of the key":                  {"selinux=enforcing\n", "", ""},
		"quotes":                           {"SELINUX=\"enforcing\"\nSELINUXTYPE='targeted'\n", "", "'targeted'"},
		"a comment is not a value":         {"# SELINUX=enforcing\nSELINUX=permissive # for now\n", "permissive", ""},
		"what follows the mode":            {"SELINUX=enforcing # for good\n", "enforcing", ""},
		"the end of a line of Windows":     {"SELINUX=enforcing\r\nSELINUXTYPE=targeted\r\n", "enforcing", "targeted"},
		"no line end":                      {"SELINUX=enforcing", "enforcing", ""},
		"an unknown value":                 {"SELINUX=on\n", "", ""},
		"an unknown value, then a mode":    {"SELINUX=on\nSELINUX=enforcing\n", "enforcing", ""},
		"quotes, then a mode, then more":   {"SELINUX=\"enforcing\"\nSELINUX=permissive\nSELINUX=enforcing\n", "permissive", ""},
		"a blank before the sign":          {"SELINUX =enforcing\n", "", ""},
		"blanks before the key":            {"  SELINUX=enforcing\n", "", ""},
		"export":                           {"export SELINUX=enforcing\n", "", ""},
		"a byte order mark":                {"\ufeffSELINUX=enforcing\n", "", ""},
		"a blank after the sign":           {"SELINUX= enforcing\n", "?", ""},
		"a blank, then another mode":       {"SELINUX=\tenforcing\nSELINUX=permissive\n", "?", ""},
		"a blank, then the same mode":      {"SELINUX= enforcing\nSELINUX=enforcing\n", "enforcing", ""},
		"a blank before a mode that fails": {"SELINUX= disabled\n", "disabled", ""},
		"a blank before the type":          {"SELINUX=enforcing\nSELINUXTYPE= targeted\n", "enforcing", " targeted"},
		"a prefix of the key":              {"SELINUXTYPE=targeted\n", "", "targeted"},
		"the last type counts":             {"SELINUX=enforcing\nSELINUXTYPE=mls\n  selinuxtype=minimum \n", "enforcing", "minimum"},
		"an empty file":                    {"", "", ""},
	} {
		got, err := collect(t, macCollector{}, hostfs.NewMemFS().AddFile("/etc/selinux/config", tc.text, 0o644, 0, 0))
		if err != nil {
			t.Fatal(err)
		}
		s := got.Value.(*MAC).Selinux.Settings
		mode := s["mode"].Value
		switch {
		case slices.Contains(got.Unknown, "selinux.settings.mode"):
			mode = "?"
		case !s["mode"].Explicit && mode == "permissive":
			mode = ""
		}
		if mode != tc.mode || s["type"].Value != tc.typ || (mode == "?") != (len(got.Skipped) > 0) {
			t.Errorf("%s: mode %q, want %q: %+v, %v", name, mode, tc.mode, s, got.Skipped)
		}
	}
}

// An unreadable file is unknown, so a check says ERROR and never takes it for "no SELinux".
func TestSelinuxConfigUnreadableIsUnknown(t *testing.T) {
	m := hostfs.NewMemFS()
	m.AddFile("/etc/selinux/config", "SELINUX=enforcing\n", 0o644, 0, 0)
	m.SetError("/etc/selinux/config", errors.New("permission denied"))
	got, err := collect(t, macCollector{}, m)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Unknown, []string{"selinux"}) || len(got.Skipped) != 1 || got.Value.(*MAC).Selinux.Present {
		t.Errorf("unreadable: %+v", got)
	}
}

// What the running kernel has, as the kernel's files say it.
func TestMACOfTheRunningKernel(t *testing.T) {
	const plain, selinux = "nodev\tsysfs\nnodev\ttmpfs\n\text4\n", "nodev\tsysfs\nnodev\tselinuxfs\n\txfs\n"
	const enabled, enforce = "/sys/module/apparmor/parameters/enabled", "/sys/fs/selinux/enforce"
	for name, tc := range map[string]struct {
		files   map[string]string // "!" is a file that cannot be read
		want    MACKernel
		unknown bool
	}{
		"AppArmor":                      {map[string]string{"/proc/filesystems": plain, enabled: "Y\n", apparmorProfiles: "a (enforce)\n"}, MACKernel{Known: true, Apparmor: true}, false},
		"apparmor=0":                    {map[string]string{"/proc/filesystems": plain, enabled: "N\n"}, MACKernel{Known: true}, false},
		"SELinux":                       {map[string]string{"/proc/filesystems": selinux, enforce: "1", "/sys/module/x/y": ""}, MACKernel{Known: true, Selinux: true}, false},
		"setenforce 0":                  {map[string]string{"/proc/filesystems": selinux, enforce: "0", "/sys/module/x/y": ""}, MACKernel{Known: true, Selinux: true, SelinuxPermissive: true}, false},
		"SELinux seen from a container": {map[string]string{"/proc/filesystems": selinux, "/sys/module/x/y": ""}, MACKernel{Known: true, Selinux: true}, false},
		"neither":                       {map[string]string{"/proc/filesystems": plain, "/sys/module/x/y": ""}, MACKernel{Known: true}, false},
		"no sysfs":                      {map[string]string{"/proc/filesystems": plain}, MACKernel{}, true},
		"no proc":                       {map[string]string{enabled: "Y\n"}, MACKernel{}, true},
		"AppArmor cannot be read":       {map[string]string{"/proc/filesystems": plain, enabled: "!"}, MACKernel{}, true},
		"enforce cannot be read":        {map[string]string{"/proc/filesystems": selinux, enforce: "!", enabled: "N\n"}, MACKernel{}, true},
	} {
		m := hostfs.NewMemFS()
		for file, text := range tc.files {
			m.AddFile(file, text, 0o444, 0, 0)
			if text == "!" {
				m.SetError(file, fs.ErrPermission)
			}
		}
		for _, live := range []bool{true, false} {
			got, err := macCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, live))
			if err != nil {
				t.Fatal(err)
			}
			want, unknown := tc.want, tc.unknown
			if !live {
				want, unknown = MACKernel{}, false // the files of a mounted root say nothing of a kernel
			}
			if k := got.Value.(*MAC).Kernel; k != want || slices.Contains(got.Unknown, "kernel") != unknown || unknown != (len(got.Skipped) > 0) {
				t.Errorf("%s (live %v): %+v, unknown %v, %v", name, live, k, got.Unknown, got.Skipped)
			}
		}
	}
}

// A container on a host with SELinux does not see whether it only logs there: that matters where the file says enforcing.
func TestSelinuxModeUnknownInAContainer(t *testing.T) {
	for mode, want := range map[string][]string{"enforcing": {"kernel.selinux_permissive"}, "permissive": nil} {
		m := hostfs.NewMemFS().AddFile("/proc/filesystems", "nodev\tselinuxfs\n", 0o444, 0, 0).AddDir("/sys/module", 0o755, 0, 0).
			AddFile("/etc/selinux/config", "SELINUX="+mode+"\n", 0o644, 0, 0)
		got, err := macCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, true))
		if err != nil || !slices.Equal(got.Unknown, want) || len(got.Skipped) != len(want) {
			t.Errorf("%s: %+v, %v", mode, got, err)
		}
	}
}
