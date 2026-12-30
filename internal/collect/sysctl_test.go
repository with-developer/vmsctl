package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

func sysctlOf(t *testing.T, m *hostfs.MemFS, live bool) (*Sysctl, bool, []string) {
	t.Helper()
	h := hostfs.NewTestHost(m, nil, live)
	got, err := sysctlCollector{}.Collect(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	return got.Value.(*Sysctl), got.Complete, got.Skipped
}

func param(t *testing.T, s *Sysctl, key, want string) {
	t.Helper()
	got, ok := s.Params[key]
	if want == "" {
		if ok && (got.Explicit || got.Value != sysctlDefaults[key]) {
			t.Errorf("%s = %+v, want it absent, or the kernel's default", key, got)
		}
		return
	}
	if !ok || got.Value != want {
		t.Errorf("%s = %+v, want %q", key, got, want)
	}
}

// The files of real distributions: what systemd-sysctl would set at boot.
func TestSysctlFromRealDistributions(t *testing.T) {
	t.Parallel()
	s, complete, _ := sysctlOf(t, fixtureFS(t, "sysctl-ubuntu-24.04"), false)
	if !complete || s.Live {
		t.Fatalf("complete %v live %v", complete, s.Live)
	}
	param(t, s, "kernel.kptr_restrict", "1")
	param(t, s, "kernel.yama.ptrace_scope", "1")
	param(t, s, "net.ipv4.conf.all.rp_filter", "2")
	param(t, s, "net.ipv4.tcp_syncookies", "")            // only a comment in /etc/sysctl.conf: the kernel's default is not known
	param(t, s, "net.ipv4.conf.all.accept_redirects", "") // commented out
	param(t, s, "net.ipv4.conf.all.log_martians", "")     // commented out too
	param(t, s, "fs.protected_hardlinks", "1")            // from /usr/lib/sysctl.d, the file of a vendor
	if set := s.Params["kernel.kptr_restrict"]; !set.Explicit || set.Source != "/etc/sysctl.d/10-kernel-hardening.conf:15" {
		t.Errorf("kptr_restrict = %+v", set)
	}

	// Rocky 9 sets rp_filter for every interface with a wildcard and then takes "all" out again with
	// "-net.ipv4.conf.all.rp_filter": not set, so unknown here (and a wildcard is never read as setting one).
	s, _, _ = sysctlOf(t, fixtureFS(t, "sysctl-rocky-9"), false)
	param(t, s, "kernel.kptr_restrict", "1")
	param(t, s, "net.ipv4.conf.all.rp_filter", "")
	param(t, s, "kernel.yama.ptrace_scope", "0")

	s, _, _ = sysctlOf(t, fixtureFS(t, "sysctl-centos-7"), false)
	param(t, s, "net.ipv4.conf.all.rp_filter", "1")
	param(t, s, "net.ipv4.conf.all.accept_source_route", "0")
	param(t, s, "fs.protected_symlinks", "1")
	param(t, s, "kernel.kptr_restrict", "1")

	s, _, _ = sysctlOf(t, fixtureFS(t, "sysctl-amazonlinux-2023"), false)
	param(t, s, "kernel.yama.ptrace_scope", "0")
	param(t, s, "kernel.kptr_restrict", "")
}

func TestSysctlOrderOfFiles(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/usr/lib/sysctl.d/50-a.conf", "kernel.kptr_restrict = 0\nfs.suid_dumpable = 2\n", 0o644, 0, 0).
		AddFile("/etc/sysctl.d/50-a.conf", "kernel.kptr_restrict = 1\n", 0o644, 0, 0). // hides the vendor's file of that name
		AddFile("/usr/lib/sysctl.d/10-b.conf", "kernel.dmesg_restrict = 0\n", 0o644, 0, 0).
		AddFile("/run/sysctl.d/60-c.conf", "kernel.dmesg_restrict = 1\n", 0o644, 0, 0). // later name wins
		AddFile("/usr/lib/sysctl.d/70-masked.conf", "kernel.randomize_va_space = 0\n", 0o644, 0, 0).
		AddSymlink("/etc/sysctl.d/70-masked.conf", "/dev/null"). // a link to /dev/null masks it
		AddFile("/etc/sysctl.conf", "net.ipv4.tcp_syncookies = 1\nnet.ipv4.tcp_syncookies = 0\n", 0o644, 0, 0).
		AddSymlink("/etc/sysctl.d/99-sysctl.conf", "../sysctl.conf")
	s, complete, _ := sysctlOf(t, m, false)
	if !complete {
		t.Fatal("incomplete")
	}
	param(t, s, "kernel.kptr_restrict", "1")
	param(t, s, "fs.suid_dumpable", "") // only in the file that was hidden
	param(t, s, "kernel.dmesg_restrict", "1")
	param(t, s, "kernel.randomize_va_space", "")
	param(t, s, "net.ipv4.tcp_syncookies", "0") // the last line of the last file
	if got := s.Params["net.ipv4.tcp_syncookies"].Source; got != "/etc/sysctl.conf:2" {
		t.Errorf("source = %q", got)
	}
}

func TestParseSysctl(t *testing.T) {
	t.Parallel()
	got := map[string]sysctlLine{}
	for _, l := range parseSysctl("/f", []byte(`
# a comment
; another
kernel.kptr_restrict=2
  net/ipv4/tcp_syncookies   =   1
-kernel.dmesg_restrict = 1
fs.suid_dumpable
net.ipv4.conf.*.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0 # not a comment of its own
not.a.wanted.key = 5
kernel.randomize_va_space = 2
kernel.randomize_va_space = 1
`)) {
		if l.wildcard {
			if l.key != "net.ipv4.conf.all.accept_source_route" && l.key != "net.ipv4.conf.default.accept_source_route" || l.at != "/f:8" {
				t.Errorf("the wildcard covers %+v", l)
			}
			continue
		}
		got[l.key] = l
	}
	want := map[string]string{
		"kernel.kptr_restrict":                        "2",
		"net.ipv4.tcp_syncookies":                     "1",
		"kernel.dmesg_restrict":                       "1",
		"net.ipv4.conf.all.accept_redirects":          "0 # not a comment of its own",
		"kernel.randomize_va_space":                   "1",
		interfaceKey(anyInterface, acceptSourceRoute): "0",
	}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for k, v := range want {
		if got[k].value != v || !got[k].hasValue || got[k].odd {
			t.Errorf("%s = %+v, want %q", k, got[k], v)
		}
	}
	if got["kernel.randomize_va_space"].at != "/f:12" {
		t.Errorf("at = %q", got["kernel.randomize_va_space"].at)
	}
}

func TestSysctlLive(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/proc/sys/kernel/kptr_restrict", "1\n", 0o644, 0, 0).
		AddFile("/proc/sys/net/ipv4/tcp_syncookies", "1\n", 0o644, 0, 0).
		AddFile("/proc/sys/net/ipv4/conf/all/rp_filter", "2\n", 0o644, 0, 0).
		AddFile("/proc/sys/net/ipv4/conf/all/log_martians", "1\n", 0o644, 0, 0).
		AddFile("/proc/sys/net/ipv4/conf/default/log_martians", "0\n", 0o644, 0, 0)
	s, complete, _ := sysctlOf(t, m, true)
	if !complete || !s.Live {
		t.Fatalf("complete %v live %v", complete, s.Live)
	}
	param(t, s, "kernel.kptr_restrict", "1")
	param(t, s, "net.ipv4.conf.all.rp_filter", "2")
	param(t, s, "net.ipv4.conf.all.log_martians", "1")
	param(t, s, "net.ipv4.conf.default.log_martians", "0")
	param(t, s, "kernel.yama.ptrace_scope", "") // no Yama in this kernel: absent
	if got := s.Params["kernel.kptr_restrict"]; !got.Explicit || got.Source != "/proc/sys/kernel/kptr_restrict" {
		t.Errorf("a value the running kernel holds is what it is, not a default: %+v", got)
	}
	// A parameter that cannot be read is unknown, never silently absent, and the others stay known: without root,
	// net.core.bpf_jit_harden is one that cannot.
	m.AddFile("/proc/sys/net/core/bpf_jit_harden", "2\n", 0o600, 0, 0)
	m.SetError("/proc/sys/net/core/bpf_jit_harden", fs.ErrPermission)
	got, err := sysctlCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, true))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Complete || !slices.Equal(got.Unknown, []string{"params.net.core.bpf_jit_harden"}) || !strings.Contains(strings.Join(got.Skipped, " "), "bpf_jit_harden") {
		t.Errorf("complete %v unknown %v skipped %v", got.Complete, got.Unknown, got.Skipped)
	}
	// What /etc says is not what a live host has: the kernel is the truth.
	m.AddFile("/etc/sysctl.d/10-x.conf", "kernel.kptr_restrict = 0\n", 0o644, 0, 0)
	if s, _, _ = sysctlOf(t, m, true); s.Params["kernel.kptr_restrict"].Value != "1" || s.Saved["kernel.kptr_restrict"].Value != "0" {
		t.Errorf("a live host follows its files, or they are not looked at: %+v, saved %+v", s.Params["kernel.kptr_restrict"], s.Saved["kernel.kptr_restrict"])
	}
}

// The lines of the files, on a live host as in a mounted root.
func TestSysctlSaved(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/sysctl.conf", "#net.ipv4.tcp_syncookies = 1\nkernel.dmesg_restrict = 1\n", 0o644, 0, 0).
		AddSymlink("/etc/sysctl.d/99-sysctl.conf", "../sysctl.conf"). // the same lines, not two of them
		AddFile("/etc/sysctl.d/10-a.conf", "kernel.kptr_restrict = 1\nkernel.randomize_va_space=2\n", 0o644, 0, 0).
		AddFile("/usr/lib/sysctl.d/10-a.conf", "kernel.kptr_restrict = 0\n", 0o644, 0, 0). // hidden by the one above, and still a line that disagrees
		AddFile("/usr/lib/sysctl.d/20-b.conf", "-kernel.randomize_va_space = 2\nkernel.yama.* = 1\n-fs.suid_dumpable\n", 0o644, 0, 0).
		AddFile("/usr/lib/sysctl.d/30-c.conf", "kernel.yama.ptrace_scope = 0\n", 0o644, 0, 0).
		AddSymlink("/etc/sysctl.d/30-c.conf", "/dev/null").
		AddFile("/etc/sysctl.d/40-d.conf.bak", "kernel.dmesg_restrict = 0\n", 0o644, 0, 0).
		AddFile("/etc/sysctl.d/50-e.conf", "kernel.core_pattern = |/usr/bin/report --token=x\nnet.ipv4.conf.eth0.accept_redirects = 1\n", 0o644, 0, 0)
	want := map[string]facts.Setting{
		"kernel.dmesg_restrict":     {Value: "1", Explicit: true, Source: "/etc/sysctl.conf:2"},
		"kernel.kptr_restrict":      {Value: "1 and 0", Explicit: true, Source: "/etc/sysctl.d/10-a.conf:1, /usr/lib/sysctl.d/10-a.conf:1"},
		"kernel.randomize_va_space": {Value: "2", Explicit: true, Source: "/etc/sysctl.d/10-a.conf:2, /usr/lib/sysctl.d/20-b.conf:1"},
		"kernel.yama.ptrace_scope":  {Value: "0", Explicit: true, Source: "/usr/lib/sysctl.d/30-c.conf:1"},
		"kernel.core_pattern":       {Value: "|/usr/bin/report (the rest is not shown)", Explicit: true, Source: "/etc/sysctl.d/50-e.conf:1"},
	}
	for _, live := range []bool{true, false} {
		if s, _, _ := sysctlOf(t, m, live); !maps.Equal(s.Saved, want) {
			t.Errorf("live %v: saved = %+v", live, s.Saved)
		}
	}

	// A file that cannot be read may have a line that disagrees: no check of the saved lines can pass.
	m.SetError("/etc/sysctl.d/50-e.conf", fs.ErrPermission)
	got, err := sysctlCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, true))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Complete || !slices.Contains(got.Partial, "saved") || !strings.Contains(strings.Join(got.Skipped, " "), "50-e.conf") {
		t.Errorf("complete %v partial %v skipped %v", got.Complete, got.Partial, got.Skipped)
	}
	if got, err = (sysctlCollector{}).Collect(context.Background(), hostfs.NewTestHost(m, nil, false)); err != nil || got.Complete {
		t.Errorf("a mounted root: complete %v, %v", got.Complete, err)
	}
}

// A line that the boot does not apply is not one that keeps the value, and a wildcard is seen where no line has the name.
func TestSysctlSavedNotApplied(t *testing.T) {
	t.Parallel()
	const key = "kernel.randomize_va_space"
	conf := func(dir, name, text string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile(dir+"/"+name, text, 0o644, 0, 0) }
	}
	link := func(m *hostfs.MemFS) { m.AddSymlink("/etc/sysctl.d/99-sysctl.conf", "../sysctl.conf") }
	const etc, lib, line = "/etc/sysctl.d", "/usr/lib/sysctl.d", key + " = 2\n"
	for name, tt := range map[string]struct {
		files      []func(*hostfs.MemFS)
		value      string
		notApplied bool
	}{
		"nothing":                       {nil, "", false},
		"a line":                        {[]func(*hostfs.MemFS){conf(etc, "10.conf", line)}, "2", false},
		"in a file that is hidden":      {[]func(*hostfs.MemFS){conf(lib, "99.conf", line), conf(etc, "99.conf", "# nothing\n")}, "2", true},
		"there, and in one that is not": {[]func(*hostfs.MemFS){conf(lib, "99.conf", line), conf(etc, "99.conf", "# nothing\n"), conf(etc, "10.conf", line)}, "2", false},
		"masked":                        {[]func(*hostfs.MemFS){conf(lib, "99.conf", line), func(m *hostfs.MemFS) { m.AddSymlink(etc+"/99.conf", "/dev/null") }}, "2", true},
		"in a dot file":                 {[]func(*hostfs.MemFS){conf(etc, ".99.conf", line)}, "2", true},
		"in sysctl.conf, linked":        {[]func(*hostfs.MemFS){conf("/etc", "sysctl.conf", line), link}, "2", false},
		"in sysctl.conf, not linked":    {[]func(*hostfs.MemFS){conf("/etc", "sysctl.conf", line)}, "2", true},
		"taken out later":               {[]func(*hostfs.MemFS){conf(etc, "10.conf", line), conf(etc, "20.conf", "-"+key+"\n")}, "2", true},
		"an odd spelling":               {[]func(*hostfs.MemFS){conf(etc, "10.conf", "--"+line)}, "2", true},
		"a wildcard":                    {[]func(*hostfs.MemFS){conf(etc, "10.conf", "kernel.randomize_* = 0\n")}, "0", true},
		"a wildcard that leaves it":     {[]func(*hostfs.MemFS){conf(etc, "10.conf", "kernel.randomize_* = 0\n-"+key+"\n")}, "", false},
		"a wildcard, and a line":        {[]func(*hostfs.MemFS){conf(etc, "10.conf", "kernel.randomize_* = 0\n"+line)}, "2", false},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/os-release", "ID=ubuntu\nVERSION_ID=22.04\n", 0o644, 0, 0)
		for _, add := range tt.files {
			add(m)
		}
		for _, live := range []bool{true, false} {
			s, _, _ := sysctlOf(t, m, live)
			if got := s.Saved[key].Value; got != tt.value || slices.Contains(s.SavedNotApplied, key) != tt.notApplied {
				t.Errorf("%s, live %v: saved %q, not applied %v", name, live, got, s.SavedNotApplied)
			}
		}
	}
}

// net.ipv4.ip_forward and net.ipv4.conf.all.forwarding are one parameter of the kernel: a check of either must not pass on the line
// of one while a line of the other turns forwarding on.
func TestSysctlForwardingHasTwoNames(t *testing.T) {
	t.Parallel()
	const ip, all = "net.ipv4.ip_forward", "net.ipv4.conf.all.forwarding"
	for _, tt := range []struct{ name, conf, want string }{
		{"neither", "kernel.kptr_restrict = 1\n", ""},
		{"the short name", ip + " = 1\n", "1"},
		{"the long name", all + " = 0\n", "0"},
		{"both alike", ip + " = 0\n" + all + " = 0\n", "0"},
		{"both, not alike", all + " = 0\n" + ip + " = 1\n", "?"},
		{"the last line says what the first does", all + " = 0\n" + ip + " = 1\n" + all + " = 0\n", "?"},
		{"a wildcard for the long name", ip + " = 0\nnet.ipv4.conf.*.forwarding = 1\n", "?"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/os-release", "ID=rocky\nVERSION_ID=9.4\n", 0o644, 0, 0).AddFile("/etc/sysctl.d/10.conf", tt.conf, 0o644, 0, 0)
		got := sysctlFacts(t, m)
		s := got.Value.(*Sysctl)
		for _, key := range []string{ip, all} {
			unknown := slices.Contains(got.Unknown, "params."+key)
			if unknown != (tt.want == "?") || !got.Complete {
				t.Errorf("%s: %s: unknown %v, complete %v, skipped %q", tt.name, key, unknown, got.Complete, got.Skipped)
			}
			param(t, s, key, strings.TrimPrefix(tt.want, "?"))
		}
		if tt.want == "?" && len(got.Skipped) == 0 {
			t.Errorf("%s: nothing says why", tt.name)
		}
	}
}

// The arguments of a program that gets the core dumps can hold a token, so only its path is kept, and it never reads as |/bin/false.
func TestSysctlCorePatternWithoutArguments(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ pattern, want string }{
		{"|/bin/false", "|/bin/false"},
		{"core", "core"},
		{"/var/crash/%e core.%p", "/var/crash/%e (the rest is not shown)"},
		{"|/usr/lib/systemd/systemd-coredump %P %u", "|/usr/lib/systemd/systemd-coredump (the rest is not shown)"},
		{"|/bin/false --token=PLANTED", "|/bin/false (the rest is not shown)"},
		{"| /bin/false --token=PLANTED", "| (the rest is not shown)"},
		{`"| /bin/false --token=PLANTED"`, `"| (the rest is not shown)`},
		{`"|/bin/false --token=PLANTED"`, `"|/bin/false (the rest is not shown)`},
		{"'|/bin/false --token=PLANTED'", "'|/bin/false (the rest is not shown)"},
		{"core --token=PLANTED", "core (the rest is not shown)"},
		{"=|/bin/false --token=PLANTED", "=|/bin/false (the rest is not shown)"},
		{"= |/bin/false --token=PLANTED", "= (the rest is not shown)"},
		{`"|/bin/false"`, `"|/bin/false"`},
	} {
		live, _, _ := sysctlOf(t, hostfs.NewMemFS().AddFile("/proc/sys/kernel/core_pattern", tt.pattern+"\n", 0o644, 0, 0), true)
		param(t, live, "kernel.core_pattern", tt.want)
		root, _, _ := sysctlOf(t, hostfs.NewMemFS().AddFile("/etc/sysctl.d/10.conf", "kernel.core_pattern = "+tt.pattern+"\n", 0o644, 0, 0), false)
		param(t, root, "kernel.core_pattern", tt.want)
	}
}

func TestSysctlOfAnImageHasNothing(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/sysctl.d/10-x.conf", "kernel.kptr_restrict = 1\n", 0o644, 0, 0)
	h := hostfs.NewImageHost(&hostfs.ImageFS{}, "x")
	h.FS = m
	got, err := sysctlCollector{}.Collect(context.Background(), h)
	if err != nil || !got.Complete || len(got.Value.(*Sysctl).Params) != 0 {
		t.Errorf("%+v %v", got, err)
	}
	_ = errors.New
}

// Wildcards, exclusions and the order of the lines. The wanted results are what systemd-sysctl (219, 249, 252, 255,
// 257, 259) and procps's sysctl --system (3.3.10, 3.3.17, 4.0.2, 4.0.4) did with these lines in containers of the
// supported distributions: a value when all of them set it, unknown when they do not agree (#501). The tools of
// Enterprise Linux 7 do not know "-key" lines, and of a release that is not tested that is not known.
func TestSysctlWildcards(t *testing.T) {
	t.Parallel()
	const (
		all  = "net.ipv4.conf.all.log_martians"
		star = "net.ipv4.conf.*.log_martians"
	)
	tests := []struct {
		name  string
		os    string   // "ID VERSION_ID"; "rocky 9.4" when empty
		files []string // the contents of 10.conf, 20.conf, ... in /etc/sysctl.d
		want  string   // the value of all; "" when nothing sets it, "?" when it is unknown
		at    string   // the line that the reason names
	}{
		{name: "a wildcard alone", files: []string{star + " = 1\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "the last of two wildcards", files: []string{star + " = 1\n", "#\nnet.ipv4.conf.a*.log_martians = 0\n"}, want: "?", at: "/etc/sysctl.d/20.conf:2"},
		{name: "a wildcard whose failure is ignored", files: []string{"-" + star + " = 1\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "a wildcard with slashes", files: []string{"net/ipv4/conf/*/log_martians = 1\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "a wildcard with an extra slash", files: []string{"/net/ipv4/conf/*/log_martians = 1\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "a wildcard in the last part", files: []string{"net.ipv4.conf.all.log_* = 1\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},

		// The line that names the parameter wins, wherever it is.
		{name: "the exact key after the wildcard", files: []string{star + " = 1\n" + all + " = 2\n"}, want: "2"},
		{name: "the exact key in a later file", files: []string{star + " = 1\n", all + " = 2\n"}, want: "2"},
		{name: "the exact key before the wildcard", files: []string{all + " = 2\n" + star + " = 1\n"}, want: "2"},
		{name: "the exact key in an earlier file", files: []string{all + " = 2\n", star + " = 1\n"}, want: "2"},
		{name: "the exact key with slashes", files: []string{"net/ipv4/conf/all/log_martians = 2\n" + star + " = 1\n"}, want: "2"},
		{name: "the exact key, its failure ignored", files: []string{star + " = 1\n-" + all + " = 2\n"}, want: "2"},

		{name: "a failure ignored on el7", os: "centos 7", files: []string{"-" + all + " = 2\n"}, want: ""},
		{name: "a failure ignored and a wildcard on el7", os: "centos 7", files: []string{"-" + all + " = 2\n" + star + " = 1\n"}, want: "?", at: "/etc/sysctl.d/10.conf:2"},
		{name: "a failure ignored after a value on el7", os: "centos 7", files: []string{all + " = 2\n-" + all + " = 1\n- " + all + " = 0\n"}, want: "2"},
		{name: "taken out after a value on el7", os: "centos 7", files: []string{all + " = 2\n-" + all + "\n"}, want: "2"},
		{name: "a failure ignored on debian 10", os: "debian 10", files: []string{"-" + all + " = 2\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "set again without the dash on debian 10", os: "debian 10", files: []string{"-" + all + " = 2\n" + all + " = 1\n"}, want: "1"},

		// "-key" without a value: wildcards leave the parameter alone, and nothing sets it.
		{name: "excluded after the wildcard", files: []string{star + " = 1\n-" + all + "\n"}, want: ""},
		{name: "excluded in an earlier file", files: []string{"-" + all + "\n", star + " = 1\n"}, want: ""},
		{name: "excluded with slashes", files: []string{star + " = 1\n-net/ipv4/conf/all/log_martians\n"}, want: ""},
		{name: "a wildcard excludes nothing", files: []string{star + " = 1\n-net.ipv4.conf.a*.log_martians\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "an exclusion with a comment is another key", files: []string{star + " = 1\n-" + all + " # x\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "a key without a value or a dash is no line", files: []string{star + " = 1\n" + all + "\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "set after the exclusion", files: []string{"-" + all + "\n" + all + " = 2\n" + star + " = 1\n"}, want: "2"},
		{name: "set, then taken out", files: []string{all + " = 2\n", "-" + all + "\n"}, want: "?", at: "/etc/sysctl.d/20.conf:1"}, // systemd: not set, procps: 2
		{name: "set, taken out, set", files: []string{all + " = 2\n-" + all + "\n" + all + " = 2\n"}, want: "2"},

		// Spellings that one tool cleans up and the other takes as they are.
		{name: "white space after the dash", files: []string{all + " = 1\n- " + all + " = 0\n"}, want: "?", at: "/etc/sysctl.d/10.conf:2"},
		{name: "two dashes", files: []string{all + " = 1\n--" + all + " = 0\n"}, want: "?", at: "/etc/sysctl.d/10.conf:2"},
		{name: "an odd spelling before the exact key", files: []string{"net/ipv4/conf/../conf/all/log_martians = 0\n" + all + " = 1\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "a slash at the end", files: []string{"net/ipv4/conf/all/log_martians/ = 1\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "a wildcard with an extra slash after the exact key", files: []string{all + " = 2\n/net/ipv4/conf/*/log_martians = 0\n"}, want: "?", at: "/etc/sysctl.d/10.conf:2"},
		{name: "an exclusion with white space after the dash", files: []string{star + " = 1\n- " + all + "\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "separators that are mixed name another parameter", files: []string{"net/ipv4/conf/all.log_martians = 1\nnet/ipv4/conf/*.log_martians = 1\n"}, want: ""},

		// Classes and braces: covered when the pattern cannot be read.
		{name: "a negated class", files: []string{"net.ipv4.conf.[!d]*.log_martians = 1\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "a named class", files: []string{"net.ipv4.conf.[[:alpha:]]*.log_martians = 1\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "braces", files: []string{"net.ipv4.{conf.all,x*}.log_martians = 1\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "nested braces", files: []string{"net.ipv4.conf.{a{ll,x},lo*}.log_martians = 1\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "braces before a wildcard", files: []string{"net.{ipv4,ipv6}.conf.*.log_martians = 1\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "a class with a bracket", files: []string{"net.ipv4.conf.[]a]ll.log_martians = 1\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "a class that is not closed", files: []string{"net.ipv4.conf.[a*.log_martians = 1\n"}, want: "?", at: "/etc/sysctl.d/10.conf:1"},
		{name: "a wildcard character in a class", files: []string{"net.ipv4.conf.[*]ll.log_martians = 1\n"}, want: ""},
		{name: "a class for other interfaces", files: []string{"net.ipv4.conf.[ew]*.log_martians = 1\nnet.ipv4.conf.[!a]*.log_martians = 1\n"}, want: ""},
		{name: "braces for other parameters", files: []string{"net.{ipv4,ipv6}.conf.*.{rp_filter,accept_redirects} = 1\n"}, want: ""},
		{name: "a class for another parameter", files: []string{"net.ipv4.conf.[ew]*.rp_filter = 1\n"}, want: ""},

		// Wildcards that do not match it.
		{name: "one part only", files: []string{"net.ipv4.*.log_martians = 1\nnet.* = 1\n* = 1\n"}, want: ""},
		{name: "other parameters", files: []string{"net.ipv4.conf.*.rp_filter = 1\nnet.ipv6.conf.*.accept_ra = 0\n"}, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := hostfs.NewMemFS().AddFile("/usr/lib/sysctl.d/99-other.conf", "kernel.kptr_restrict = 1\n", 0o644, 0, 0)
			id, version, ok := strings.Cut(tt.os, " ")
			if !ok {
				id, version = "rocky", "9.4"
			}
			m.AddFile("/etc/os-release", fmt.Sprintf("ID=%s\nVERSION_ID=%q\n", id, version), 0o644, 0, 0)
			for i, content := range tt.files {
				m.AddFile(fmt.Sprintf("/etc/sysctl.d/%d0.conf", i+1), content, 0o644, 0, 0)
			}
			got := sysctlFacts(t, m)
			s := got.Value.(*Sysctl)
			if !got.Complete {
				t.Errorf("incomplete: %v", got.Skipped)
			}
			param(t, s, "kernel.kptr_restrict", "1") // no line here covers it
			unknown := slices.Contains(got.Unknown, "params."+all)
			if tt.want != "?" {
				param(t, s, all, tt.want)
				if unknown {
					t.Errorf("unknown: %v", got.Skipped)
				}
				return
			}
			param(t, s, all, "")
			if !unknown {
				t.Fatal("not marked unknown")
			}
			if !slices.ContainsFunc(got.Skipped, func(s string) bool { return strings.HasPrefix(s, tt.at+": ") && strings.Contains(s, all) }) {
				t.Errorf("skipped %q does not name %s", got.Skipped, tt.at)
			}
		})
	}
}

func TestSysctlMaskedByAnyLinkToDevNull(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"/dev/null", "../../dev/null", "/dev/../dev/null", "../../usr/../dev/null"} {
		m := hostfs.NewMemFS().
			AddFile("/usr/lib/sysctl.d/50-default.conf", "kernel.randomize_va_space = 0\n", 0o644, 0, 0).
			AddSymlink("/etc/sysctl.d/50-default.conf", target).AddFile("/dev/null", "", 0o666, 0, 0)
		s, _, _ := sysctlOf(t, m, false)
		if _, ok := s.Params["kernel.randomize_va_space"]; ok {
			t.Errorf("a link to %s did not mask the file", target)
		}
	}
	// One that only reads like it is a file with lines.
	through := hostfs.NewMemFS().AddFile("/data/dev/null", "kernel.randomize_va_space = 0\n", 0o644, 0, 0).AddDir("/data/a/b/c", 0o755, 0, 0).
		AddSymlink("/etc/sysctl.d/d", "/data/a/b/c").AddSymlink("/etc/sysctl.d/50-default.conf", "d/../../../dev/null")
	if s, _, _ := sysctlOf(t, through, false); s.Params["kernel.randomize_va_space"].Value != "0" {
		t.Error("a link through another link was taken for one to /dev/null")
	}
	m := hostfs.NewMemFS().
		AddFile("/usr/lib/sysctl.d/50-default.conf", "kernel.randomize_va_space = 0\n", 0o644, 0, 0).
		AddFile("/etc/other", "x", 0o644, 0, 0).
		AddSymlink("/etc/sysctl.d/50-default.conf", "../other")
	if s, _, _ := sysctlOf(t, m, false); s.Params["kernel.randomize_va_space"].Value == "0" {
		t.Error("a link to some other file masked the vendor's file but was not read")
	}
}

func sysctlFacts(t *testing.T, m *hostfs.MemFS) engine.Facts {
	t.Helper()
	got, err := sysctlCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// systemd-sysctl skips hidden files and procps's sysctl --system applies them (#492). Which one runs is not known
// from the files, so a parameter that a hidden file changes is unknown, and one it does not change is decided as before.
func TestSysctlHiddenFiles(t *testing.T) {
	t.Parallel()
	// No hidden file: as before, and nothing is unknown.
	plain := sysctlFacts(t, fixtureFS(t, "sysctl-ubuntu-24.04"))
	if !plain.Complete || len(plain.Unknown) != 0 {
		t.Fatalf("without hidden files: complete %v unknown %v skipped %v", plain.Complete, plain.Unknown, plain.Skipped)
	}

	tests := []struct {
		name     string
		files    map[string]string
		unknown  []string          // the parameters that are unknown
		want     map[string]string // the values of the others ("" absent)
		innocent []string          // hidden files that change nothing, and are not named
	}{
		{
			name: "a hidden file sets a value no other file sets",
			files: map[string]string{
				"/etc/sysctl.d/.99-hardening.conf": "kernel.randomize_va_space = 2\nfs.suid_dumpable = 0\n",
				"/etc/sysctl.d/.10-old.conf":       "kernel.kptr_restrict = 2\n", // set again later: changes nothing
			},
			unknown:  []string{"params.fs.suid_dumpable", "params.kernel.randomize_va_space"},
			want:     map[string]string{"kernel.randomize_va_space": "", "fs.suid_dumpable": "", "kernel.kptr_restrict": "1"},
			innocent: []string{"/etc/sysctl.d/.10-old.conf"},
		},
		{
			// Hidden names sort first: a later file of the vendor sets these again, so the result is the same either way.
			name:  "a hidden file sets a value a later file sets again",
			files: map[string]string{"/etc/sysctl.d/.99-hardening.conf": "kernel.kptr_restrict = 2\nfs.protected_hardlinks = 1\n"},
			want:  map[string]string{"kernel.kptr_restrict": "1", "fs.protected_hardlinks": "1", "kernel.randomize_va_space": ""},
		},
		{
			// A hidden file takes the place of another hidden file of its name, and a link to /dev/null masks one:
			// a hidden file that is never read either way changes nothing.
			name: "a hidden file hidden by another or masked",
			files: map[string]string{
				"/usr/lib/sysctl.d/.50-x.conf":    "kernel.randomize_va_space = 0\n",
				"/etc/sysctl.d/.50-x.conf":        "kernel.kptr_restrict = 1\n",
				"/usr/lib/sysctl.d/.60-y.conf":    "kernel.dmesg_restrict = 0\n",
				"/etc/sysctl.d/.60-y.conf (null)": "",
			},
			want: map[string]string{"kernel.randomize_va_space": "", "kernel.dmesg_restrict": "", "kernel.kptr_restrict": "1"},
		},
		{
			// With the hidden files one is set and the other is in doubt; without them neither is set.
			name:    "a hidden wildcard after a value of another hidden file",
			files:   map[string]string{"/etc/sysctl.d/.10-a.conf": "net.ipv4.conf.all.log_martians = 1\n", "/etc/sysctl.d/.20-b.conf": "net.ipv4.conf.*.log_martians = 0\n"},
			unknown: []string{"params.net.ipv4.conf.all.log_martians", "params.net.ipv4.conf.default.log_martians", "interfaces_not_logging_martians"},
			want:    map[string]string{"net.ipv4.conf.all.log_martians": "", "net.ipv4.conf.default.log_martians": ""},
		},
		{
			// A wildcard does not change a parameter that a line names.
			name:    "a hidden wildcard and a value of a file that is read either way",
			files:   map[string]string{"/etc/sysctl.d/+10-a.conf": "net.ipv4.conf.all.log_martians = 1\n", "/etc/sysctl.d/.20-b.conf": "net.ipv4.conf.*.log_martians = 0\n"},
			unknown: []string{"params.net.ipv4.conf.default.log_martians"},
			want:    map[string]string{"net.ipv4.conf.all.log_martians": "1", "net.ipv4.conf.default.log_martians": ""},
		},
		{
			name:    "a hidden file takes a value out",
			files:   map[string]string{"/etc/sysctl.d/+10-a.conf": "net.ipv4.conf.all.log_martians = 1\n", "/etc/sysctl.d/.20-b.conf": "-kernel.kptr_restrict\n", "/etc/sysctl.d/.30-c.conf": "-net.ipv4.conf.all.log_martians\n"},
			unknown: []string{"params.net.ipv4.conf.all.log_martians", "interfaces_not_logging_martians"}, // kptr_restrict is set again after its exclusion
			want:    map[string]string{"net.ipv4.conf.all.log_martians": "", "kernel.kptr_restrict": "1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := fixtureFS(t, "sysctl-ubuntu-24.04")
			for name, content := range tt.files {
				if link, ok := strings.CutSuffix(name, " (null)"); ok {
					m.AddSymlink(link, "/dev/null")
					continue
				}
				m.AddFile(name, content, 0o644, 0, 0)
			}
			got := sysctlFacts(t, m)
			s := got.Value.(*Sysctl)
			if !got.Complete {
				t.Errorf("incomplete: %v", got.Skipped)
			}
			if !slices.Equal(got.Unknown, tt.unknown) {
				t.Errorf("unknown %v, want %v", got.Unknown, tt.unknown)
			}
			for key, want := range tt.want {
				param(t, s, key, want)
			}
			// Everything else is as without the hidden files.
			for key, setting := range plain.Value.(*Sysctl).Params {
				if _, listed := tt.want[key]; !listed && !slices.Contains(tt.unknown, "params."+key) && s.Params[key] != setting {
					t.Errorf("%s = %+v, want %+v", key, s.Params[key], setting)
				}
			}
			if len(tt.unknown) > 0 {
				if len(got.Skipped) != 1 || !strings.Contains(got.Skipped[0], "systemd-sysctl skips hidden files") || !strings.Contains(got.Skipped[0], "/etc/sysctl.d/.") {
					t.Errorf("skipped %q does not say why", got.Skipped)
				}
				for _, file := range tt.innocent {
					if strings.Contains(got.Skipped[0], file) {
						t.Errorf("skipped %q names %s, which changes nothing", got.Skipped, file)
					}
				}
			} else if len(got.Skipped) != 0 {
				t.Errorf("skipped %q, want nothing", got.Skipped)
			}
		})
	}
}

// scanSysctl scans a mounted root with the built-in rules and returns the results by check.
func scanSysctl(t *testing.T, m *hostfs.MemFS) map[string]engine.CheckResult {
	t.Helper()
	return scanSysctlHost(t, hostfs.NewTestHost(m, nil, false))
}

func scanSysctlHost(t *testing.T, h *hostfs.Host) map[string]engine.CheckResult {
	t.Helper()
	return scanProfile(t, h, "essentials")
}

// scanProfile is the result of each check of a profile.
func scanProfile(t *testing.T, h *hostfs.Host, profile string) map[string]engine.CheckResult {
	t.Helper()
	res, err := builtinEngine(t).Scan(t.Context(), h, engine.Options{Profile: profile})
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]engine.CheckResult{}
	for _, c := range res.Checks {
		// A check that has other parameters in another control is there twice.
		if old, ok := checks[c.ID]; !ok || old.Status == engine.StatusNotApplicable {
			checks[c.ID] = c
		}
	}
	return checks
}

// A parameter that only a wildcard sets is not known, so its check is an ERROR that names the wildcard's line:
// not a FAIL of the kernel's default (#501), and never a PASS. The checks of other parameters are as before.
func TestSysctlWildcardLeavesChecksUndecided(t *testing.T) {
	t.Parallel()
	const file = "/etc/sysctl.d/60-net.conf"
	scan := func(content string) map[string]engine.CheckResult {
		return scanSysctl(t, fixtureFS(t, "sysctl-ubuntu-24.04").AddFile(file, content, 0o644, 0, 0))
	}
	before := scan("")
	if got := before["sysctl.log-martians"]; got.Status != engine.StatusFail {
		t.Fatalf("without the wildcard: %s (%q), want FAIL", got.Status, got.Reason)
	}
	after := scan("# all interfaces\nnet.ipv4.conf.*.log_martians = 1\n")
	got := after["sysctl.log-martians"]
	if got.Status != engine.StatusError {
		t.Errorf("%s (%q), want ERROR", got.Status, got.Reason)
	}
	for _, want := range []string{"sysctl.params.net.ipv4.conf.all.log_martians: not determined", file + ":2", "wildcard"} {
		if !strings.Contains(got.Reason, want) {
			t.Errorf("reason %q does not say %q", got.Reason, want)
		}
	}
	for id, b := range before {
		if a := after[id]; id != "sysctl.log-martians" && (a.Status != b.Status || a.Reason != b.Reason) {
			t.Errorf("%s: %s (%q), want %s (%q) as without the wildcard", id, a.Status, a.Reason, b.Status, b.Reason)
		}
	}

	// Set by its own line, or excluded.
	for content, want := range map[string]engine.Status{
		"net.ipv4.conf.all.log_martians = 1\nnet.ipv4.conf.*.log_martians = 0\n": engine.StatusPass,
		// The wildcard sets it for the interfaces, where the tool applies wildcards.
		"net.ipv4.conf.*.log_martians = 1\nnet.ipv4.conf.all.log_martians = 0\n":                                   engine.StatusError,
		"net.ipv4.conf.*.log_martians = 1\n-net.ipv4.conf.all.log_martians\n":                                      engine.StatusError,
		"net.ipv4.conf.*.log_martians = 0\n-net.ipv4.conf.all.log_martians\n-net.ipv4.conf.default.log_martians\n": engine.StatusFail,
		"net.ipv4.conf.all.log_martians = 1\n-net.ipv4.conf.all.log_martians\n":                                    engine.StatusError,
	} {
		if got := scan(content)["sysctl.log-martians"]; got.Status != want {
			t.Errorf("%q: %s (%q), want %s", content, got.Status, got.Reason, want)
		}
	}

	// However many wildcard lines there are, the reason names the line that the check is undecided for.
	many := scan("net.ipv4.conf.*.accept_redirects = 0\nnet.ipv4.conf.*.accept_source_route = 0\nnet.ipv4.conf.*.send_redirects = 0\n" +
		"net.ipv4.tcp_syn* = 1\nnet.ipv4.icmp_* = 1\nfs.* = 1\nkernel.d* = 1\nnet.ipv4.conf.*.log_martians = 1\nkernel.r* = 2\n")
	for id, want := range map[string]string{"sysctl.log-martians": file + ":8", "sysctl.aslr": file + ":9"} {
		if got := many[id]; got.Status != engine.StatusError || !strings.Contains(got.Reason, want) {
			t.Errorf("%s: %s (%q), want ERROR that names %s", id, got.Status, got.Reason, want)
		}
	}

	// Every sysctl check, when wildcards alone set what it reads.
	checked := 0
	for id, got := range scanSysctl(t, hostfs.NewMemFS().AddFile("/etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n", 0o644, 0, 0).
		AddFile(file, "fs.* = 1\nkernel.* = 1\nkernel.yama.* = 1\nnet.ipv4.* = 1\nnet.ipv4.conf.*.* = 1\n", 0o644, 0, 0)) {
		if !strings.HasPrefix(id, "sysctl.") {
			continue
		}
		checked++
		if got.Status != engine.StatusError || !strings.Contains(got.Reason, "not determined") || !strings.Contains(got.Reason, file) {
			t.Errorf("%s: %s (%q), want ERROR that names %s", id, got.Status, got.Reason, file)
		}
	}
	if checked < 12 {
		t.Errorf("%d sysctl checks, want all of them", checked)
	}
}

// What a check of a parameter that a hidden file sets decides: never PASS (CLAUDE.md invariant 5), and the
// reason names the hidden file. The same value in a file that is read either way passes.
func TestSysctlHiddenFileCannotPassACheck(t *testing.T) {
	t.Parallel()
	scan := func(file string) map[string]engine.CheckResult {
		t.Helper()
		return scanSysctl(t, fixtureFS(t, "sysctl-ubuntu-24.04").
			AddFile(file, "kernel.randomize_va_space = 2\n", 0o644, 0, 0).
			AddFile("/etc/sysctl.d/60-net.conf", "net.ipv4.conf.all.log_martians = 1\n", 0o644, 0, 0))
	}
	if got := scan("/etc/sysctl.d/99-hardening.conf")["sysctl.aslr"]; got.Status != engine.StatusPass {
		t.Errorf("a file read either way: %s (%q), want PASS", got.Status, got.Reason)
	}
	checks := scan("/etc/sysctl.d/.99-hardening.conf")
	got := checks["sysctl.aslr"]
	if got.Status == engine.StatusPass || got.Status == engine.StatusFail {
		t.Fatalf("a hidden file: %s (%q), want a result that is not decided", got.Status, got.Reason)
	}
	for _, want := range []string{"sysctl.params.kernel.randomize_va_space: not determined", "/etc/sysctl.d/.99-hardening.conf", "systemd-sysctl skips hidden files"} {
		if !strings.Contains(got.Reason, want) {
			t.Errorf("reason %q does not say %q", got.Reason, want)
		}
	}
	t.Logf("%s: %s", got.Status, got.Reason)
	// A check of a parameter the hidden file does not change is decided as before, including one that reads a
	// parameter that may be absent (sysctl.log-martians).
	for _, id := range []string{"sysctl.log-martians", "sysctl.kptr-restrict"} {
		if got := checks[id]; got.Status != engine.StatusPass {
			t.Errorf("%s: %s (%q), want PASS", id, got.Status, got.Reason)
		}
	}
}

// Debian 13 has no /etc/sysctl.conf and no link to it: systemd-sysctl, which applies the files at boot, does not read one
// that an administrator writes. A value that is only there cannot pass a check (#511).
func TestSysctlConfThatBootDoesNotReadCannotPassACheck(t *testing.T) {
	t.Parallel()
	const line = "net.ipv4.conf.all.log_martians = 1\n"
	scan := func(files map[string]string, link string) map[string]engine.CheckResult {
		t.Helper()
		m := fixtureFS(t, "sysctl-debian-13")
		for name, content := range files {
			m.AddFile(name, content, 0o644, 0, 0)
		}
		if link != "" {
			m.AddSymlink("/etc/sysctl.d/"+link, "../sysctl.conf")
		}
		return scanSysctl(t, m)
	}
	const id = "sysctl.log-martians"
	before := scan(nil, "")
	if got := before[id]; got.Status != engine.StatusFail {
		t.Fatalf("without the file: %s (%q), want FAIL", got.Status, got.Reason)
	}
	after := scan(map[string]string{"/etc/sysctl.conf": "# martians\n" + line}, "")
	got := after[id]
	if got.Status != engine.StatusError {
		t.Errorf("only in /etc/sysctl.conf: %s (%q), want ERROR", got.Status, got.Reason)
	}
	for _, want := range []string{"sysctl.params.net.ipv4.conf.all.log_martians: not determined", "/etc/sysctl.conf:2", "systemd-sysctl does not read it"} {
		if !strings.Contains(got.Reason, want) {
			t.Errorf("reason %q does not say %q", got.Reason, want)
		}
	}
	for other, b := range before {
		if a := after[other]; other != id && (a.Status != b.Status || a.Reason != b.Reason && other != "sysctl.rp-filter") { // that has the notes on all parameters
			t.Errorf("%s: %s (%q), want %s (%q) as without the file", other, a.Status, a.Reason, b.Status, b.Reason)
		}
	}
	// With the link, or with the same value in a file that is read either way, it passes. A file after the link has the
	// last word at boot.
	if got := scan(map[string]string{"/etc/sysctl.conf": line}, "99-sysctl.conf")[id]; got.Status != engine.StatusPass {
		t.Errorf("with the link: %s (%q), want PASS", got.Status, got.Reason)
	}
	if got := scan(map[string]string{"/etc/sysctl.conf": line, "/etc/sysctl.d/60-net.conf": line}, "")[id]; got.Status != engine.StatusPass {
		t.Errorf("the same value in sysctl.d: %s (%q), want PASS", got.Status, got.Reason)
	}
	if got := scan(map[string]string{"/etc/sysctl.conf": line, "/etc/sysctl.d/zz.conf": strings.Replace(line, "1", "0", 1)}, "99-sysctl.conf")[id]; got.Status != engine.StatusError {
		t.Errorf("another value after the link: %s (%q), want ERROR", got.Status, got.Reason)
	} else if !strings.Contains(got.Reason, "in the place of its link in sysctl.d, before /etc/sysctl.d/zz.conf:1") {
		t.Errorf("reason %q does not name the later line", got.Reason)
	}
}

// Where /etc/sysctl.conf is read. The wanted results are what systemd-sysctl and procps's sysctl --system did with these files
// in containers of every supported distribution: a value when both set it, unknown when they do not agree. In Enterprise
// Linux 7 systemd-sysctl reads the file itself, last, as procps does everywhere.
func TestSysctlConf(t *testing.T) {
	t.Parallel()
	const (
		key  = "net.ipv4.conf.all.log_martians"
		one  = key + " = 1\n"
		two  = key + " = 2\n"
		conf = "/etc/sysctl.conf"
	)
	type tree map[string]string // the content of a file, or "-> target" of a link
	tests := []struct {
		name string
		tree tree
		want string // the value; "" when nothing sets it, "?" when it is unknown
		at   string // the source of the value, or the line that the reason names
		el7  string // the value in Enterprise Linux 7
	}{
		{"no link", tree{conf: "#\n" + one}, "?", conf + ":2", "1"},
		{"no link, the same value in sysctl.d", tree{conf: one, "/etc/sysctl.d/50-b.conf": one}, "1", "/etc/sysctl.d/50-b.conf:1", "1"},
		{"no link, another value in sysctl.d", tree{conf: one, "/etc/sysctl.d/50-b.conf": two}, "?", conf + ":1", "1"},
		{"no link, only comments", tree{conf: "# " + one}, "", "", ""},
		{"no link, another parameter", tree{conf: "kernel.sysrq = 0\n", "/etc/sysctl.d/50-b.conf": two}, "2", "/etc/sysctl.d/50-b.conf:1", "2"},
		{"no link, set in place of a wildcard", tree{conf: one, "/etc/sysctl.d/50-b.conf": "net.ipv4.conf.a*.log_martians = 1\n"}, "?", conf + ":1", "1"},
		{"no link, a wildcard", tree{conf: "net.ipv4.conf.a*.log_martians = 1\n"}, "?", conf + ":1", "?"},
		{"the link of the distributions", tree{conf: one, "/etc/sysctl.d/99-sysctl.conf": "-> ../sysctl.conf"}, "1", conf + ":1", "1"},
		{"a later file sets another value", tree{conf: one, "/etc/sysctl.d/99-sysctl.conf": "-> ../sysctl.conf", "/etc/sysctl.d/99-z.conf": two}, "?", conf + ":1", "1"},
		{"an earlier file sets another value", tree{conf: one, "/etc/sysctl.d/99-sysctl.conf": "-> ../sysctl.conf", "/etc/sysctl.d/50-b.conf": two}, "1", conf + ":1", "1"},
		{"an absolute link of another name", tree{conf: one, "/etc/sysctl.d/10-any.conf": "-> /etc/sysctl.conf"}, "1", conf + ":1", "1"},
		{"a file after a link of another name", tree{conf: one, "/etc/sysctl.d/10-any.conf": "-> /etc/sysctl.conf", "/etc/sysctl.d/50-b.conf": two}, "?", conf + ":1", "1"},
		{"a link in the vendor's directory", tree{conf: one, "/usr/lib/sysctl.d/99-sysctl.conf": "-> ../../../etc/sysctl.conf"}, "1", conf + ":1", "1"},
		{"a link that leads elsewhere", tree{conf: one, "/usr/lib/sysctl.d/99-sysctl.conf": "-> ../../etc/sysctl.conf"}, "?", conf + ":1", "1"},
		{"a link that /dev/null masks", tree{conf: one, "/usr/lib/sysctl.d/99-sysctl.conf": "-> /etc/sysctl.conf", "/etc/sysctl.d/99-sysctl.conf": "-> /dev/null"}, "?", conf + ":1", "1"},
		{"a link that a file of its name hides", tree{conf: one, "/usr/lib/sysctl.d/99-sysctl.conf": "-> /etc/sysctl.conf", "/etc/sysctl.d/99-sysctl.conf": "#\n"}, "?", conf + ":1", "1"},
		{"a link without .conf", tree{conf: one, "/etc/sysctl.d/99-sysctl": "-> ../sysctl.conf"}, "?", conf + ":1", "1"},
		{"a link with a hidden name", tree{conf: one, "/etc/sysctl.d/.99-sysctl.conf": "-> ../sysctl.conf"}, "?", conf + ":1", "1"},
		{"a link to another file with the same content", tree{conf: one, "/opt/h.conf": one, "/etc/sysctl.d/60-h.conf": "-> /opt/h.conf"}, "1", "/etc/sysctl.d/60-h.conf:1", "1"},
		{"a link over a link", tree{conf: one, "/etc/mid": "-> sysctl.conf", "/etc/sysctl.d/99-sysctl.conf": "-> ../mid"}, "1", conf + ":1", "1"},
		{"a link to a file that is missing", tree{"/etc/sysctl.d/99-sysctl.conf": "-> ../sysctl.conf"}, "", "", ""},
		{"the file is a link elsewhere", tree{"/etc/real.conf": one, conf: "-> real.conf"}, "?", conf + ":1", "1"},
		{"the file is a link into sysctl.d", tree{"/etc/sysctl.d/50-x.conf": one, conf: "-> sysctl.d/50-x.conf"}, "1", "/etc/sysctl.d/50-x.conf:1", "1"},
		{"the file takes the value out", tree{conf: "-" + key + "\n", "/etc/sysctl.d/50-b.conf": one}, "?", conf + ":1", "1"},
		{"a hidden file sets what the file sets", tree{conf: one, "/etc/sysctl.d/.50-b.conf": one}, "?", conf + ":1", "1"},
		{"a hidden file sets another value than the link", tree{conf: one, "/etc/sysctl.d/99-sysctl.conf": "-> ../sysctl.conf", "/etc/sysctl.d/.50-b.conf": two}, "1", conf + ":1", "1"},
	}
	for _, tt := range tests {
		for _, os := range []string{"ID=debian\nVERSION_ID=13\n", "ID=centos\nVERSION_ID=7\n"} {
			el7 := strings.Contains(os, "centos")
			want := tt.want
			if el7 {
				want = tt.el7
			}
			t.Run(fmt.Sprintf("%s, el7 %v", tt.name, el7), func(t *testing.T) {
				m := hostfs.NewMemFS().AddFile("/etc/os-release", os, 0o644, 0, 0).AddFile("/usr/lib/sysctl.d/00-other.conf", "kernel.kptr_restrict = 1\n", 0o644, 0, 0)
				for name, content := range tt.tree {
					if target, ok := strings.CutPrefix(content, "-> "); ok {
						m.AddSymlink(name, target)
						continue
					}
					m.AddFile(name, content, 0o644, 0, 0)
				}
				got := sysctlFacts(t, m)
				s := got.Value.(*Sysctl)
				if !got.Complete {
					t.Errorf("incomplete: %v", got.Skipped)
				}
				param(t, s, "kernel.kptr_restrict", "1")
				if want == "?" {
					param(t, s, key, "")
					if !slices.Contains(got.Unknown, "params."+key) {
						t.Fatal("not marked unknown")
					}
					if len(got.Skipped) != 1 || !strings.HasPrefix(got.Skipped[0], tt.at+": "+key+": ") {
						t.Errorf("skipped %q does not name %s", got.Skipped, tt.at)
					}
					return
				}
				param(t, s, key, want)
				if len(got.Unknown) != 0 || len(got.Skipped) != 0 {
					t.Errorf("unknown %v, skipped %q", got.Unknown, got.Skipped)
				}
				if source := s.Params[key].Source; want != "" && !el7 && source != tt.at {
					t.Errorf("source %q, want %q", source, tt.at)
				}
			})
		}
	}
}

// As installed, no supported distribution has a parameter that depends on /etc/sysctl.conf. Those that turn rp_filter on with
// "default" and a wildcard do not say what the interfaces have.
func TestSysctlConfOfRealDistributions(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"sysctl-ubuntu-24.04", "sysctl-debian-13", "sysctl-rocky-9", "sysctl-centos-7", "sysctl-amazonlinux-2023"} {
		var unknown []string
		if name == "sysctl-debian-13" || name == "sysctl-rocky-9" {
			unknown = []string{"interfaces_without_rp_filter"}
		}
		if got := sysctlFacts(t, fixtureFS(t, name)); !got.Complete || !slices.Equal(got.Unknown, unknown) || strings.Contains(strings.Join(got.Skipped, " "), sysctlConf) {
			t.Errorf("%s: complete %v, unknown %v, skipped %q", name, got.Complete, got.Unknown, got.Skipped)
		}
	}
}

// What ufw applies when it starts, on the files of Ubuntu 24.04 with ufw 0.36.2. The wanted values are what the kernel had after a boot
// of these in a container, with systemd-sysctl and ufw.service. Where both set another value ("?"), it was that of ufw in every boot, and
// that of sysctl.d once loading the modules, which systemd-sysctl waits for, took longer than the firewall.
func TestSysctlOfUfw(t *testing.T) {
	t.Parallel()
	const (
		all, broadcasts = "net.ipv4.conf.all.log_martians", "net.ipv4.icmp_echo_ignore_broadcasts"
		cis             = "net.ipv4.conf.all.log_martians = 1\nnet.ipv4.conf.default.log_martians = 1\n"
		ufwFile         = "/etc/ufw/sysctl.conf"
		link            = "/etc/systemd/system/multi-user.target.wants/ufw.service"
	)
	file := func(name, text string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile(name, text, 0o644, 0, 0) }
	}
	replace := func(name, from, to string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) {
			data, err := m.ReadFile(name)
			if err != nil || !strings.Contains(string(data), from) {
				t.Fatalf("%s has no %q (%v)", name, from, err)
			}
			m.AddFile(name, strings.ReplaceAll(string(data), from, to), 0o644, 0, 0)
		}
	}
	martians := replace(ufwFile, "log_martians=0", "log_martians=1")
	for name, tt := range map[string]struct {
		sysctlD string // /etc/sysctl.d/99-cis.conf
		change  []func(*hostfs.MemFS)
		key     string
		want    string // "" for the kernel's default, "?" for not known, "!" for nothing known
		source  string
		status  engine.Status // of sysctl.log-martians
	}{
		"only ufw sets it":                       {"", nil, all, "0", ufwFile + ":29", engine.StatusFail},
		"and the kernel has the same":            {"", nil, broadcasts, "1", ufwFile + ":23", engine.StatusFail},
		"both, not the same":                     {cis, nil, all, "?", ufwFile + ":29", engine.StatusError},
		"both, the same":                         {cis, []func(*hostfs.MemFS){martians}, all, "1", "/etc/sysctl.d/99-cis.conf:1", engine.StatusPass},
		"ufw has it right, sysctl.d does not":    {strings.ReplaceAll(cis, "1", "0"), []func(*hostfs.MemFS){martians}, all, "?", ufwFile + ":29", engine.StatusError},
		"ufw has it right, sysctl.d nothing":     {"", []func(*hostfs.MemFS){martians}, all, "1", ufwFile + ":29", engine.StatusPass},
		"a wildcard of ufw":                      {cis, []func(*hostfs.MemFS){file(ufwFile, "net/ipv4/conf/*/log_martians=0\n")}, all, "?", ufwFile + ":1", engine.StatusError},
		"only a wildcard of ufw":                 {"", []func(*hostfs.MemFS){file(ufwFile, "net/ipv4/conf/*/log_martians=1\n")}, all, "?", ufwFile + ":1", engine.StatusError},
		"an empty file":                          {cis, []func(*hostfs.MemFS){file(ufwFile, "")}, all, "1", "/etc/sysctl.d/99-cis.conf:1", engine.StatusPass},
		"no file":                                {cis, []func(*hostfs.MemFS){replace("/etc/default/ufw", "ufw/sysctl.conf", "ufw/gone.conf")}, all, "1", "/etc/sysctl.d/99-cis.conf:1", engine.StatusPass},
		"no IPT_SYSCTL":                          {cis, []func(*hostfs.MemFS){replace("/etc/default/ufw", "IPT_SYSCTL=/etc/ufw/sysctl.conf", "IPT_SYSCTL=")}, all, "1", "/etc/sysctl.d/99-cis.conf:1", engine.StatusPass},
		"ufw.conf has the last word":             {cis, []func(*hostfs.MemFS){replace("/etc/ufw/ufw.conf", "LOGLEVEL=low", "IPT_SYSCTL='/etc/sysctl.conf'")}, all, "1", "/etc/sysctl.d/99-cis.conf:1", engine.StatusPass},
		"IPT_SYSCTL is /etc/sysctl.conf":         {"", []func(*hostfs.MemFS){replace("/etc/default/ufw", "/etc/ufw/sysctl.conf", "/etc/sysctl.conf"), file("/etc/sysctl.conf", cis)}, all, "1", "/etc/sysctl.conf:1", engine.StatusPass},
		"a name that the shell works out":        {cis, []func(*hostfs.MemFS){replace("/etc/default/ufw", "/etc/ufw/sysctl.conf", "$DIR/sysctl.conf")}, all, "!", "/etc/default/ufw:35", engine.StatusError},
		"a file that cannot be read":             {cis, []func(*hostfs.MemFS){func(m *hostfs.MemFS) { m.SetError(ufwFile, fs.ErrPermission) }}, all, "!", ufwFile, engine.StatusError},
		"a file with secrets":                    {cis, []func(*hostfs.MemFS){replace("/etc/default/ufw", "/etc/ufw/sysctl.conf", "/etc/shadow"), file("/etc/shadow", "root:$6$planted::")}, all, "!", "/etc/shadow", engine.StatusError},
		"beside another assignment, computed":    {cis, []func(*hostfs.MemFS){replace("/etc/default/ufw", "IPT_SYSCTL=/etc/ufw", "D=/etc/ufw; IPT_SYSCTL=$D")}, all, "!", "/etc/default/ufw:35", engine.StatusError},
		"beside another assignment":              {cis, []func(*hostfs.MemFS){replace("/etc/default/ufw", "IPT_SYSCTL=/etc/ufw", "D=/etc/ufw; IPT_SYSCTL=/etc/ufw")}, all, "?", ufwFile + ":29", engine.StatusError},
		"in an if":                               {cis, []func(*hostfs.MemFS){replace("/etc/default/ufw", "IPT_SYSCTL=/etc/ufw/sysctl.conf", "if true; then IPT_SYSCTL=/etc/ufw/sysctl.conf; fi")}, all, "!", "/etc/default/ufw:35", engine.StatusError},
		"in another file":                        {cis, []func(*hostfs.MemFS){replace("/etc/default/ufw", "IPT_SYSCTL=/etc/ufw/sysctl.conf", ". /etc/default/ufw.local")}, all, "!", "/etc/default/ufw:35", engine.StatusError},
		"a condition may keep ufw from starting": {"", []func(*hostfs.MemFS){martians, file("/etc/systemd/system/ufw.service.d/a.conf", "[Unit]\nConditionPathExists=/gone\n")}, all, "!", "ufw.service.d/a.conf:2", engine.StatusError},
		"an assertion of all services":           {"", []func(*hostfs.MemFS){martians, file("/etc/systemd/system/service.d/a.conf", "[Unit]\nAssertPathExists=/gone\n")}, all, "!", "service.d/a.conf:2", engine.StatusError},
		"an ExecCondition":                       {"", []func(*hostfs.MemFS){martians, file("/etc/systemd/system/ufw.service.d/a.conf", "[Service]\nExecCondition=/bin/false\n")}, all, "!", "ufw.service.d/a.conf:2", engine.StatusError},
		"another program":                        {"", []func(*hostfs.MemFS){martians, file("/etc/systemd/system/ufw.service.d/a.conf", "[Service]\nExecStart=\nExecStart=/bin/true\n")}, all, "!", "ufw.service", engine.StatusError},
		"a condition that is taken back":         {"", []func(*hostfs.MemFS){martians, file("/etc/systemd/system/ufw.service.d/a.conf", "[Unit]\nConditionPathExists=/gone\nConditionPathExists=\n")}, all, "1", ufwFile + ":29", engine.StatusPass},
		"a command before it that may fail":      {"", []func(*hostfs.MemFS){martians, file("/etc/systemd/system/ufw.service.d/a.conf", "[Service]\nExecStartPre=/bin/false\n")}, all, "!", "ufw.service.d/a.conf:2", engine.StatusError},
		"a condition, and no file": {cis, []func(*hostfs.MemFS){replace("/etc/default/ufw", "IPT_SYSCTL=/etc/ufw/sysctl.conf", "IPT_SYSCTL="),
			file("/etc/systemd/system/ufw.service.d/a.conf", "[Unit]\nConditionPathExists=/gone\n")}, all, "1", "/etc/sysctl.d/99-cis.conf:1", engine.StatusPass},
		"a command, and ufw is off": {cis, []func(*hostfs.MemFS){replace("/etc/default/ufw", "IPT_SYSCTL=/etc/ufw/sysctl.conf", ". /x"),
			replace("/etc/ufw/ufw.conf", "ENABLED=yes", "ENABLED=no")}, all, "1", "/etc/sysctl.d/99-cis.conf:1", engine.StatusPass},
		"a command, and ufw is masked": {cis, []func(*hostfs.MemFS){replace("/etc/default/ufw", "IPT_SYSCTL=/etc/ufw/sysctl.conf", ". /x"),
			func(m *hostfs.MemFS) { m.AddSymlink("/etc/systemd/system/ufw.service", "/dev/null") }}, all, "1", "/etc/sysctl.d/99-cis.conf:1", engine.StatusPass},
		"a drop-in without a condition": {"", []func(*hostfs.MemFS){martians, file("/etc/systemd/system/ufw.service.d/a.conf", "[Unit]\nAfter=x.service\nConditionPathExists=\n")}, all, "1", ufwFile + ":29", engine.StatusPass},
		"ufw is off":                    {cis, []func(*hostfs.MemFS){replace("/etc/ufw/ufw.conf", "ENABLED=yes", "ENABLED=no")}, all, "1", "/etc/sysctl.d/99-cis.conf:1", engine.StatusPass},
		"ufw does not start at boot":    {cis, []func(*hostfs.MemFS){func(m *hostfs.MemFS) { m.AddSymlink("/etc/systemd/system/ufw.service", "/dev/null") }}, all, "1", "/etc/sysctl.d/99-cis.conf:1", engine.StatusPass},
	} {
		m := fixtureFS(t, "sysctl-ubuntu-24.04").AddFile("/etc/os-release", "ID=ubuntu\nVERSION_ID=24.04\n", 0o644, 0, 0).
			AddFile("/usr/lib/systemd/systemd", "", 0o755, 0, 0).AddSymlink("/usr/sbin/init", "../lib/systemd/systemd").
			AddSymlink(link, "/usr/lib/systemd/system/ufw.service")
		replace("/etc/ufw/ufw.conf", "ENABLED=no", "ENABLED=yes")(m)
		if tt.sysctlD != "" {
			m.AddFile("/etc/sysctl.d/99-cis.conf", tt.sysctlD, 0o644, 0, 0)
		}
		for _, change := range tt.change {
			change(m)
		}
		f := sysctlFacts(t, m)
		s := f.Value.(*Sysctl)
		notes := strings.Join(f.Skipped, "\n")
		got, set := s.Params[tt.key]
		switch unknown := slices.Contains(f.Unknown, "params."+tt.key); tt.want {
		case "?":
			if set || !unknown || !strings.Contains(notes, tt.source+": ") {
				t.Errorf("%s: %+v, unknown %v, %q", name, got, f.Unknown, notes)
			}
		case "!":
			if f.Complete || !strings.Contains(notes, tt.source) || strings.Contains(notes, "planted") {
				t.Errorf("%s: complete %v, %q", name, f.Complete, notes)
			}
		default:
			if got.Value != tt.want || got.Source != tt.source || unknown || !f.Complete {
				t.Errorf("%s: %+v, unknown %v, %q, want %s from %s", name, got, f.Unknown, notes, tt.want, tt.source)
			}
		}
		if got := scanSysctl(t, m)["sysctl.log-martians"]; got.Status != tt.status {
			t.Errorf("%s: %s (%s), want %s", name, got.Status, got.Reason, tt.status)
		}
		// On a running host the line of sysctl.d is not one that surely counts at the next boot.
		live, _, _ := sysctlOf(t, m, true)
		if notApplied := slices.Contains(live.SavedNotApplied, all); tt.sysctlD != "" && tt.want != "!" && notApplied != (tt.want == "?") {
			t.Errorf("%s: not applied %v", name, live.SavedNotApplied)
		}
	}
}

// The two names of forwarding are one parameter, and a change of it changes all.accept_redirects. An init script of ufw counts
// like its unit, and on a running host a file of ufw that cannot be read says nothing against what the other files say.
func TestSysctlOfUfwStartedByAScript(t *testing.T) {
	t.Parallel()
	const (
		redirects = "net.ipv4.conf.all.accept_redirects"
		conf      = "/etc/sysctl.d/99-a.conf"
		ufwFile   = "/etc/ufw/sysctl.conf"
	)
	host := func(sysctlD, ufw string) *hostfs.MemFS {
		m, fixture := hostfs.NewMemFS(), fixtureFS(t, "sysctl-ubuntu-24.04")
		for _, name := range []string{"/etc/default/ufw", "/usr/lib/ufw/ufw-init"} {
			data, err := fixture.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			m.AddFile(name, string(data), 0o644, 0, 0)
		}
		return m.AddFile("/etc/os-release", "ID=ubuntu\nVERSION_ID=24.04\n", 0o644, 0, 0).
			AddFile("/usr/lib/systemd/systemd", "", 0o755, 0, 0).AddSymlink("/usr/sbin/init", "../lib/systemd/systemd").
			AddFile("/etc/init.d/ufw", "#!/bin/sh\n", 0o755, 0, 0).AddSymlink("/etc/rc2.d/S01ufw", "../init.d/ufw").
			AddFile("/etc/ufw/ufw.conf", "ENABLED=yes\n", 0o644, 0, 0).AddFile(ufwFile, ufw, 0o644, 0, 0).AddFile(conf, sysctlD, 0o644, 0, 0)
	}
	for name, tt := range map[string]struct {
		sysctlD, ufw string
		unknown      []string // of the parameters below
	}{
		"forwarding, the other name":   {"net.ipv4.conf.all.forwarding = 0\n" + redirects + " = 0\n", "net/ipv4/ip_forward=1\n", []string{allForwarding, ipForward, redirects}},
		"forwarding turned off":        {"net.ipv4.ip_forward = 1\n" + redirects + " = 0\n", "net/ipv4/ip_forward=0\n", []string{allForwarding, ipForward, redirects}},
		"the same, by two names":       {"net.ipv4.conf.all.forwarding = 1\n" + redirects + " = 0\n", "net/ipv4/ip_forward=1\n", nil},
		"only ufw turns forwarding on": {redirects + " = 0\n", "net/ipv4/ip_forward=1\n", nil},
		"on by a wildcard, off by ufw": {"net.ipv4.conf.*.forwarding = 1\n" + redirects + " = 0\n", "net/ipv4/ip_forward=0\n", []string{allForwarding, ipForward, redirects}},
		// "sysctl -p" of procps 4.0.4 leaves forwarding on.
		"off in ufw, on by its wildcard": {"", "net/ipv4/ip_forward=0\nnet/ipv4/conf/*/forwarding=1\n", []string{allForwarding, ipForward}},
		"ufw's wildcard, the other name": {redirects + " = 0\n", "net/ipv4/ip_forward=1\nnet/ipv4/conf/*/forwarding=0\n", []string{allForwarding, ipForward, redirects}},
		"off in ufw, by both":            {"", "net/ipv4/ip_forward=0\nnet/ipv4/conf/*/forwarding=0\n", nil},
		"on in ufw, by both":             {"", "net/ipv4/conf/*/forwarding=1\nnet/ipv4/ip_forward=1\n", nil},
		"something else is not the same": {redirects + " = 0\nnet.ipv4.tcp_syncookies = 1\n", "net/ipv4/tcp_syncookies=0\n", []string{"net.ipv4.tcp_syncookies"}},
	} {
		m := host(tt.sysctlD, tt.ufw)
		f := sysctlFacts(t, m)
		s := f.Value.(*Sysctl)
		live, _, _ := sysctlOf(t, m, true)
		for _, key := range []string{allForwarding, ipForward, redirects, "net.ipv4.tcp_syncookies"} {
			_, set := s.Params[key]
			if want := slices.Contains(tt.unknown, key); slices.Contains(f.Unknown, "params."+key) != want || want && set {
				t.Errorf("%s: %s: set %v, unknown %v", name, key, set, f.Unknown)
			}
			if _, saved := live.Saved[key]; saved && slices.Contains(live.SavedNotApplied, key) != slices.Contains(tt.unknown, key) {
				t.Errorf("%s: %s: not applied %v", name, key, live.SavedNotApplied)
			}
		}
	}

	// The line at fault is that of the file in sysctl.d, not one of /etc/sysctl.conf.
	m := host("net.ipv4.tcp_syncookies = 1\n", "net/ipv4/tcp_syncookies=0\n").AddFile("/etc/sysctl.conf", "net.ipv4.tcp_syncookies = 0\n", 0o644, 0, 0).
		AddSymlink("/etc/sysctl.d/10-sysctl.conf", "../sysctl.conf")
	if notes := strings.Join(sysctlFacts(t, m).Skipped, "\n"); !strings.Contains(notes, doubtUfw+conf+":1") {
		t.Errorf("ufw and /etc/sysctl.conf: %q", notes)
	}

	m = host("net.ipv4.tcp_syncookies = 1\n", "").SetError(ufwFile, fs.ErrPermission)
	f, err := sysctlCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, nil, true))
	if err != nil || slices.Contains(f.Partial, "saved") || !slices.Contains(f.Partial, "saved_not_applied") {
		t.Errorf("ufw's file cannot be read: partial %v (%v)", f.Partial, err)
	}
}

// Turning forwarding off sets all.accept_redirects to 1. In a boot, systemd-sysctl writes the last value of each key, and so turns it off only where
// the two names differ; procps's sysctl --system writes every line.
func TestSysctlForwardingResetsRedirects(t *testing.T) {
	t.Parallel()
	const (
		on, off, otherOff = "net.ipv4.ip_forward = 1\n", "net.ipv4.ip_forward = 0\n", "net.ipv4.conf.all.forwarding = 0\n"
		redirects         = "net.ipv4.conf.all.accept_redirects = 0\nnet.ipv4.conf.default.accept_redirects = 0\n" +
			"net.ipv4.conf.all.send_redirects = 0\nnet.ipv4.conf.default.send_redirects = 0\n"
	)
	for name, tt := range map[string]struct {
		text string
		want engine.Status // of sysctl.icmp-redirects
	}{
		"no forwarding":                       {redirects, engine.StatusPass},
		"a router":                            {on + redirects, engine.StatusPass},
		"a router, forwarding last":           {redirects + on, engine.StatusPass},
		"turned on twice":                     {on + redirects + on, engine.StatusPass},
		"off, as it was":                      {off + redirects + off, engine.StatusPass},
		"turned on in the end":                {on + off + redirects + on, engine.StatusPass},
		"turned off, and then the redirects":  {on + off + redirects, engine.StatusPass},
		"turned off after the redirects":      {on + redirects + off, engine.StatusError},
		"between two lines of the same value": {redirects + on + off + redirects, engine.StatusPass},
		"by the other name":                   {on + redirects + otherOff, engine.StatusError},
		"by a wildcard":                       {on + redirects + "net.ipv4.conf.*.forwarding = 0\n", engine.StatusError},
		"another value after it":              {on + redirects + off + strings.ReplaceAll(redirects, "0", "1"), engine.StatusFail},
		"by the other name, between two":      {on + redirects + otherOff + redirects, engine.StatusError}, // systemd-sysctl keeps the first place
	} {
		m := hostfs.NewMemFS().AddFile("/etc/os-release", "ID=ubuntu\nVERSION_ID=24.04\n", 0o644, 0, 0).AddFile("/etc/sysctl.d/99-a.conf", tt.text, 0o644, 0, 0)
		if got := scanSysctl(t, m)["sysctl.icmp-redirects"]; got.Status != tt.want {
			t.Errorf("%s: %s (%s), want %s", name, got.Status, got.Reason, tt.want)
		}
		live, _, _ := sysctlOf(t, m, true)
		if got := slices.Contains(live.SavedNotApplied, allRedirects); got != (tt.want == engine.StatusError) {
			t.Errorf("%s: saved, and not applied %v", name, live.SavedNotApplied)
		}
	}

	// procps reads /etc/sysctl.conf twice where a link leads to it: a router whose own file comes in between ends with its redirects off.
	m := hostfs.NewMemFS().AddFile("/etc/os-release", "ID=ubuntu\nVERSION_ID=24.04\n", 0o644, 0, 0).AddFile("/etc/sysctl.conf", off+redirects, 0o644, 0, 0).
		AddSymlink("/etc/sysctl.d/99-sysctl.conf", "../sysctl.conf").AddFile("/etc/sysctl.d/99-tailscale.conf", on, 0o644, 0, 0)
	if got := scanSysctl(t, m)["sysctl.icmp-redirects"]; got.Status != engine.StatusPass {
		t.Errorf("a router with /etc/sysctl.conf: %s (%s)", got.Status, got.Reason)
	}
	// The tools of Enterprise Linux 7 ignore a line with a dash, which takes nothing back.
	m = hostfs.NewMemFS().AddFile("/etc/os-release", "ID=centos\nVERSION_ID=7\n", 0o644, 0, 0).
		AddFile("/etc/sysctl.d/99-a.conf", redirects+on+off+"-net.ipv4.conf.all.accept_redirects = 1\n", 0o644, 0, 0)
	if got := scanSysctl(t, m)["sysctl.icmp-redirects"]; got.Status != engine.StatusError {
		t.Errorf("Enterprise Linux 7: %s (%s)", got.Status, got.Reason)
	}
}

// The defaults that the source of every supported kernel fixes, and no others: what a build option, a distribution or another
// parameter decides is not known, so its check is an ERROR.
func TestSysctlDefaults(t *testing.T) {
	t.Parallel()
	want := map[string]engine.Status{
		"sysctl.icmp-broadcast": engine.StatusPass, "sysctl.source-routing": engine.StatusPass,
		"sysctl.icmp-redirects": engine.StatusFail, "sysctl.rp-filter": engine.StatusFail, "sysctl.log-martians": engine.StatusFail,
		"sysctl.aslr": engine.StatusError, "sysctl.dmesg-restrict": engine.StatusError, "sysctl.kptr-restrict": engine.StatusError,
		"sysctl.protected-links": engine.StatusError, "sysctl.ptrace-scope": engine.StatusError, "sysctl.suid-dumpable": engine.StatusError, "sysctl.syncookies": engine.StatusError,
	}
	debian := func() *hostfs.MemFS {
		return hostfs.NewMemFS().AddFile("/etc/os-release", "ID=debian\nVERSION_ID=12\n", 0o644, 0, 0)
	}
	for id, status := range want {
		if got := scanSysctl(t, debian())[id]; got.Status != status {
			t.Errorf("%s: %s (%s), want %s", id, got.Status, got.Reason, status)
		}
	}
	for name, m := range map[string]*hostfs.MemFS{
		"a system that is not supported": hostfs.NewMemFS().AddFile("/etc/os-release", "ID=arch\n", 0o644, 0, 0),
		"a wildcard":                     debian().AddFile("/etc/sysctl.d/a.conf", "net.ipv4.icmp_* = 0\n", 0o644, 0, 0),
		"a hidden file":                  debian().AddFile("/etc/sysctl.d/.a.conf", "net.ipv4.icmp_echo_ignore_broadcasts = 0\n", 0o644, 0, 0),
		"a file that cannot be read":     debian().AddFile("/etc/sysctl.d/a.conf", "", 0o644, 0, 0).SetError("/etc/sysctl.d/a.conf", fs.ErrPermission),
	} {
		if got := scanSysctl(t, m)["sysctl.icmp-broadcast"]; got.Status != engine.StatusError {
			t.Errorf("%s: %s (%s), want ERROR", name, got.Status, got.Reason)
		}
	}
}
