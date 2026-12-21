package collect

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
	"github.com/with-developer/vmsctl/profiles"
	builtinrules "github.com/with-developer/vmsctl/rules"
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
		if ok {
			t.Errorf("%s = %q, want it absent", key, got.Value)
		}
		return
	}
	if !ok || got.Value != want {
		t.Errorf("%s = %+v, want %q", key, got, want)
	}
}

// The files of real distributions: what systemd-sysctl would set at boot.
func TestSysctlFromRealDistributions(t *testing.T) {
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
	m := hostfs.NewMemFS().
		AddFile("/usr/lib/sysctl.d/50-a.conf", "kernel.kptr_restrict = 0\nfs.suid_dumpable = 2\n", 0o644, 0, 0).
		AddFile("/etc/sysctl.d/50-a.conf", "kernel.kptr_restrict = 1\n", 0o644, 0, 0). // hides the vendor's file of that name
		AddFile("/usr/lib/sysctl.d/10-b.conf", "kernel.dmesg_restrict = 0\n", 0o644, 0, 0).
		AddFile("/run/sysctl.d/60-c.conf", "kernel.dmesg_restrict = 1\n", 0o644, 0, 0). // later name wins
		AddFile("/usr/lib/sysctl.d/70-masked.conf", "kernel.randomize_va_space = 0\n", 0o644, 0, 0).
		AddSymlink("/etc/sysctl.d/70-masked.conf", "/dev/null"). // a link to /dev/null masks it
		AddFile("/etc/sysctl.conf", "net.ipv4.tcp_syncookies = 1\nnet.ipv4.tcp_syncookies = 0\n", 0o644, 0, 0)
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
	got, _ := parseSysctl("/f", []byte(`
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
`))
	want := map[string]string{
		"kernel.kptr_restrict":               "2",
		"net.ipv4.tcp_syncookies":            "1",
		"kernel.dmesg_restrict":              "1",
		"net.ipv4.conf.all.accept_redirects": "0 # not a comment of its own",
		"kernel.randomize_va_space":          "1",
	}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for k, v := range want {
		if got[k].Value != v || !got[k].Explicit {
			t.Errorf("%s = %+v, want %q", k, got[k], v)
		}
	}
	if got["kernel.randomize_va_space"].Source != "/f:12" {
		t.Errorf("source = %q", got["kernel.randomize_va_space"].Source)
	}
}

func TestSysctlLive(t *testing.T) {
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
	// A parameter that cannot be read leaves the facts incomplete, never silently absent.
	m.SetError("/proc/sys/kernel/dmesg_restrict", fs.ErrPermission)
	_, complete, skipped := sysctlOf(t, m, true)
	if complete || len(skipped) == 0 {
		t.Errorf("complete %v skipped %v", complete, skipped)
	}
	// /etc is not read on a live host: the kernel is the truth.
	m.AddFile("/etc/sysctl.d/10-x.conf", "kernel.kptr_restrict = 0\n", 0o644, 0, 0)
	if s, _, _ = sysctlOf(t, m, true); s.Params["kernel.kptr_restrict"].Value != "1" {
		t.Errorf("a live host follows its files: %+v", s.Params["kernel.kptr_restrict"])
	}
}

func TestSysctlOfAnImageHasNothing(t *testing.T) {
	m := hostfs.NewMemFS().AddFile("/etc/sysctl.d/10-x.conf", "kernel.kptr_restrict = 1\n", 0o644, 0, 0)
	h := hostfs.NewImageHost(&hostfs.ImageFS{}, "x")
	h.FS = m
	got, err := sysctlCollector{}.Collect(context.Background(), h)
	if err != nil || !got.Complete || len(got.Value.(*Sysctl).Params) != 0 {
		t.Errorf("%+v %v", got, err)
	}
	_ = errors.New
}

// A wildcard key sets many parameters at once: after an earlier explicit value it makes that value stale, so
// the parameter is unknown, not the old value.
func TestSysctlWildcardMakesEarlierValuesUnknown(t *testing.T) {
	m := hostfs.NewMemFS().
		AddFile("/etc/sysctl.d/10-a.conf", "net.ipv4.conf.all.rp_filter = 1\nnet.ipv4.conf.all.accept_source_route = 0\nkernel.kptr_restrict = 1\n", 0o644, 0, 0).
		AddFile("/etc/sysctl.d/99-b.conf", "net.ipv4.conf.*.rp_filter = 0\n", 0o644, 0, 0)
	s, complete, _ := sysctlOf(t, m, false)
	if !complete {
		t.Fatal("incomplete")
	}
	param(t, s, "net.ipv4.conf.all.rp_filter", "")
	param(t, s, "net.ipv4.conf.all.accept_source_route", "0")
	param(t, s, "kernel.kptr_restrict", "1")

	// An explicit line after the wildcard, in the same file or a later one, is the last word again.
	m = hostfs.NewMemFS().
		AddFile("/etc/sysctl.d/10-a.conf", "net.ipv4.conf.all.rp_filter = 1\n", 0o644, 0, 0).
		AddFile("/etc/sysctl.d/50-b.conf", "net.ipv4.conf.*.rp_filter = 0\nnet.ipv4.conf.all.rp_filter = 2\n", 0o644, 0, 0)
	s, _, _ = sysctlOf(t, m, false)
	param(t, s, "net.ipv4.conf.all.rp_filter", "2")
	// Before the wildcard in the same file: the wildcard wins.
	m = hostfs.NewMemFS().AddFile("/etc/sysctl.d/50-b.conf", "net.ipv4.conf.all.rp_filter = 2\nnet.ipv4.conf.*.rp_filter = 0\n", 0o644, 0, 0)
	s, _, _ = sysctlOf(t, m, false)
	param(t, s, "net.ipv4.conf.all.rp_filter", "")
	// Other wildcards: ones that match no parameter of the list change nothing.
	m = hostfs.NewMemFS().AddFile("/etc/sysctl.d/50-b.conf", "kernel.kptr_restrict = 1\nnet.ipv6.conf.*.accept_ra = 0\nvm.*=1\n", 0o644, 0, 0)
	s, _, _ = sysctlOf(t, m, false)
	param(t, s, "kernel.kptr_restrict", "1")
}

func TestSysctlMaskedByAnyLinkToDevNull(t *testing.T) {
	for _, target := range []string{"/dev/null", "../../dev/null", "/dev/../dev/null", "../../usr/../dev/null"} {
		m := hostfs.NewMemFS().
			AddFile("/usr/lib/sysctl.d/50-default.conf", "kernel.randomize_va_space = 0\n", 0o644, 0, 0).
			AddSymlink("/etc/sysctl.d/50-default.conf", target)
		s, _, _ := sysctlOf(t, m, false)
		if _, ok := s.Params["kernel.randomize_va_space"]; ok {
			t.Errorf("a link to %s did not mask the file", target)
		}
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
			// A wildcard in a hidden file after a value of the same file: absent with it, the value without it.
			name:    "a hidden wildcard after a value of another hidden file",
			files:   map[string]string{"/etc/sysctl.d/.10-a.conf": "net.ipv4.conf.all.log_martians = 1\n", "/etc/sysctl.d/.20-b.conf": "net.ipv4.conf.*.log_martians = 0\n"},
			unknown: nil, // both are hidden: neither way has a value
			want:    map[string]string{"net.ipv4.conf.all.log_martians": ""},
		},
		{
			name:    "a hidden wildcard after a value of a file that is read either way",
			files:   map[string]string{"/etc/sysctl.d/+10-a.conf": "net.ipv4.conf.all.log_martians = 1\n", "/etc/sysctl.d/.20-b.conf": "net.ipv4.conf.*.log_martians = 0\n"},
			unknown: []string{"params.net.ipv4.conf.all.log_martians"},
			want:    map[string]string{"net.ipv4.conf.all.log_martians": ""},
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

// What a check of a parameter that a hidden file sets decides: never PASS (CLAUDE.md invariant 5), and the
// reason names the hidden file. The same value in a file that is read either way passes.
func TestSysctlHiddenFileCannotPassACheck(t *testing.T) {
	content, err := engine.Load(builtinrules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(content, All()...)
	if err != nil {
		t.Fatal(err)
	}
	scan := func(file string) map[string]engine.CheckResult {
		t.Helper()
		m := fixtureFS(t, "sysctl-ubuntu-24.04").
			AddFile(file, "kernel.randomize_va_space = 2\n", 0o644, 0, 0).
			AddFile("/etc/sysctl.d/60-net.conf", "net.ipv4.conf.all.log_martians = 1\n", 0o644, 0, 0)
		res, err := e.Scan(context.Background(), hostfs.NewTestHost(m, nil, false), engine.Options{Profile: "essentials"})
		if err != nil {
			t.Fatal(err)
		}
		checks := map[string]engine.CheckResult{}
		for _, c := range res.Checks {
			checks[c.ID] = c
		}
		return checks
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
