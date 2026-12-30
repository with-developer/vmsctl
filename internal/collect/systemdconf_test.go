package collect

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/facts"
)

func TestSystemdConf(t *testing.T) {
	t.Parallel()
	const (
		file    = "/etc/systemd/coredump.conf"
		dropins = "/etc/systemd/coredump.conf.d/"
		nothing = " | no line of /etc/systemd/coredump.conf or its drop-ins sets Storage"
		storage = "[Coredump]\nStorage=none\n"
	)
	tests := []struct {
		name    string
		changes map[string]string
		key     string
		want    string
	}{
		{"stock", nil, "coredump.Storage", nothing},
		{"stock size", nil, "coredump.ProcessSizeMax", "1G | " + file + ":20"},
		{"stock burst", nil, "system.CtrlAltDelBurstAction", " | no line of /etc/systemd/system.conf or its drop-ins sets CtrlAltDelBurstAction"},
		{"set", map[string]string{file: storage}, "coredump.Storage", "none | " + file + ":2"},
		{"with blanks", map[string]string{file: "[Coredump]\n Storage = none \n"}, "coredump.Storage", "none | " + file + ":2"},
		{"a comment", map[string]string{file: "[Coredump]\n#Storage=none\n;Storage=none\n"}, "coredump.Storage", nothing},
		{"another section", map[string]string{file: "[Manager]\nStorage=none\n"}, "coredump.Storage", nothing},
		{"before a section", map[string]string{file: "Storage=none\n[Coredump]\n"}, "coredump.Storage", nothing},
		{"another case of letters", map[string]string{file: "[Coredump]\nstorage=none\n"}, "coredump.Storage", nothing},
		{"a later line", map[string]string{file: storage + "Storage=external\n"}, "coredump.Storage", "external | " + file + ":3"},
		{"a later line without a value", map[string]string{file: storage + "Storage=\n"}, "coredump.Storage", " | " + file + ":3"},
		{"a drop-in", map[string]string{dropins + "a.conf": storage}, "coredump.Storage", "none | " + dropins + "a.conf:2"},
		{"a drop-in after the file", map[string]string{file: storage, dropins + "a.conf": "[Coredump]\nStorage=journal\n"}, "coredump.Storage", "journal | " + dropins + "a.conf:2"},
		{"drop-ins in the order of the names", map[string]string{"/usr/lib/systemd/coredump.conf.d/z.conf": "[Coredump]\nStorage=journal\n", dropins + "a.conf": storage}, "coredump.Storage", "journal | /usr/lib/systemd/coredump.conf.d/z.conf:2"},
		{"a drop-in that hides one", map[string]string{"/usr/lib/systemd/coredump.conf.d/z.conf": "[Coredump]\nStorage=journal\n", dropins + "z.conf": storage}, "coredump.Storage", "none | " + dropins + "z.conf:2"},
		{"a masked drop-in", map[string]string{"/usr/lib/systemd/coredump.conf.d/z.conf": storage, dropins + "z.conf": "\x00/dev/null"}, "coredump.Storage", nothing},
		{"drop-ins that systemd passes over", map[string]string{dropins + ".a.conf": storage, dropins + "a": storage, dropins + "a.conf~": storage}, "coredump.Storage", nothing},
		{"the file of the package", map[string]string{file: "\x00", "/usr/lib/systemd/coredump.conf": storage}, "coredump.Storage", "none | /usr/lib/systemd/coredump.conf:2"},
		{"burst", map[string]string{"/etc/systemd/system.conf": "[Manager]\nCtrlAltDelBurstAction=none\n"}, "system.CtrlAltDelBurstAction", "none | /etc/systemd/system.conf:2"},
		{"a value that is not shown", map[string]string{file: "[Coredump]\nStorage=hunter2 x\n"}, "coredump.Storage", facts.Invalid("a value that is not shown") + " | " + file + ":2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, f := collectOf[SystemdConf](t, systemdConfCollector{}, kernelHost(t, tt.changes), false)
			if got := said(f, "settings", tt.key, c.Settings); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
			if data, err := json.Marshal(f); err != nil || strings.Contains(string(data), "hunter2") {
				t.Errorf("%s %v", data, err)
			}
		})
	}
}

// The seconds are those that systemd-logind of systemd 252 (Rocky Linux 9) has for StopIdleSessionSec with these lines: "" for a line that it passes over.
func TestStopIdleSession(t *testing.T) {
	t.Parallel()
	const conf, dropin = "/etc/systemd/logind.conf", "/etc/systemd/logind.conf.d/x.conf"
	for text, want := range map[string]string{
		"600": "600", "10min": "600", "10 min": "600", "10m": "600", "600s": "600", "+600": "600", "600sec": "600", "600000000\u00b5s": "600", "9min 60s": "600", "9min60": "600", "\\\n 600": "600", " 600 \r": "600",
		"0.1min": "6", "1M": "2629800", "1min 0.5s": "60.5", "900": "900", "1h": "3600", "500ms": "0.5",
		"0": "infinity", "infinity": "infinity",
		"": "", "600 # ten minutes": "", "\"600\"": "", "10 minuten": "", "-600": "", "ten": "", "600.": "", "99999999999999999999": "", "99999999999999999 y": "", "600 s s": "", "hunter2": "",
	} {
		c, f := collectOf[SystemdConf](t, systemdConfCollector{}, kernelHost(t, map[string]string{conf: "[Login]\nStopIdleSessionSec=" + text + "\n"}), false)
		if want != "" {
			want += " | " + conf + ":2"
		} else {
			want = " | no line of /etc/systemd/logind.conf or its drop-ins sets StopIdleSessionSec"
		}
		if got := said(f, "settings", "logind.StopIdleSessionSec", c.Settings); got != want {
			t.Errorf("%q: %s, want %s", text, got, want)
		}
	}
	for name, tt := range map[string]struct {
		changes map[string]string
		want    string
	}{
		"as installed":                      {nil, " | no line of /etc/systemd/logind.conf or its drop-ins sets StopIdleSessionSec"},
		"a later line that nobody can read": {map[string]string{conf: "[Login]\nStopIdleSessionSec=600\nStopIdleSessionSec=x\n"}, "600 | " + conf + ":2"},
		"a drop-in":                         {map[string]string{conf: "[Login]\nStopIdleSessionSec=600\n", dropin: "[Login]\nStopIdleSessionSec=0\n"}, "infinity | " + dropin + ":2"},
		"another section":                   {map[string]string{conf: "[Manager]\nStopIdleSessionSec=600\n"}, " | no line of /etc/systemd/logind.conf or its drop-ins sets StopIdleSessionSec"},
	} {
		c, f := collectOf[SystemdConf](t, systemdConfCollector{}, kernelHost(t, tt.changes), false)
		if got := said(f, "settings", "logind.StopIdleSessionSec", c.Settings); got != tt.want {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
}

// systemd-logind stops at a line that is broken, keeps what it had until then, and reads no drop-in any more. The times are those that it had with these
// files (systemd 252 of Rocky Linux 9).
func TestStopIdleSessionInABrokenFile(t *testing.T) {
	t.Parallel()
	const conf, dropin = "/etc/systemd/logind.conf", "/etc/systemd/logind.conf.d/x.conf"
	const good, none = "[Login]\nStopIdleSessionSec=600\n", " | no line sets StopIdleSessionSec before " + conf + ":"
	long := func(n int) string { return "[Login]\n#" + strings.Repeat("x", n-1) + "\nStopIdleSessionSec=600\n" }
	continued := func(n int) string {
		return "[Login]\nX=" + strings.Repeat("x", 599997) + "\\\n" + strings.Repeat("y", n-600000) + "\nStopIdleSessionSec=600\n"
	}
	for name, tt := range map[string]struct{ conf, dropin, want string }{
		"a header without its end":      {"[Login\nStopIdleSessionSec=600\n", "", none + "1: "},
		"a good header after it":        {"[Login\n" + good, "", none + "1: "},
		"a header with a comment":       {"[Login] # x\nStopIdleSessionSec=600\n", "", none + "1: "},
		"a header with a quote":         {"[Lo\"g]\n" + good, "", none + "1: "},
		"only a bracket":                {"[\n" + good, "", none + "1: "},
		"an empty header":               {"[]\n" + good, "", "600 | " + conf + ":3"},
		"in a drop-in after it":         {"[Login\n", good, none + "1: "},
		"600 before it":                 {good + "[Foo\nStopIdleSessionSec=5\n", "", "600 | " + conf + ":2"},
		"600, and a broken drop-in":     {good, "[Login\n[Login]\nStopIdleSessionSec=5\n", "600 | " + conf + ":2"},
		"no UTF-8":                      {"[Login]\nKillUserProcesses=\xff\nStopIdleSessionSec=600\n", "", none + "2: "},
		"no UTF-8 in a comment":         {"[Login]\n# \xff\nStopIdleSessionSec=600\n", "", "600 | " + conf + ":3"},
		"a noncharacter":                {"[Login]\nX=\ufdd0\nStopIdleSessionSec=600\n", "", none + "2: "},
		"a long line":                   {long(1<<20 - 1), "", "600 | " + conf + ":3"},
		"a longer line":                 {long(1 << 20), "", none + "2: "},
		"a long line in two":            {continued(1 << 20), "", "600 | " + conf + ":4"},
		"a longer line in two":          {continued(1<<20 + 1), "", none + "3: "},
		"a carriage return ends a line": {"[Login]\nStopIdleSessionSec=600\n#\rStopIdleSessionSec=0\n", "", "infinity | " + conf + ":4"},
		"a NUL ends a line":             {"[Login]\nStopIdleSessionSec=600\n#\x00StopIdleSessionSec=0\n", "", "infinity | " + conf + ":4"},
		"a line feed after a NUL":       {"[Login]\nX=a\\\x00\nStopIdleSessionSec=600\n", "", "600 | " + conf + ":4"},
		"a carriage return after one":   {"[Login]\nX=a\\\n\rStopIdleSessionSec=600\n", "", " | no line of "},
		"a mark on the second line":     {"[Login]\n\ufeffStopIdleSessionSec=600\n", "", "600 | " + conf + ":2"},
	} {
		changes := map[string]string{conf: tt.conf}
		if tt.dropin != "" {
			changes[dropin] = tt.dropin
		}
		c, f := collectOf[SystemdConf](t, systemdConfCollector{}, kernelHost(t, changes), false)
		if got := said(f, "settings", "logind.StopIdleSessionSec", c.Settings); !strings.HasPrefix(got, tt.want) {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
}

func TestSystemdConfThatCannotBeRead(t *testing.T) {
	t.Parallel()
	for _, file := range []string{"/etc/systemd/coredump.conf", "/etc/systemd/coredump.conf.d", "/etc/systemd/coredump.conf.d/x.conf"} {
		m := kernelHost(t, map[string]string{"/etc/systemd/coredump.conf.d/x.conf": "[Coredump]\nStorage=none\n"}).SetError(file, fs.ErrPermission)
		c, f := collectOf[SystemdConf](t, systemdConfCollector{}, m, false)
		if got := said(f, "settings", "coredump.Storage", c.Settings); !strings.HasPrefix(got, "? ") {
			t.Errorf("%s: %s", file, got)
		}
		if got := said(f, "settings", "system.CtrlAltDelBurstAction", c.Settings); strings.HasPrefix(got, "? ") {
			t.Errorf("%s: %s", file, got)
		}
	}
}

func FuzzSystemdConf(f *testing.F) {
	f.Add([]byte("[Coredump]\nStorage=\\\n none\n[Manager]\nStorage=x\n"))
	fuzzCollector(f, systemdConfCollector{}, "/etc/systemd/coredump.conf", "kernel/rocky-9")
}

func FuzzLogindConf(f *testing.F) {
	f.Add([]byte("[Login]\nStopIdleSessionSec=1.5h 3 min\nStopIdleSessionSec=18446744073709551615us\n"))
	fuzzCollector(f, systemdConfCollector{}, "/etc/systemd/logind.conf", "kernel/rocky-9")
}
