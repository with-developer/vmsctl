package collect

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/facts"
)

func TestSystemdConf(t *testing.T) {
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

func TestSystemdConfThatCannotBeRead(t *testing.T) {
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
