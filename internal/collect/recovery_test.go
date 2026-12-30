package collect

import (
	"encoding/json"
	"io/fs"
	"maps"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// logsTimeHost is Rocky Linux 9.9 with its packages rsyslog, chrony and systemd, and changes: "\x00" and a path is a symbolic link, "\x00" alone takes a file away.
func logsTimeHost(t testing.TB, changes map[string]string) *hostfs.MemFS {
	t.Helper()
	files := loadTree(t, "logs-time/rocky-9")
	files["/dev/null"] = ""
	files["/usr/sbin/chronyd"] = "\x7fELF"
	maps.Copy(files, changes)
	m := hostfs.NewMemFS()
	for name, content := range files {
		if target, ok := strings.CutPrefix(content, "\x00"); !ok {
			m.AddFile(name, content, 0o644, 0, 0)
		} else if target != "" {
			m.AddSymlink(name, target)
		}
	}
	return m
}

func noHunter2(t *testing.T, v any) {
	t.Helper()
	if data, err := json.Marshal(v); err != nil || strings.Contains(string(data), "hunter2") {
		t.Errorf("%s %v", data, err)
	}
}

func TestRecoveryModes(t *testing.T) {
	t.Parallel()
	const (
		unit   = "/usr/lib/systemd/system/emergency.service"
		own    = "/etc/systemd/system/emergency.service"
		dropin = own + ".d/x.conf"
		stig   = "[Service]\nExecStart=\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell emergency\n"
	)
	tests := []struct {
		name    string
		changes map[string]string
		want    string
	}{
		{"stock", nil, "yes | " + unit + ":23"},
		{"the fix of the STIG", map[string]string{dropin: stig}, "yes | " + dropin + ":3"},
		{"sulogin itself", map[string]string{dropin: "[Service]\nExecStart=\nExecStart=/usr/sbin/sulogin -t 60\n"}, "yes | " + dropin + ":3"},
		{"a shell", map[string]string{dropin: "[Service]\nExecStart=\nExecStart=-/bin/bash hunter2\n"}, "no | another program than sulogin (" + dropin + ":3)"},
		{"a shell with sulogin in its arguments", map[string]string{dropin: "[Service]\nExecStart=\nExecStart=-/bin/sh -c 'exec bash # sulogin'\n"}, "no | another program than sulogin (" + dropin + ":3)"},
		{"a second command", map[string]string{dropin: "[Service]\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell emergency\n"},
			"no | more than one ExecStart= of emergency.service, which systemd refuses (" + dropin + ":2): an empty ExecStart= takes back those before it"},
		{"no command", map[string]string{dropin: "[Service]\nExecStart=\n"}, "no | no ExecStart= of emergency.service"},
		{"no unit", map[string]string{unit: "\x00"}, "no | no ExecStart= of emergency.service"},
		{"a comment", map[string]string{own: "[Service]\n#ExecStart=-/usr/lib/systemd/systemd-sulogin-shell emergency\nExecStart=/bin/bash\n"}, "no | another program than sulogin (" + own + ":3)"},
		{"a unit in /etc", map[string]string{own: "[Service]\nExecStart=/bin/bash\n"}, "no | another program than sulogin (" + own + ":2)"},
		{"a drop-in of all services", map[string]string{"/etc/systemd/system/service.d/x.conf": "[Service]\nExecStart=\nExecStart=/bin/bash\n"}, "no | another program than sulogin (/etc/systemd/system/service.d/x.conf:3)"},
		{"masked", map[string]string{own: "\x00/dev/null"}, "yes | emergency.service is masked, so it starts no shell"},
		{"a masked drop-in", map[string]string{"/usr/lib/systemd/system/emergency.service.d/x.conf": "[Service]\nExecStart=\nExecStart=/bin/bash\n", dropin: "\x00/dev/null"}, "yes | " + unit + ":23"},
		{"--force", map[string]string{dropin: "[Service]\nExecStart=\nExecStart=/usr/sbin/sulogin --fo\n"}, "no | --force of sulogin lets root in without a password when the account has none or is locked (" + dropin + ":3)"},
		{"-e", map[string]string{dropin: "[Service]\nExecStart=\nExecStart=/usr/sbin/sulogin -pe\n"}, "no | --force of sulogin lets root in without a password when the account has none or is locked (" + dropin + ":3)"},
		{"forced", map[string]string{dropin: "[Service]\nEnvironment=SYSTEMD_SULOGIN_FORCE=1\n"}, "no | SYSTEMD_SULOGIN_FORCE lets root in without a password when the account has none or is locked (" + dropin + ":2)"},
		{"forced for all units", map[string]string{"/etc/systemd/system.conf": "[Manager]\nDefaultEnvironment=SYSTEMD_SULOGIN_FORCE=yes\n"}, "no | SYSTEMD_SULOGIN_FORCE lets root in without a password when the account has none or is locked (/etc/systemd/system.conf:2)"},
		{"not forced", map[string]string{dropin: "[Service]\nEnvironment=SYSTEMD_SULOGIN_FORCE=0\n"}, "yes | " + unit + ":23"},
		{"a shell before sulogin", map[string]string{dropin: "[Service]\nExecStartPre=-/bin/bash hunter2\n"}, "? emergency.service also runs a command that vmsctl does not know, which can be a shell (" + dropin + ":2)"},
		{"a shell after sulogin", map[string]string{dropin: "[Service]\nExecStopPost=/bin/bash hunter2\n"}, "? emergency.service also runs a command that vmsctl does not know, which can be a shell (" + dropin + ":2)"},
		{"a shell when it stops", map[string]string{dropin: "[Service]\nExecStop=/bin/bash hunter2\n"}, "? emergency.service also runs a command that vmsctl does not know, which can be a shell (" + dropin + ":2)"},
		{"a shell as a condition", map[string]string{dropin: "[Service]\nExecCondition=/bin/bash hunter2\n"}, "? emergency.service also runs a command that vmsctl does not know, which can be a shell (" + dropin + ":2)"},
		{"a shell mounted over it", map[string]string{dropin: "[Service]\nBindPaths=/bin/bash:/usr/lib/systemd/systemd-sulogin-shell\n"}, "? emergency.service can replace programs of the host (" + dropin + ":2)"},
		{"arguments that are not known", map[string]string{dropin: "[Service]\nExecStart=\nPassEnvironment=X\nExecStart=/usr/sbin/sulogin ${X}\n"}, "? emergency.service: what sulogin is started with is not known (" + dropin + ":4)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, f := collectOf[RecoveryModes](t, recoveryModesCollector{}, logsTimeHost(t, tt.changes), false)
			if got := said(f, "password", "emergency", c.Password); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
			if got := said(f, "password", "rescue", c.Password); got != "yes | /usr/lib/systemd/system/rescue.service:22" && !strings.Contains(tt.name, "all ") {
				t.Errorf("rescue: %s", got)
			}
			noHunter2(t, f)
		})
	}
	for _, file := range []string{unit, dropin, own + ".d"} {
		m := logsTimeHost(t, map[string]string{dropin: stig}).SetError(file, fs.ErrPermission)
		c, f := collectOf[RecoveryModes](t, recoveryModesCollector{}, m, false)
		if got := said(f, "password", "emergency", c.Password); !strings.HasPrefix(got, "? ") {
			t.Errorf("%s: %s", file, got)
		}
	}
}

func FuzzRecoveryModes(f *testing.F) {
	f.Add([]byte("[Service]\nEnvironment=SYSTEMD_SULOGIN_FORCE=1\nExecStart=\nExecStart=@/usr/sbin/sulogin x --force\n"))
	fuzzCollector(f, recoveryModesCollector{}, "/etc/systemd/system/emergency.service.d/x.conf", "logs-time/rocky-9")
}
