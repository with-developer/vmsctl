package collect

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/facts"
)

func TestLimits(t *testing.T) {
	t.Parallel()
	const (
		file = limitsConf
		dir  = limitsDir + "/"
		none = " | no line of " + limitsConf + " or " + limitsDir + " limits core"
	)
	invalid := facts.Invalid("a value that is not shown")
	tests := []struct {
		name              string
		changes           map[string]string
		everyone, highest string
	}{
		{"stock, with comments only", nil, none, none},
		{"hard", map[string]string{file: "*  hard\tcore 0\n"}, "0 | " + file + ":1", "0 | " + file + ":1"},
		{"both types", map[string]string{file: "* - core 00 # x\n"}, "0 | " + file + ":1", "0 | " + file + ":1"},
		{"only soft", map[string]string{file: "* soft core 0\n"}, none, "0 | " + file + ":1"},
		{"capital letters", map[string]string{file: "* HARD Core 0\n"}, "0 | " + file + ":1", "0 | " + file + ":1"},
		{"a comment", map[string]string{file: "#* hard core 0\n* hard # core 0\n"}, none, none},
		{"three words", map[string]string{file: "* hard core\n"}, none, none},
		{"another item", map[string]string{file: "* hard cores 0\n* hard data 0\n"}, none, none},
		{"another type", map[string]string{file: "* harder core 0\n"}, none, none},
		{"another domain", map[string]string{file: "@users hard core 0\n%x hard core 0\n1000: hard core 0\n"}, none, "0 | " + file + ":1"},
		{"a file of limits.d", map[string]string{dir + "10-core.conf": "* hard core 0\n"}, "0 | " + dir + "10-core.conf:1", "0 | " + dir + "10-core.conf:1"},
		{"files that are not read", map[string]string{dir + "10-core": "* hard core 0\n", dir + ".x.conf": "* hard core 0\n"}, none, none},
		{"a later file is higher", map[string]string{file: "* hard core 0\n", dir + "x.conf": "* hard core 1\n"}, "1 | " + dir + "x.conf:1", "1 | " + dir + "x.conf:1"},
		{"a higher one for a user", map[string]string{file: "* hard core 0\nalice hard core 100\nbob hard core 9\n"}, "0 | " + file + ":1", "100 | " + file + ":2"},
		{"no limit for a user", map[string]string{file: "* hard core 0\nalice soft core unlimited\nbob hard core 9\n"}, "0 | " + file + ":1", "unlimited | " + file + ":2"},
		{"both types after a soft limit for a group", map[string]string{file: "@alice soft core 0\n* - core 0\n"}, none, "0 | " + file + ":1"},
		{"both types after both for a user", map[string]string{file: "* hard core 7\nalice - core 0\n", dir + "x.conf": "* - core 0\n"}, "7 | " + file + ":1", "7 | " + file + ":1"},
		{"both types after a hard limit for a user", map[string]string{file: "alice hard core 0\n@x soft nofile 5\n* soft core 0\n* - core 0\n"}, "0 | " + file + ":4", "0 | " + file + ":1"},
		{"both types before a soft limit for a user", map[string]string{file: "* - core 0\nalice soft core 0\n"}, "0 | " + file + ":1", "0 | " + file + ":1"},
		{"hard after a soft limit for a user", map[string]string{file: "alice soft core 0\n* hard core 0\n"}, "0 | " + file + ":2", "0 | " + file + ":1"},
		{"a dash is no limit", map[string]string{file: "* hard core -\n"}, "unlimited | " + file + ":1", "unlimited | " + file + ":1"},
		{"below zero is no limit", map[string]string{file: "* hard core -1\n"}, "unlimited | " + file + ":1", "unlimited | " + file + ":1"},
		{"all limits taken from a user", map[string]string{file: "* hard core 0\nalice -\n"}, "0 | " + file + ":1", "unlimited | " + file + ":2"},
		{"all limits taken from everyone does nothing", map[string]string{file: "* hard core 0\n* -\n"}, "0 | " + file + ":1", "0 | " + file + ":1"},
		{"no number", map[string]string{file: "* hard core hunter2\n"}, invalid + " | " + file + ":1", invalid + " | " + file + ":1"},
		{"no number after a number", map[string]string{file: "* hard core 0\n* hard core 0x1\n"}, invalid + " | " + file + ":2", invalid + " | " + file + ":2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, f := collectOf[Limits](t, limitsCollector{}, kernelHost(t, tt.changes), false)
			if got := said(f, "everyone", "core", l.Everyone); got != tt.everyone {
				t.Errorf("everyone: got  %s\nwant %s", got, tt.everyone)
			}
			if got := said(f, "highest", "core", l.Highest); got != tt.highest {
				t.Errorf("highest: got  %s\nwant %s", got, tt.highest)
			}
			if data, err := json.Marshal(f); err != nil || strings.Contains(string(data), "hunter2") {
				t.Errorf("%s %v", data, err)
			}
		})
	}
}

// Maxlogins has one number for all types, which maxsyslogins sets too. Of two lines for * the later one counts, and one for * never changes the number of a user or group.
func TestLimitsOfLogins(t *testing.T) {
	t.Parallel()
	x := limitsDir + "/x.conf"
	for _, tt := range []struct {
		name, text, later string
		everyone, highest string
	}{
		{"hard", "* hard maxlogins 10\n", "", "10", "10"},
		{"both types", "* - maxlogins 10\n", "", "10", "10"},
		{"after lines for others", "@alice soft maxlogins 5\nbob - maxlogins 6\n* - maxlogins 10\n", "", "10", "10"},
		{"more for a user", "* hard maxlogins 10\nbob - maxlogins 11\n", "", "10", "11"},

		{"any word for the type", "* hard maxlogins 10\n* foo maxlogins 100\n", "", "10", "100"},
		{"any word for the type, for a user", "* hard maxlogins 10\nbob both MaxLogins -1\n", "", "10", "unlimited"},
		{"only with another word for the type", "* foo maxlogins 10\n", "", "", "10"},

		{"maxsyslogins after it", "* hard maxlogins 10\n* hard maxsyslogins 100\n", "", "10", "100"},
		{"maxsyslogins in a later file", "* hard maxlogins 10\n", "* foo maxsyslogins unlimited\n", "10", "unlimited"},
		{"a lower maxsyslogins after it", "* - maxlogins 10\n* - maxsyslogins 5\n", "", "10", "10"},
		{"maxsyslogins before it", "* hard maxsyslogins 100\n* hard maxlogins 10\n", "", "10", "10"},
		{"maxsyslogins before it in another file", "* hard maxsyslogins 100\n", "* hard maxlogins 10\n", "10", "10"},
		{"maxsyslogins before and after it", "* hard maxsyslogins 100\n* hard maxlogins 10\n* hard maxsyslogins 50\n", "", "10", "50"},
		{"maxsyslogins of a group", "@x hard maxsyslogins 100\n* hard maxlogins 10\n", "", "10", "100"},
		{"only maxsyslogins", "* hard maxsyslogins 10\n", "", "", "10"},
	} {
		l, f := collectOf[Limits](t, limitsCollector{}, kernelHost(t, map[string]string{limitsConf: tt.text, x: tt.later}), false)
		if got := l.Everyone[maxLogins].Value; got != tt.everyone || len(f.Unknown) > 0 {
			t.Errorf("%s: everyone: got %q, want %q", tt.name, got, tt.everyone)
		}
		if got := l.Highest[maxLogins].Value; got != tt.highest {
			t.Errorf("%s: highest: got %q, want %q", tt.name, got, tt.highest)
		}
		if s := l.Highest["core"]; s.Explicit {
			t.Errorf("%s: core: %+v", tt.name, s)
		}
	}
}

func TestLimitsOfSessions(t *testing.T) {
	t.Parallel()
	stack := loadTree(t, "kernel/rocky-9")["/etc/pam.d/password-auth"]
	without := strings.Replace(stack, "session     required      pam_limits.so\n", "", 1)
	if without == stack {
		t.Fatal("the fixture has no pam_limits.so")
	}
	const passwordAuth, systemAuth = "/etc/pam.d/password-auth", "/etc/pam.d/system-auth"
	for _, tt := range []struct {
		name    string
		changes map[string]string
		want    string
	}{
		{"stock", nil, "yes | " + passwordAuth + ":15"},
		{"not for the SSH server", map[string]string{passwordAuth: without}, "no | /etc/pam.d/sshd: "},
		{"not for login", map[string]string{systemAuth: without}, "no | /etc/pam.d/login: "},
		{"with another file", map[string]string{passwordAuth: strings.Replace(stack, "pam_limits.so", "pam_limits.so conf=/etc/x", 1)}, "no | /etc/pam.d/sshd: "},
		{"after a line that can end the stack", map[string]string{passwordAuth: "session sufficient pam_x.so\n" + stack}, "? " + passwordAuth + ":16: "},
		{"after a jump", map[string]string{passwordAuth: "session [default=ignore success=1] pam_x.so\n" + stack}, "? " + passwordAuth + ":16: "},
		{"after a line that some versions put together with it", map[string]string{passwordAuth: "session optional pam_x.so \\\n# x\n" + strings.TrimPrefix(stack, "#%PAM-1.0\n")}, "? "},
		{"in another type", map[string]string{passwordAuth: without + "account required pam_limits.so\n"}, "no | /etc/pam.d/sshd: "},
		{"no logins", map[string]string{"/etc/pam.d/sshd": "\x00", "/etc/pam.d/login": "\x00"}, "no | there is no PAM service for logins"},
	} {
		l, f := collectOf[Limits](t, limitsCollector{}, kernelHost(t, tt.changes), false)
		if got := said(f, "sessions", "pam_limits", l.Sessions); !strings.HasPrefix(got, tt.want) {
			t.Errorf("%s: got  %s\nwant %s", tt.name, got, tt.want)
		}
	}
}

func TestLimitsThatCannotBeRead(t *testing.T) {
	t.Parallel()
	x := limitsDir + "/x.conf"
	for _, file := range []string{limitsConf, limitsDir, x} {
		l, f := collectOf[Limits](t, limitsCollector{}, kernelHost(t, map[string]string{x: "* hard core 0\n"}).SetError(file, fs.ErrPermission), false)
		if a, b := said(f, "everyone", "core", l.Everyone), said(f, "highest", "core", l.Highest); a[0] != '?' || b[0] != '?' {
			t.Errorf("%s: %s, %s", file, a, b)
		}
	}
	l, f := collectOf[Limits](t, limitsCollector{}, kernelHost(t, nil).SetError("/etc/pam.d/system-auth", fs.ErrPermission), false)
	if got := said(f, "sessions", "pam_limits", l.Sessions); got[0] != '?' {
		t.Error(got)
	}
}

func FuzzLimits(f *testing.F) {
	f.Add([]byte("* hard core 0\nalice -\n@x - maxlogins -1 # y\n* soft core 99999999999999999999\n"))
	fuzzCollector(f, limitsCollector{}, limitsConf, "kernel/rocky-9")
}
