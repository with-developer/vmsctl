package collect

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// The /etc/passwd and /etc/shadow that the tools of Debian 12 wrote for passwords with a maximum age of 90 days: bob after
// `chage -d -1`, eve after `chage -d 2099-01-01`, kim after `chage -d 0`, lee after `usermod -p '!DISABLED-20261225'`, may after
// `usermod -L`. The "x" of ann was taken out of /etc/passwd: `su ann` then asked for no password.
func debianAccounts(t *testing.T) *hostfs.MemFS {
	t.Helper()
	return fixtureFS(t, "accounts/debian-12").AddFile("/etc/group", "root:x:0:\n", 0o644, 0, 0)
}

func shadowOf(t *testing.T, m *hostfs.MemFS, now time.Time) map[string]ShadowEntry {
	t.Helper()
	f, err := collect(t, shadowCollector{now: func() time.Time { return now }}, m)
	if err != nil || !f.Complete {
		t.Fatalf("err %v, skipped %v", err, f.Skipped)
	}
	byName := map[string]ShadowEntry{}
	for _, e := range f.Value.(*Shadow).Entries {
		byName[e.Name] = e
	}
	return byName
}

func TestShadowDebianAccounts(t *testing.T) {
	t.Parallel()
	entries := shadowOf(t, debianAccounts(t), time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	for _, tt := range []struct {
		name, state, algorithm string
		lastChange             int64
		future, emptyInPasswd  bool
	}{
		{"root", "locked", "", 20805, false, false},
		{"bob", "set", "yescrypt", -1, false, false},
		{"eve", "set", "yescrypt", 47117, true, false},
		{"kim", "set", "yescrypt", 0, false, false},
		{"lee", "locked", "", 20811, false, false},
		{"may", "locked", "yescrypt", 20811, false, false},
		{"ann", "set", "yescrypt", 20811, false, true},
	} {
		e := entries[tt.name]
		if e.State != tt.state || e.Algorithm != tt.algorithm || e.LastChange != tt.lastChange || e.LastChangeInFuture != tt.future || e.EmptyInPasswd != tt.emptyInPasswd {
			t.Errorf("%s = %+v, want %+v", tt.name, e, tt)
		}
	}
}

// A password set today is not in the future, up to the last second of the day before it is.
func TestShadowLastChangeInFuture(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/shadow", "a:$y$j9T$x$y:20811:0:90:7:::\n", 0o640, 0, 0)
	day := time.Unix(20811*24*60*60, 0)
	for now, want := range map[time.Time]bool{day: false, day.Add(-time.Second): true, day.Add(24 * time.Hour): false} {
		if e := shadowOf(t, m, now)["a"]; e.LastChangeInFuture != want {
			t.Errorf("at %v: in the future = %v, want %v", now.UTC(), e.LastChangeInFuture, want)
		}
	}
}

// An account that is only in /etc/passwd counts when it has no password; the lines of NIS and those that are no account do not.
func TestShadowEmptyInPasswd(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/nsswitch.conf", "passwd: files\n", 0o644, 0, 0).
		AddFile("/etc/passwd", "root:x:0:0::/root:/bin/sh\nold::1000:1000::/home/old:/bin/sh\n+::::::\n-bad::::::\nnoise\n#off::1:1::/:/bin/sh\n", 0o644, 0, 0).
		AddFile("/etc/shadow", "root:*:19000:0:99999:7:::\n", 0o640, 0, 0)
	entries := shadowOf(t, m, time.Now())
	if len(entries) != 2 || entries["root"].EmptyInPasswd {
		t.Errorf("entries = %+v, want root and old", entries)
	}
	if e := entries["old"]; e.State != "empty" || !e.EmptyInPasswd || e.Source != "/etc/passwd:2" || e.LastChange != -1 {
		t.Errorf("old = %+v", e)
	}
	// The first line of a name that glibc reads as an account counts.
	for passwd, want := range map[string]bool{
		"root:x:0:0::/:/bin/sh\nroot::0:0::/:/bin/sh\n":    false,
		"root::0:0::/:/bin/sh\nroot:x:0:0::/:/bin/sh\n":    true,
		"root:x:zero:0::/:/bin/sh\nroot::0:0::/:/bin/sh\n": true,
	} {
		m := hostfs.NewMemFS().AddFile("/etc/passwd", passwd, 0o644, 0, 0).AddFile("/etc/shadow", "root:*:19000:0:99999:7:::\n", 0o640, 0, 0)
		if e := shadowOf(t, m, time.Now())["root"]; e.EmptyInPasswd != want {
			t.Errorf("%q: empty in passwd = %v, want %v", passwd, e.EmptyInPasswd, want)
		}
	}
	// Without /etc/passwd there is no account to look at; one that cannot be read is no answer.
	if entries := shadowOf(t, hostfs.NewMemFS().AddFile("/etc/shadow", "root:*:19000:0:99999:7:::\n", 0o640, 0, 0), time.Now()); len(entries) != 1 {
		t.Errorf("entries = %+v", entries)
	}
	if _, err := collect(t, shadowCollector{}, m.SetError("/etc/passwd", fs.ErrPermission)); err == nil {
		t.Error("an unreadable /etc/passwd gave facts")
	}
}

// A hash in /etc/passwd logs in, whatever /etc/shadow says, unless it is locked there.
func TestShadowSetInPasswd(t *testing.T) {
	t.Parallel()
	const hash = "$6$salt$abcdefghijklmnopqrstuvwxyz"
	for passwd, want := range map[string]bool{
		"root:" + hash + ":0:0::/:/bin/sh\n":                                   true,
		"root:!" + hash + ":0:0::/:/bin/sh\n":                                  false,
		"root:*" + hash + ":0:0::/:/bin/sh\n":                                  false,
		"root:*:0:0::/:/bin/sh\n":                                              false,
		"root:x:0:0::/:/bin/sh\nroot:" + hash + ":0:0::/:/bin/sh\n":            false, // the first line counts
		"root:x:zero:0::/:/bin/sh\nroot:" + hash + ":0:0::/:/bin/sh\n":         true,
		"root:x:0:0::/:/bin/sh\nonly-here:" + hash + ":1000:1000::/:/bin/sh\n": false,
	} {
		m := hostfs.NewMemFS().AddFile("/etc/passwd", passwd, 0o644, 0, 0).AddFile("/etc/shadow", "root:*:19000:0:99999:7:::\n", 0o640, 0, 0)
		entries := shadowOf(t, m, time.Now())
		if e := entries["root"]; len(entries) != 1 || e.SetInPasswd != want || e.EmptyInPasswd {
			t.Errorf("%q: %+v, want set in passwd = %v", passwd, entries, want)
		}
		if strings.Contains(fmt.Sprintf("%+v", entries), "abcdef") {
			t.Error("the facts hold the hash")
		}
	}
}

// A note behind the lock marker of /etc/passwd is no hash; a hash there is, whatever is in front of it.
func TestPasswdFieldNotes(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"x": "shadowed", "": "empty", "*": "locked", "!!": "locked", "NP": "locked",
		"!DISABLED-20261225": "locked", "*LOCKED-leaver-2026*": "locked",
		"!$6$salt$abcdefghijklmnopqrstuvwxyz": "hash", "!left-$6$salt$abcdefghijklmnop": "hash",
		"abCDefGHijKLm": "hash", "!abCDefGHijKLm": "hash", "!left-abCDefGHijKLm": "hash",
		"!OLDabCDefGHijKLm": "hash", "!LEFT-20261225": "locked",
		"DISABLED-20261225": "hash", // no lock marker: what it is cannot be told
	} {
		if got := passwdField(in); got != want {
			t.Errorf("passwdField(%q) = %s, want %s", in, got, want)
		}
	}
}

// The verdicts on the accounts of Debian 12, and no part of a hash or of a note in the result.
func TestAccountVerdicts(t *testing.T) {
	t.Parallel()
	m := debianAccounts(t)
	res := scanProfile(t, hostfs.NewTestHost(m, nil, false), "essentials")
	for id, r := range scanProfile(t, hostfs.NewTestHost(m, nil, false), "kisa-2026") {
		res[id] = r
	}
	m.AddFile("/etc/os-release", "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"22.04\"\n", 0o644, 0, 0) // the system that the profile is for
	for id, r := range scanProfile(t, hostfs.NewTestHost(m, nil, false), "stig-ubuntu2204") {
		res[id] = r
	}
	for id, want := range map[string][]string{
		"accounts.password-max-age-existing": {"bob", "eve"},
		"accounts.no-empty-passwords":        {"ann"},
		"accounts.passwd-no-hashes":          {"ann"},
		"accounts.password-hash-strength":    nil,
		"accounts.root-locked":               nil,
	} {
		var got []string
		for _, ev := range res[id].Evidence {
			got = append(got, ev.Key)
		}
		status := engine.StatusPass
		if want != nil {
			status = engine.StatusFail
		}
		if res[id].Status != status || !slices.Equal(got, want) {
			t.Errorf("%s: %s %v (%s), want %s %v", id, res[id].Status, got, res[id].Reason, status, want)
		}
	}
	data, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	shadow := loadTree(t, "accounts/debian-12")["/etc/shadow"]
	secrets := regexp.MustCompile(`[./0-9A-Za-z]{16,}|DISABLED-\d+`).FindAllString(shadow, -1)
	if len(secrets) < 11 {
		t.Fatalf("only %d secrets in the fixture", len(secrets))
	}
	for _, s := range secrets {
		if strings.Contains(string(data), s) || strings.Contains(string(data), s[:8]) {
			t.Errorf("the result holds %s", s)
		}
	}
}
