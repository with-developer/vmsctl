package hostfs

import (
	"fmt"
	"io/fs"
	"strings"
	"testing"
)

const shadowFixture = `root:$y$j9T$abcdefghijklmnop$QRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456:19700:0:99999:7:::
daemon:*:19700:0:99999:7:::
alice:$6$saltsalt$0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmn:19701:1:90:7:30:20000:
bob::19702::::::
carol:!$5$salt$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQR:19703:0:99999:7:::
dave:abCDefGHijKLm:19704:0:99999:7:::
erin:!!:19705:0:99999:7:::
frank:!locked:19706:0:99999:7:::
grace:NP:19707:0:99999:7:::
`

func TestReadShadow(t *testing.T) {
	m := NewMemFS().AddFile("/etc/shadow", shadowFixture, 0o640, 0, 42)
	entries, err := ReadShadow(m)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, fmt.Sprintf("%s %s %s %d %d %d %d %d %d", e.Name, e.State, e.Algorithm,
			e.LastChange, e.MinDays, e.MaxDays, e.WarnDays, e.InactiveDays, e.Expire))
	}
	want := []string{
		"root set yescrypt 19700 0 99999 7 -1 -1",
		"daemon locked  19700 0 99999 7 -1 -1",
		"alice set sha512 19701 1 90 7 30 20000",
		"bob empty  19702 -1 -1 -1 -1 -1",
		"carol locked sha256 19703 0 99999 7 -1 -1",
		"dave set des 19704 0 99999 7 -1 -1",
		"erin locked  19705 0 99999 7 -1 -1",
		"frank locked  19706 0 99999 7 -1 -1",
		"grace locked  19707 0 99999 7 -1 -1",
	}
	if !equal(got, want) {
		t.Errorf("entries:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Nothing hash-like survives parsing.
	if s := fmt.Sprintf("%+v", entries); strings.Contains(s, "$") || strings.Contains(s, "abCDef") {
		t.Errorf("a hash leaked into the entries: %s", s)
	}
	// The generic read path still refuses the file.
	if _, err := m.ReadFile("/etc/shadow"); !isDenied(err) {
		t.Errorf("ReadFile(/etc/shadow) = %v, want ErrDenied", err)
	}
}

func TestReadShadowErrors(t *testing.T) {
	malformed := NewMemFS().AddFile("/etc/shadow", "root:$6$secrethash\n", 0o640, 0, 0)
	_, err := ReadShadow(malformed)
	if err == nil || strings.Contains(err.Error(), "secrethash") {
		t.Errorf("malformed shadow: err %v must not echo the line", err)
	}
	_, err = ReadShadow(NewMemFS())
	checkErr(t, err, fs.ErrNotExist)
	unreadable := NewMemFS().AddFile("/etc/shadow", shadowFixture, 0o640, 0, 0).SetError("/etc/shadow", fs.ErrPermission)
	_, err = ReadShadow(unreadable)
	checkErr(t, err, fs.ErrPermission)
}

func isDenied(err error) bool { return err != nil && strings.Contains(err.Error(), ErrDenied.Error()) }

// A lock marker with a note is no hash. What a hash may be in stays "unknown", or the algorithm it has (nothing passes that a cracker can use).
func TestReadShadowLockNotes(t *testing.T) {
	for field, want := range map[string]string{
		"!DISABLED-20261225":                 "locked ",
		"*LOCKED-leaver-2026*":               "locked ",
		"!left the company, 2026/12/25":      "locked ",
		"!!disabled_by_administration_2026":  "locked ",
		"!disabled.by.admin/2026.12.25":      "locked ",
		"!LEFT-20261225":                     "locked ", // 13 characters, but not those of DES
		"!DISABLED20261225":                  "locked ",
		"!OLDabCDefGHijKLm":                  "locked unknown",
		"!old.abCDefGHijKLm":                 "locked unknown",
		"LEFT-20261225":                      "set unknown",
		"!$6$salt$0123456789abcdefghijklmn":  "locked sha512",
		"!*$1$salt$0123456789abcdefghijklmn": "locked md5",
		"!abCDefGHijKLm":                     "locked des",
		"!left-$6$salt$0123456789abcdefghij": "locked unknown",
		"!$sha1$40000$salt$0123456789abcdef": "locked unknown",
		"!_J9..SDSD5YGyRCr4W6c":              "locked unknown", // BSDi
		"!abCDefGHijKLmnopQRstuVwx":          "locked unknown", // bigcrypt
		"!left-abCDefGHijKLm":                "locked unknown", // DES behind a note
		"!0123456789abcdef0123456789abcdef":  "locked unknown", // a bare digest
		"DISABLED-20261225":                  "set unknown",    // no lock marker
	} {
		entries, err := ReadShadow(NewMemFS().AddFile("/etc/shadow", "a:"+field+":19700:0:90:7:::\n", 0o640, 0, 0))
		if err != nil {
			t.Fatal(err)
		}
		if got := entries[0].State + " " + entries[0].Algorithm; got != want {
			t.Errorf("%q is %q, want %q", field, got, want)
		}
	}
}

// A line for NIS can be shorter than an account: "+" alone is one.
func TestReadShadowNIS(t *testing.T) {
	entries, err := ReadShadow(NewMemFS().AddFile("/etc/shadow", "root:*:19000:0:99999:7:::\n+\n-eve\n", 0o640, 0, 0))
	if err != nil || len(entries) != 3 || entries[1].Name != "+" || entries[2].Name != "-eve" {
		t.Errorf("%+v, %v", entries, err)
	}
	for _, line := range []string{"+$6$salt$secrethash", "-$y$j9T$secrethash:x", "+/secret/hash"} {
		if entries, err := ReadShadow(NewMemFS().AddFile("/etc/shadow", line+"\n", 0o640, 0, 0)); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %+v, %v, want an error that does not show the line", line, entries, err)
		}
	}
}
