package collect

import (
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// alpineHost gives a host the programs of Alpine.
func alpineHost(m *hostfs.MemFS) {
	m.AddFile("/lib/ld-musl-x86_64.so.1", "", 0o755, 0, 0).AddFile("/bin/busybox", "\x7fELF /lib/ld-musl-x86_64.so.1", 0o755, 0, 0).AddSymlink("/bin/sh", "/bin/busybox")
}

// The lines for NIS in /etc/passwd, /etc/group and /etc/shadow, judged by the shipped checks. What glibc makes of them was seen with
// getent, su and id in Debian 12, CentOS 7 and Rocky Linux 9, and what musl does in Alpine 3.22.
func TestNISLines(t *testing.T) {
	t.Parallel()
	second := map[string]engine.Status{"accounts.uid0-only-root": "FAIL", "accounts.unique-uids": "FAIL"} // a second account with the UID 0
	const (
		files  = "passwd: files systemd\ngroup: files systemd\nshadow: files\n"
		compat = "passwd: compat\ngroup: compat\nshadow: compat\n"
		nis    = "passwd: files nis\ngroup: files nis\nshadow: files nis\n"
		alpine = "hosts: files dns\n"
		hash   = "$6$saltsalt$PLANTEDabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP"
	)
	all := []string{ // the checks that go over the accounts
		"accounts.uid0-only-root", "accounts.unique-uids", "accounts.system-account-shells", "services.ftp-account-shell",
		"homes.exists", "homes.owner-perms", "homes.startup-files", "files.rhosts-homes",
	}
	passwords := []string{"accounts.no-empty-passwords", "accounts.password-hash-strength", "accounts.password-max-age-existing"}
	for _, tt := range []struct {
		name                          string
		nsswitch                      string
		passwd, group, shadow, before string // what the files have more, before in /etc/passwd at the top
		want                          map[string]engine.Status
		rest                          engine.Status // of the checks of all and passwords that want does not have, PASS without one
		says                          string        // in the evidence and the reasons of all that is not PASS
		note                          string        // in what the collector says
		setup                         func(*hostfs.MemFS)
	}{
		{name: "no line for NIS", nsswitch: compat},
		{name: "without compat the lines are nothing", nsswitch: files, passwd: "+::::::\n", group: "+:::\n", shadow: "+::::::::\n", note: "/etc/passwd:4: a line for NIS, which /etc/nsswitch.conf does not use"},
		{name: "at the top", nsswitch: files, before: "+::::::\n"},
		{name: "a sign alone", nsswitch: files, passwd: "+\n", group: "+\n", shadow: "+\n"},
		{name: "one user, a netgroup, and one left out", nsswitch: files, passwd: "+dave:::0:::\n+@admins::::::\n-eve::::::\n-@guests\n", shadow: "+dave::::::::\n-eve::::::::\n"},
		{name: "a line with the UID 0 and a shell is no account", nsswitch: files, passwd: "+dave:x:0:0::/:/bin/sh\n-eve:x:0:0::/:/bin/sh\n"},
		{name: "an empty password is that of the directory", nsswitch: files, passwd: "+dave::1000:1000:::\n"},
		{name: "SSSD of Red Hat that is not set up", nsswitch: "passwd: sss files systemd\ngroup: sss files systemd\nshadow: files\n", passwd: "+::::::\n"},
		{name: "a hash that anyone can read", nsswitch: files, passwd: "+dave:" + hash + ":::::\n", want: map[string]engine.Status{"accounts.passwd-no-hashes": "FAIL"}, says: "+dave has a password hash"},
		{name: "a line that is broken and not for NIS", nsswitch: files, passwd: "garbage\n", want: map[string]engine.Status{"accounts.passwd-no-hashes": "ERROR", "accounts.no-empty-passwords": "PASS", "accounts.password-hash-strength": "PASS", "accounts.password-max-age-existing": "PASS"}, rest: "ERROR", says: "malformed entry"},

		{name: "compat takes in a directory", nsswitch: compat, passwd: "+::::::\n", group: "+:::\n", shadow: "+::::::::\n", rest: "ERROR", says: "NIS", note: "/etc/passwd:4: a line for NIS, and what a directory has was not looked at (/etc/nsswitch.conf names compat"},
		{name: "compat takes in one user, whose UID the line cannot change", nsswitch: compat, passwd: "+dave:::0:::\n", rest: "ERROR", says: "NIS"},
		{name: "compat takes in a netgroup", nsswitch: compat, passwd: "+@admins::::::\n", rest: "ERROR", says: "NIS"},
		{name: "compat leaves out a user", nsswitch: compat, passwd: "-dave::::::\n-@guests::::::\n"},
		{name: "groups of a directory only", nsswitch: compat, group: "+:::\n"},
		{name: "passwords of a directory only", nsswitch: compat, shadow: "+::::::::\n", want: map[string]engine.Status{"accounts.no-empty-passwords": "ERROR", "accounts.password-hash-strength": "ERROR", "accounts.password-max-age-existing": "ERROR"}, says: "/etc/shadow:3: a line for NIS"},
		{name: "a directory without compat", nsswitch: nis, passwd: "+::::::\n", rest: "ERROR", says: "names nis"},
		{name: "what a local account does fails anyway", nsswitch: compat, passwd: "toor:x:0:0::/srv/toor:/bin/sh\nsvc::100:100::/srv/none:/bin/sh\n+::::::\n",
			want: map[string]engine.Status{"accounts.uid0-only-root": "FAIL", "accounts.unique-uids": "FAIL", "accounts.system-account-shells": "FAIL", "homes.exists": "FAIL",
				"accounts.passwd-no-hashes": "FAIL", "accounts.no-empty-passwords": "FAIL"}, rest: "ERROR"},
		{name: "a line of the shadow file with a hash and no use", nsswitch: files, shadow: "+dave:$1$salt$PLANTEDabcdefghijkl:20000:0:99999::::\n"},
		{name: "a line of the shadow file that leaves a user out", nsswitch: compat, shadow: "-eve:$1$salt$PLANTEDabcdefghijkl:20000:0:99999::::\n"},
		{name: "a line of the shadow file with a hash", nsswitch: compat, shadow: "+dave:$1$salt$PLANTEDabcdefghijkl:20000:0:99999::::\n", want: map[string]engine.Status{
			"accounts.no-empty-passwords": "ERROR", "accounts.password-hash-strength": "ERROR", "accounts.password-max-age-existing": "ERROR"}, says: "/etc/shadow:3: a line for NIS"},

		// Old versions of glibc read compat then (CentOS 7, Ubuntu 20.04), and none takes the line for an account.
		{name: "glibc without nsswitch.conf", passwd: "+x::0:0::/root:/bin/sh\n", rest: "ERROR", says: "old versions of glibc"},
		{name: "glibc without a line for the database", nsswitch: alpine, passwd: "+x::0:0::/root:/bin/sh\n", rest: "ERROR", says: "old versions of glibc"},
		{name: "glibc without nsswitch.conf and a line that leaves a user out", passwd: "-eve::0:0::/root:/bin/sh\n"},

		// musl has no NIS, whatever nsswitch.conf says: the sign is part of a name, and an empty UID is 0.
		{name: "Alpine takes the line for an account", setup: alpineHost, nsswitch: alpine, passwd: "+::::::\n", want: map[string]engine.Status{"accounts.no-empty-passwords": "FAIL", "accounts.passwd-no-hashes": "ERROR",
			"accounts.password-hash-strength": "PASS", "accounts.password-max-age-existing": "PASS"}, rest: "ERROR"},
		{name: "Alpine takes a line with IDs for an account", setup: alpineHost, nsswitch: alpine, passwd: "+x:x:0:0::/root:/bin/sh\n", want: second},
		{name: "Alpine with an nsswitch.conf that names passwd", setup: alpineHost, nsswitch: files, passwd: "+x:x:0:0::/root:/bin/sh\n", shadow: "+x:$6$salt$PLANTEDabcdefghijklmnopqr:20000:0:99999:7:::\n",
			want: map[string]engine.Status{"accounts.uid0-only-root": "FAIL", "accounts.unique-uids": "FAIL", "accounts.password-max-age-existing": "FAIL"}},
		{name: "a hash in a line with a minus, on Alpine", setup: alpineHost, nsswitch: compat, passwd: "-x:" + hash + ":0:0::/root:/bin/sh\n",
			want: map[string]engine.Status{"accounts.uid0-only-root": "FAIL", "accounts.unique-uids": "FAIL", "accounts.passwd-no-hashes": "FAIL"}},
		{name: "Alpine with gcompat", setup: func(m *hostfs.MemFS) { alpineHost(m); m.AddFile("/lib/ld-linux-x86-64.so.2", "", 0o755, 0, 0) }, nsswitch: files, passwd: "+x:x:0:0::/root:/bin/sh\n", want: second},
		{name: "a host of musl whose shell cannot be read", setup: func(m *hostfs.MemFS) { m.AddFile("/lib/ld-musl-x86_64.so.1", "", 0o755, 0, 0) }, nsswitch: files, passwd: "+x:x:0:0::/root:/bin/sh\n", want: second},
		{name: "Debian with the package of musl", setup: func(m *hostfs.MemFS) {
			m.AddFile("/lib/ld-musl-x86_64.so.1", "", 0o755, 0, 0).AddFile("/bin/sh", "\x7fELF /lib64/ld-linux-x86-64.so.2", 0o755, 0, 0)
		}, nsswitch: files, passwd: "+x:x:0:0::/root:/bin/sh\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := hostfs.NewMemFS().
				AddFile("/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n", 0o644, 0, 0).
				AddFile("/etc/passwd", tt.before+"root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\nftp:x:21:21::/:/usr/sbin/nologin\n"+tt.passwd, 0o644, 0, 0).
				AddFile("/etc/group", "root:x:0:\nalice:x:1000:\n"+tt.group, 0o644, 0, 0).
				AddFile("/etc/shadow", "root:$6$salt$PLANTEDabcdefghijklmnopqr:20000:0:60:7:::\nalice:!:20000:0:60:7:::\n"+tt.shadow, 0o640, 0, 42).
				AddDir("/root", 0o700, 0, 0).AddDir("/home/alice", 0o700, 1000, 1000)
			if tt.nsswitch != "" {
				m.AddFile("/etc/nsswitch.conf", tt.nsswitch, 0o644, 0, 0)
			}
			if tt.setup != nil {
				tt.setup(m)
			}
			got := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))
			for _, id := range slices.Concat(all, passwords, []string{"accounts.passwd-no-hashes"}) {
				want, ok := tt.want[id]
				switch {
				case ok:
				case tt.rest != "" && id != "accounts.passwd-no-hashes":
					want = tt.rest
				default:
					want = engine.StatusPass
				}
				c := got[id]
				says := c.Reason
				for _, e := range c.Evidence {
					says += " | " + e.Text
				}
				if c.Status != want {
					t.Errorf("%s: %s, want %s (%s)", id, c.Status, want, says)
				}
				if c.Status != engine.StatusPass && !strings.Contains(says, tt.says) {
					t.Errorf("%s: %q does not say %q", id, says, tt.says)
				}
				if strings.Contains(says, "PLANTED") {
					t.Errorf("%s shows a hash: %s", id, says)
				}
			}
			if f, err := collect(t, accountsCollector{}, m); err != nil || !strings.Contains(strings.Join(f.Skipped, "\n"), tt.note) {
				t.Errorf("the collector says %q (%v), want %q", f.Skipped, err, tt.note)
			}
		})
	}
}

// Who is in the groups of administrators is for a person to judge: a login also puts the members of a line for NIS in its group,
// the one of root when it has no GID.
func TestNISLinesOfGroups(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/nsswitch.conf", "passwd: files\ngroup: files\n", 0o644, 0, 0).
		AddFile("/etc/passwd", "root:x:0:0::/root:/bin/sh\n+::::::\n", 0o644, 0, 0).
		AddFile("/etc/group", "root:x:0:\ntty:x:5:\n+:::\nwheel:x:10:\n+ops:::alice\n+:::alice\n-wheel:x:10:bob\n+bad:x:none:carol\n+new:x:77:bob\n", 0o644, 0, 0)
	f, err := collect(t, accountsCollector{}, m)
	if err != nil || !f.Complete || len(f.Partial) > 0 {
		t.Fatalf("complete %v, partial %v, %v", f.Complete, f.Partial, err)
	}
	var groups, empty []string
	for _, g := range f.Value.(*Accounts).Groups {
		groups = append(groups, g.Name+":"+strings.Join(g.Members, ","))
	}
	for _, g := range f.Value.(*Accounts).EmptyGroups {
		empty = append(empty, g.Name)
	}
	if got := strings.Join(groups, " "); got != "root:alice tty: wheel:bob +new:bob" {
		t.Errorf("groups %q", got)
	}
	if got := strings.Join(empty, " "); got != "tty" {
		t.Errorf("empty groups %q", got)
	}
}

// Whether root is locked does not depend on a directory, so a line that takes one in leaves it decided.
func TestNISLinesAndRoot(t *testing.T) {
	t.Parallel()
	for root, want := range map[string]engine.Status{"root:!:20000:0:60:7:::\n": "PASS", "root:$6$salt$PLANTED:20000:0:60:7:::\n": "FAIL", "alice:!:20000:0:60:7:::\n": "FAIL"} {
		m := hostfs.NewMemFS().
			AddFile("/etc/os-release", "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"22.04\"\n", 0o644, 0, 0).
			AddFile("/etc/nsswitch.conf", "passwd: compat\nshadow: compat\n", 0o644, 0, 0).
			AddFile("/etc/passwd", "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n+::::::\n", 0o644, 0, 0).
			AddFile("/etc/shadow", root+"+::::::::\n", 0o640, 0, 42)
		if c := scanProfile(t, hostfs.NewTestHost(m, nil, false), "stig-ubuntu2204")["accounts.root-locked"]; c.Status != want {
			t.Errorf("%q: %s (%s), want %s", root, c.Status, c.Reason, want)
		}
	}
}

// The kinds of accounts that a password guess can be for do not come from a line for NIS.
func TestNISLinesAndLockout(t *testing.T) {
	t.Parallel()
	for musl, want := range map[bool]int{false: 1, true: 2} { // musl takes the line for an account
		m := hostfs.NewMemFS().
			AddFile("/etc/nsswitch.conf", "passwd: files\n", 0o644, 0, 0).
			AddFile("/etc/passwd", "root:x:0:0::/root:/bin/sh\n+svc::100:100::/:/bin/sh\n", 0o644, 0, 0).
			AddFile("/etc/shadow", "root:!:20000:0:60:7:::\n", 0o640, 0, 42)
		if musl {
			alpineHost(m)
		}
		if got := (&pamReader{fsys: m}).passwordAccounts(); len(got) != want {
			t.Errorf("musl %v: %d kinds of accounts, want %d (%+v)", musl, len(got), want, got)
		}
	}
}

// The files of an account that a line for NIS takes in, with the IDs that the line has, are not left behind by a deleted one.
func TestNISLinesAndUnowned(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		nsswitch, line string
		want           engine.Status
	}{
		{"passwd: compat\ngroup: compat\n", "+dave:x:5555:5555:::\n", "PASS"},
		{"passwd: compat\ngroup: compat\n", "-dave:x:5555:5555:::\n", "FAIL"},
		{"passwd: files\ngroup: files\n", "+dave:x:5555:5555:::\n", "FAIL"}, // the line takes in nothing
		{"passwd: compat\ngroup: compat\n", "+::::::\n", "FAIL"},            // as with any directory, which the text of the check says
	} {
		m := hostfs.NewMemFS().
			AddFile("/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n", 0o644, 0, 0).
			AddFile("/etc/nsswitch.conf", tt.nsswitch, 0o644, 0, 0).
			AddFile("/etc/passwd", "root:x:0:0::/root:/bin/sh\n"+tt.line, 0o644, 0, 0).
			AddFile("/etc/group", "root:x:0:\ndave:x:5555:\n", 0o644, 0, 0).
			AddFile("/proc/mounts", "", 0o444, 0, 0).
			AddFile("/srv/dave/notes", "", 0o600, 5555, 5555)
		if c := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))["files.unowned"]; c.Status != tt.want {
			t.Errorf("%q with %q: %s (%s, %+v), want %s", tt.line, tt.nsswitch, c.Status, c.Reason, c.Evidence, tt.want)
		}
	}
}
