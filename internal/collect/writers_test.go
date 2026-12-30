package collect

import (
	"cmp"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Who else can write a home and the startup files in it, judged by the shipped checks. alice (1000) has the private group alice, as
// useradd makes it, bob (1001) and carol (1002) are others.
func TestHomesWriters(t *testing.T) {
	t.Parallel()
	const (
		home  = "/home/alice"
		rc    = home + "/.bash_aliases"
		stock = "passwd: files systemd\ngroup: files [SUCCESS=merge] systemd\n"  // Ubuntu
		el9   = "passwd:     sss files systemd\ngroup:      sss files systemd\n" // also without SSSD
	)
	group := func(lines string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile("/etc/group", lines, 0o644, 0, 0) }
	}
	gshadow := func(lines string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile("/etc/gshadow", lines, 0o640, 0, 42) }
	}
	const (
		hash     = "$6$saltsalt$PLANTEDabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP"
		others   = "a name of /etc/gshadow that /etc/passwd does not have"
		password = "GID 50 is not known: it has a password"
	)
	for _, tt := range []struct {
		name        string
		dir, file   uint32 // modes of the home and of .bash_aliases
		gid         int64
		nsswitch    string
		setup       func(*hostfs.MemFS)
		home, files engine.Status
		says        string // in the evidence or the reason
	}{
		{name: "the umask 0002 and a private group", dir: 0o775, file: 0o664, gid: 1000, nsswitch: stock, home: "PASS", files: "PASS"},
		{name: "a private group that names its account", dir: 0o775, file: 0o664, gid: 1000, nsswitch: stock, setup: group("alice:x:1000:alice\n"), home: "PASS", files: "PASS"},
		{name: "a group with another member", dir: 0o2770, file: 0o664, gid: 30, nsswitch: stock, home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "a group with another member that cannot write", dir: 0o2750, file: 0o644, gid: 30, nsswitch: stock, home: "PASS", files: "PASS"},
		{name: "a member that is added to the private group", dir: 0o770, file: 0o644, gid: 1000, nsswitch: stock, setup: group("alice:x:1000:bob\n"), home: "FAIL", files: "PASS", says: "writable by bob)"},
		{name: "the primary group of another account", dir: 0o770, file: 0o664, gid: 100, nsswitch: stock, home: "FAIL", files: "FAIL", says: "writable by carol)"},
		{name: "a primary group of another account that /etc/group does not have", dir: 0o770, file: 0o664, gid: 100, nsswitch: stock, setup: group("alice:x:1000:\n"), home: "FAIL", files: "FAIL", says: "writable by carol)"},
		{name: "a member that /etc/passwd does not have", dir: 0o770, file: 0o644, gid: 40, nsswitch: stock, home: "FAIL", files: "PASS", says: "writable by ldapuser)"},
		{name: "a group without anyone", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, home: "PASS", files: "PASS"},
		{name: "a group that is nowhere", dir: 0o770, file: 0o664, gid: 60, nsswitch: stock, home: "PASS", files: "PASS"},
		{name: "another name of the same account", dir: 0o770, file: 0o664, gid: 70, nsswitch: stock, home: "PASS", files: "PASS"},
		{name: "the group root", dir: 0o770, file: 0o664, gid: 0, nsswitch: el9, home: "PASS", files: "PASS"},
		{name: "an account in the group root", dir: 0o770, file: 0o664, gid: 0, nsswitch: el9, setup: group("root:x:0:bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "others", dir: 0o707, file: 0o646, gid: 1000, nsswitch: stock, home: "FAIL", files: "FAIL"},

		{name: "no /etc/group", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: func(m *hostfs.MemFS) { m.SetError("/etc/group", fs.ErrNotExist) }, home: "PASS", files: "PASS"},
		{name: "an /etc/group that cannot be read", dir: 0o770, file: 0o644, gid: 1000, nsswitch: stock, setup: func(m *hostfs.MemFS) { m.SetError("/etc/group", fs.ErrPermission) }, home: "ERROR", files: "PASS", says: "/etc/group: permission denied"},
		{name: "an /etc/group that cannot be read, and nothing that a group can write", dir: 0o750, file: 0o644, gid: 1000, nsswitch: stock, setup: func(m *hostfs.MemFS) { m.SetError("/etc/group", fs.ErrPermission) }, home: "PASS", files: "PASS"},
		{name: "SSSD, and a private group", dir: 0o770, file: 0o664, gid: 1000, nsswitch: el9, setup: sssd, home: "PASS", files: "PASS"},
		{name: "SSSD, and a shared group", dir: 0o750, file: 0o664, gid: 50, nsswitch: el9, setup: sssd, home: "PASS", files: "ERROR", says: "the group with the GID 50 is not known: /etc/nsswitch.conf names sss"},
		{name: "SSSD, and a group that only it can have", dir: 0o770, file: 0o644, gid: 60, nsswitch: el9, setup: sssd, home: "ERROR", files: "PASS", says: "GID 60"},
		{name: "SSSD, and a member that is known", dir: 0o770, file: 0o644, gid: 30, nsswitch: el9, setup: sssd, home: "FAIL", files: "PASS", says: "writable by bob)"},
		{name: "SSSD that is not set up", dir: 0o770, file: 0o664, gid: 50, nsswitch: el9, home: "PASS", files: "PASS"},
		{name: "LDAP for the groups of a user", dir: 0o770, file: 0o644, gid: 50, nsswitch: "passwd: files\ngroup: files\ninitgroups: files ldap # x\n", home: "ERROR", files: "PASS", says: "names ldap"},
		{name: "services that are only in a comment or another database", dir: 0o770, file: 0o664, gid: 50, nsswitch: "passwd: files # ldap\ngroup: files\nnetgroup: nis\n", home: "PASS", files: "PASS"},
		{name: "compat of openSUSE", dir: 0o770, file: 0o664, gid: 50, setup: func(m *hostfs.MemFS) {
			m.AddFile("/usr/etc/nsswitch.conf", "passwd: compat systemd\ngroup: compat [SUCCESS=merge] systemd\n", 0o644, 0, 0)
		}, home: "PASS", files: "PASS"},
		{name: "compat with NIS", dir: 0o770, file: 0o644, gid: 50, nsswitch: "passwd: compat\ngroup: compat\n", setup: group("ops:x:50:\n+:::\n"), home: "ERROR", files: "PASS", says: "NIS"},
		{name: "compat with NIS, in lines with IDs", dir: 0o770, file: 0o664, gid: 50, nsswitch: "passwd: compat\ngroup: compat\n", setup: group("ops:x:50:\n+:*:0:\n"), home: "ERROR", files: "ERROR", says: "NIS"},
		{name: "a membership of systemd-userdbd", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: func(m *hostfs.MemFS) {
			m.AddFile("/etc/userdb/bob:ops.membership", "{}", 0o644, 0, 0)
		}, home: "ERROR", files: "ERROR", says: "names systemd"},
		{name: "the stock accounts in the group users of Red Hat and Alpine", dir: 0o770, file: 0o664, gid: 80, nsswitch: el9, setup: func(m *hostfs.MemFS) {
			m.AddFile("/etc/passwd", "root:x:0:0::/root:/bin/sh\nalice:x:1000:100::/home/alice:/bin/sh\ngames:x:12:100:games:/usr/games:/sbin/nologin\n", 0o644, 0, 0).
				AddFile("/etc/group", "users:x:100:games,guest\n", 0o644, 0, 0).SetOwner(home, 1000, 100).SetOwner(rc, 1000, 100)
		}, home: "PASS", files: "PASS"},

		// lines that glibc takes for a login: compared with what su lets bob write
		{name: "the line #ops:x:50:bob", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: group("#ops:x:50:bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "the line # ops:x:50:bob", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: group("# ops:x:50:bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "the line  ops:x:50:bob", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: group(" ops:x:50:bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "the line ops:x: 50:bob", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: group("ops:x: 50:bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "the line ops:x:<tab>+50:bob", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: group("ops:x:\t+50:bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "the line ops:x:-18446744073709551566:bob", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: group("ops:x:-18446744073709551566:bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "the line +ops:x:50:bob", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: group("+ops:x:50:bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "the line -ops:x:50:bob", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: group("-ops:x:50:bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "the line :x:50:bob", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: group(":x:50:bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "the line ops:x:50: bob", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: group("ops:x:50: bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "the line ops:x:50:bob<NUL>,x", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: group("ops:x:50:bob\x00,x\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "the line garbage and ops:x:50:bob", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: group("garbage\nops:x:50:bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "the line +ops without a GID, which is that of root", dir: 0o770, file: 0o664, gid: 0, nsswitch: stock, setup: group("+ops:x::bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "compat of openSUSE passes over #ops:x:50:bob", dir: 0o770, file: 0o664, gid: 50, nsswitch: "passwd: compat systemd\ngroup: compat [SUCCESS=merge] systemd\n", setup: group("#ops:x:50:bob\n"), home: "PASS", files: "PASS"},
		{name: "compat passes over -ops:x:50:bob", dir: 0o770, file: 0o664, gid: 50, nsswitch: "passwd: compat\ngroup: compat\n", setup: group("-ops:x:50:bob\n"), home: "PASS", files: "PASS"},
		{name: "compat passes over +ops:x:50:bob, which NIS may have", dir: 0o770, file: 0o664, gid: 50, nsswitch: "passwd: compat\ngroup: compat\n", setup: group("+ops:x:50:bob\n"), home: "ERROR", files: "ERROR", says: "NIS"},
		{name: "compat reads ops:x:50:bob", dir: 0o770, file: 0o664, gid: 50, nsswitch: "passwd: compat\ngroup: compat\n", setup: group("ops:x:50:bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "compat and files", dir: 0o770, file: 0o664, gid: 50, nsswitch: "passwd: files\ngroup: compat files\n", setup: group("#ops:x:50:bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "compat, and files for the groups of a login", dir: 0o770, file: 0o664, gid: 50, nsswitch: "passwd: files\ngroup: compat\ninitgroups: files\n", setup: group("#ops:x:50:bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "compat for the accounts only", dir: 0o770, file: 0o664, gid: 50, nsswitch: "passwd: compat\n", setup: group("#ops:x:50:bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "a primary GID after a blank", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: func(m *hostfs.MemFS) {
			m.AddFile("/etc/passwd", "alice:x:1000:1000::/home/alice:/bin/bash\neve:x:1500: 50::/nohome:/bin/sh\n", 0o644, 0, 0)
		}, home: "FAIL", files: "FAIL", says: "writable by eve)"},
		{name: "comments", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: group("# groups: of this host\n#\n\nops:x:50:alice\n#old:x:30:bob\n"), home: "PASS", files: "PASS"},
		{name: "a line that no one understands", dir: 0o770, file: 0o644, gid: 50, nsswitch: stock, setup: group("ops:x:50x:bob\n"), home: "ERROR", files: "PASS", says: "/etc/group:1: malformed entry"},

		{name: "a gshadow with nothing else", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: gshadow("root:*::\nempty:!::\nops:!::alice,bob\n"), home: "PASS", files: "PASS"},
		{name: "a member that is only in gshadow", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: gshadow("empty:!::bob\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "an administrator of the group", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: gshadow("empty:!:bob:\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "an administrator of the private group", dir: 0o770, file: 0o664, gid: 1000, nsswitch: stock, setup: gshadow("alice:!:bob:\n"), home: "FAIL", files: "FAIL", says: "writable by bob)"},
		{name: "a member of gshadow without an account", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: gshadow("empty:!::" + hash + "\n"), home: "FAIL", files: "FAIL", says: others},
		{name: "a group password", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: gshadow("empty:" + hash + "::\n"), home: "ERROR", files: "ERROR", says: password},
		{name: "a group password that is locked", dir: 0o770, file: 0o664, gid: 50, nsswitch: stock, setup: gshadow("empty:!" + hash + "::\n"), home: "PASS", files: "PASS"},
		{name: "a group password in /etc/group", dir: 0o770, file: 0o644, gid: 50, nsswitch: stock, setup: group("empty:" + hash + ":50:\n"), home: "ERROR", files: "PASS", says: password},
		{name: "the password of a private group", dir: 0o770, file: 0o644, gid: 1000, nsswitch: stock, setup: gshadow("alice:" + hash + "::\n"), home: "ERROR", files: "PASS", says: "it has a password"},
		{name: "a gshadow that cannot be read", dir: 0o770, file: 0o644, gid: 1000, nsswitch: stock, setup: func(m *hostfs.MemFS) {
			m.AddFile("/etc/gshadow", "", 0o640, 0, 42).SetError("/etc/gshadow", fs.ErrPermission)
		}, home: "ERROR", files: "PASS", says: "/etc/gshadow: permission denied"},
		{name: "a gshadow that cannot be read, and nothing that a group can write", dir: 0o750, file: 0o644, gid: 1000, nsswitch: stock, setup: func(m *hostfs.MemFS) {
			m.AddFile("/etc/gshadow", "", 0o640, 0, 42).SetError("/etc/gshadow", fs.ErrPermission)
		}, home: "PASS", files: "PASS"},
		{name: "a malformed gshadow", dir: 0o770, file: 0o644, gid: 1000, nsswitch: stock, setup: gshadow(hash + "\n"), home: "ERROR", files: "PASS", says: "/etc/gshadow:1: malformed entry"},

		{name: "an ACL for a user", dir: 0o770, file: 0o664, gid: 1000, nsswitch: stock, setup: func(m *hostfs.MemFS) {
			m.SetACL(home, hostfs.ACL{Users: map[int64]bool{1001: true}}).SetACL(rc, hostfs.ACL{Users: map[int64]bool{77: true}})
		}, home: "FAIL", files: "FAIL", says: "writable by "},
		{name: "an ACL that lets no one else write, though the mode shows its mask", dir: 0o770, file: 0o664, gid: 30, nsswitch: stock, setup: func(m *hostfs.MemFS) {
			m.SetACL(home, hostfs.ACL{Users: map[int64]bool{0: true, 1000: true, 1001: false}}).SetACL(rc, hostfs.ACL{OwningGroup: true, Users: map[int64]bool{1001: false}})
		}, home: "PASS", files: "PASS"},
		{name: "an ACL for a group", dir: 0o770, file: 0o644, gid: 1000, nsswitch: stock, setup: func(m *hostfs.MemFS) {
			m.SetACL(home, hostfs.ACL{Groups: map[int64]bool{30: true}})
		}, home: "FAIL", files: "PASS", says: "writable by bob)"},
		{name: "an ACL for a group of a directory service", dir: 0o770, file: 0o644, gid: 1000, nsswitch: el9, setup: func(m *hostfs.MemFS) {
			sssd(m)
			m.SetACL(home, hostfs.ACL{Groups: map[int64]bool{5000: true}})
		}, home: "ERROR", files: "PASS", says: "GID 5000"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := fixtureFS(t, "ubuntu-24.04").
				AddFile("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\noperator:x:11:0:operator:/root:/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\n"+
					"alias:x:1000:70::/srv:/bin/bash\nbob:x:1001:1001::/nohome:/usr/sbin/nologin\ncarol:x:1002:100::/nohome:/usr/sbin/nologin\n", 0o644, 0, 0).
				AddFile("/etc/group", "root:x:0:\nalice:x:1000:\nops:x:30:alice,bob\nusers:x:100:\ndir:x:40:ldapuser\nempty:x:50:\n", 0o644, 0, 0).
				AddDir("/srv", 0o755, 1000, 0).
				AddDir(home, tt.dir, 1000, tt.gid).AddFile(rc, "", tt.file, 1000, tt.gid)
			if tt.nsswitch != "" {
				m.AddFile("/etc/nsswitch.conf", tt.nsswitch, 0o644, 0, 0)
			}
			if tt.setup != nil {
				tt.setup(m)
			}
			checks := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))
			said := false
			for id, want := range map[string]engine.Status{"homes.owner-perms": tt.home, "homes.startup-files": tt.files} {
				c := checks[id]
				if c.Status != want {
					t.Errorf("%s = %s (%s %v), want %s", id, c.Status, c.Reason, c.Evidence, want)
				}
				said = said || strings.Contains(fmt.Sprint(c.Reason, c.Evidence), tt.says)
			}
			if all := fmt.Sprintf("%+v", checks); strings.Contains(all, "PLANTED") {
				t.Errorf("a hash is in the result: %s", all)
			}
			if !said {
				t.Errorf("neither check says %q: %+v, %+v", tt.says, checks["homes.owner-perms"], checks["homes.startup-files"])
			}
			if c := checks["homes.exists"]; c.Status == "ERROR" {
				t.Errorf("homes.exists = ERROR (%s): who can write a home does not matter to it", c.Reason)
			}
		})
	}
}

// Who can put another home in the place of one, compared with what mv lets bob do on Ubuntu 22.04. alice (1000) has the home, which only she can
// write, bob (1001) is in ops (30).
func TestHomesAbove(t *testing.T) {
	t.Parallel()
	const (
		stock = "passwd: files systemd\ngroup: files systemd\n"
		el9   = "passwd: sss files systemd\ngroup: sss files systemd\n"
	)
	link := func(uid int64, dir uint32, gid int64) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) {
			m.ScannerUID = uid // a link of anyone is followed in an image only
			m.AddSymlink("/home/alice", "../srv/links/alice").AddDir("/srv/links", dir, 0, gid).AddSymlink("/srv/links/alice", "/srv/people/alice").
				SetOwner("/srv/links/alice", uid, uid).AddDir("/srv/people", 0o755, 0, 0).AddDir("/srv/people/alice", 0o700, 1000, 1000)
		}
	}
	for _, tt := range []struct {
		name     string
		mode     uint32 // of /home
		uid, gid int64
		nsswitch string
		setup    func(*hostfs.MemFS) // instead of /home/alice
		want     engine.Status
		says     string
	}{
		{name: "as every distribution has it", mode: 0o755, want: "PASS"},
		{name: "a group with another member", mode: 0o775, gid: 30, want: "FAIL", says: "alice: /home/alice (0700, owner uid 1000); it can be replaced in /home (0775) by bob"},
		{name: "a group with another member, sticky", mode: 0o1775, gid: 30, want: "PASS"},
		{name: "a group that cannot write", mode: 0o755, gid: 30, want: "PASS"},
		{name: "a group without members", mode: 0o2775, gid: 50, want: "PASS"},
		{name: "a group without members, and SSSD that is not set up", mode: 0o2775, gid: 50, nsswitch: el9, want: "PASS"},
		{name: "a group that SSSD can have members of", mode: 0o775, gid: 50, nsswitch: el9, setup: func(m *hostfs.MemFS) {
			sssd(m)
			m.AddDir("/home/alice", 0o700, 1000, 1000)
		}, want: "ERROR", says: "GID 50"},
		{name: "SSSD, and what only root can write", mode: 0o755, gid: 50, nsswitch: el9, setup: func(m *hostfs.MemFS) {
			sssd(m)
			m.AddDir("/home/alice", 0o700, 1000, 1000)
		}, want: "PASS"},
		{name: "the group root", mode: 0o775, want: "PASS"},
		{name: "the private group of the account", mode: 0o775, gid: 1000, want: "PASS"},
		{name: "everyone", mode: 0o777, want: "FAIL", says: "in /home (0777) by everyone"},
		{name: "everyone, sticky", mode: 0o1777, want: "PASS"},
		{name: "another owner", mode: 0o755, uid: 1001, gid: 1001, want: "FAIL", says: "by bob"},
		{name: "another owner, sticky", mode: 0o1755, uid: 1001, gid: 1001, want: "FAIL", says: "by bob"},
		{name: "an owner without an account", mode: 0o755, uid: 77, want: "FAIL", says: "by uid 77"},
		{name: "the account itself", mode: 0o755, uid: 1000, gid: 1000, want: "PASS"},
		{name: "an ACL", mode: 0o775, setup: func(m *hostfs.MemFS) {
			m.AddDir("/home/alice", 0o700, 1000, 1000).SetACL("/home", hostfs.ACL{Users: map[int64]bool{1001: true}})
		}, want: "FAIL", says: "by bob"},
		{name: "a directory further up", mode: 0o755, setup: func(m *hostfs.MemFS) {
			link(0, 0o755, 0)(m)
			m.AddDir("/srv", 0o777, 0, 0)
		}, want: "FAIL", says: "in /srv (0777) by everyone"},
		{name: "/home that is a link, as on Fedora Silverblue", setup: func(m *hostfs.MemFS) {
			m.AddSymlink("/home", "var/home").AddDir("/var/home", 0o755, 0, 0).AddDir("/var/home/alice", 0o700, 1000, 1000)
		}, want: "PASS"},
		{name: "/home that is a link to where a group can write", setup: func(m *hostfs.MemFS) {
			m.AddSymlink("/home", "var/home").AddDir("/var/home", 0o775, 0, 30).AddDir("/var/home/alice", 0o700, 1000, 1000)
		}, want: "FAIL", says: "in /var/home (0775) by bob"},
		{name: "links that root alone can replace", mode: 0o755, setup: link(0, 0o755, 0), want: "PASS"},
		{name: "a link in a directory that a group can write", mode: 0o755, setup: link(0, 0o775, 30), want: "FAIL", says: "in /srv/links (0775) by bob"},
		{name: "a link in a sticky directory", mode: 0o755, setup: link(0, 0o1777, 0), want: "PASS"},
		{name: "a link of another account in a sticky directory", mode: 0o755, setup: link(1001, 0o1777, 0), want: "FAIL", says: "in /srv/links (1777) by bob"},
		{name: "a link of another account in a sticky directory that it cannot write", mode: 0o755, setup: link(1001, 0o1775, 50), want: "PASS"},
		{name: "a link of another account in a sticky directory of its group", mode: 0o755, setup: link(1001, 0o1775, 30), want: "FAIL", says: "in /srv/links (1775) by bob"},
		{name: "a link of another account in a sticky directory of a group that SSSD can have members of", mode: 0o755, nsswitch: el9, setup: func(m *hostfs.MemFS) {
			sssd(m)
			link(1001, 0o1775, 50)(m)
		}, want: "ERROR", says: "GID 50"},
		{name: "a link of the account in a sticky directory", mode: 0o755, setup: link(1000, 0o1777, 0), want: "PASS"},
		{name: "a home that is not there", mode: 0o777, setup: func(*hostfs.MemFS) {}, want: "PASS"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := fixtureFS(t, "ubuntu-24.04").
				AddFile("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/alice:/usr/sbin/nologin\n", 0o644, 0, 0).
				AddFile("/etc/group", "root:x:0:\nalice:x:1000:\nbob:x:1001:\nops:x:30:bob\nempty:x:50:\n", 0o644, 0, 0).
				AddFile("/etc/nsswitch.conf", cmp.Or(tt.nsswitch, stock), 0o644, 0, 0)
			if tt.mode != 0 {
				m.AddDir("/home", tt.mode, tt.uid, tt.gid)
			}
			if tt.setup != nil {
				tt.setup(m)
			} else {
				m.AddDir("/home/alice", 0o700, 1000, 1000)
			}
			c := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))["homes.owner-perms"]
			if says := fmt.Sprint(c.Reason, c.Evidence); c.Status != tt.want || !strings.Contains(says, tt.says) {
				t.Errorf("%s (%s), want %s with %q", c.Status, says, tt.want, tt.says)
			}
		})
	}
}

// The way to a home of an image can have any length, and any number of directories that others can write.
func TestHomesAboveIsBounded(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS()
	short, long := "", ""
	for i := range maxHomeSteps + 1 {
		if i < maxHomeSteps {
			short += "/d"
		}
		long += "/d"
	}
	m.AddDir(long, 0o755, 0, 0)
	for p := short; p != "/"; p = path.Dir(p) {
		m.AddDir(p, 0o777, 0, 0)
	}
	m.AddFile("/etc/passwd", "a:x:1:1::"+short+":/bin/sh\n", 0o644, 0, 0)
	f, err := homesCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, nil, false))
	if err != nil || !f.Complete || len(f.Value.(*Homes).Accounts[0].Above) != maxHomeAbove {
		t.Errorf("err %v, skipped %v, above %v", err, f.Skipped, f.Value)
	}
	m.AddFile("/etc/passwd", "a:x:1:1::"+long+":/bin/sh\n", 0o644, 0, 0)
	f, err = homesCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, nil, false))
	if err != nil || accountsWhole(f) || !strings.Contains(strings.Join(f.Skipped, " "), "more than 100 directories and links") {
		t.Errorf("err %v, complete %v, skipped %v", err, f.Complete, f.Skipped)
	}
}

func sssd(m *hostfs.MemFS) { m.AddFile("/etc/sssd/sssd.conf", "", 0o600, 0, 0) }

// A group of many accounts whose homes it can write: the facts stay small and the checks can still decide.
func TestHomesWritersAreBounded(t *testing.T) {
	t.Parallel()
	const accounts = 20_000
	var passwd strings.Builder
	m := fixtureFS(t, "ubuntu-24.04").AddFile("/etc/group", "users:x:100:\n", 0o644, 0, 0)
	for i := range int64(accounts) {
		fmt.Fprintf(&passwd, "u%d:x:%d:100::/home/u%d:/bin/sh\n", i, 1000+i, i)
		m.AddDir(fmt.Sprintf("/home/u%d", i), 0o770, 1000+i, 100).AddFile(fmt.Sprintf("/home/u%d/.profile", i), "", 0o664, 1000+i, 100)
	}
	m.AddFile("/etc/passwd", passwd.String(), 0o644, 0, 0)
	start := time.Now()
	f, err := homesCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, nil, false))
	if err != nil || !f.Complete {
		t.Fatalf("complete %v, err %v", f.Complete, err)
	}
	t.Logf("%d homes in %s", accounts, time.Since(start))
	last := f.Value.(*Homes).Accounts[accounts-1]
	if n := len(last.Writers); n != maxWriters+1 || last.Writers[maxWriters] != (Writer{"others", -1}) || &last.Writers[0] != &last.StartupFiles[0].Writers[0] {
		t.Errorf("writers = %v, want %d and the others, shared", last.Writers, maxWriters)
	}
}

// The units of systemd that a group can write: nftables.service of Amazon Linux 2023 is root:root 0664.
func TestUnitsWritableByAGroup(t *testing.T) {
	t.Parallel()
	const (
		unit  = "/usr/lib/systemd/system/nftables.service"
		stock = "passwd: sss files systemd\ngroup: sss files systemd\n"
	)
	for _, tt := range []struct {
		name          string
		passwd, group string // what the files have more
		nsswitch      string
		mode          uint32
		gid           int64
		setup         func(*hostfs.MemFS)
		want          engine.Status
		says          string
	}{
		{name: "the group root has root only", want: "PASS"},
		{name: "as Red Hat has it, with stock accounts that nothing runs as", passwd: "sync:x:5:0:sync:/sbin:/bin/sync\noperator:x:11:0:operator:/root:/sbin/nologin\n", want: "PASS"},
		{name: "a member", group: "root:x:0:bob\n", want: "FAIL", says: "mode 0664 exceeds 0755 (bob can write it)"},
		{name: "a primary group", passwd: "carol:x:1002:0::/home/carol:/bin/sh\n", want: "FAIL", says: "carol"},
		{name: "another group without members, which a service can have", gid: 30, group: "ops:x:30:\n", want: "FAIL", says: "(the group with the GID 30 can write it)"},
		{name: "the private group of a user", gid: 1001, want: "FAIL", says: "bob"},
		{name: "others can write too", mode: 0o666, want: "FAIL", says: "mode 0666 exceeds 0755"},
		{name: "the group root with a password", group: "root:$6$x$PLANTED:0:\n", want: "ERROR", says: "newgrp"},
		{name: "an account of Alpine that starts with a plus", passwd: "+g:x:1000:0::/home/g:/bin/sh\n", setup: alpineHost, want: "FAIL", says: "+g"},
		{name: "a line for NIS that leaves a user out", nsswitch: "passwd: compat\ngroup: compat\n", passwd: "-eve::::::\n", group: "-ops:::\n", want: "PASS"},
		{name: "LDAP can have members", nsswitch: "passwd: files ldap\ngroup: files ldap\n", want: "ERROR", says: "names ldap"},
		{name: "NIS can have members", nsswitch: "passwd: compat\ngroup: compat\n", group: "+:::\n", want: "ERROR", says: "NIS"},
		{name: "SSSD has none in the group root", setup: func(m *hostfs.MemFS) { m.AddFile("/etc/sssd/sssd.conf", "", 0o600, 0, 0) }, want: "PASS"},
		{name: "an ACL lets a user write", setup: func(m *hostfs.MemFS) { m.SetACL(unit, hostfs.ACL{Users: map[int64]bool{1001: true}}) }, want: "FAIL", says: "bob"},
		{name: "an ACL lets a group write", setup: func(m *hostfs.MemFS) { m.SetACL(unit, hostfs.ACL{Groups: map[int64]bool{1001: true}}) }, want: "FAIL", says: "bob"},
		{name: "an ACL lets another group without members write", setup: func(m *hostfs.MemFS) { m.SetACL(unit, hostfs.ACL{Groups: map[int64]bool{30: true}}) }, want: "FAIL", says: "GID 30"},
		{name: "an ACL lets nobody write", setup: func(m *hostfs.MemFS) { m.SetACL(unit, hostfs.ACL{Users: map[int64]bool{1001: false}}) }, want: "PASS"},
		{name: "a malformed group file", group: "ops\n", want: "ERROR", says: "malformed"},
		{name: "a wrong owner fails whoever is in the group", group: "ops\n", setup: func(m *hostfs.MemFS) { m.AddFile(unit, "", 0o664, 1001, 0) }, want: "FAIL", says: "owner bob is not root"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			group := tt.group
			if !strings.HasPrefix(group, "root:") {
				group = "root:x:0:\n" + group
			}
			m := hostfs.NewMemFS().
				AddFile("/etc/os-release", "ID=\"amzn\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"2023\"\n", 0o644, 0, 0).
				AddFile("/etc/nsswitch.conf", cmp.Or(tt.nsswitch, stock), 0o644, 0, 0).
				AddFile("/etc/passwd", "root:x:0:0::/root:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n"+tt.passwd, 0o644, 0, 0).
				AddFile("/etc/group", group+"bob:x:1001:\n", 0o644, 0, 0).
				AddFile(unit, "", cmp.Or(tt.mode, 0o664), 0, tt.gid).
				AddSymlink("/lib", "usr/lib")
			if tt.setup != nil {
				tt.setup(m)
			}
			c := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))["files.startup-scripts"]
			says := c.Reason
			files := 0
			for _, e := range c.Evidence {
				says += " | " + e.Text
				if strings.HasSuffix(e.Key, "nftables.service") {
					files++
				}
			}
			if c.Status != tt.want || !strings.Contains(says, tt.says) || strings.Contains(says, "PLANTED") {
				t.Errorf("%s (%s), want %s with %q", c.Status, says, tt.want, tt.says)
			}
			if c.Status == engine.StatusFail && files != 1 { // a PASS shows the first 50 only
				t.Errorf("the unit is there %d times: %s", files, says)
			}
		})
	}
}
