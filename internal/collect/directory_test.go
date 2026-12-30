package collect

import (
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// accountChecks are the checks that go over the accounts of the local files, and pass on directoryHost, and those that a person decides.
var (
	accountChecks = []string{
		"accounts.uid0-only-root", "accounts.unique-uids", "accounts.system-account-shells", "homes.exists", "homes.owner-perms", "homes.startup-files",
		"files.rhosts-homes", "accounts.no-empty-passwords", "accounts.password-hash-strength", "accounts.password-max-age-existing",
	}
	accountReviews = []string{"accounts.review-login-accounts", "accounts.review-admin-groups", "accounts.review-empty-groups"}
)

func directoryHost(nsswitch string) *hostfs.MemFS {
	m := hostfs.NewMemFS().
		AddFile("/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n", 0o644, 0, 0).
		AddFile("/etc/passwd", "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n", 0o644, 0, 0).
		AddFile("/etc/group", "root:x:0:\nwheel:x:10:alice\ntape:x:33:\nalice:x:1000:\n", 0o644, 0, 0).
		AddFile("/etc/shadow", "root:$6$salt$PLANTEDabcdefghijklmnopqr:20000:0:60:7:::\nalice:!:20000:0:60:7:::\n", 0o640, 0, 42).
		AddDir("/root", 0o700, 0, 0).AddDir("/home/alice", 0o700, 1000, 1000)
	if nsswitch != "" {
		m.AddFile("/etc/nsswitch.conf", nsswitch, 0o644, 0, 0)
	}
	return m
}

// A check of the accounts says once that a directory was not asked, where the host has one, and has the verdict that it has without (#734).
func TestDirectoryIsSaid(t *testing.T) {
	t.Parallel()
	const (
		stock = "passwd: sss files systemd\ngroup: sss files systemd\nshadow: files\n" // Rocky Linux 9
		names = "/etc/nsswitch.conf names "
	)
	sssd := func(m *hostfs.MemFS) { m.AddFile("/etc/sssd/sssd.conf", "", 0o600, 0, 0) }
	for _, tt := range []struct {
		name, nsswitch string
		setup          func(*hostfs.MemFS)
		accounts       string // the directory of the accounts, "" for none
		groups         string // that of the groups
	}{
		{name: "no nsswitch.conf"},
		{name: "files", nsswitch: "passwd: files\ngroup: files\nshadow: files\n"},
		{name: "SSSD that is not set up", nsswitch: stock},
		{name: "SSSD whose directory is not readable", nsswitch: stock, setup: func(m *hostfs.MemFS) {
			m.AddDir("/etc/sssd/conf.d", 0o711, 0, 0).SetError("/etc/sssd/conf.d", fs.ErrPermission)
		}},
		{name: "SSSD", nsswitch: stock, setup: sssd, accounts: "sss", groups: "sss"},
		{name: "SSSD with a file in conf.d", nsswitch: stock, setup: func(m *hostfs.MemFS) { m.AddFile("/etc/sssd/conf.d/corp.conf", "", 0o600, 0, 0) }, accounts: "sss", groups: "sss"},
		{name: "systemd and an ostree system", nsswitch: "passwd: files altfiles systemd\ngroup: files [SUCCESS=merge] altfiles [SUCCESS=merge] systemd\nshadow: files\n"},
		{name: "systemd-homed", nsswitch: "passwd: files systemd\n", setup: func(m *hostfs.MemFS) { m.AddFile("/etc/userdb/bob.user", "{}", 0o644, 0, 0) }},
		{name: "LDAP", nsswitch: "passwd: files ldap\ngroup: files ldap\nshadow: files ldap\n", accounts: "ldap", groups: "ldap"},
		{name: "NIS after an action", nsswitch: "passwd: files [NOTFOUND=continue] nis # all\ngroup: files\n", accounts: "nis"},
		{name: "a comment, and an action of that name", nsswitch: "passwd: files [ldap=return] # ldap\n"},
		{name: "groups of a login only", nsswitch: "passwd: files\ngroup: files\ninitgroups: files ldap\n", groups: "ldap"},
		{name: "two", nsswitch: "passwd: files sss ldap\ngroup: files ldap\ninitgroups: ldap sss\n", setup: sssd, accounts: "sss and ldap", groups: "ldap and sss"},
		{name: "Google's OS Login", nsswitch: "passwd: files cache_oslogin oslogin systemd\ngroup: files\n", accounts: "oslogin"},
		{name: "groups only", nsswitch: "passwd: files\ngroup: files winbind\n", groups: "winbind"},
		{name: "hosts only", nsswitch: "passwd: files\nhosts: files ldap\nnetgroup: nis\nsudoers: files sss\n", setup: sssd},
		{name: "Alpine", nsswitch: "passwd: files ldap\ngroup: files ldap\n", setup: alpineHost},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := directoryHost(tt.nsswitch)
			if tt.setup != nil {
				tt.setup(m)
			}
			got := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))
			for _, id := range slices.Concat(accountChecks, accountReviews) {
				c := got[id]
				want := engine.StatusPass
				if slices.Contains(accountReviews, id) {
					want = engine.StatusManual
				}
				if c.Status != want {
					t.Errorf("%s: %s, want %s (%s)", id, c.Status, want, c.Reason)
				}
				text := ""
				if tt.accounts != "" {
					text = names + tt.accounts + " for accounts too: only the accounts of the local files were looked at"
				}
				if tt.groups != "" && (id == "accounts.review-admin-groups" || id == "accounts.review-empty-groups") {
					text = names + tt.groups + " for groups too: only the groups of the local files were looked at"
				}
				var said []string
				for _, e := range c.Evidence {
					if strings.Contains(e.Text, "nsswitch") {
						said = append(said, e.Text)
					}
				}
				if strings.Join(said, "\n") != text {
					t.Errorf("%s says %q, want %q", id, said, text)
				}
			}
			if ev := got["accounts.passwd-no-hashes"].Evidence; len(ev) != 0 {
				t.Errorf("a check of /etc/passwd itself says %+v", ev)
			}
		})
	}
}

// A check that fails says what is wrong, not what was not looked at.
func TestDirectoryIsNotSaidOfAFailure(t *testing.T) {
	t.Parallel()
	m := directoryHost("passwd: files ldap\n").AddFile("/etc/passwd", "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/root:/bin/sh\n", 0o644, 0, 0)
	c := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))["accounts.uid0-only-root"]
	if c.Status != engine.StatusFail || len(c.Evidence) != 1 || c.Evidence[0].Key == "/etc/nsswitch.conf" {
		t.Errorf("%s: %+v", c.Status, c.Evidence)
	}
}

// A person who reviews the accounts gets those that were seen, and is told what is missing (#734).
func TestListsOfPartOfTheAccounts(t *testing.T) {
	t.Parallel()
	const login, admin = "alice (uid 1000, /bin/sh)", "wheel: alice"
	for _, tt := range []struct {
		name, nsswitch, passwd, group string
		missing                       []string // what the reasons of the reviews of logins and of administrators say
	}{
		{name: "nothing is missing", nsswitch: "passwd: compat\ngroup: compat\n", missing: []string{"", ""}},
		{name: "compat", nsswitch: "passwd: compat\ngroup: compat\n", passwd: "+::::::\n", group: "+:::\n",
			missing: []string{"accounts.users: incomplete observation (/etc/passwd:3: a line for NIS", "accounts.groups: incomplete observation"}},
		{name: "NIS and a line for it", nsswitch: "passwd: files nis\ngroup: files nis\n", passwd: "+::::::\n", group: "+:::\n",
			missing: []string{"names nis", "names nis"}},
		{name: "a line that is broken", nsswitch: "passwd: files\ngroup: files\n", passwd: "garbage\n",
			missing: []string{"/etc/passwd:3: malformed entry", "/etc/passwd:3: malformed entry"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := directoryHost(tt.nsswitch)
			passwd, _ := m.ReadFile("/etc/passwd")
			group, _ := m.ReadFile("/etc/group")
			m.AddFile("/etc/passwd", string(passwd)+tt.passwd, 0o644, 0, 0).AddFile("/etc/group", string(group)+tt.group, 0o644, 0, 0)
			got := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))
			for i, id := range []string{"accounts.review-login-accounts", "accounts.review-admin-groups"} {
				c := got[id]
				lines := 0
				for _, e := range c.Evidence {
					if e.Text == []string{login, admin}[i] {
						lines++
					}
					if e.Key == "/etc/nsswitch.conf" {
						t.Errorf("%s says it twice: %q", id, e.Text)
					}
				}
				if c.Status != engine.StatusManual || lines != 1 {
					t.Errorf("%s: %s with %+v", id, c.Status, c.Evidence)
				}
				whole := tt.missing[i] == ""
				if whole != (c.EvidenceDigest != "") || whole == strings.Contains(c.Reason, "(only what could be seen is listed, ") || whole == strings.Contains(c.ReasonKo, "(확인된 것만 표시한 목록이며, ") {
					t.Errorf("%s: digest %q, reasons %q and %q", id, c.EvidenceDigest, c.Reason, c.ReasonKo)
				}
				if !strings.Contains(c.Reason, tt.missing[i]) || !strings.Contains(c.ReasonKo, tt.missing[i]) || strings.Contains(c.Reason, "garbage") {
					t.Errorf("%s: reasons %q and %q, want %q", id, c.Reason, c.ReasonKo, tt.missing[i])
				}
			}
			// Whether a group has no accounts is not known when some were not seen, so there is no list of such groups.
			if c, whole := got["accounts.review-empty-groups"], tt.missing[0] == ""; whole != (len(c.Evidence) > 0) || whole == strings.Contains(c.Reason, "(evidence unavailable: ") {
				t.Errorf("the groups without accounts: %+v (%s)", c.Evidence, c.Reason)
			}
		})
	}
}
