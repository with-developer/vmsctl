package collect

import (
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// What the resolver of glibc 2.34 (res_init) took the same lines for.
func TestResolver(t *testing.T) {
	for _, tt := range []struct {
		name, conf string
		want       int64
	}{
		{"none", "search example.org\n", 0},
		{"two", "nameserver 192.0.2.1\nnameserver 192.0.2.2\n", 2},
		{"both families, a tab, words after it", "nameserver\t192.0.2.1 x\nnameserver 2001:db8::1 # y\n", 2},
		{"the same twice", "nameserver 192.0.2.1\nnameserver 192.0.2.1\n", 1},
		{"the same as IPv6", "nameserver 192.0.2.1\nnameserver ::ffff:192.0.2.1\n", 1},
		{"other spellings of one", "nameserver 127.0.0.1\nnameserver 0x7f.1\n", 1},
		{"a stub, and the host itself", "nameserver 127.0.0.53\nnameserver ::1\nnameserver 0.0.0.0\n", 1},
		{"a stub and another", "nameserver 127.0.0.53\nnameserver 192.0.2.1\n", 2},
		{"comments and blanks before", "#nameserver 192.0.2.1\n;nameserver 192.0.2.2\n nameserver 192.0.2.3\n", 0},
		{"another case", "NAMESERVER 192.0.2.1\n", 0},
		{"glued", "nameserver192.0.2.1\nnameserver\n", 0},
		{"no addresses", "nameserver ns.example.org\nnameserver 192.0.2.1,192.0.2.2\nnameserver 192.0.2.256\nnameserver 192.0.2.1\r\n", 0},
		{"only three are asked", "nameserver 192.0.2.1\nnameserver 192.0.2.1\nnameserver 192.0.2.1\nnameserver 192.0.2.2\n", 1},
		{"one that is none does not count to the three", "nameserver x\nnameserver 192.0.2.1\nnameserver 192.0.2.2\n", 2},
	} {
		r, f := collectOf[Resolver](t, resolverCollector{}, hostfs.NewMemFS().AddFile(resolvConf, tt.conf, 0o644, 0, 0), true)
		if r.Usable != tt.want || !r.UsesDNS || len(f.Unknown) > 0 {
			t.Errorf("%s: %+v (%+v), want %d", tt.name, r, f, tt.want)
		}
	}
	for text, want := range map[string]bool{
		"hosts: files dns myhostname\n":                         true,
		"hosts: files\n":                                        false,
		"hosts:files myhostname # dns\n":                        false,
		" hosts : files [NOTFOUND=return] dns\n":                true,
		"hosts: files resolve [!UNAVAIL=return]\n":              true,
		"hosts: files [NOTFOUND=return] myhostname\n":           false,
		"hosts: files [ !SUCCESS=return ]\n":                    false,
		"hosts: files [NOTFOUND=return\n":                       true,
		"#hosts: files\n":                                       true,
		"passwd: files\n":                                       true,
		"hosts: files\nhosts: files dns\n":                      true,
		"hosts:\n":                                              true,
		"hosts: files mymachines mdns4_minimal":                 true,
		"networks: files dns\nhosts: files\nprotocols: files\n": false,
	} {
		r, _ := collectOf[Resolver](t, resolverCollector{}, hostfs.NewMemFS().AddFile("/etc/nsswitch.conf", text, 0o644, 0, 0), true)
		if r.UsesDNS != want {
			t.Errorf("%q: uses DNS %v", text, r.UsesDNS)
		}
	}
	unknown := func(m *hostfs.MemFS, live bool) string {
		_, f := collectOf[Resolver](t, resolverCollector{}, m, live)
		return strings.Join(f.Unknown, " ")
	}
	dangling := hostfs.NewMemFS().AddSymlink(resolvConf, "/run/systemd/resolve/stub-resolv.conf")
	for _, tt := range []struct{ name, got, want string }{
		{"no file, live", unknown(hostfs.NewMemFS(), true), ""},
		{"no file, an image", unknown(hostfs.NewMemFS(), false), "usable"},
		{"a link to a file of the running system", unknown(dangling, false), "usable"},
		{"unreadable", unknown(hostfs.NewMemFS().AddFile(resolvConf, "", 0o644, 0, 0).SetError(resolvConf, fs.ErrPermission).AddFile("/etc/nsswitch.conf", "", 0o644, 0, 0).SetError("/etc/nsswitch.conf", fs.ErrPermission), true), "uses_dns usable"},
	} {
		if tt.got != tt.want {
			t.Errorf("%s: unknown %q, want %q", tt.name, tt.got, tt.want)
		}
	}
}

func FuzzResolvConf(f *testing.F) {
	f.Add([]byte("nameserver 127.0.0.53\nnameserver 0x7f.1\nnameserver fe80::1%eth0\n"))
	fuzzCollector(f, resolverCollector{}, resolvConf, "network/rocky-9")
}

// What postalias of Postfix 3.5 made of the same lines.
func TestMailAliases(t *testing.T) {
	const (
		at        = " | /etc/aliases:"
		nothing   = " | no line of /etc/aliases is for postmaster"
		other     = "another address than root"
		elsewhere = "? Postfix looks into another table of aliases before /etc/aliases, or not into this file (/etc/postfix/main.cf:1)"
	)
	for _, tt := range []struct{ name, aliases, main, want string }{
		{"stock", loadTree(t, "network/rocky-9")[aliasesFile], "", "root" + at + "12"},
		{"another case and blanks", "PostMaster :\troot\n", "", "root" + at + "1"},
		{"a mailbox", "postmaster: alice@example.org\n", "", other + at + "1"},
		{"two", "postmaster: root, hunter2\n", "", other + at + "1"},
		{"a command", "postmaster: \"|/usr/bin/x --token=hunter2\"\nx: |hunter2\n", "", other + at + "1"},
		{"no comment after it", "postmaster: root # hunter2\n", "", other + at + "1"},
		{"a line that goes on, over a comment", "postmaster:\n# x\n\n  root\n", "", "root" + at + "1"},
		{"a line that goes on to another", "postmaster: root,\n  hunter2\n", "", other + at + "1"},
		{"a line that begins with a blank is not one", "x: y\n postmaster: root\n", "", nothing},
		{"the first counts", "postmaster: hunter2\npostmaster: root\n", "", other + at + "1"},
		{"a comment", "#postmaster: root\n", "", nothing},
		{"no value", "postmaster:\n", "", other + at + "1"},
		{"no colon", "postmaster root\n", "", nothing},
		{"quotes", "\"postmaster\": hunter2\npostmaster: root\n", "", "? /etc/aliases:1: a name that is written in a way that is not followed"},
		{"the default of Postfix", "postmaster: root\n", "alias_maps = hash:/etc/aliases\n", "root" + at + "1"},
		{"after it another", "postmaster: root\n", "alias_maps = lmdb:/etc/aliases, nis:hunter2\n", "root" + at + "1"},
		{"another before", "postmaster: root\n", "alias_maps = hash:/etc/hunter2, hash:/etc/aliases\n", elsewhere},
		{"another kind", "postmaster: root\n", "alias_maps = regexp:/etc/aliases\n", elsewhere},
		{"no table", "postmaster: root\n", "alias_maps =\n", "? Postfix looks into no table of aliases: alias_maps is empty (/etc/postfix/main.cf:1)"},
	} {
		m := hostfs.NewMemFS().AddFile(aliasesFile, tt.aliases, 0o644, 0, 0)
		if tt.main != "" {
			m.AddFile(postfixMainCF, tt.main, 0o644, 0, 0)
		}
		a, f := collectOf[MailAliases](t, mailAliasesCollector{}, m, true)
		if got := said(f, "settings", "postmaster", a.Settings); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
		noHunter2(t, f)
	}
	a, f := collectOf[MailAliases](t, mailAliasesCollector{}, hostfs.NewMemFS(), true)
	if got := said(f, "settings", "postmaster", a.Settings); got != nothing {
		t.Errorf("no file: %q", got)
	}
}

// Postfix reads the table that newaliases makes, not the text.
func TestMailAliasesTableIsOld(t *testing.T) {
	for name, tt := range map[string]struct {
		table time.Duration
		live  bool
		want  int
	}{
		"newer": {time.Minute, true, 0}, "the same time": {0, true, 0}, "older": {-time.Minute, true, 1}, "older, before the start": {-time.Minute, false, 0},
	} {
		for _, main := range []string{"alias_maps = hash:/etc/aliases\n", ""} {
			m := hostfs.NewMemFS().AddFile(postfixMainCF, main, 0o644, 0, 0).
				AddFile(aliasesFile, "postmaster: root\n", 0o644, 0, 0).
				AddFile(aliasesFile+".db", "", 0o644, 0, 0).SetModified(aliasesFile+".db", tt.table)
			if _, f := collectOf[MailAliases](t, mailAliasesCollector{}, m, tt.live); len(f.Unknown) != tt.want {
				t.Errorf("%s, main.cf %q: %+v", name, main, f)
			}
		}
	}
}

func FuzzMailAliases(f *testing.F) {
	f.Add([]byte("postmaster:\n root\n\"a:b\": |x\n"))
	fuzzCollector(f, mailAliasesCollector{}, aliasesFile, "network/rocky-9")
}
