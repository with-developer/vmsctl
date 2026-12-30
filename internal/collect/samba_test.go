package collect

import (
	"context"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

func collectSamba(t *testing.T, m *hostfs.MemFS) (*Samba, bool) {
	t.Helper()
	f, err := sambaCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	return f.Value.(*Samba), f.Complete && len(f.Partial) == 0
}

func smbConf(text string) *hostfs.MemFS {
	return hostfs.NewMemFS().AddFile(sambaConfig, text, 0o644, 0, 0)
}

// The packaged smb.conf of Ubuntu 24.04 defines print$ (a disk share without guests)
// and the printers template.
func TestSambaPackagedConfiguration(t *testing.T) {
	t.Parallel()
	s, complete := collectSamba(t, fixtureFS(t, "ubuntu-24.04"))
	if !s.Present || !complete || len(s.Shares) != 1 || s.Shares[0].Name != "print$" || s.Shares[0].Guest {
		t.Errorf("%+v complete %v", s, complete)
	}
}

// Rocky Linux 9's smb.conf includes usershares.conf, which does not exist until a user share is made.
func TestSambaRockyConfiguration(t *testing.T) {
	t.Parallel()
	s, complete := collectSamba(t, fixtureFS(t, "rocky-9"))
	if !s.Present || !complete {
		t.Errorf("%+v complete %v", s, complete)
	}
	for _, sh := range s.Shares {
		if sh.Guest {
			t.Errorf("share %+v", sh)
		}
	}
}

func TestSambaGuestShares(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, conf string
		want       map[string]bool
	}{
		{"guest ok on a share", "[global]\n  workgroup = X\n[pub]\n  path = /srv/pub\n  guest ok = yes\n[priv]\n  path = /srv/priv\n  guest ok = no\n", map[string]bool{"pub": true, "priv": false}},
		{"public is a synonym", "[pub]\n  public = yes\n", map[string]bool{"pub": true}},
		{"other spellings of yes", "[a]\n  Guest   OK = True\n[b]\n  guest ok = 1\n[c]\n  guest ok=on\n", map[string]bool{"a": true, "b": true, "c": true}},
		{"a share says nothing", "[a]\n  path = /x\n", map[string]bool{"a": false}},
		{"the global default", "[global]\n  guest ok = yes\n[a]\n  path = /x\n[b]\n  guest ok = no\n", map[string]bool{"a": true, "b": false}},
		{"the printers template is not a share", "[global]\n[printers]\n  guest ok = yes\n", map[string]bool{}},
		{"print$ is a disk share", "[print$]\n  path = /var/lib/samba/drivers\n  guest ok = yes\n", map[string]bool{"print$": true}},
		{"a global default after a share does not reach it", "[a]\n  path = /x\n[global]\n  guest ok = yes\n[b]\n  path = /y\n", map[string]bool{"a": false, "b": true}},
		{"names ignore case and spaces", "[a]\n  GuestOK = yes\n[b]\n  guest  ok = yes\n", map[string]bool{"a": true, "b": true}},
		{"a section named twice is one share, the last word wins", "[pub]\n  guest ok = yes\n[other]\n  path = /o\n[pub]\n  guest ok = no\n", map[string]bool{"pub": false, "other": false}},
		{"carriage returns", "[pub]\r\n  comment = a \\\r\n   b\r\n  guest ok = yes\r\n", map[string]bool{"pub": true}},
		{"comments and continuation", "; c\n# c\n[pub]\n  comment = a \\\n   long one\n  guest ok = yes\n", map[string]bool{"pub": true}},
		{"guest only does not need guest ok", "[a]\n  guest only = yes\n[b]\n  only guest = yes\n  guest ok = no\n[c]\n  guest only = no\n", map[string]bool{"a": true, "b": true, "c": false}},
		{"guest only of [global]", "[global]\n  guest only = yes\n[a]\n  path = /x\n", map[string]bool{"a": true}},
		{"a parameter before the first section is of [global]", "guest ok = yes\n[a]\n  path = /x\n", map[string]bool{"a": true}},
		{"other names of [global]", "[globals]\n  guest ok = yes\n[a]\n[Glo Bal]\n  guest ok = no\n[b]\n", map[string]bool{"a": true, "b": false}},
		{"white space in names and values", "[a]\n  g u e s t\tok = Y e s\n[b]\n\f\v guest\vok\f=\fyes\n", map[string]bool{"a": true, "b": true}},
		{"a no-break space is no white space", "[a]\n  guest ok = yes\n  guest\u00a0ok = no\n", map[string]bool{"a": true}},
		{"a share that is not available", "[a]\n  guest ok = yes\n  available = no\n[b]\n  guest only = yes\n  -valid = no\n", map[string]bool{"a": false, "b": false}},
		{"available again", "[global]\n  available = no\n[a]\n  guest ok = yes\n  available = yes\n[b]\n  guest ok = yes\n", map[string]bool{"a": true, "b": false}},
		{"a comment is not continued", "[a]\n  ; note \\\n  guest ok = yes\n[b]\n  # note \\\n  guest ok = yes\n", map[string]bool{"a": true, "b": true}},
		{"continued with a space after the backslash", "[a]\n  guest ok = \\ \t\r\n  yes\n", map[string]bool{"a": true}},
		{"a continued line is no comment", "[a]\n  guest ok = yes\n  comment = x \\\n# y \\\n  guest ok = no\n", map[string]bool{"a": true}},
		{"a backslash and nothing else", "[a]\n  guest ok = yes\n  \\\n  guest ok = no\n", map[string]bool{"a": false}},
		{"a name that ends in a space is another share", "[pub ]\n  guest ok = yes\n[pub]\n  guest ok = no\n", map[string]bool{"pub" + " ": true, "pub": false}},
		{"two spaces are one", "[my  pub]\n  guest ok = yes\n[MY pub]\n  guest ok = no\n", map[string]bool{"my pub": false}},
		{"names that only Samba knows to be the same are two shares", "[k]\n  guest ok = yes\n[\u212a]\n  guest ok = no\n", map[string]bool{"k": true, "\u212a": false}},
		{"copy", "[t]\n  guest ok = yes\n  available = no\n[a]\n  copy = T\n  available = yes\n[b]\n  copy = a\n", map[string]bool{"t": false, "a": true, "b": true}},
		{"copy leaves what the share sets itself", "[t]\n  guest ok = yes\n[a]\n  public = no\n  copy = t\n[b]\n  copy = t\n  guest ok = no\n", map[string]bool{"t": true, "a": false, "b": false}},
		{"copy goes over the default of [global]", "[global]\n  guest ok = yes\n[t]\n  guest ok = no\n[a]\n  copy = t\n", map[string]bool{"t": false, "a": false}},
		{"copy of a section that is no share", "[printers]\n  guest ok = yes\n[a]\n  copy = printers\n", map[string]bool{"a": true}},
		{"[homes] gives everyone's home directory", "[homes]\n  guest ok = yes\n", map[string]bool{"homes": true}},
		{"[IPC$] has no files", "[IPC$]\n  guest ok = yes\n[ADMIN$]\n  guest ok = yes\n", map[string]bool{"ADMIN$": true}},
		{"Samba ignores a parameter of [global] in a share", "[a]\n  registry shares = yes\n  config backend = registry\n  config file = /x\n", map[string]bool{"a": false}},
		{"what [global] says last counts", "[global]\n  registry shares = yes\n  config backend = registry\n  registry shares = no\n  config backend = file\n  config file = /etc/samba/smb.conf\n[a]\n", map[string]bool{"a": false}},
		{"a NUL ends a line", "[a]\n  guest ok = yes\n  guest ok\x00 = no\n[b]\n  guest ok = yes\x00no\n", map[string]bool{"a": true, "b": true}},
		{"a line without a value", "[a]\n  guest ok\n", map[string]bool{"a": false}},
		{"a parameter commented out", "[a]\n  # guest ok = yes\n", map[string]bool{"a": false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, complete := collectSamba(t, smbConf(tt.conf))
			if !complete || len(s.Shares) != len(tt.want) {
				t.Fatalf("shares %+v complete %v, want %v", s.Shares, complete, tt.want)
			}
			for _, sh := range s.Shares {
				if sh.Guest != tt.want[sh.Name] {
					t.Errorf("%s guest = %v, want %v", sh.Name, sh.Guest, tt.want[sh.Name])
				}
			}
		})
	}
}

// The line that opens a share to guests is reported, not the share's header.
func TestSambaWhere(t *testing.T) {
	t.Parallel()
	s, _ := collectSamba(t, smbConf("[global]\n  guest ok = yes\n[a]\n  path = /x\n[b]\n  path = /y\n  guest ok = yes\n"))
	if len(s.Shares) != 2 || !strings.HasSuffix(s.Shares[0].Where, "smb.conf:2") || !strings.HasSuffix(s.Shares[1].Where, "smb.conf:7") {
		t.Errorf("%+v", s.Shares)
	}
}

// An include is read in place; a missing one is ignored (RHEL's smb.conf names usershares.conf).
func TestSambaIncludes(t *testing.T) {
	t.Parallel()
	m := smbConf("[global]\n  include = /etc/samba/usershares.conf\n  include = /etc/samba/gone.conf\n  include =\n[a]\n  include = /etc/samba/extra.conf\n").
		AddFile("/etc/samba/usershares.conf", "[pub]\n  guest ok = yes\n", 0o644, 0, 0).
		AddFile("/etc/samba/extra.conf", "guest ok = yes\n", 0o644, 0, 0)
	s, complete := collectSamba(t, m)
	if !complete || len(s.Shares) != 2 || s.Shares[0].Name != "pub" || !s.Shares[0].Guest || s.Shares[1].Name != "a" || !s.Shares[1].Guest {
		t.Errorf("%+v complete %v", s.Shares, complete)
	}
	if !strings.HasSuffix(s.Shares[1].Where, "extra.conf:1") {
		t.Errorf("where %s", s.Shares[1].Where)
	}
}

func TestSambaIncludeEdges(t *testing.T) {
	t.Parallel()
	incomplete := func(name string, m *hostfs.MemFS) {
		t.Helper()
		if _, complete := collectSamba(t, m); complete {
			t.Errorf("%s: the facts must be incomplete", name)
		}
	}
	incomplete("registry", smbConf("[global]\n  include = registry\n"))
	incomplete("registry in capitals", smbConf("[global]\n  include = REGISTRY\n"))
	incomplete("a relative include: from the directory that smbd is in", smbConf("[a]\n  guest ok = no\n  include = x.conf\n").AddFile("/etc/samba/x.conf", "guest ok = no\n", 0o644, 0, 0))
	incomplete("an include in quotes, which are of the name", smbConf("[a]\n  include = \"/etc/samba/x.conf\"\n"))
	incomplete("a parent directory, which may be that of a link", smbConf("include = /etc/samba/../x.conf\n"))
	incomplete("a file that includes itself", smbConf("include = /etc/samba//smb.conf\n"))
	incomplete("a relative include that is not there", smbConf("[global]\n  include = conf.d/x.conf\n"))
	incomplete("a macro in a nested file", smbConf("include = /etc/samba/a.conf\n").AddFile("/etc/samba/a.conf", "include = /etc/samba/%U.conf\n", 0o644, 0, 0))
	incomplete("an include that cannot be read", smbConf("include = /etc/samba/a.conf\n").AddFile("/etc/samba/a.conf", "x", 0o644, 0, 0).SetError("/etc/samba/a.conf", fsErrPermission))
	deep := smbConf("include = /etc/samba/i1.conf\n")
	for i := 1; i <= 10; i++ {
		deep.AddFile(fmt.Sprintf("/etc/samba/i%d.conf", i), fmt.Sprintf("include = /etc/samba/i%d.conf\n", i+1), 0o644, 0, 0)
	}
	incomplete("a chain deeper than the limit", deep)
	// The same file can be included twice.
	m := smbConf("[a]\n  include = /etc/samba//./extra.conf\n[b]\n  include = /etc/samba/extra.conf\n").
		AddFile("/etc/samba/extra.conf", "  guest ok = yes\n", 0o644, 0, 0)
	if s, complete := collectSamba(t, m); !complete || len(s.Shares) != 2 || !s.Shares[0].Guest || !s.Shares[1].Guest {
		t.Errorf("%+v complete %v", s.Shares, complete)
	}
}

// Samba goes on with the file that "config file" names, when it is there, and has no share of the first one.
func TestSambaConfigFile(t *testing.T) {
	t.Parallel()
	const first = "[global]\n  config file = /etc/samba/2.conf\n[old]\n  guest ok = yes\n"
	for name, tt := range map[string]struct{ second, third, want string }{
		"not there":                          {"", "", "[{old true /etc/samba/smb.conf:4}] true"},
		"another file":                       {"[new]\n  guest ok = yes\n", "", "[{new true /etc/samba/2.conf:2}] true"},
		"names itself":                       {"[global]\n  config file = /etc/samba/2.conf\n[new]\n", "", "[{new false /etc/samba/2.conf:3}] true"},
		"names a third":                      {"[global]\n  config file = /etc/samba/3.conf\n[new]\n", "[last]\n", "[{last false /etc/samba/3.conf:1}] true"},
		"names the first":                    {"[global]\n  config file = /etc/samba/smb.conf\n[new]\n", "", "[] false"},
		"has the registry":                   {"[global]\n  config backend = registry\n[new]\n", "", "[] false"},
		"has the registry and names a third": {"[global]\n  config backend = registry\n  config file = /etc/samba/3.conf\n", "[last]\n", "[] false"},
		"includes the registry":              {"[global]\n  include = registry\n[new]\n", "", "[{new false /etc/samba/2.conf:3}] false"},
	} {
		m := smbConf(first)
		if tt.second != "" {
			m.AddFile("/etc/samba/2.conf", tt.second, 0o644, 0, 0)
		}
		if tt.third != "" {
			m.AddFile("/etc/samba/3.conf", tt.third, 0o644, 0, 0)
		}
		if s, complete := collectSamba(t, m); fmt.Sprint(s.Shares, complete) != tt.want {
			t.Errorf("%s: %v %v, want %s", name, s.Shares, complete, tt.want)
		}
	}
	// Beside config backend = registry it has no say, whatever comes first (smbd of 4.17 and 4.24).
	for name, tt := range map[string]struct{ globals, want string }{
		"the registry first": {"config backend = registry\nconfig file = /etc/samba/2.conf\n", "[] false"},
		"the registry last":  {"config file = /etc/samba/2.conf\nconfig backend = Registry\n", "[] false"},
		"in another file":    {"include = /etc/samba/3.conf\n", "[] false"},
		"no registry then":   {"config backend = registry\nconfig file = /etc/samba/2.conf\nconfig backend = file\n", "[{new false /etc/samba/2.conf:1}] true"},
		"include = registry": {"include = registry\nconfig file = /etc/samba/2.conf\n", "[{new false /etc/samba/2.conf:1}] false"},
		"include it last":    {"config file = /etc/samba/2.conf\ninclude = registry\n", "[{new false /etc/samba/2.conf:1}] false"},
	} {
		m := smbConf("[global]\n"+tt.globals+"[old]\nguest ok = yes\n").AddFile("/etc/samba/2.conf", "[new]\n", 0o644, 0, 0).
			AddFile("/etc/samba/3.conf", "config file = /etc/samba/2.conf\nconfig backend = registry\n", 0o644, 0, 0)
		if s, complete := collectSamba(t, m); fmt.Sprint(s.Shares, complete) != tt.want {
			t.Errorf("%s: %v %v, want %s", name, s.Shares, complete, tt.want)
		}
	}
	if s, complete := collectSamba(t, smbConf(first).AddFile("/etc/samba/2.conf", "x", 0o644, 0, 0).SetError("/etc/samba/2.conf", hostfs.ErrDenied)); complete {
		t.Errorf("a file that cannot be read: %+v", s)
	}
}

// A file can have any number of lines that are not followed.
func TestSambaManyProblems(t *testing.T) {
	t.Parallel()
	m := smbConf("[global]\n" + strings.Repeat("include = registry\n", 1000))
	f, err := sambaCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Partial) != 1 || len(f.Skipped) != sambaMaxProblems+1 {
		t.Errorf("partial %v, %d problems", f.Partial, len(f.Skipped))
	}
}

// A smbd that listens on a port of no configuration that was read has another one, which is not known.
func TestSambaOtherSmbdListens(t *testing.T) {
	t.Parallel()
	const smbd, samba = "/usr/sbin/smbd", "/usr/sbin/samba"
	e := builtinEngine(t)
	type listening struct {
		port    int
		program string
	}
	usual := []listening{{445, smbd}, {139, smbd}, {22, "/usr/sbin/sshd"}}
	second := append(slices.Clone(usual), listening{1445, smbd})
	for _, tt := range []struct {
		name, globals, options string
		unit                   bool // of the package
		listens                []listening
		live                   bool
		want                   engine.Status
	}{
		{"the usual ports", "", "", true, usual, true, "PASS"},
		{"another port", "", "", true, second, true, "ERROR"},
		{"not a live target", "", "", true, second, false, "PASS"},
		{"a port that is configured", "smb ports = 445, 139 1445", "", true, second, true, "PASS"},
		{"only a port that is configured", "smb ports = 1445", "", true, []listening{{1445, smbd}}, true, "PASS"},
		{"not the port that is configured", "smb ports = 445", "", true, usual, true, "ERROR"},
		{"ports that are not known", "smb ports = 445 %p", "", true, second, true, "PASS"},
		{"an empty value", "smb ports =", "", true, second, true, "PASS"},
		{"ports in an included file", "include = /srv/ports.conf", "", true, second, true, "PASS"},
		{"the option -p", "", "-p 1445", true, []listening{{1445, smbd}}, true, "PASS"},
		{"the option --port", "smb ports = 445", "--port=1445", true, []listening{{1445, smbd}}, true, "PASS"},
		{"the option -p, and another port", "", "-p 1445", true, usual, true, "ERROR"},
		{"smbd listens for RPC", "rpc_server:epmapper = external\nrpc_daemon:epmd = fork", "", true, append(slices.Clone(usual), listening{135, smbd}), true, "PASS"},
		{"a domain controller", "", "", true, append(slices.Clone(usual), listening{88, samba}, listening{389, samba}), true, "PASS"},
		{"another program", "", "", true, append(slices.Clone(usual), listening{1445, "/usr/bin/nc"}), true, "PASS"},
		{"nothing starts it", "", "", false, usual, true, "ERROR"},
		{"nothing starts it, and a problem", "registry shares = yes", "", false, usual, true, "ERROR"},
		{"nothing starts it, not a live target", "", "", false, usual, false, "NOT_APPLICABLE"},
		{"nothing starts Samba", "", "", false, usual[2:], true, "NOT_APPLICABLE"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := sambaHost(t, "rocky-9", "[global]\n"+tt.globals+"\n[data]\npath = /srv/data\n")
			m.AddFile("/srv/ports.conf", "smb ports = 445 139 1445\n", 0o644, 0, 0).AddFile("/etc/sysconfig/samba", "SMBDOPTIONS=\""+tt.options+"\"\n", 0o644, 0, 0)
			if !tt.unit {
				m.AddSymlink("/etc/systemd/system/smb.service", "/dev/null")
			}
			table := procNetHeader
			for i, l := range tt.listens {
				pid := fmt.Sprintf("/proc/%d", 100+i)
				table += fmt.Sprintf("   %d: 00000000:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d 1 0 100 0 0 10 0\n", i, l.port, 9000+i)
				m.AddDir(pid, 0o555, 0, 0).AddDir(pid+"/fd", 0o500, 0, 0).AddSymlink(pid+"/fd/3", fmt.Sprintf("socket:[%d]", 9000+i)).AddSymlink(pid+"/exe", l.program)
			}
			m.AddFile("/proc/net/tcp", table, 0o444, 0, 0).AddFile("/proc/net/udp", procNetHeader, 0o444, 0, 0).
				AddSymlink("/proc/self/ns/net", "net:[1]").AddSymlink("/proc/1/ns/net", "net:[1]")
			if got := scanChecks(t, e, hostfs.NewTestHost(m, nil, tt.live))["services.samba-no-guest"]; got.Status != tt.want {
				t.Errorf("%s, want %s: %s", got.Status, tt.want, got.Reason)
			}
		})
	}
}

func TestSambaIncompleteAndAbsent(t *testing.T) {
	t.Parallel()
	for name, conf := range map[string]string{
		"an include with a macro": "include = /etc/samba/%m.conf\n[a]\n",
		"a config file":           "[global]\n  config file = /etc/samba/%m.conf\n",
		"a relative config file":  "[global]\n  config file = x.conf\n",
		"a value not a bool":      "[a]\n  guest ok = maybe\n",
		"an open bracket":         "[a\n",
		"no name of a section":    "[]\n",
		"no name of a value":      "= yes\n",
		"copy of a later share":   "[a]\n  copy = b\n[b]\n",
		"copy of itself":          "[a]\n  copy = a\n",
		"copy in [global]":        "[a]\n[global]\n  copy = a\n",
		"registry shares":         "[global]\n  registry shares = yes\n[a]\n",
		"no value for registry":   "[global]\n  registry shares = maybe\n",
		"the registry backend":    "[global]\n  config backend = Registry\n[a]\n  guest ok = yes\n",
		"no such backend":         "[global]\n  config backend = ldap\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, complete := collectSamba(t, smbConf(conf)); complete {
				t.Error("the facts must be incomplete")
			}
		})
	}
	// Samba stops reading at a line that it does not take: a smbd that reads its configuration again keeps what came before.
	stopped := smbConf("[a]\n  guest ok = yes\n[b]\n  guest ok = maybe\n[a]\n  guest ok = no\n")
	if s, complete := collectSamba(t, stopped); complete || len(s.Shares) != 2 || !s.Shares[0].Guest {
		t.Errorf("%+v complete %v", s, complete)
	}
	// A smbd that is started reads the file it is started with, not another one beside it.
	other := smbConf("[a]\n").AddFile("/etc/samba/other.conf", "[a]\n guest ok = yes\n", 0o644, 0, 0)
	if s, complete := collectSamba(t, other); !complete || s.Shares[0].Guest {
		t.Errorf("%+v complete %v", s, complete)
	}
	if s, complete := collectSamba(t, hostfs.NewMemFS()); s.Present || !complete {
		t.Errorf("%+v complete %v", s, complete)
	}
	bad := smbConf("[a]\n").SetError(sambaConfig, fsErrPermission)
	if _, err := (sambaCollector{}).Collect(context.Background(), hostfs.NewTestHost(bad, nil, false)); err == nil || !strings.Contains(err.Error(), "run vmsctl as root") {
		t.Errorf("err = %v", err)
	}
}

func FuzzSambaConfig(f *testing.F) {
	f.Add([]byte(loadTree(f, "ubuntu-24.04")["/etc/samba/smb.conf"]))
	f.Add([]byte("[a]\n guest ok = yes \\\n"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = sambaCollector{}.Collect(context.Background(), hostfs.NewTestHost(smbConf(string(data)), nil, false))
	})
}

const (
	closedSamba = "[global]\n  map to guest = Bad User\n[data]\n  path = /srv/pub\n"
	openSamba   = closedSamba + "  guest ok = yes\n"
	guestShares = "[global]\n  map to guest = Bad User\n  usershare max shares = 100\n  usershare allow guests = yes\n"
)

// sambaHost is a captured distribution with Samba, whose smb.conf is conf (the packaged one for ""). The user share of the
// fixtures, which "net usershare add" made there, has the owner and modes that it had. Its smbd is started, by OpenRC of Alpine or by the unit.
func sambaHost(t *testing.T, distro, conf string) *hostfs.MemFS {
	t.Helper()
	m := fixtureFS(t, "samba/"+distro).AddFile("/usr/sbin/smbd", "\x7fELF", 0o755, 0, 0).AddFile("/usr/sbin/samba", "\x7fELFad", 0o755, 0, 0).
		AddDir(sambaUsershares, 0o1770, 0, 118).AddDir("/srv/pub", 0o755, 0, 0)
	if conf != "" {
		m.AddFile(sambaConfig, conf, 0o644, 0, 0)
	}
	for _, unit := range []string{"smbd.service", "samba-ad-dc.service", "smb.service"} {
		if _, err := m.Stat("/usr/lib/systemd/system/" + unit); err == nil {
			m.AddSymlink("/etc/systemd/system/multi-user.target.wants/"+unit, "/usr/lib/systemd/system/"+unit)
		}
	}
	if distro == "alpine-3.23" {
		m.AddSymlink("/sbin/init", "/bin/busybox").AddFile("/etc/inittab", "::sysinit:/sbin/openrc sysinit\n::wait:/sbin/openrc default\n", 0o644, 0, 0).
			AddSymlink("/etc/runlevels/default/samba", "/etc/init.d/samba")
	}
	return m
}

func sambaVerdict(t *testing.T, e *engine.Engine, m *hostfs.MemFS) engine.CheckResult {
	t.Helper()
	got := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))
	if s := got["services.review-anonymous-sharing"].Status; s != engine.StatusNotApplicable {
		t.Errorf("review-anonymous-sharing is %s", s)
	}
	return got["services.samba-no-guest"]
}

// userShareFile is the file of a user share as "net usershare" writes it.
func userShareFile(guest string) string {
	return "#VERSION 2\npath=/srv/pub\ncomment=\nusershare_acl=S-1-1-0:R\nguest_ok=" + guest + "\nsharename=pub\n"
}

// The verdict for the ways to start smbd with another file. Each was tried on the distribution, with "smbclient -N".
func TestSambaStartVerdicts(t *testing.T) {
	t.Parallel()
	options := func(file, text string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) {
			m.AddFile(file, text, 0o644, 0, 0).AddFile("/srv/site.conf", openSamba, 0o644, 0, 0).AddFile("/srv/closed.conf", closedSamba, 0o644, 0, 0)
		}
	}
	const debian, redhat = "/etc/default/samba", "/etc/sysconfig/samba"
	tests := []struct {
		name, distro, conf string
		change             func(*hostfs.MemFS)
		want               engine.Status
	}{
		{"the packaged smb.conf and a user share for guests, Debian 12", "debian-12", "", nil, "FAIL"},
		{"the packaged smb.conf and a user share for guests, Debian 13", "debian-13", "", nil, "FAIL"},
		{"the packaged smb.conf and a user share for guests, Ubuntu 24.04", "ubuntu-24.04", "", nil, "FAIL"},
		{"the packaged smb.conf and a user share for guests, Rocky Linux 9", "rocky-9", "", nil, "FAIL"},
		{"the packaged smb.conf, Debian 12", "debian-12", "", func(m *hostfs.MemFS) {
			m.AddFile(sambaUsershares+"/pub", userShareFile("n"), 0o644, 0, 0)
		}, "PASS"},
		{"the packaged smb.conf, Rocky Linux 9", "rocky-9", "", func(m *hostfs.MemFS) {
			m.AddFile(sambaUsershares+"/pub", userShareFile("n"), 0o644, 0, 0)
		}, "PASS"},
		{"the packaged smb.conf, Alpine", "alpine-3.23", "", nil, "PASS"},
		{"a guest share", "debian-13", openSamba, nil, "FAIL"},
		{"no guest share", "debian-13", closedSamba, nil, "PASS"},

		{"SMBDOPTIONS of Debian 12", "debian-12", closedSamba, options(debian, "SMBDOPTIONS=\"-s /srv/site.conf\"\n"), "FAIL"},
		{"SMBDOPTIONS of Debian 13", "debian-13", closedSamba, options(debian, "SMBDOPTIONS=--configfile=/srv/site.conf\n"), "FAIL"},
		{"SMBDOPTIONS of Ubuntu 24.04", "ubuntu-24.04", closedSamba, options(debian, "SMBDOPTIONS=\"-d 3 -l /var/log/samba -Fs/srv/site.conf\"\n"), "FAIL"},
		{"SMBDOPTIONS of Rocky Linux 9", "rocky-9", closedSamba, options(redhat, "SMBDOPTIONS=\"--configfile /srv/site.conf\"\n"), "FAIL"},
		{"the usual file is open and not read", "rocky-9", openSamba, options(redhat, "SMBDOPTIONS=\"-s /srv/closed.conf\"\n"), "PASS"},
		{"SMB_CONF_PATH", "debian-13", closedSamba, options(debian, "SMB_CONF_PATH=/srv/site.conf\n"), "FAIL"},
		{"SMB_CONF_PATH counts when the option names the usual file", "debian-12", closedSamba, options(debian, "SMBDOPTIONS=\"-s /etc/samba/smb.conf\"\nSMB_CONF_PATH=/srv/site.conf\n"), "FAIL"},
		{"SMB_CONF_PATH does not when it names another", "rocky-9", closedSamba, options(redhat, "SMBDOPTIONS=\"-s /srv/closed.conf\"\nSMB_CONF_PATH=/srv/site.conf\n"), "PASS"},
		{"SMB_CONF_PATH is not known", "debian-13", closedSamba, func(m *hostfs.MemFS) {
			m.AddFile("/etc/systemd/system/smbd.service.d/x.conf", "[Service]\nPassEnvironment=SMB_CONF_PATH\n", 0o644, 0, 0)
		}, "ERROR"},
		{"a drop-in", "debian-13", closedSamba, func(m *hostfs.MemFS) {
			options("/etc/systemd/system/smbd.service.d/x.conf", "[Service]\nExecStart=\nExecStart=/usr/sbin/smbd -F -s /srv/site.conf\n")(m)
		}, "FAIL"},
		{"another smbd beside the usual one", "rocky-9", closedSamba, func(m *hostfs.MemFS) {
			options("/etc/systemd/system/files.service", "[Service]\nExecStart=/usr/sbin/smbd -F -s /srv/site.conf\n")(m)
			m.AddSymlink("/etc/systemd/system/multi-user.target.wants/files.service", "/etc/systemd/system/files.service")
		}, "FAIL"},
		{"the samba of a domain controller", "debian-12", closedSamba, options(debian, "SAMBAOPTIONS=\"-s /srv/site.conf\"\n"), "FAIL"},
		{"a parameter on the command line", "debian-13", closedSamba, options(debian, "SMBDOPTIONS=--option=guestok=yes\n"), "ERROR"},
		{"a file that is not there", "debian-13", closedSamba, options(debian, "SMBDOPTIONS=\"-s /srv/none.conf\"\n"), "ERROR"},
		{"smbd that was built here", "rocky-9", closedSamba, func(m *hostfs.MemFS) {
			m.AddFile("/usr/local/samba/sbin/smbd", "\x7fELF2", 0o755, 0, 0)
			enable(m, "own.service", "[Service]\nExecStart=/usr/local/samba/sbin/smbd -F\n")
		}, "ERROR"},
		{"smbd that was built here, with a file", "rocky-9", closedSamba, func(m *hostfs.MemFS) {
			options("/etc/none", "")(m)
			m.AddFile("/usr/local/samba/sbin/smbd", "\x7fELF2", 0o755, 0, 0)
			enable(m, "own.service", "[Service]\nExecStart=/usr/local/samba/sbin/smbd -F -s /srv/closed.conf\n")
		}, "PASS"},
		{"smbd that was built here, with a file and the variable", "rocky-9", openSamba, func(m *hostfs.MemFS) {
			options("/etc/none", "")(m)
			m.AddFile("/usr/local/samba/sbin/smbd", "\x7fELF2", 0o755, 0, 0)
			enable(m, "own.service", "[Service]\nEnvironment=SMB_CONF_PATH=/srv/closed.conf\nExecStart=/usr/local/samba/sbin/smbd -F -s /etc/samba/smb.conf\n")
			m.AddSymlink("/etc/systemd/system/smb.service", "/dev/null")
		}, "ERROR"},
		{"smbd that was built here, with the variable", "rocky-9", closedSamba, func(m *hostfs.MemFS) {
			options("/etc/none", "")(m)
			m.AddFile("/usr/local/samba/sbin/smbd", "\x7fELF2", 0o755, 0, 0)
			enable(m, "own.service", "[Service]\nEnvironment=SMB_CONF_PATH=/srv/site.conf\nExecStart=/usr/local/samba/sbin/smbd -F\n")
		}, "FAIL"},
		{"smbd that was built here, where user shares can be for guests", "rocky-9", closedSamba, func(m *hostfs.MemFS) {
			m.AddFile("/usr/local/samba/sbin/smbd", "\x7fELF2", 0o755, 0, 0).AddFile("/srv/site.conf", guestShares, 0o644, 0, 0)
			enable(m, "own.service", "[Service]\nExecStart=/usr/local/samba/sbin/smbd -F -s /srv/site.conf\n")
		}, "ERROR"},
		{"started by a shell", "rocky-9", openSamba, func(m *hostfs.MemFS) {
			m.AddFile("/etc/systemd/system/smb.service", "[Service]\nExecStart=/bin/sh -c 'exec /usr/sbin/smbd -F'\n", 0o644, 0, 0)
		}, "ERROR"},

		{"the samba of a domain controller by a shell", "rocky-9", closedSamba, func(m *hostfs.MemFS) {
			enable(m, "dc.service", "[Service]\nExecStart=/bin/sh -c 'exec samba -F -s /srv/site.conf'\n")
		}, "ERROR"},
		{"a user named samba", "rocky-9", closedSamba, func(m *hostfs.MemFS) {
			enable(m, "job.service", "[Service]\nExecStart=/usr/sbin/runuser -u samba -- /usr/bin/true\n")
		}, "PASS"},

		{"the init script, with sysvinit", "debian-12", closedSamba, sysvSamba("smbd", "SMBDOPTIONS=\"-s /srv/site.conf\"\n"), "FAIL"},
		{"the init script without options", "debian-12", closedSamba, sysvSamba("smbd", "NMBDOPTIONS=\"-s /srv/site.conf\"\n"), "PASS"},
		{"the init script, and a file that sets the environment", "debian-12", closedSamba, sysvSamba("smbd", "export SMB_CONF_PATH=/srv/site.conf\n"), "ERROR"},
		{"the init script of a domain controller", "debian-12", closedSamba, sysvSamba("samba-ad-dc", "SAMBAOPTIONS='-s /srv/site.conf'\n"), "FAIL"},
		{"the init script, and a drop-in that sets the environment", "debian-12", closedSamba, func(m *hostfs.MemFS) {
			m.AddSymlink("/etc/rc2.d/S01smbd", "../init.d/smbd").AddFile("/etc/default/samba", "", 0o644, 0, 0).AddFile("/srv/site.conf", openSamba, 0o644, 0, 0).
				AddFile("/etc/systemd/system/smbd.service", "[Service]\nType=forking\nExecStart=/etc/init.d/smbd start\n", 0o644, 0, 0).
				AddFile("/etc/systemd/system/smbd.service.d/x.conf", "[Service]\nEnvironment=SMB_CONF_PATH=/srv/site.conf\n", 0o644, 0, 0)
		}, "FAIL"},
		{"another init script", "debian-12", closedSamba, func(m *hostfs.MemFS) {
			sysvSamba("smbd", "")(m)
			m.AddFile("/etc/init.d/smbd", "#!/bin/sh\nexec /usr/sbin/smbd $X\n", 0o755, 0, 0)
		}, "ERROR"},

		{"OpenRC", "alpine-3.23", closedSamba, options("/etc/conf.d/samba", "daemon_list=\"smbd nmbd\"\nsmbd_options=\"-D -s /srv/site.conf\"\n"), "FAIL"},
		{"OpenRC, samba_options without samba", "alpine-3.23", closedSamba, options("/etc/conf.d/samba", "daemon_list=\"smbd nmbd\"\nsamba_options=\"-s /srv/site.conf\"\n"), "PASS"},
		{"OpenRC, a domain controller", "alpine-3.23", closedSamba, options("/etc/conf.d/samba", "daemon_list=\"samba\"\nsamba_options=\"-D -s /srv/site.conf\"\n"), "FAIL"},
		{"OpenRC, neither", "alpine-3.23", closedSamba, options("/etc/conf.d/samba", "daemon_list=winbindd\nsmbd_options=\"-s /srv/site.conf\"\n"), "PASS"},
		{"OpenRC, a service for smbd", "alpine-3.23", closedSamba, func(m *hostfs.MemFS) {
			options("/etc/conf.d/samba.smbd", "daemon_list=nmbd\nsmbd_options=\"-s /srv/site.conf\"\n")(m)
			m.AddFile("/etc/conf.d/samba", "daemon_list=nmbd\n", 0o644, 0, 0).AddSymlink("/etc/init.d/samba.smbd", "samba").AddSymlink("/etc/runlevels/default/samba.smbd", "/etc/init.d/samba.smbd")
		}, "FAIL"},
		{"OpenRC, a service for nmbd", "alpine-3.23", closedSamba, func(m *hostfs.MemFS) {
			m.AddSymlink("/etc/init.d/samba.nmbd", "samba").AddSymlink("/etc/runlevels/default/samba.nmbd", "/etc/init.d/samba.nmbd")
		}, "PASS"},
		{"OpenRC, both", "alpine-3.23", closedSamba, options("/etc/conf.d/samba", "daemon_list=\"smbd samba\"\n"), "ERROR"},
		{"OpenRC, quotes that stay", "alpine-3.23", closedSamba, options("/etc/conf.d/samba", "daemon_list=smbd\nsmbd_options=\"-s '/srv/site.conf'\"\n"), "ERROR"},
		{"OpenRC, the environment", "alpine-3.23", closedSamba, options("/etc/conf.d/samba", "daemon_list=smbd\nexport SMB_CONF_PATH=/srv/site.conf\n"), "ERROR"},
	}
	e := builtinEngine(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := sambaHost(t, tt.distro, tt.conf)
			if tt.change != nil {
				tt.change(m)
			}
			if got := sambaVerdict(t, e, m); got.Status != tt.want {
				t.Errorf("%s, want %s\n%s\n%v", got.Status, tt.want, got.Reason, got.Evidence)
			}
		})
	}
}

// sysvSamba starts an init script of Debian with sysvinit.
func sysvSamba(script, defaults string) func(*hostfs.MemFS) {
	return func(m *hostfs.MemFS) {
		m.AddFile("/usr/lib/sysvinit/init", "", 0o755, 0, 0).AddSymlink("/sbin/init", "/usr/lib/sysvinit/init").
			AddSymlink("/etc/rc2.d/S01"+script, "../init.d/"+script).AddSymlink("/etc/rc2.d/S01nmbd", "../init.d/nmbd").
			AddFile("/etc/default/samba", defaults, 0o644, 0, 0).AddFile("/srv/site.conf", openSamba, 0o644, 0, 0)
		for _, unit := range []string{"smbd.service", "samba-ad-dc.service"} {
			m.AddSymlink("/etc/systemd/system/"+unit, "/dev/null")
		}
	}
}

func TestSambaWithoutConfiguration(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/usr/sbin/smbd", "\x7fELF", 0o755, 0, 0).AddSymlink("/usr/local/bin/files", "/usr/sbin/smbd")
	enable(m, "files.service", "[Service]\nExecStart=/usr/local/bin/files -F\n")
	got := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))
	if a, b := got["services.samba-no-guest"].Status, got["services.review-anonymous-sharing"]; a != engine.StatusNotApplicable || b.Status != engine.StatusManual || len(b.Evidence) == 0 {
		t.Errorf("guest %s, review %+v", a, b)
	}
	m.AddFile(sambaConfig, openSamba, 0o644, 0, 0)
	if got := sambaVerdict(t, builtinEngine(t), m); got.Status != engine.StatusFail {
		t.Errorf("smbd under another name: %s", got.Status)
	}
}

// A unit with the name of Samba may start it in a way that is not seen, also when no smbd is where it usually is.
func TestSambaStartedByAScript(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"/opt/samba/start.sh", "/usr/bin/docker run --rm --network host example/samba"} {
		m := smbConf(closedSamba).AddFile("/opt/samba/start.sh", "exec /opt/samba/sbin/smbd -F -s /srv/site.conf\n", 0o755, 0, 0)
		enable(m, "samba.service", "[Service]\nExecStart="+command+"\n")
		if got := sambaVerdict(t, builtinEngine(t), m); got.Status != engine.StatusError {
			t.Errorf("%s: %s", command, got.Status)
		}
	}
}

// A smbd that something else starts, on a host with no /etc/samba/smb.conf or only an init script.
func TestSambaStartedElsewhere(t *testing.T) {
	t.Parallel()
	e := builtinEngine(t)
	listens := func(m *hostfs.MemFS) *hostfs.MemFS {
		return m.AddFile("/proc/net/tcp", procNetHeader+"   0: 00000000:01BD 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9000 1 0 100 0 0 10 0\n", 0o444, 0, 0).
			AddFile("/proc/net/udp", procNetHeader, 0o444, 0, 0).AddSymlink("/proc/self/ns/net", "net:[1]").AddSymlink("/proc/1/ns/net", "net:[1]").
			AddDir("/proc/7/fd", 0o500, 0, 0).AddSymlink("/proc/7/fd/3", "socket:[9000]").AddSymlink("/proc/7/exe", "/usr/local/samba/sbin/smbd")
	}
	if got := scanChecks(t, e, hostfs.NewTestHost(listens(hostfs.NewMemFS()), nil, true))["services.samba-no-guest"]; got.Status != engine.StatusError {
		t.Errorf("no smb.conf: %s %s", got.Status, got.Reason)
	}

	// systemd makes a unit of the init script, which has drop-ins.
	const open = "[Service]\nEnvironment=SMB_CONF_PATH=/srv/site.conf\n"
	m := smbConf(closedSamba).AddFile("/usr/lib/systemd/systemd", "", 0o755, 0, 0).AddSymlink("/sbin/init", "/usr/lib/systemd/systemd").
		AddFile("/usr/sbin/smbd", "\x7fELF", 0o755, 0, 0).AddFile("/srv/site.conf", openSamba, 0o644, 0, 0).
		AddFile("/etc/systemd/system/smbd.service.d/x.conf", open, 0o644, 0, 0).AddSymlink("/etc/rc2.d/S01smbd", "../init.d/smbd")
	script, err := fixtureFS(t, "samba/debian-12").ReadFile("/etc/init.d/smbd")
	if err != nil {
		t.Fatal(err)
	}
	m.AddFile("/etc/init.d/smbd", string(script), 0o755, 0, 0)
	if got := sambaVerdict(t, e, m); got.Status != engine.StatusFail {
		t.Errorf("a drop-in for an init script: %s %s", got.Status, got.Reason)
	}

	x := smbConf(closedSamba).AddFile("/usr/sbin/smbd", "\x7fELF", 0o755, 0, 0).AddSymlink("/etc/rc3.d/S10xinetd", "../init.d/xinetd").AddFile("/etc/init.d/xinetd", "", 0o755, 0, 0).
		AddFile("/etc/xinetd.conf", "service microsoft-ds\n{\n  server = /usr/sbin/smbd\n  env = SMB_CONF_PATH=/srv/PLANTED\n}\n", 0o644, 0, 0)
	got := sambaVerdict(t, e, x)
	if got.Status != engine.StatusError || !strings.Contains(got.Reason, "microsoft-ds") || strings.Contains(got.Reason, "PLANTED") {
		t.Errorf("env of xinetd: %s %s", got.Status, got.Reason)
	}
}

// "samba" is the server where a program is named, and a user, a group or something else elsewhere.
func TestRunsSamba(t *testing.T) {
	t.Parallel()
	for line, want := range map[string]bool{
		`/usr/bin/env samba -D`:                                       true,
		`/usr/bin/env -i A=1 samba -D`:                                true,
		`/usr/bin/env -S "samba -D"`:                                  true,
		`/usr/bin/nice -n 5 samba -D`:                                 true,
		`/usr/bin/sudo -u root samba -D`:                              true,
		`/usr/bin/sudo -u samba samba -D`:                             true,
		`/usr/sbin/runuser -u samba -- samba -D`:                      true,
		`/usr/bin/setpriv --reuid=samba nice samba -D`:                true,
		`/usr/bin/unshare -U samba -D`:                                true,
		`/usr/bin/tini -g -- samba -F`:                                true,
		`/usr/sbin/chroot /srv/dc samba -D`:                           true,
		`/usr/bin/systemd-run --user --unit dc samba -D`:              true,
		`/sbin/ip netns exec dc samba -D`:                             true,
		`/bin/su samba -c "samba -D"`:                                 true,
		`/bin/su - samba -c "exec samba -D"`:                          true,
		`/bin/sh -c "exec samba -F"`:                                  true,
		`/bin/sh -ec "cd / && X=1 samba -F"`:                          true,
		`/bin/bash -lc "if true; then samba -F; fi"`:                  true,
		`/bin/sh -c "su samba -c 'nohup samba -D' >/dev/null"`:        true,
		`/usr/bin/env sh -c "samba -D"`:                               true,
		`/bin/busybox sh -c "samba -D"`:                               true,
		`/usr/sbin/runuser -u samba -- /usr/bin/true`:                 false,
		`/usr/sbin/runuser --user samba -g samba -- /usr/bin/true`:    false,
		`/usr/sbin/runuser samba -c /usr/bin/true`:                    false,
		`/usr/bin/sudo -u samba /usr/bin/true`:                        false,
		`/usr/bin/sudo -nu samba -g samba /usr/bin/true`:              false,
		`/usr/bin/sudo chown samba /srv`:                              false,
		`/bin/su samba`:                                               false,
		`/bin/su - samba -c /usr/bin/true`:                            false,
		`/bin/su -s /bin/sh -c "/usr/bin/true x" samba`:               false,
		`/usr/bin/setpriv --reuid samba --regid samba /usr/bin/true`:  false,
		`/usr/sbin/chroot --userspec=samba:samba /srv /usr/bin/true`:  false,
		`/usr/bin/systemd-run --uid samba --gid samba /bin/true`:      false,
		`/usr/bin/systemd-run --unit samba /bin/true`:                 false,
		`/sbin/ip link add samba type bridge`:                         false,
		`/sbin/ip netns add samba`:                                    false,
		`/sbin/ip netns exec samba /usr/bin/true`:                     false,
		`/sbin/start-stop-daemon --start --chuid samba --exec /bin/x`: false,
		`/sbin/start-stop-daemon --start --user samba --group samba`:  false,
		`/bin/sh -c "chown samba /srv; sudo -u samba /usr/bin/true"`:  false,
		`/bin/sh -c "su samba -c '/usr/bin/true'"`:                    false,
		`/bin/sh -c "echo samba; echo 'a; samba'"`:                    false,
		`/bin/sh /opt/start.sh samba`:                                 false,
		`/usr/bin/true samba`:                                         false,
	} {
		m := hostfs.NewMemFS()
		enable(m, "job.service", "[Service]\nExecStart="+line+"\n")
		_, runs, problems := sambaDaemon.ofUnit(sambaDaemon.starts(context.Background(), hostfs.NewTestHost(m, nil, false)).units, "job.service")
		if runs != want {
			t.Errorf("%s: %v %v", line, runs, problems)
		}
	}
}

func TestParseSambaOptions(t *testing.T) {
	t.Parallel()
	const none = "" // no problem
	tests := []struct {
		line, file string
		server     bool
		problem    string
	}{
		{"--foreground --no-process-group", "", true, none},
		{"-D", "", true, none},
		{"-s /a.conf -D", "/a.conf", true, none},
		{"-DFis/a.conf", "/a.conf", true, none},
		{"-s /a.conf --configfile=/b.conf", "/b.conf", true, none},
		{"--configfile /a.conf", "/a.conf", true, none},
		{"-d 3 -l /var/log -p 445 -P 1 -M prefork --debuglevel=3 --log-basename /x --port=1", "", true, none},
		{"-V", "", false, none},
		{"-?", "", false, none},
		{"-b -s", "", false, none},
		{"--build-options", "", false, none},
		{"-s", "", true, "without its argument at unit:1"},
		{"--configfile", "", true, "without its argument"},
		{"--configfile=", "", true, "does not follow"},
		{"-s=/a.conf", "", true, "does not follow"},
		{"-s PLANTED.conf", "", true, "does not follow"},
		{"-s /etc/%PLANTED.conf", "", true, "does not follow"},
		{"-s /srv/../PLANTED.conf", "", true, "does not follow"},
		{"--option=PLANTED=1", "", true, "does not follow"},
		{"--option PLANTED", "", true, "does not follow"},
		{"--daemon=PLANTED", "", true, "does not follow"},
		{"-x PLANTED", "", true, "does not know"},
		{"PLANTED", "", true, "an argument that is not known"},
		{"-- -s /a.conf", "", true, "an argument that is not known"},
		{"-", "", true, "an argument that is not known"},
	}
	for _, tt := range tests {
		o, server, problem := parseSambaOptions(splitArgs(tt.line, "unit:1"))
		if server != tt.server || !strings.Contains(problem, tt.problem) || (problem == "") != (tt.problem == "") || problem == "" && server && o.file != tt.file || strings.Contains(problem, "PLANTED") {
			t.Errorf("%s: %+v server %v problem %q", tt.line, o, server, problem)
		}
	}
	// Variables whose value is not known, from a place in the word.
	for _, tt := range []struct {
		text string
		open int
		ok   bool
	}{{"$X", 0, false}, {"-$X", 1, false}, {"-d$X", 2, true}, {"-s$X", 2, false}, {"-s/etc/$X", 7, false}, {"--log-basename=$X", 15, true}, {"--configfile=$X", 13, false}, {"--port$X", 6, false}, {"--port$X=1", 6, false}} {
		if _, _, problem := parseSambaOptions([]commandArg{{text: tt.text, open: tt.open, source: "unit:1"}}); (problem == "") != tt.ok {
			t.Errorf("%s: problem %q", tt.text, problem)
		}
	}
	if _, _, problem := parseSambaOptions([]commandArg{{text: "-d", open: -1}, {text: "$X", open: 0}}); problem == "" {
		t.Error("a variable that can hold more words must be a problem")
	}
}

// Which files smbd takes as user shares, and whether guests can use them: as smbd of Debian 12 did.
func TestSambaUserShares(t *testing.T) {
	t.Parallel()
	const pub = sambaUsershares + "/pub"
	file := userShareFile("y")
	add := func(text string, mode uint32, uid int64) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile(pub, text, mode, uid, 0) }
	}
	dir := func(mode uint32, uid int64) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile(pub, file, 0o644, 0, 0).AddDir(sambaUsershares, mode, uid, 0) }
	}
	const allowed = "[global]\n  usershare allow guests = yes\n  usershare max shares = 100\n"
	tests := []struct {
		name, conf string
		change     func(*hostfs.MemFS)
		want       string // the shares, those for guests with a !
	}{
		{"for guests", allowed, add(file, 0o644, 0), "pub!"},
		{"not for guests", allowed, add(userShareFile("n"), 0o644, 0), "pub"},
		{"guests are not allowed", "[global]\n  usershare max shares = 100\n", add(file, 0o644, 0), ""},
		{"not allowed, so the default of [global] counts", "[global]\n  guest ok = yes\n", add(userShareFile("n"), 0o644, 0), "pub!"},
		{"allowed, so the file counts", allowed + "  guest ok = yes\n", add(userShareFile("n"), 0o644, 0), "pub"},
		{"guest only of [global]", allowed + "  guest only = yes\n", add(userShareFile("n"), 0o644, 0), "pub!"},
		{"the default of a later [global]", "[a]\n[global]\n  guest ok = yes\n", add(userShareFile("n"), 0o644, 0), "a pub!"},
		{"version 1 has no word about guests", allowed + "  guest ok = yes\n", add("#VERSION 1\npath=/srv/pub\ncomment=\nusershare_acl=S-1-1-0:R\n", 0o644, 0), "pub"},
		{"version 1, not allowed", "[global]\n  guest ok = yes\n", add("#VERSION 1\npath=/srv/pub\ncomment=\nusershare_acl=S-1-1-0:R\n", 0o644, 0), "pub!"},
		{"no limit is set", "[global]\n  usershare allow guests = yes\n", add(file, 0o644, 0), "pub!"},
		{"a limit without a value", "[global]\n  usershare allow guests = yes\n  usershare max shares =\n", add(file, 0o644, 0), "pub!"},
		{"a limit below 0", "[global]\n  usershare allow guests = yes\n  usershare max shares = -1\n", add(file, 0o644, 0), "pub!"},
		{"a hexadecimal limit", "[global]\n  usershare allow guests = yes\n  usershare max shares = 0x5\n", add(file, 0o644, 0), "pub!"},
		{"no shares", "[global]\n  usershare allow guests = yes\n  usershare max shares = 0\n", add(file, 0o644, 0), ""},
		{"a limit that is no number", "[global]\n  usershare allow guests = yes\n  usershare max shares = 00x\n", add(file, 0o644, 0), ""},
		{"settings in a share do not count", "[a]\n  usershare allow guests = yes\n", add(file, 0o644, 0), "a"},
		{"another directory", allowed + "  usershare path = /srv/us\n", func(m *hostfs.MemFS) {
			m.AddDir("/srv/us", 0o1770, 0, 0).AddFile("/srv/us/data", strings.Replace(file, "=pub", "=Data", 1), 0o644, 0, 0)
		}, "data!"},
		{"no directory", allowed + "  usershare path =\n", add(file, 0o644, 0), ""},
		{"a directory that is a link", allowed + "  usershare path = /srv/us\n", func(m *hostfs.MemFS) {
			m.AddSymlink("/srv/us", sambaUsershares).AddFile(pub, file, 0o644, 0, 0)
		}, "pub!"},
		{"the directory is writable by all", allowed, dir(0o1777, 0), ""},
		{"the directory is not sticky", allowed, dir(0o770, 0), ""},
		{"the directory is of a user", allowed, dir(0o1770, 1000), ""},
		{"the file is writable by all", allowed, add(file, 0o646, 0), ""},
		{"the file is a link", allowed, func(m *hostfs.MemFS) { m.AddFile("/srv/x", file, 0o644, 0, 0).AddSymlink(pub, "/srv/x") }, ""},
		{"a directory, a FIFO and a socket", allowed, func(m *hostfs.MemFS) {
			m.AddDir(pub, 0o755, 0, 0).AddFile(pub+"/x", file, 0o644, 0, 0).AddSpecial(sambaUsershares+"/fifo", fs.ModeNamedPipe, 0o644, 0, 0).AddSpecial(sambaUsershares+"/sock", fs.ModeSocket, 0o644, 0, 0)
		}, ""},
		{"the file is too large", allowed, add(file+strings.Repeat("\n", sambaUsershareSize), 0o644, 0), ""},
		{"names that smbd takes", allowed, func(m *hostfs.MemFS) {
			plain := strings.TrimSuffix(file, "sharename=pub\n")
			for _, n := range []string{".hidden", "two words", "\x1b[31mred", ":tmp", "a+b", "a;b"} {
				m.AddFile(sambaUsershares+"/"+n, plain, 0o644, 0, 0)
			}
		}, "\x1b[31mred! .hidden! two words!"},
		{"another sharename", allowed, add(strings.Replace(file, "=pub", "=x", 1), 0o644, 0), ""},
		{"a sharename in capitals", allowed, add(strings.Replace(file, "=pub", "=PUB", 1), 0o644, 0), "pub!"},
		{"another line at the end", allowed, add(strings.Replace(file, "sharename=pub", "x", 1), 0o644, 0), ""},
		{"no last lines", allowed, add(strings.TrimSuffix(file, "\nsharename=pub\n"), 0o644, 0), "pub!"},
		{"carriage returns", allowed, add(strings.ReplaceAll(file, "\n", "\r\n"), 0o644, 0), "pub!"},
		{"yes in full", allowed, add(userShareFile("yes"), 0o644, 0), "pub!"},
		{"a capital Y", allowed, add(userShareFile("Y"), 0o644, 0), "pub"},
		{"version 3", allowed, add(strings.Replace(file, "VERSION 2", "VERSION 3", 1), 0o644, 0), ""},
		{"version 2 without the line for guests", allowed, add("#VERSION 2\npath=/srv/pub\ncomment=\nusershare_acl=S-1-1-0:R\n", 0o644, 0), ""},
		{"nothing in the file", allowed, add("", 0o644, 0), ""},
		{"a relative path", allowed, add(strings.Replace(file, "/srv", "srv", 1), 0o644, 0), ""},
		{"spaces around the path", allowed, add(strings.Replace(file, "/srv/pub", "  /srv/pub ", 1), 0o644, 0), "pub!"},
		{"the path is a file", allowed, func(m *hostfs.MemFS) {
			m.AddFile("/srv/f", "", 0o644, 0, 0).AddFile(pub, strings.Replace(file, "/srv/pub", "/srv/f", 1), 0o644, 0, 0)
		}, ""},
		{"a path that is not there may come back", allowed, add(strings.Replace(file, "/srv/pub", "/media/usb", 1), 0o644, 0), "pub!"},
		{"a directory of another user", allowed, func(m *hostfs.MemFS) {
			m.AddDir("/srv/pub", 0o755, 0, 0).AddFile("/srv/pub/f", "", 0o644, 0, 0).AddFile(pub, file, 0o644, 1000, 0)
		}, ""},
		{"an empty directory of root may be a mount point", allowed, add(file, 0o644, 1000), "pub!"},
		{"an empty directory of another user", allowed, func(m *hostfs.MemFS) {
			m.AddDir("/srv/pub", 0o755, 1001, 0).AddFile(pub, file, 0o644, 1000, 0)
		}, ""},
		{"a directory of the same user", allowed, func(m *hostfs.MemFS) {
			m.AddDir("/srv/pub", 0o755, 1000, 0).AddFile(pub, file, 0o644, 1000, 0)
		}, "pub!"},
		{"any directory is allowed", allowed + "  usershare owner only = no\n", add(file, 0o644, 1000), "pub!"},
		{"a template, which is no share itself", allowed + "  usershare template share = T\n[t]\n  guest only = yes\n  -valid = no\n", add(userShareFile("n"), 0o644, 0), "t pub!"},
		{"the template counts when guests are not allowed", "[global]\n  guest ok = yes\n  usershare template share = t\n[t]\n  guest ok = no\n", add(file, 0o644, 0), "t"},
		{"a template that is not available", allowed + "  usershare template share = t\n[t]\n  available = no\n", add(file, 0o644, 0), "t"},
		{"a template that is not there", allowed + "  usershare template share = t\n", add(file, 0o644, 0), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := smbConf(tt.conf).AddDir(sambaUsershares, 0o1770, 0, 118).AddDir("/srv/pub", 0o755, 0, 0)
			tt.change(m)
			s, complete := collectSamba(t, m)
			var got []string
			for _, sh := range s.Shares {
				name := sh.Name
				if sh.Guest {
					name += "!"
				}
				got = append(got, name)
			}
			if strings.Join(got, " ") != tt.want || !complete {
				t.Errorf("shares %q complete %v, want %q", got, complete, tt.want)
			}
		})
	}
}

func TestSambaUserSharesNotRead(t *testing.T) {
	t.Parallel()
	const pub = sambaUsershares + "/pub"
	many := smbConf(guestShares).AddDir(sambaUsershares, 0o1770, 0, 118)
	for i := range sambaMaxUsershares + 1 {
		many.AddFile(fmt.Sprintf("%s/s%05d", sambaUsershares, i), userShareFile("n"), 0o644, 0, 0)
	}
	shares := func() *hostfs.MemFS {
		return smbConf(guestShares).AddDir(sambaUsershares, 0o1770, 0, 118).AddFile(pub, userShareFile("y"), 0o644, 0, 0)
	}
	for name, m := range map[string]*hostfs.MemFS{
		"too many files":                       many,
		"a file that cannot be read":           shares().SetError(pub, fsErrPermission),
		"a directory that cannot be read":      shares().SetError(sambaUsershares, fsErrPermission),
		"a directory that is not a full path":  smbConf(guestShares + "  usershare path = us\n"),
		"a template in another case":           smbConf(guestShares + "  usershare template share = \u00d6\n[\u00f6]\n"),
		"a directory below a parent directory": smbConf(guestShares + "  usershare path = /srv/../us\n"),
	} {
		if s, complete := collectSamba(t, m); complete || !s.Present {
			t.Errorf("%s: %+v complete %v", name, s, complete)
		}
	}
	if s, complete := collectSamba(t, smbConf(guestShares)); !complete || len(s.Shares) != 0 {
		t.Errorf("no directory: %+v complete %v", s, complete)
	}
}

// Nothing of the files is in the facts and problems but the names of shares and files, and the lines.
func TestSambaHoldsNoSecret(t *testing.T) {
	t.Parallel()
	const conf = `[global]
  ldap admin dn = cn=admin,secret=PLANTEDDN
  # password PLANTEDCOMMENT
  passwd program = /bin/x PLANTEDPROGRAM
  usershare max shares = 100
  usershare allow guests = yes
  registry shares = yes
  config file = /srv/PLANTEDFILE/%m
  include = /srv/PLANTEDINCLUDE/%U
  include = PLANTEDRELATIVE
  include = /srv/dir
[data]
  comment = PLANTEDSHARE
  guest ok = PLANTEDVALUE
`
	m := sambaHost(t, "debian-13", conf).AddDir("/srv/dir", 0o755, 0, 0).AddFile("/etc/default/samba", "SMBDOPTIONS=\"-d3\"\nTOKEN=PLANTEDTOKEN\n", 0o644, 0, 0).
		AddFile(sambaUsershares+"/pub", strings.NewReplacer("comment=", "comment=PLANTEDNOTE", "/srv/pub", "/srv/PLANTEDPATH", "S-1-1-0:R", "PLANTEDACL").Replace(userShareFile("y"))+"PLANTEDLINE\n", 0o644, 0, 0).
		// A user can write a link to a file that others cannot read, but no link counts.
		AddFile("/etc/shadow", "root:PLANTEDHASH:1::::::\n", 0o600, 0, 0).AddSymlink(sambaUsershares+"/shadow", "/etc/shadow")
	enable(m, "files.service", "[Service]\nExecStart=/usr/sbin/smbd -F --option=PLANTEDOPTION=1\n")
	enable(m, "files2.service", "[Service]\nExecStart=/usr/sbin/smbd -F -s /etc/shadow\n")
	f, err := sambaCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	s := f.Value.(*Samba)
	text := fmt.Sprintf("%+v %q", *s, f.Skipped)
	if strings.Contains(text, "PLANTED") || len(f.Skipped) < 7 || !slices.ContainsFunc(s.Shares, func(sh SambaShare) bool { return sh.Name == "pub" && sh.Guest }) {
		t.Errorf("%s", text)
	}
}

func FuzzSambaUserShare(f *testing.F) {
	f.Add([]byte(loadTree(f, "samba/debian-12")[sambaUsershares+"/pub"]))
	f.Add([]byte("#VERSION 1\npath=/\ncomment=\nusershare_acl="))
	f.Fuzz(func(t *testing.T, data []byte) {
		m := smbConf(guestShares).AddDir(sambaUsershares, 0o1770, 0, 0).AddFile(sambaUsershares+"/pub", string(data), 0o644, 0, 0)
		s, _ := collectSamba(t, m)
		if len(s.Shares) > 0 && s.Shares[0].Guest && !strings.Contains(string(data), "guest_ok=y") {
			t.Errorf("%+v", s.Shares)
		}
	})
}
