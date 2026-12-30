package collect

import (
	"encoding/json"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// startedFrom are the started services with where that is set.
func startedFrom(s *Services) string {
	var out []string
	for _, st := range s.Started {
		out = append(out, st.Name+"@"+st.Source)
	}
	return strings.Join(out, " ")
}

func openrcRun(m *hostfs.MemFS, name, text string) *hostfs.MemFS {
	return m.AddFile("/etc/init.d/"+name, "#!/sbin/openrc-run\n"+text+"\n", 0o755, 0, 0)
}

// The service web is in the default runlevel. What starts with it was compared
// with OpenRC 0.62.6 of Alpine 3.22, started by the init of BusyBox: it is in
// /run/openrc/started then.
func TestOpenRCNeeds(t *testing.T) {
	t.Parallel()
	const script = "/etc/init.d/web"
	telnetd := func(from string) string { return "remote@" + from + " web@/etc/runlevels/default/web" }
	const alone = "web@/etc/runlevels/default/web"
	for name, tc := range map[string]struct {
		web    string
		change func(*hostfs.MemFS)
		want   string // "?" after it when it is not known which ones start
	}{
		"nothing":           {"command=/usr/bin/web", nil, alone},
		"need":              {"depend() {\n\tneed net remote\n}", nil, telnetd(script)},
		"want":              {"depend() { want remote; }", nil, telnetd(script)},
		"use, after":        {"depend() {\n\tuse remote\n\tafter remote\n\tbefore remote\n}", nil, alone},
		"a comment":         {"depend() {\n\t# need remote\n\tneed net # remote\n}", nil, alone},
		"on several lines":  {"depend() {\n\tneed net \\\n\t\t\"remote\"\n}", nil, telnetd(script)},
		"behind a test":     {"depend() {\n\tif [ \"$X\" = yes ]; then\n\t\tneed remote\n\tfi\n}", nil, telnetd(script)},
		"set further down":  {"depend() { need $NEEDS; }\nNEEDS=\"net remote\"", nil, telnetd(script)},
		"a default":         {": ${NEEDS:=remote}\ndepend() { need ${NEEDS}; }", nil, telnetd(script)},
		"one of two values": {"depend() {\n\tn=remote\n\t[ -n \"$X\" ] && n=net\n\tneed $n\n}", nil, telnetd(script)},
		"not set":           {"depend() { need $NEEDS; }", nil, alone},
		"another one, too": {"depend() { need first; }", func(m *hostfs.MemFS) {
			openrcRun(m, "first", "depend() { want remote; }")
			openrcRun(m, "remote", "command=/usr/sbin/telnetd\ndepend() { need first web; }") // OpenRC breaks the loop
		}, "first@/etc/init.d/web remote@/etc/init.d/first web@/etc/runlevels/default/web"},

		"rc_need": {"", func(m *hostfs.MemFS) {
			m.AddFile("/etc/conf.d/web", "rc_need=\"net remote\"\n", 0o644, 0, 0)
		}, telnetd("/etc/conf.d/web")},
		"rc_want for the service": {"", func(m *hostfs.MemFS) {
			m.AddFile("/etc/rc.conf", "# rc_need=\nrc_web_want=remote\n", 0o644, 0, 0)
		}, telnetd("/etc/rc.conf")},
		"the old name": {"", func(m *hostfs.MemFS) {
			m.AddFile("/etc/rc.conf.d/a.conf", "RC_web_NEED=remote\n", 0o644, 0, 0)
		}, telnetd("/etc/rc.conf.d/a.conf")},
		"rc_use": {"", func(m *hostfs.MemFS) {
			m.AddFile("/etc/conf.d/web", "rc_use=\"remote\"\nrc_other_need=remote\n", 0o644, 0, 0)
		}, alone},
		"taken back": {"depend() { need net remote; }", func(m *hostfs.MemFS) {
			m.AddFile("/etc/conf.d/web", "rc_need=\"!remote\"\n", 0o644, 0, 0)
		}, alone},
		"a setting of the script": {"depend() { need $WEB_NEEDS; }", func(m *hostfs.MemFS) {
			m.AddFile("/etc/conf.d/web", "WEB_NEEDS=remote\n", 0o644, 0, 0)
		}, telnetd(script)},
		"a file that the script reads": {". /etc/web.conf\ndepend() { need $WEB_NEEDS; }", func(m *hostfs.MemFS) {
			m.AddFile("/etc/web.conf", "[ -n x ] && WEB_NEEDS=remote\n", 0o644, 0, 0)
		}, telnetd(script)},

		"a provider": {"depend() { need virtual; }", func(m *hostfs.MemFS) {
			openrcRun(m, "remote", "command=/usr/sbin/telnetd\ndepend() { provide virtual; }")
			openrcRun(m, "z", "depend() { provide virtual; }")
		}, telnetd(script)},
		"a provider of the runlevel": {"depend() { need virtual; }", func(m *hostfs.MemFS) {
			openrcRun(m, "remote", "command=/usr/sbin/telnetd\ndepend() { provide virtual; }")
			openrcRun(m, "z", "depend() { provide virtual; }")
			runlevel(m, "default", "z")
		}, alone + " z@/etc/runlevels/default/z"},
		"a provider with the name of a service": {"depend() { need x; }", func(m *hostfs.MemFS) {
			openrcRun(m, "remote", "command=/usr/sbin/telnetd\ndepend() { provide x; }")
			openrcRun(m, "x", "")
		}, telnetd(script)},
		"no such service": {"depend() { need none ../init.d/remote; }", nil, alone},
		"not executable": {"depend() { need off; }", func(m *hostfs.MemFS) {
			m.AddFile("/etc/init.d/off", "#!/sbin/openrc-run\n", 0o644, 0, 0)
		}, alone},
		"no script of OpenRC": {"depend() { want sh a.sh; }", func(m *hostfs.MemFS) {
			openrcRun(m, "a.sh", "").AddFile("/etc/init.d/sh", "#!/bin/sh\n", 0o755, 0, 0)
		}, alone},
		"a script in /usr/local": {"depend() { want mine; }", func(m *hostfs.MemFS) {
			m.AddFile("/usr/local/etc/init.d/mine", "#!/sbin/openrc-run\n", 0o755, 0, 0)
		}, "mine@/etc/init.d/web web@/etc/runlevels/default/web"},
		"LSB headers of Debian": {"depend() { need virtual; }", func(m *hostfs.MemFS) {
			m.AddFile("/etc/init.d/a", "#!/bin/sh\n### BEGIN INIT INFO\n# Provides:          a virtual\n# Required-Start:    $network remote\n# Should-Start:      x\n### END INIT INFO\n", 0o755, 0, 0)
			openrcRun(m, "x", "")
		}, "a@/etc/init.d/web remote@/etc/init.d/a web@/etc/runlevels/default/web"},

		"set twice":         {"NEEDS=net\ndepend() { need $NEEDS; }\nNEEDS=remote", nil, telnetd(script)},
		"set in a function": {"depend() { need $NEEDS; }\nNEEDS=remote\nstop() { NEEDS=; unset NEEDS; }", nil, telnetd(script)},
		"depend in another file": {". /lib/web.sh", func(m *hostfs.MemFS) {
			m.AddFile("/lib/web.sh", "depend() { need remote; }\n", 0o644, 0, 0)
		}, telnetd(script)},
		"a missing file": {". /lib/web.sh", nil, alone},
		"want taken back, not need": {"depend() { need remote; }", func(m *hostfs.MemFS) {
			m.AddFile("/etc/conf.d/web", "rc_want=\"!remote\"\n", 0o644, 0, 0)
		}, telnetd(script)},
		"a setting that is added to": {"depend() { need net; }", func(m *hostfs.MemFS) {
			m.AddFile("/etc/conf.d/web", "rc_need+=\" remote\"\n", 0o644, 0, 0).AddFile("/etc/rc.conf", "rc_other_need=\"x\"\n", 0o644, 0, 0)
		}, telnetd("/etc/conf.d/web")},

		"a bracket that is not closed": {"x=$(foo # it's\n)\ndepend() { need remote; }", nil, alone + "?"},
		"depend in a file that cannot be read": {". /lib/web.sh", func(m *hostfs.MemFS) {
			m.AddFile("/lib/web.sh", "", 0o600, 0, 0).SetError("/lib/web.sh", fs.ErrPermission)
		}, alone + "?"},
		"a file in another that cannot be read": {". /lib/web.sh\ndepend() { need $NEEDS; }", func(m *hostfs.MemFS) {
			m.AddFile("/lib/web.sh", "[ -n x ] && . /lib/b.sh\n", 0o644, 0, 0).AddFile("/lib/b.sh", "", 0o600, 0, 0).SetError("/lib/b.sh", fs.ErrPermission)
		}, alone + "?"},
		"a file with an unknown name, for start only": {"depend() { need net; }\nstart() { . \"$(x)\"; $(y) z; }", nil, alone},
		"a command that is not known":                 {"KIND=$(x)\ndepend() { $KIND remote; }", nil, alone + "?"},
		"a server that a check asks for": {"depend() { need $(x); }", func(m *hostfs.MemFS) {
			openrcRun(m, "remote", "command=/usr/sbin/proftpd")
		}, alone + "?"},

		"a command":           {"depend() { need net $(cat /etc/needs); }", nil, alone + "?"},
		"a loop":              {"depend() { for i in $(x); do need $i; done; }", nil, alone + "?"},
		"rc_need, a command":  {"rc_need=$(x)", nil, alone + "?"},
		"a file not known":    {". \"$(x)\"\ndepend() { need $NEEDS; }", nil, alone + "?"},
		"a file not readable": {"", func(m *hostfs.MemFS) { m.SetError("/etc/conf.d/web", fs.ErrPermission) }, alone + "?"},
		"a provider that cannot be read": {"depend() { need virtual; }", func(m *hostfs.MemFS) {
			openrcRun(m, "z", "").SetError("/etc/init.d/z", fs.ErrPermission)
		}, alone + "?"},
		"a provider with a command": {"depend() { need virtual; }", func(m *hostfs.MemFS) {
			openrcRun(m, "z", "depend() { provide $(x); }")
		}, alone + "?"},
		"a command, but nothing that it could start": {"depend() { need $(cat /etc/needs); }", func(m *hostfs.MemFS) {
			openrcRun(m, "remote", "command=/usr/bin/true")
		}, alone},
		"a command, and the server starts anyway": {"depend() { need $(cat /etc/needs); }", func(m *hostfs.MemFS) {
			runlevel(m, "default", "remote")
		}, "remote@/etc/runlevels/default/remote " + alone},
	} {
		m := hostfs.NewMemFS().AddSymlink("/sbin/init", "/bin/busybox")
		openrcRun(m, "remote", "command=/usr/sbin/telnetd")
		openrcRun(m, "web", tc.web)
		runlevel(m, "default", "web")
		if tc.change != nil {
			tc.change(m)
		}
		f := servicesCollect(t, hostfs.NewTestHost(m, nil, false))
		s := f.Value.(*Services)
		want, unknown := strings.CutSuffix(tc.want, "?")
		if got := startedFrom(s); got != want || unknown != slices.Contains(f.Partial, "started") || !f.Complete {
			t.Errorf("%s: started %q, want %q; skipped %v", name, got, tc.want, f.Skipped)
		}
		if s.SysV["remote"].Enabled != strings.Contains(want, "remote@/etc/runlevels") {
			t.Errorf("%s: sysv remote = %+v", name, s.SysV["remote"])
		}
	}
}

// The scripts of Alpine for NFS, with what gendepends.sh of OpenRC prints for them on a system without /etc/fstab
// and /etc/exports. What they need only with these files is there too.
func TestOpenRCNeedsOfAlpine(t *testing.T) {
	t.Parallel()
	const tree = "initscripts/alpine-3.22-nfs"
	files := loadTree(t, tree)
	more := map[string]string{"nfs": "rpc.svcgssd", "nfsmount": "rpc.gssd rpc.idmapd", "nfsclient": "rpc.gssd", "netmount": "nfsclient"}
	needs, provides := map[string][]string{}, map[string][]string{}
	for line := range strings.Lines(files["/gendepends.txt"]) {
		if f := strings.Fields(line); len(f) > 2 {
			switch f[1] {
			case "ineed", "iwant":
				needs[f[0]] = append(needs[f[0]], f[2:]...)
			case "iprovide":
				provides[f[0]] = append(provides[f[0]], f[2:]...)
			}
		}
	}
	m := hostfs.NewMemFS().AddSymlink("/sbin/init", "/bin/busybox")
	for name, text := range files {
		m.AddFile(name, text, 0o755, 0, 0)
	}
	r := &serviceReader{fsys: m, unitFiles: newUnitFiles(t.Context(), m, false)}
	n, work := 0, maxDependWork
	for file := range files {
		name, ok := strings.CutPrefix(file, "/etc/init.d/")
		if !ok {
			continue
		}
		n++
		of, problem := r.openrcRelations(name, file, &work)
		want := slices.Concat(needs[name], strings.Fields(more[name]))
		slices.Sort(of.needs)
		slices.Sort(want)
		if !slices.Equal(of.needs, want) || !slices.Equal(of.provides, provides[name]) || problem != "" {
			t.Errorf("%s needs %q, provides %q (%s); want %q, %q", name, of.needs, of.provides, problem, want, provides[name])
		}
	}
	if n < 15 {
		t.Errorf("only %d scripts", n)
	}
	// A client has the script of the server too: it is not started, and nothing
	// can start it.
	runlevel(m, "default", "nfsmount", "netmount")
	s, complete, skipped := servicesFacts(t, m)
	if got := namesOfStarted(s); !complete || len(skipped) > 0 ||
		got != "fsck hostname localmount netmount networking nfsclient nfsmount root rpc.gssd rpc.idmapd rpc.pipefs rpc.statd rpcbind" {
		t.Errorf("started %q, skipped %v", got, skipped)
	}
}

func TestOpenRCNeedsVerdicts(t *testing.T) {
	t.Parallel()
	for need, want := range map[string]engine.Status{
		"use remote": engine.StatusPass, "need remote": engine.StatusFail, "need $(cat /etc/needs)": engine.StatusError,
	} {
		m := alpine(t)
		openrcRun(m, "remote", "command=/usr/sbin/telnetd")
		openrcRun(m, "web", "depend() { "+need+"; }")
		runlevel(m, "default", "web")
		if got := scanProfile(t, hostfs.NewTestHost(m, nil, false), "essentials")["services.no-telnet"]; got.Status != want {
			t.Errorf("%s: %s (%s), want %s", need, got.Status, got.Reason, want)
		}
	}
}

// The servers that a needed service starts have options too.
func TestOpenRCNeededServers(t *testing.T) {
	t.Parallel()
	m := alpine(t).AddFile("/etc/snmp/snmpd.conf", "rouser x\n", 0o600, 0, 0).AddFile("/etc/conf.d/snmpd", "OPTS=\"-c "+otherSNMP+"\"\n", 0o644, 0, 0).
		AddFile(otherSNMP, "rocommunity public\n", 0o600, 0, 0)
	openrcRun(m, "web", "depend() { need snmpd login; }")
	openrcRun(m, "login", "start() {\n\t/usr/sbin/dropbear -R\n}")
	runlevel(m, "default", "web")
	h := hostfs.NewTestHost(m, nil, false)
	if s, f := snmpFacts(t, h); len(s.Communities) != 1 || len(f.Skipped) > 0 {
		t.Errorf("snmpd: %+v, skipped %v", s.Communities, f.Skipped)
	}
	f, err := otherSSHCollector{}.Collect(t.Context(), h)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Value.(*OtherSSH).Servers; len(got) != 1 || got[0] != (SSHServer{Server: "dropbear", Name: "login", Source: "/etc/init.d/web"}) {
		t.Errorf("SSH servers %+v, skipped %v", got, f.Skipped)
	}
}

// The servers of the rules, whose checks cannot say that there is none when a
// need is not known.
func TestReviewedServers(t *testing.T) {
	t.Parallel()
	for name := range strings.FieldsSeq("ftpd in.ftpd vsftpd proftpd pure-ftpd named pdns_server knotd nsd sendmail exim exim4 master smtpd smbd samba ntpd openntpd chronyd") {
		if !reviewedServer.MatchString(name) {
			t.Errorf("%s is not one", name)
		}
	}
	for name := range strings.FieldsSeq("sshd ftp smbclient mastermind crond syslogd") {
		if reviewedServer.MatchString(name) {
			t.Errorf("%s is one", name)
		}
	}
}

func TestOpenRCNeedsNoSecrets(t *testing.T) {
	t.Parallel()
	const secret = "PLANTED"
	for _, text := range []string{"depend() { need $(x " + secret + ") " + secret + "$(y); }", "TOKEN=" + secret + "\ndepend() { need $TOKEN$(x); }", "rc_need=" + secret + "$(x)"} {
		m := alpine(t).AddFile("/etc/conf.d/web", "rc_want=\""+secret+" $(x)\"\n", 0o600, 0, 0)
		openrcRun(m, "web", text)
		runlevel(m, "default", "web")
		f := servicesCollect(t, hostfs.NewTestHost(m, nil, false))
		if out, err := json.Marshal(f); err != nil || strings.Contains(string(out), secret) || len(f.Skipped) == 0 {
			t.Errorf("%q: %v %s", text, err, out)
		}
	}
}

// Scripts of an image that nobody trusts cannot make the reader work for long.
func TestOpenRCNeedsAreBounded(t *testing.T) {
	// Not parallel: it measures time.
	m := alpine(t)
	for i := range 150 {
		openrcRun(m, "s"+strings.Repeat("a", i), "depend() { need s"+strings.Repeat("a", i+1)+"; provide x; }\n"+strings.Repeat("a=$a$a$a$a\n", 500)+strings.Repeat("# need\n", 20000))
	}
	runlevel(m, "default", "s")
	start := time.Now()
	f := servicesCollect(t, hostfs.NewTestHost(m, nil, false))
	if took := time.Since(start); took > 60*time.Second || !slices.Contains(f.Partial, "started") {
		t.Errorf("%v, partial %v", took, f.Partial)
	}
}

// A long script leaves enough for the services that the others need.
func TestOpenRCNeedsBesideALongScript(t *testing.T) {
	t.Parallel()
	m := alpine(t)
	openrcRun(m, "aheavy", "depend() { need $X; }\nX=aaaa\n"+strings.Repeat("X=\"$X$X\"\n: a $X $X $X $X\n", 8000))
	openrcRun(m, "zed", "depend() { need remote; }\n")
	openrcRun(m, "remote", "command=/usr/sbin/telnetd\n")
	runlevel(m, "default", "aheavy", "zed")
	f := servicesCollect(t, hostfs.NewTestHost(m, nil, false))
	if got := startedNames(f.Value.(*Services)); !strings.Contains(got, "openrc:remote:/usr/sbin/telnetd") || !slices.Contains(f.Partial, "started") {
		t.Errorf("started %s, partial %v", got, f.Partial)
	}
}

func FuzzOpenRCNeeds(f *testing.F) {
	tree := loadTree(f, "initscripts/alpine-3.22-nfs")
	for _, name := range slices.Sorted(maps.Keys(tree)) {
		f.Add(tree[name], tree["/etc/conf.d/nfs"])
	}
	f.Add("#!/sbin/openrc-run\ndepend() { need `x \"$(y)\"` ${a:-${b}} !c; provide $*; }", "rc_need=\"!a $x\"")
	f.Fuzz(func(t *testing.T, script, conf string) {
		m := hostfs.NewMemFS().AddFile("/etc/init.d/web", script, 0o755, 0, 0).AddFile("/etc/conf.d/web", conf, 0o644, 0, 0).
			AddFile("/etc/init.d/remote", "#!/sbin/openrc-run\ncommand=telnetd\n", 0o755, 0, 0).AddSymlink("/etc/runlevels/default/web", "/etc/init.d/web")
		r := &serviceReader{fsys: m, unitFiles: newUnitFiles(t.Context(), m, false)}
		for name := range r.openrcServices(false) {
			if name != "web" && name != "remote" {
				panic("no such service: " + name)
			}
		}
	})
}
