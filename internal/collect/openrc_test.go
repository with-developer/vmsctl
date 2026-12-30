package collect

import (
	"encoding/json"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// alpine is a host with the init scripts of Alpine 3.22, and the servers that
// they start.
func alpine(t *testing.T) *hostfs.MemFS {
	t.Helper()
	m := hostfs.NewMemFS()
	for name, text := range loadTree(t, "initscripts/alpine-3.22") {
		perm := uint32(0o644)
		if strings.HasPrefix(name, "/etc/init.d/") {
			perm = 0o755
		}
		m.AddFile(name, text, perm, 0, 0)
	}
	for _, level := range []string{"sysinit", "boot", "default", "nonetwork", "shutdown"} {
		m.AddDir("/etc/runlevels/"+level, 0o755, 0, 0)
	}
	for _, program := range []string{"/bin/busybox", "/usr/sbin/snmpd", "/usr/sbin/vsftpd", "/usr/sbin/sshd", "/usr/sbin/in.tftpd"} {
		m.AddFile(program, "program "+program, 0o755, 0, 0)
	}
	return m.AddSymlink("/sbin/init", "/bin/busybox")
}

func runlevel(m *hostfs.MemFS, level string, names ...string) {
	for _, name := range names {
		m.AddSymlink("/etc/runlevels/"+level+"/"+name, "/etc/init.d/"+name)
	}
}

func openrcScriptFile(m *hostfs.MemFS, names ...string) {
	for _, name := range names {
		m.AddFile("/etc/init.d/"+name, "#!/sbin/openrc-run\ncommand=/usr/sbin/"+name+"\n", 0o755, 0, 0)
	}
}

func namesOfStarted(s *Services) string {
	var out []string
	for _, st := range s.Started {
		out = append(out, st.Name)
	}
	return strings.Join(out, " ")
}

// What starts was compared with OpenRC 0.62.6 of Alpine 3.22, started by the
// init of BusyBox: it is in /run/openrc/started then.
func TestOpenRCRunlevels(t *testing.T) {
	t.Parallel()
	inittab := func(line string) string {
		return "::sysinit:/sbin/openrc sysinit\n::sysinit:/sbin/openrc boot\n" + line + "\n::shutdown:/sbin/openrc shutdown\n"
	}
	for name, tc := range map[string]struct {
		change func(*hostfs.MemFS)
		want   string
	}{
		"the runlevels of a boot": {func(*hostfs.MemFS) {}, "b d s"},
		"another runlevel": {func(m *hostfs.MemFS) {
			m.AddFile("/etc/inittab", inittab("::wait:/sbin/openrc last"), 0o644, 0, 0)
			runlevel(m, "last", "other")
		}, "b other s"},
		"through a shell": {func(m *hostfs.MemFS) {
			m.AddFile("/etc/inittab", inittab(`::wait:/bin/sh -c "exec /sbin/openrc -q last"`), 0o644, 0, 0)
			runlevel(m, "last", "other")
		}, "b other s"},
		"sysvinit": {func(m *hostfs.MemFS) {
			m.AddFile("/sbin/init", "", 0o755, 0, 0).AddFile("/etc/inittab", "id:3:initdefault:\nsi::sysinit:/sbin/openrc sysinit\nrc::bootwait:/sbin/openrc boot\n"+
				"l0:0:wait:/sbin/openrc shutdown\nl1:1:wait:/sbin/openrc single\nl2:2:wait:/sbin/openrc nonetwork\nl3:345:wait:/sbin/openrc last\n", 0o644, 0, 0)
			runlevel(m, "last", "other")
			runlevel(m, "nonetwork", "snmpd")
		}, "b other s"},
		"BusyBox ignores the runlevels of a line": {func(m *hostfs.MemFS) {
			m.AddFile("/etc/inittab", "id:3:initdefault:\n::sysinit:/sbin/openrc sysinit\n::sysinit:/sbin/openrc boot\nl2:2:wait:/sbin/openrc last\n", 0o644, 0, 0)
			runlevel(m, "last", "other")
		}, "b other s"},
		"no inittab": {func(m *hostfs.MemFS) { m.SetError("/etc/inittab", fs.ErrNotExist) }, "b d s"},
		"an inittab without one": {func(m *hostfs.MemFS) {
			m.AddFile("/etc/inittab", "#::wait:/sbin/openrc last\n::respawn:/bin/sh\n", 0o644, 0, 0)
		}, "b d s sh"},
		"a runlevel with a dot": {func(m *hostfs.MemFS) {
			m.AddFile("/etc/inittab", inittab("::wait:/sbin/openrc web.prod >/dev/null"), 0o644, 0, 0)
			runlevel(m, "web.prod", "other")
		}, "b other s"},
		"sysvinit of Debian": {func(m *hostfs.MemFS) {
			m.AddFile("/etc/inittab", "id:2:initdefault:\nsi::sysinit:/etc/init.d/rcS\nl2:2:wait:/etc/init.d/rc 2\n", 0o644, 0, 0)
		}, "b d s"},
		"openrc-init, no such runlevel": {func(m *hostfs.MemFS) {
			m.AddSymlink("/sbin/init", "openrc-init").AddFile("/etc/rc.conf", "rc_default_runlevel=\"none\"\n", 0o644, 0, 0)
		}, "b d s"},
		"scripts of Debian, and of another build": {func(m *hostfs.MemFS) {
			m.AddFile("/usr/lib/rc/init.d/a", "#!/sbin/openrc-run\n", 0o755, 0, 0).AddFile("/run/openrc/init.d/z", "#!/sbin/openrc-run\n", 0o755, 0, 0).
				AddSymlink("/etc/runlevels/default/a", "/usr/lib/rc/init.d/a").AddSymlink("/etc/runlevels/default/z", "/run/openrc/init.d/z")
		}, "a b d s z"},
		"openrc-init": {func(m *hostfs.MemFS) {
			m.AddSymlink("/sbin/init", "openrc-init").AddFile("/etc/rc.conf", "rc_default_runlevel=\"last\"\n", 0o644, 0, 0)
			runlevel(m, "last", "other")
		}, "b other s"},
		"stacked runlevels": {func(m *hostfs.MemFS) {
			m.AddSymlink("/etc/runlevels/default/web", "../web").AddDir("/etc/runlevels/web/more", 0o755, 0, 0).
				AddSymlink("/etc/runlevels/more/default", "../default") // OpenRC refuses the loop
			runlevel(m, "web", "other")
			runlevel(m, "more", "snmpd")
		}, "b d other s snmpd"},
		"by the name of the entry": {func(m *hostfs.MemFS) {
			m.AddSymlink("/etc/runlevels/default/other", "/etc/init.d/snmpd").AddSymlink("/etc/runlevels/default/noscript", "/etc/init.d/snmpd").
				AddFile("/etc/runlevels/default/vsftpd", "a copy", 0o644, 0, 0)
		}, "b d other s vsftpd"},
		"a script in /usr/local": {func(m *hostfs.MemFS) {
			m.AddFile("/usr/local/etc/init.d/mine", "#!/sbin/openrc-run\n", 0o755, 0, 0).AddSymlink("/etc/runlevels/default/mine", "/usr/local/etc/init.d/mine")
		}, "b d mine s"},
		"what OpenRC skips": {func(m *hostfs.MemFS) {
			m.AddSymlink("/etc/runlevels/default/snmpd", "/nowhere").AddSymlink("/etc/runlevels/default/.vsftpd", "/etc/init.d/vsftpd").
				AddFile("/etc/init.d/x.sh", "#!/sbin/openrc-run\n", 0o755, 0, 0).AddFile("/etc/init.d/off", "#!/sbin/openrc-run\n", 0o644, 0, 0)
			runlevel(m, "default", "x.sh", "off")
		}, "b d s"},
		"systemd starts the target": {func(m *hostfs.MemFS) { m.AddSymlink("/sbin/init", "../lib/systemd/systemd") }, ""},
	} {
		m := alpine(t)
		openrcScriptFile(m, "s", "b", "d", "other")
		runlevel(m, "sysinit", "s")
		runlevel(m, "boot", "b")
		runlevel(m, "default", "d")
		runlevel(m, "shutdown", "other")
		tc.change(m)
		s, complete, skipped := servicesFacts(t, m)
		if got := namesOfStarted(s); got != tc.want || !complete {
			t.Errorf("%s: started %q, want %q; skipped %v", name, got, tc.want, skipped)
		}
	}
}

// Without a service in a runlevel, scripts alone start nothing.
func TestOpenRCNotStarted(t *testing.T) {
	t.Parallel()
	s, complete, skipped := servicesFacts(t, alpine(t))
	if len(s.Started) != 0 || !complete || s.SysV["snmpd"] != (SysVScript{Source: "/etc/init.d/snmpd"}) {
		t.Errorf("started %+v, snmpd %+v, skipped %v", s.Started, s.SysV["snmpd"], skipped)
	}
}

func TestOpenRCService(t *testing.T) {
	t.Parallel()
	m := alpine(t).AddFile("/etc/init.d/nfs", "#!/sbin/openrc-run\nnfsd=/usr/sbin/rpc.nfsd\nstart() {\n\t[ -x \"${nfsd}\" ] && start_it ${nfsd}\n}\nstop() {\n\tstart-stop-daemon --stop --exec ${nfsd}\n}\n", 0o755, 0, 0).
		AddFile("/etc/init.d/remote", "#!/sbin/openrc-run\n: ${X:=1}\ncommand=\"${TELNETD:-\"/usr/sbin/telnetd\"} -F\" # x\n", 0o755, 0, 0)
	runlevel(m, "default", "snmpd", "vsftpd", "in.tftpd", "sshd", "nfs", "remote", "inetd")
	m.AddSymlink("/usr/sbin/inetd", "/bin/busybox-extras")
	s, _, skipped := servicesFacts(t, m)
	want := map[string]string{
		"snmpd": "/usr/sbin/snmpd", "vsftpd": "/usr/sbin/vsftpd", "in.tftpd": "/usr/sbin/in.tftpd", "sshd": "/usr/sbin/sshd",
		"nfs": "/usr/sbin/rpc.nfsd", "remote": "/usr/sbin/telnetd", "inetd": "/usr/sbin/inetd",
	}
	got := map[string]string{}
	for _, st := range s.Started {
		if got[st.Name] = st.Program; st.Kind != "openrc" || st.Service != st.Name || st.Source != "/etc/runlevels/default/"+st.Name {
			t.Errorf("%+v", st)
		}
	}
	if !maps.Equal(got, want) || len(skipped) > 0 {
		t.Errorf("programs %v, want %v; skipped %v", got, want, skipped)
	}
	if sv := s.SysV["snmpd"]; !sv.Enabled || sv.Source != "/etc/runlevels/default/snmpd" {
		t.Errorf("sysv snmpd = %+v", sv)
	}
}

// The program that a script starts. No distribution's script is like these; a
// server that should be off must not hide in one.
func TestOpenRCProgram(t *testing.T) {
	t.Parallel()
	const telnetd = "/usr/sbin/in.telnetd"
	for script, want := range map[string]string{
		"command=" + telnetd: telnetd,
		": ${NAME:=telnetd}\ncommand=\"/usr/sbin/in.$NAME\"":                                telnetd,
		": \"${NAME:=telnetd}\"\nexport command='/usr/sbin/in.'${NAME} # x":                 telnetd,
		"command=\"/usr/sbin/${RC_SVCNAME%%.*}\"":                                           "/usr/sbin/svc",
		"command=\"/usr/sbin/${X:+no}foo\"":                                                 "/usr/sbin/foo",
		"command=telnetd":                                                                   "/usr/bin/telnetd",
		"command=\"/usr/sbin/foo\t--token=x\"":                                              "/usr/sbin/foo",
		"D=\"" + telnetd + " -- --token=x\"\nstart() {\n\tstart-stop-daemon --exec ${D}\n}": telnetd,
		"start() {\n\t/bin/mkdir -p /run/x\n\t" + telnetd + " -F\n}":                        telnetd,
		"start() { start-stop-daemon -S -x " + telnetd + "; }":                              telnetd,
		"start() { telnetd -F; }":                                                           "/usr/bin/telnetd",
		"command=/bin/sh\ncommand_args=\"-c x\"\nstart_post() {\n\tnice " + telnetd + "\n}": telnetd,
		"start() {\n\t/bin/mkdir -p /run/x\n\t/usr/sbin/foo\n}":                             "",
		"start() {\n\techo 1 > /proc/fs/nfsd/threads\n\t/usr/sbin/foo\n}":                   "/usr/sbin/foo",
		"start() {\n\t[ -d /proc/fs/nfsd ] || return\n}":                                    "",
		"# " + telnetd: "",
		"start() {\n\tstart-stop-daemon --stop --exec /usr/sbin/foo\n}": "",
		// Not known: a problem.
		"command=$(cat /x)":                         "!",
		"command=\"/usr/sbin/$NAME\"":               "!",
		"command=`x`":                               "!",
		"command=/x\n" + strings.Repeat("#", 1<<18): "!",
		// Only a directory is not known.
		"command=\"/opt/$VERSION/postgres\"": "",
	} {
		m := alpine(t).AddFile("/etc/init.d/svc.1", "#!/sbin/openrc-run\n"+script+"\n", 0o755, 0, 0)
		runlevel(m, "default", "svc.1")
		s, complete, skipped := servicesFacts(t, m)
		if len(s.Started) != 1 || s.Started[0].Program != strings.Trim(want, "!") || complete != (want != "!") {
			t.Errorf("%.80q: %+v, want %q; skipped %v", script, s.Started, want, skipped)
		}
	}
}

// A script of an image that nobody trusts, made to take long.
func TestOpenRCLongScript(t *testing.T) {
	// Not parallel: it measures time.
	checkGrowth(t, 4000, func(n int) {
		m := alpine(t).AddFile("/etc/init.d/x", "#!/sbin/openrc-run\na=aaaaaaaa\n"+strings.Repeat("a=$a$a$a$a\n", n)+"command=/usr/sbin/$a\n", 0o755, 0, 0)
		runlevel(m, "default", "x")
		if s, complete, _ := servicesFacts(t, m); complete || len(s.Started) != 1 {
			t.Errorf("complete %v, %d services", complete, len(s.Started))
		}
	})
}

// On a running system, services that no runlevel starts: by hand, or because
// another needs them.
func TestOpenRCRunning(t *testing.T) {
	t.Parallel()
	m := alpine(t).AddFile("/run/openrc/softlevel", "default", 0o644, 0, 0).AddSymlink("/sbin/init", "/lib/systemd/systemd").
		AddSymlink("/run/openrc/started/snmpd", "/etc/init.d/snmpd").AddSymlink("/run/openrc/started/sshd", "/etc/init.d/sshd").
		AddSymlink("/run/openrc/inactive/vsftpd", "/etc/init.d/vsftpd")
	runlevel(m, "default", "sshd")
	listen(m)
	f := servicesCollect(t, hostfs.NewTestHost(m, nil, true))
	s := f.Value.(*Services)
	if got := namesOfStarted(s); got != "snmpd sshd vsftpd" {
		t.Errorf("started %q, skipped %v", got, f.Skipped)
	}
	if st := s.Started[0]; st.Kind != "openrc" || st.Source != "/run/openrc/started/snmpd" || s.SysV["snmpd"].Enabled {
		t.Errorf("snmpd = %+v, script %+v", st, s.SysV["snmpd"])
	}
	// The state of an image is not that of a running system.
	if s, _, _ := servicesFacts(t, m.AddSymlink("/sbin/init", "/bin/busybox")); namesOfStarted(s) != "sshd" {
		t.Errorf("of an image: %q", namesOfStarted(s))
	}
	// systemd runs, whatever /etc/runlevels has.
	m.AddDir("/run/systemd/system", 0o755, 0, 0)
	runner := hostfs.RecordedRunner{"systemctl list-units": {Stdout: "ssh.service loaded active running x\n"}}
	if s := servicesCollect(t, hostfs.NewTestHost(m, runner, true)).Value.(*Services); namesOfStarted(s) != "ssh.service" {
		t.Errorf("with systemd: %q", namesOfStarted(s))
	}
}

func TestOpenRCVerdicts(t *testing.T) {
	t.Parallel()
	const check = "services.no-snmp"
	for name, tc := range map[string]struct {
		change func(*hostfs.MemFS)
		want   engine.Status
	}{
		"not started": {func(m *hostfs.MemFS) { runlevel(m, "nonetwork", "snmpd") }, engine.StatusPass},
		"started":     {func(m *hostfs.MemFS) { runlevel(m, "boot", "snmpd") }, engine.StatusFail},
		"not known":   {func(m *hostfs.MemFS) { m.SetError("/etc/runlevels/default", fsErrPermission) }, engine.StatusError},
	} {
		m := alpine(t)
		tc.change(m)
		if got := scanProfile(t, hostfs.NewTestHost(m, nil, false), "kisa-2026")[check]; got.Status != tc.want {
			t.Errorf("%s: %s is %s (%s), want %s", name, check, got.Status, got.Reason, tc.want)
		}
	}
}

func TestOpenRCUnreadable(t *testing.T) {
	t.Parallel()
	for _, file := range []string{"/etc/runlevels/default", "/etc/inittab", "/etc/rc.conf.d", "/etc/init.d/snmpd"} {
		m := alpine(t)
		runlevel(m, "boot", "snmpd", "sshd")
		if _, complete, skipped := servicesFacts(t, m.SetError(file, fsErrPermission)); complete || len(skipped) != 1 {
			// The script says which program it runs, and which services it needs.
			if file == "/etc/init.d/snmpd" && !complete && len(skipped) == 2 {
				continue
			}
			t.Errorf("%s: complete %v, skipped %v", file, complete, skipped)
		}
	}
	m := alpine(t).AddFile("/etc/inittab", "::wait:/sbin/openrc $LEVEL\n", 0o644, 0, 0)
	if _, complete, skipped := servicesFacts(t, m); complete || len(skipped) != 1 {
		t.Errorf("a runlevel that is not known: complete %v, skipped %v", complete, skipped)
	}
}

// The options that the scripts of Alpine give to the servers, compared with the
// command lines of the processes that they started.
func TestOpenRCOptions(t *testing.T) {
	t.Parallel()
	const (
		snmpdConf  = "/etc/conf.d/snmpd"
		vsftpdConf = "/etc/conf.d/vsftpd"
		sshdConf   = "/etc/conf.d/sshd"
		notKnown   = " with are not known ("
	)
	for name, tc := range map[string]struct {
		server, file, text string
		want, reason       string
	}{
		"snmpd, stock":               {"snmpd", "", "", "", ""},
		"snmpd, options":             {"snmpd", snmpdConf, "# x\nOPTS=\"-c " + otherSNMP + "\" # y\n", otherSNMP + ":1", ""},
		"snmpd, for all services":    {"snmpd", "/etc/rc.conf", "rc_parallel=\"NO\"\nOPTS='-c " + otherSNMP + "'\n", otherSNMP + ":1", ""},
		"snmpd, a file of rc.conf.d": {"snmpd", "/etc/rc.conf.d/a.conf", "export OPTS='-c " + otherSNMP + "'\n", otherSNMP + ":1", ""},
		"snmpd, for a runlevel":      {"snmpd", snmpdConf + ".default", "OPTS=\n", "", notKnown + snmpdConf + ".default)"},
		"snmpd, a variable":          {"snmpd", snmpdConf, "X=\"-c\"\n", "", notKnown + snmpdConf + ":1)"},
		"snmpd, its environment":     {"snmpd", snmpdConf, "export SNMPCONFPATH=/srv\n", "", notKnown + snmpdConf + ":1)"},
		"snmpd, a command":           {"snmpd", snmpdConf, "OPTS=x sh\n", "", notKnown + snmpdConf + ":1)"},
		"snmpd, a function":          {"snmpd", snmpdConf, "start_pre() {\nOPTS=\"-c x\"\n}\n", "", notKnown + snmpdConf + ":1)"},
		"snmpd, a value to run":      {"snmpd", snmpdConf, "OPTS=\"-c $X\"\n", "", notKnown + snmpdConf + ":1)"},
		"snmpd, a comment for eval":  {"snmpd", snmpdConf, "OPTS='-c /x #y'\n", "", notKnown + snmpdConf + ":1)"},
		"snmpd, an option":           {"snmpd", snmpdConf, "OPTS=-Z\n", "", "an option that vmsctl does not know at " + snmpdConf + ":1"},
		"snmpd, only its version":    {"snmpd", snmpdConf, "OPTS=-v\n", "", "with an option that starts no server"},
		"snmpd, another script":      {"snmpd", "/etc/init.d/snmpd", "#!/sbin/openrc-run\ncommand=/usr/sbin/snmpd\n", "", notKnown + "/etc/init.d/snmpd is not the packaged one)"},

		"vsftpd, stock":     {"vsftpd", "", "", "NO", ""},
		"vsftpd, a setting": {"vsftpd", vsftpdConf, "OPTS=\"/etc/vsftpd/vsftpd.conf -oanonymous_enable=YES\"\n", "YES", ""},
		"vsftpd, a file":    {"vsftpd", vsftpdConf, "OPTS=" + otherVsftpd + "\n", "YES", ""},
		"vsftpd, no file":   {"vsftpd", vsftpdConf, "OPTS=\n", "", notKnown + "/etc/init.d/vsftpd without OPTS"},
		"vsftpd, quotes":    {"vsftpd", vsftpdConf, "OPTS='\"/etc/x\"'\n", "", notKnown + vsftpdConf + ":1)"},

		"sshd, stock":               {"sshd", "", "", "no", ""},
		"sshd, an option":           {"sshd", sshdConf, "command_args=\"-o PermitRootLogin=yes\"\n", "yes", ""},
		"sshd, a quoted option":     {"sshd", sshdConf, "command_args=\"-o 'PermitRootLogin yes'\"\n", "yes", ""},
		"sshd, the old name":        {"sshd", sshdConf, "SSHD_OPTS=-oPermitRootLogin=yes\n", "yes", ""},
		"sshd, the new name first":  {"sshd", sshdConf, "SSHD_OPTS=-oPermitRootLogin=yes\ncommand_args=-q\n", "no", ""},
		"sshd, a file":              {"sshd", sshdConf, "cfgfile=/etc/ssh/b.conf\n", "yes", ""},
		"sshd, a file, old name":    {"sshd", sshdConf, "SSHD_CONFIG=/etc/ssh/b.conf\n", "yes", ""},
		"sshd, a directory":         {"sshd", sshdConf, "SSHD_CONFDIR=/srv\n", "yes", ""},
		"sshd, another program":     {"sshd", sshdConf, "SSHD_BINARY=/opt/sshd\n", "", notKnown + sshdConf + ":1)"},
		"sshd, a file and unknown":  {"sshd", sshdConf, "command_args='$X'\ncfgfile=/etc/ssh/b.conf\n", "", notKnown + sshdConf + ":1)"},
		"sshd, the build with PAM":  {"sshd", "/usr/sbin/sshd.pam", "pam", "no", ""},
		"sshd, a script of its own": {"sshd", "/etc/init.d/sshd", "#!/sbin/openrc-run\n", "", notKnown + "/etc/init.d/sshd is not the packaged one)"},

		"another name, snmpd":           {"agent", "/etc/init.d/agent", "#!/sbin/openrc-run\ncommand=/usr/sbin/snmpd\n", "", notKnown + "/etc/init.d/agent is not the packaged one)"},
		"named in the script, snmpd":    {"agent", "/etc/init.d/agent", "#!/sbin/openrc-run\nstart() {\n\tnice -n 5 \"/usr/sbin/snmpd\" -c x\n}\n", "", notKnown + "/etc/init.d/agent is not the packaged one)"},
		"named in a comment, not snmpd": {"agent", "/etc/init.d/agent", "#!/sbin/openrc-run\n# not /usr/sbin/snmpd\ncommand=/usr/sbin/agent\n", "", ""},
	} {
		m := alpine(t).AddFile("/etc/snmp/snmpd.conf", "rouser x\n", 0o600, 0, 0).AddFile(otherSNMP, "rocommunity public\n", 0o600, 0, 0).
			AddFile("/etc/vsftpd/vsftpd.conf", "anonymous_enable=NO\n", 0o600, 0, 0).AddFile(otherVsftpd, "anonymous_enable=YES\n", 0o600, 0, 0).
			AddFile(sshdConfig, "PermitRootLogin no\n", 0o600, 0, 0).AddFile("/etc/ssh/b.conf", "PermitRootLogin yes\n", 0o600, 0, 0).AddFile("/srv/sshd_config", "PermitRootLogin yes\n", 0o600, 0, 0)
		if tc.file != "" {
			m.AddFile(tc.file, tc.text, 0o755, 0, 0)
		}
		runlevel(m, "default", tc.server)
		h := hostfs.NewTestHost(m, nil, false)
		got, reason := "", ""
		switch tc.server {
		case "vsftpd":
			s, f := ftpFacts(t, h)
			got, reason = s.Settings["anonymous_enable"].Value, strings.Join(f.Skipped, "\n")
		case "sshd":
			f, err := sshdCollector{}.Collect(t.Context(), h)
			if err != nil {
				t.Fatal(err)
			}
			got, reason = f.Value.(*SSHD).Config["permitrootlogin"].Value, strings.Join(f.Skipped, "\n")
		default:
			s, f := snmpFacts(t, h)
			for _, c := range s.Communities {
				got += c.Where
			}
			reason = strings.Join(f.Skipped, "\n")
		}
		if got != tc.want || !strings.Contains(reason, tc.reason) || (tc.reason == "") != (reason == "") {
			t.Errorf("%s: %q, want %q; reason %q, want %q", name, got, tc.want, reason, tc.reason)
		}
	}
}

// The scripts of other releases of Alpine are known too.
func TestOpenRCPackagedScripts(t *testing.T) {
	t.Parallel()
	for _, release := range []string{"3.21", "3.22", "3.23"} {
		script := loadTree(t, "initscripts/alpine-"+release)["/etc/init.d/sshd"]
		if !packagedScript([]byte(script), openrcScripts["sshd"].sums...) {
			t.Errorf("sshd of Alpine %s is not known", release)
		}
	}
	// Debian with OpenRC starts the scripts of sysvinit.
	m := fixtureFS(t, "initscripts/debian-12")
	m.AddFile("/etc/init.d/snmpd", loadTree(t, "initscripts/debian-12")["/etc/init.d/snmpd"], 0o755, 0, 0).AddFile("/usr/sbin/snmpd", "", 0o755, 0, 0).
		AddFile("/etc/default/snmpd", "SNMPDOPTS='-c "+otherSNMP+"'\n", 0o644, 0, 0).AddFile(otherSNMP, "rocommunity public\n", 0o600, 0, 0)
	runlevel(m, "default", "snmpd")
	if s, f := snmpFacts(t, hostfs.NewTestHost(m, nil, false)); len(s.Communities) != 1 || len(f.Skipped) > 0 {
		t.Errorf("Debian: %+v, skipped %v", s.Communities, f.Skipped)
	}
}

// No text of the settings, or of a script, is in the facts.
func TestOpenRCNoSecrets(t *testing.T) {
	t.Parallel()
	const secret = "PLANTED"
	for _, text := range []string{
		"OPTS=\"--rocommunity=" + secret + "\"\n", "OPTS=\"" + secret + "\"\n", "OPTS=\"--rocommunity=" + secret + " $X\"\n", "TOKEN=" + secret + "\n",
		"export " + secret + "=1\n", "OPTS='\"" + secret + "'\n", "command_args='-o " + secret + "'\n",
	} {
		m := alpine(t).AddFile("/etc/snmp/snmpd.conf", "rouser x\n", 0o600, 0, 0).AddFile("/etc/vsftpd/vsftpd.conf", "", 0o600, 0, 0).AddFile(sshdConfig, "", 0o600, 0, 0).
			AddFile("/etc/init.d/tab", "#!/sbin/openrc-run\ncommand=\"/usr/sbin/tab\t"+secret+"\"\n", 0o755, 0, 0).
			AddFile("/etc/init.d/exec", "#!/sbin/openrc-run\nD=\"/usr/sbin/telnetd -- --token="+secret+"\"\nstart() {\n\tstart-stop-daemon --start --exec ${D}\n}\n", 0o755, 0, 0).
			AddFile("/etc/init.d/other", "#!/sbin/openrc-run\nTOKEN="+secret+"\ncommand=\"/usr/sbin/other --token "+secret+"\"\nstart() {\n\tTOKEN="+secret+" /usr/sbin/other\n}\n", 0o755, 0, 0)
		names := []string{"snmpd", "vsftpd", "sshd", "other", "tab", "exec"}
		for _, name := range names {
			m.AddFile("/etc/conf.d/"+name, text, 0o600, 0, 0)
		}
		runlevel(m, "default", names...)
		h := hostfs.NewTestHost(m, nil, false)
		_, snmp := snmpFacts(t, h)
		_, ftp := ftpFacts(t, h)
		sshd, err := sshdCollector{}.Collect(t.Context(), h)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range []any{servicesCollect(t, h), snmp, ftp, sshd} {
			if out, err := json.Marshal(f); err != nil || strings.Contains(string(out), secret) {
				t.Errorf("%q: the facts hold it (%v): %s", text, err, out)
			}
		}
	}
}

// Files of an image that nobody trusts: no panic, and an end.
func FuzzOpenRC(f *testing.F) {
	tree := loadTree(f, "initscripts/alpine-3.22")
	for _, name := range slices.Sorted(maps.Keys(tree)) {
		f.Add(tree["/etc/inittab"], tree["/etc/conf.d/snmpd"], tree[name])
	}
	f.Add("a:b:wait:rc", "OPTS=${", "command=${a:-${b:-$c}}\nx=\"${\"\nstart-stop-daemon -x")
	f.Fuzz(func(t *testing.T, inittab, conf, script string) {
		m := hostfs.NewMemFS().AddFile("/etc/inittab", inittab, 0o644, 0, 0).AddFile("/etc/conf.d/snmpd", conf, 0o644, 0, 0).
			AddFile("/etc/init.d/snmpd", script, 0o755, 0, 0).AddSymlink("/etc/runlevels/default/snmpd", "/etc/init.d/snmpd")
		r := &serviceReader{fsys: m, unitFiles: newUnitFiles(t.Context(), m, false)}
		for name, service := range r.openrcServices(false) {
			_, _ = r.openrcPrograms(name, service)
			_, _ = openrcScripts["sshd"].args(r.rcSettings(name, service.script), service.script)
		}
	})
}
