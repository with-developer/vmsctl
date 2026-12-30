package collect

import (
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

func auditFacts(t *testing.T, m *hostfs.MemFS, live bool) engine.Facts {
	t.Helper()
	got, err := auditCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, nil, live))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// Without systemd an init script starts auditd, or nothing does.
func TestAuditWithoutSystemd(t *testing.T) {
	t.Parallel()
	const merged, direct = "/etc/audit/rules.d/a.rules", "/etc/audit/audit.rules"
	rules := map[string]string{merged: "-w /etc/merged -p wa\n", direct: "-w /etc/direct -p wa\n"}
	alpine := func(enabled bool) *hostfs.MemFS {
		m := auditPrograms(auditDirs(fixtureFS(t, "audit/alpine-3.23")), machineARM).AddFile("/bin/busybox", "", 0o755, 0, 0).AddSymlink("/sbin/init", "/bin/busybox").
			AddFile("/etc/inittab", "::sysinit:/sbin/openrc sysinit\n::wait:/sbin/openrc default\n", 0o644, 0, 0)
		for f, text := range rules {
			m.AddFile(f, text, 0o640, 0, 0)
		}
		if enabled {
			m.AddSymlink("/etc/runlevels/default/auditd", "/etc/init.d/auditd")
		}
		return m
	}
	bare := func() *hostfs.MemFS { return bareFS(rules).AddFile("/usr/sbin/init", "", 0o755, 0, 0) }
	const defaults = "/etc/default/auditd"
	for _, tc := range []struct {
		name    string
		m       *hostfs.MemFS
		problem string
		path    string // the only path audited; "" with no problem is not known
	}{
		{"the script of Debian", rulesFS(rules), "", "/etc/merged"},
		{"its settings", rulesFS(rules).AddFile(defaults, "# x\nEXTRAOPTIONS=\"-l\"\nAUDITD_CLEAN_STOP=\"no\"\nUSE_AUGENRULES=\"yes\"\n", 0o644, 0, 0), "", "/etc/merged"},
		{"without augenrules", rulesFS(rules).AddFile(defaults, "USE_AUGENRULES=\"no\"\n", 0o644, 0, 0), "", "/etc/direct"},
		{"No is not no", rulesFS(rules).AddFile(defaults, "USE_AUGENRULES=No\n", 0o644, 0, 0), "", "/etc/merged"},
		{"options that change what auditd does", rulesFS(rules).AddFile(defaults, "EXTRAOPTIONS=\"-s disable\"\n", 0o644, 0, 0), "", ""},
		{"-n, with which the script waits for auditd", rulesFS(rules).AddFile(defaults, "EXTRAOPTIONS=\"-n\"\n", 0o644, 0, 0), "", ""},
		{"settings that are not known", rulesFS(rules).AddFile(defaults, "DAEMON=/bin/true\n", 0o644, 0, 0), "", ""},
		{"settings that do something", rulesFS(rules).AddFile(defaults, "exit 0\n", 0o644, 0, 0), "", ""},
		{"another script", rulesFS(rules).AddFile("/etc/init.d/auditd", "#!/bin/sh\n", 0o755, 0, 0), "", ""},
		{"a script that nobody may run", rulesFS(rules).AddFile("/etc/init.d/auditd", "#!/bin/sh\n", 0o644, 0, 0), "no init script starts auditd at boot", ""},
		{"no link that starts it", bare().AddFile("/usr/sbin/auditd", "", 0o755, 0, 0), "no init script starts auditd at boot", ""},
		{"no auditd", bare(), "auditd is not installed", ""},
		{"no init", bareFS(rules).AddFile("/usr/sbin/auditd", "", 0o755, 0, 0), "", ""},
		{"another script that deletes the rules", rulesFS(rules).AddFile("/etc/init.d/local", "#!/bin/sh\nauditctl -D\n", 0o755, 0, 0).AddSymlink("/etc/rc2.d/S99local", "../init.d/local"), "", ""},
		{"another script that is not started", rulesFS(rules).AddFile("/etc/init.d/local", "#!/bin/sh\nauditctl -D\n", 0o755, 0, 0), "", "/etc/merged"},
		{"a line of inittab", bare().AddFile("/usr/sbin/auditd", "", 0o755, 0, 0).AddFile("/etc/inittab", "a:2345:respawn:/sbin/auditd -n\n", 0o644, 0, 0), "", ""},
		{"unit files, and another init", rulesFS(rules).AddFile(auditdFile, "[Service]\nExecStart=/sbin/auditd\n", 0o644, 0, 0), "", "/etc/merged"},
		{"Alpine, which does not run augenrules", alpine(true), "", "/etc/direct"},
		{"Alpine, not in a runlevel", alpine(false), "no init script starts auditd at boot", ""},
		{"Alpine, another file", alpine(true).AddFile("/etc/conf.d/auditd", "RULEFILE_STARTUP=/opt/x\n", 0o644, 0, 0), "", ""},
		{"Alpine, no file", alpine(true).AddFile("/etc/conf.d/auditd", "EXTRAOPTIONS=''\n", 0o644, 0, 0), "the init script /etc/init.d/auditd loads no rules, as RULEFILE_STARTUP is not set", ""},
	} {
		a, complete, skipped := auditOf(t, tc.m)
		if complete != (tc.problem != "" || tc.path != "") || a.Problem != tc.problem || tc.path != "" && (len(a.Paths) != 1 || a.Paths[tc.path].Perms != "wa") {
			t.Errorf("%s: complete %v %v, %+v", tc.name, complete, skipped, a)
		}
	}
	// Started by hand is not started at boot.
	m := alpine(false).AddSymlink("/run/openrc/started/auditd", "/etc/init.d/auditd")
	if got := auditFacts(t, m, true); got.Value.(*Audit).Problem != "no init script starts auditd at boot" {
		t.Errorf("started by hand: %+v", got)
	}
}

// Something else that starts at boot can delete the rules, under systemd too, which runs init scripts and rc.local.
func TestAuditScriptsThatChangeTheRules(t *testing.T) {
	t.Parallel()
	const script = "#!/bin/sh\nauditctl -D\n"
	for _, tc := range []struct {
		name   string
		change func(m *hostfs.MemFS)
		known  bool
	}{
		{"an init script", func(m *hostfs.MemFS) {
			m.AddFile("/etc/init.d/local", script, 0o755, 0, 0).AddSymlink("/etc/rc3.d/S99local", "../init.d/local")
		}, false},
		{"one that is not started", func(m *hostfs.MemFS) { m.AddFile("/etc/init.d/local", script, 0o755, 0, 0) }, true},
		{"one that does something else", func(m *hostfs.MemFS) {
			m.AddFile("/etc/init.d/local", "#!/bin/sh\n", 0o755, 0, 0).AddSymlink("/etc/rc3.d/S99local", "../init.d/local")
		}, true},
		{"one with a unit in its place", func(m *hostfs.MemFS) {
			m.AddFile("/etc/init.d/local", script, 0o755, 0, 0).AddSymlink("/etc/rc3.d/S99local", "../init.d/local").
				AddFile("/usr/lib/systemd/system/local.service", "[Service]\nExecStart=/bin/true\n", 0o644, 0, 0)
		}, true},
		{"the unit that systemd made of one", func(m *hostfs.MemFS) {
			m.AddFile("/etc/init.d/local", script, 0o755, 0, 0).AddFile("/run/systemd/generator.late/local.service", "[Service]\nExecStart=/etc/init.d/local start\n", 0o644, 0, 0).
				AddSymlink("/run/systemd/generator.late/multi-user.target.wants/local.service", "../local.service")
		}, false},
		{"rc.local", func(m *hostfs.MemFS) { m.AddFile("/etc/rc.local", script, 0o755, 0, 0) }, false},
		{"rc.local that nobody may run", func(m *hostfs.MemFS) { m.AddFile("/etc/rc.local", script, 0o644, 0, 0) }, true},
		{"rc.local of Red Hat", func(m *hostfs.MemFS) { m.AddFile("/etc/rc.d/rc.local", script, 0o755, 0, 0) }, false},
	} {
		m := auditdFS(t, "ubuntu-22.04", map[string]string{"/etc/audit/rules.d/a.rules": watchPasswd})
		tc.change(m)
		if a, complete, skipped := auditOf(t, m); complete != tc.known || tc.known && a.Paths["/etc/passwd"].Perms != "wa" {
			t.Errorf("%s: complete %v %v, %+v", tc.name, complete, skipped, a)
		}
	}
}

// systemd makes the unit from the init script when it has no file: with the start links of the script, and with a link that enables the
// unit, as the package leaves it. On a running system the unit that it made is there. All were seen on Ubuntu 22.04.
func TestAuditUnitOfAnInitScript(t *testing.T) {
	t.Parallel()
	const made = "/run/systemd/generator.late/auditd.service"
	host := func() *hostfs.MemFS {
		m := rulesFS(map[string]string{"/etc/audit/rules.d/a.rules": watchPasswd}).AddFile("/usr/lib/systemd/systemd", "", 0o755, 0, 0).
			AddFile("/usr/lib/systemd/system/ssh.service", "[Service]\nExecStart=/usr/sbin/sshd -D\n", 0o644, 0, 0)
		return m.AddSymlink("/usr/sbin/init", "/usr/lib/systemd/systemd")
	}
	unlinked := func() *hostfs.MemFS { return host().AddFile("/etc/rc3.d/S01auditd", "", 0o644, 0, 0) } // no link to the script
	generated := func(m *hostfs.MemFS) *hostfs.MemFS {
		return m.AddFile(made, "[Unit]\nSourcePath=/etc/init.d/auditd\n[Service]\nType=forking\nExecStart=/etc/init.d/auditd start\nExecStop=/etc/init.d/auditd stop\n", 0o644, 0, 0)
	}
	for _, tc := range []struct {
		name    string
		m       *hostfs.MemFS
		problem string
		known   bool
	}{
		{"start links", host(), "", true},
		{"a link that enables the unit", unlinked().AddSymlink("/lib", "usr/lib").AddSymlink(auditdLink, "/lib/systemd/system/auditd.service"), "", true},
		{"a link to a directory that is not there", unlinked().AddSymlink(auditdLink, "/opt/units/auditd.service"), "", false},
		{"nothing that starts it", unlinked(), "auditd.service is not enabled", true},
		{"the unit that systemd made", generated(host()).AddSymlink("/run/systemd/generator.late/multi-user.target.wants/auditd.service", "../auditd.service"), "", true},
		{"one that nothing starts", generated(unlinked()), "auditd.service is not enabled", true},
		{"masked", host().AddSymlink("/etc/systemd/system/auditd.service", "/dev/null"), "auditd.service is masked", true},
		{"another script", host().AddFile("/etc/init.d/auditd", "#!/bin/sh\n# Provides: auditd\n", 0o755, 0, 0), "", false},
		{"a drop-in", host().AddFile("/etc/systemd/system/auditd.service.d/x.conf", "[Service]\nExecStartPost=/sbin/auditctl -D\n", 0o644, 0, 0), "", false},
		{"another unit that deletes the rules", host().AddFile("/etc/systemd/system/off.service", "[Service]\nExecStart=/sbin/auditctl -D\n", 0o644, 0, 0).
			AddSymlink("/etc/systemd/system/multi-user.target.wants/off.service", "/etc/systemd/system/off.service"), "", false},
	} {
		a, complete, skipped := auditOf(t, tc.m)
		if complete != tc.known || a.Problem != tc.problem || tc.known && (a.Paths["/etc/passwd"].Perms == "wa") != (tc.problem == "") {
			t.Errorf("%s: complete %v %v, %+v", tc.name, complete, skipped, a)
		}
	}
}

// auditd does not start with an auditd.conf that it refuses, and with local_events or write_logs off its log has no events of the host.
// Which files it refuses was seen with audit 3.0.7.
func TestAuditdConf(t *testing.T) {
	t.Parallel()
	host := func(conf string) *hostfs.MemFS {
		return auditdFS(t, "ubuntu-22.04", map[string]string{"/etc/audit/rules.d/a.rules": watchPasswd, auditdConf: conf})
	}
	packaged, err := fixtureFS(t, "audit/ubuntu-22.04").ReadFile(auditdConf)
	if err != nil {
		t.Fatal(err)
	}
	const spaces = "space_left = 75\nadmin_space_left = 50\n" // which auditd needs in a file that is not empty
	for _, tc := range []struct {
		name, conf string
		known      bool
	}{
		{"as it is packaged", string(packaged), true},
		{"empty", "", true},
		{"local_events = no", strings.Replace(string(packaged), "local_events = yes", "local_events = no", 1), false},
		{"write_logs = no", strings.Replace(string(packaged), "write_logs = yes", "write_logs = no", 1), false},
		{"in capitals", "Local_Events = NO\n", false},
		{"NOLOG", "log_format = NOLOG\n", false},
		{"the last one counts", spaces + "write_logs = no\nwrite_logs = yes\n", true},
		{"the last one counts, off", "write_logs = yes\nwrite_logs = no\n", false},
		{"NOLOG and then write_logs", spaces + "log_format = NOLOG\nwrite_logs = yes\n", false},
		{"NOLOG and then another format, which does not turn the log on again", spaces + "log_format = NOLOG\nlog_format = RAW\n", false},
		{"NOLOG between", spaces + "write_logs = yes\nlog_format = NOLOG\nlog_format = ENRICHED\n", false},
		{"NOLOG, another format and write_logs", spaces + "log_format = NOLOG\nlog_format = RAW\nwrite_logs = yes\n", true},
		{"a dispatcher, which later versions pass over", spaces + "disp_qos = lossy\ndispatcher = /sbin/audispd\n", true},
		{"blanks before it", "   write_logs = no\n", false},
		{"no blanks around =", "write_logs=no\n", false},
		{"a tab", "write_logs\t=\tno\n", false},
		{"a comment behind it", "write_logs = no # x\n", false},
		{"no value", "freq =\n", false},
		{"a value that is not known", "write_logs = maybe\n", false},
		{"carriage returns", "freq = 50\r\n", false},
		{"no end of the line, which auditd passes over", "write_logs = yes\nwrite_logs = no", false},
		{"on again without an end of the line", "write_logs = no\nwrite_logs = yes", false},
		{"an action with a program, which may not be there", spaces + "space_left_action = exec /usr/local/bin/x\n", false},
		{"a comment", spaces + "#write_logs = no\n\n", true},
		{"no space_left", "freq = 50\n", false},
		{"space_left below admin_space_left", "space_left = 25\nadmin_space_left = 50\n", false},
		{"percentages", "space_left = 25%\nadmin_space_left = 50\n", true},
		{"100 %", "space_left = 100%\n", false},
		{"a size with a unit", spaces + "max_log_file = 8MB\n", false},
		{"a word that is not known", spaces + "bogus_key = 1\n", false},
		{"a format that is not known", spaces + "log_format = junk\n", false},
		{"an action that is not for this", spaces + "disk_error_action = rotate\n", false},
		{"an action that is", spaces + "disk_full_action = rotate\n", true},
		{"too many logs", spaces + "num_logs = 1000\n", false},
		{"the group of the log", spaces + "log_group = adm\n", true},
		{"a group that is not there", spaces + "log_group = nosuch\n", false},
		{"a log in a directory that is not there", spaces + "log_file = /var/log/none/a.log\n", false},
		{"another log", spaces + "log_file = /var/log/audit/b.log\n", true},
		{"flush without freq", spaces + "flush = INCREMENTAL\n", false},
		{"flush with freq", spaces + "flush = INCREMENTAL\nfreq = 5\n", true},
		{"a name that is used and not there", spaces + "name_format = user\n", false},
		{"a name", spaces + "name_format = user\nname = web1\n", true},
		{"a mail address", spaces + "action_mail_acct = root@example.com\n", true},
		{"half a mail address", spaces + "action_mail_acct = a@b\n", false},
		{"ports", spaces + "tcp_client_ports = 1024-65535\ntcp_listen_port = 60\n", true},
		{"port 0", spaces + "tcp_listen_port = 0\n", false},
	} {
		a, complete, skipped := auditOf(t, host(tc.conf))
		if complete != tc.known || tc.known && a.Paths["/etc/passwd"].Perms != "wa" || a.Problem != "" {
			t.Errorf("%s: complete %v %v, %+v", tc.name, complete, skipped, a)
		}
	}
	const linked = "/etc/systemd/system/auditd.service.d/l.conf"
	for name, tc := range map[string]struct {
		m     *hostfs.MemFS
		known bool
	}{
		"of another user":         {host("").SetOwner(auditdConf, 1000, 0), false},
		"open to everyone":        {host("").AddFile(auditdConf, "", 0o666, 0, 0), false},
		"a directory":             {auditdFS(t, "rocky-9", map[string]string{"/etc/audit/rules.d/a.rules": watchPasswd}).AddDir(auditdConf, 0o755, 0, 0), false},
		"a link":                  {host("").AddFile("/opt/auditd.conf", "", 0o640, 0, 0).AddSymlink(auditdConf, "/opt/auditd.conf"), false},
		"a link, with -l":         {host("").AddFile("/opt/auditd.conf", "", 0o640, 0, 0).AddSymlink(auditdConf, "/opt/auditd.conf").AddFile(linked, "[Service]\nExecStart=\nExecStart=/sbin/auditd -l\n", 0o644, 0, 0), true},
		"another one, with -c":    {host("").AddFile(linked, "[Service]\nExecStart=\nExecStart=/sbin/auditd -c /opt\n", 0o644, 0, 0), false},
		"events to the terminal":  {host("").AddFile(linked, "[Service]\nExecStart=\nExecStart=/sbin/auditd -f\n", 0o644, 0, 0), false},
		"one that cannot be read": {host("").SetError(auditdConf, hostfs.ErrUnsafeSymlink), false},
	} {
		if a, complete, skipped := auditOf(t, tc.m); complete != tc.known {
			t.Errorf("%s: complete %v %v, %+v", name, complete, skipped, a)
		}
	}
	// auditd takes krb5 when it is built with GSSAPI, as that of Enterprise Linux is.
	for library, known := range map[string]bool{"libgssapi_krb5.so.2": true, "libkrb5.so.3": false} {
		m := host(spaces+"transport = KRB5\n").AddFile("/usr/sbin/auditd", "enable_krb5\x00transport\x00"+library+"\x00", 0o755, 0, 0)
		if a, complete, skipped := auditOf(t, m); complete != known {
			t.Errorf("krb5 with %s: complete %v %v, %+v", library, complete, skipped, a)
		}
	}
	// A setting of later versions, which auditd of audit 2.8 does not know.
	if a, complete, _ := auditOf(t, host(string(packaged)).AddFile("/usr/sbin/auditd", "\x7fELF\x00space_left\x00", 0o755, 0, 0)); complete {
		t.Errorf("an auditd that does not know q_depth: %+v", a)
	}
	const old = "space_left = 75\nadmin_space_left = 50\ndispatcher = /sbin/audispd\n" // audit 2.8 starts it
	for _, there := range []bool{true, false} {
		m := host(old).AddFile("/usr/sbin/auditd", "\x7fELF\x00space_left\x00", 0o755, 0, 0)
		if there {
			m.AddFile("/usr/sbin/audispd", "", 0o750, 0, 0)
		}
		if a, complete, skipped := auditOf(t, m); complete != there {
			t.Errorf("audit 2.8, dispatcher there %v: complete %v %v, %+v", there, complete, skipped, a)
		}
	}
	// What the file holds does not get into the messages.
	if _, _, skipped := auditOf(t, host("hunter2 hunter2\n")); strings.Contains(strings.Join(skipped, " "), "hunter2") {
		t.Errorf("%v", skipped)
	}
}

// auditctl of audit 3.0 and older reads no audit.rules that somebody else could have written. augenrules keeps the owner of the file and
// takes the right of others away when it writes, which it does not do when nothing changes.
func TestAuditRulesFileThatIsRefused(t *testing.T) {
	t.Parallel()
	const old, current = "Error - %s isn't owned by root", "Error - %s is not a regular file"
	written := "## This file is automatically generated from /etc/audit/rules.d\n\n-b 8192\n\n" + watchPasswd + "\n"
	const owner, open = "/etc/audit/audit.rules: it is not owned by root, so auditctl loads no rules", "/etc/audit/audit.rules: everyone can write to it, so auditctl loads no rules"
	for _, tc := range []struct {
		name     string
		auditctl string
		change   func(m *hostfs.MemFS)
		problem  string
		known    bool
	}{
		{"of root", old, func(*hostfs.MemFS) {}, "", true},
		{"of another user", old, func(m *hostfs.MemFS) { m.SetOwner(auditRulesFile, 1000, 0) }, owner, true},
		{"of another user, audit 3.1", current, func(m *hostfs.MemFS) { m.SetOwner(auditRulesFile, 1000, 0) }, "", true},
		{"of another user, no auditctl to ask", "", func(m *hostfs.MemFS) { m.SetOwner(auditRulesFile, 1000, 0) }, "", false},
		{"open to everyone, as augenrules writes it", old, func(m *hostfs.MemFS) { m.AddFile(auditRulesFile, written, 0o666, 0, 0) }, open, true},
		{"open to everyone, and written again", old, func(m *hostfs.MemFS) { m.AddFile(auditRulesFile, "-w /etc/old\n", 0o666, 0, 0) }, "", true},
		{"open to a group", old, func(m *hostfs.MemFS) { m.AddFile(auditRulesFile, written, 0o660, 0, 0) }, "", true},
		{"a directory", current, func(m *hostfs.MemFS) { m.AddDir(auditRulesFile, 0o755, 0, 0) }, "/etc/audit/audit.rules: it is not a regular file, so auditctl loads no rules", true},
		{"a link to the file of another user", old, func(m *hostfs.MemFS) {
			m.AddFile("/opt/audit.rules", "", 0o640, 1000, 0).AddSymlink(auditRulesFile, "/opt/audit.rules")
		}, owner, true},
		{"a link to nothing", old, func(m *hostfs.MemFS) { m.AddSymlink(auditRulesFile, "/opt/none") }, "", false},
		{"rules.d open to everyone, which nothing asks for", old, func(m *hostfs.MemFS) { m.AddFile("/etc/audit/rules.d/a.rules", watchPasswd, 0o666, 1000, 0) }, "", true},
	} {
		m := auditdFS(t, "ubuntu-22.04", nil).AddFile("/etc/audit/rules.d/audit.rules", "-b 8192\n", 0o640, 0, 0).AddFile("/etc/audit/rules.d/a.rules", watchPasswd, 0o640, 0, 0)
		if m.AddFile("/usr/sbin/auditctl", "\x7fELF\x00"+tc.auditctl+"\x00", 0o755, 0, 0); tc.auditctl == "" {
			m.SetError("/usr/sbin/auditctl", hostfs.ErrUnsafeSymlink)
		}
		tc.change(m)
		a, complete, skipped := auditOf(t, m)
		if complete != tc.known || a.Problem != tc.problem || tc.known && (a.Paths["/etc/passwd"].Perms == "wa") != (tc.problem == "") {
			t.Errorf("%s: complete %v %v, %+v", tc.name, complete, skipped, a)
		}
	}
	// Read as it is, a file that everyone can write to is refused whatever it has.
	m := directFS(t, watchPasswd).AddFile("/usr/sbin/auditctl", old, 0o755, 0, 0).AddFile(auditRulesFile, watchPasswd, 0o666, 0, 0)
	if a, complete, skipped := auditOf(t, m); !complete || a.Problem != open {
		t.Errorf("complete %v %v, %+v", complete, skipped, a)
	}
}

// Which programs auditd takes for the action exec was seen with audit 3.0.9 (Debian 12) and 3.1.5 (Rocky Linux 9), and is in the source of
// 2.8.5, 4.0.2 and 4.1.0. With the policy of SELinux auditd may not even stat every program.
func TestAuditdExec(t *testing.T) {
	t.Parallel()
	const program = "/usr/local/bin/notify"
	host := func(name, line string) *hostfs.MemFS {
		return auditdFS(t, name, map[string]string{
			"/etc/audit/rules.d/a.rules": watchPasswd, auditdConf: "space_left = 75\nadmin_space_left = 50\n" + line + "\n",
		}).AddFile("/usr/sbin/auditd", "q_depth\x00overflow_action\x00%s permissions should be 0750, 0755, 0555 or 0550 - line %d\x00", 0o755, 0, 0)
	}
	policy := func(m *hostfs.MemFS) *hostfs.MemFS {
		return m.SetLabel("/usr/local/bin", "system_u:object_r:bin_t:s0").AddFile("/etc/selinux/targeted/policy/policy.33", "", 0o644, 0, 0)
	}
	const line = "space_left_action = exec " + program
	at := func(mode uint32) *hostfs.MemFS {
		return host("ubuntu-22.04", line).AddFile(program, "#!/bin/sh\n", mode, 0, 0)
	}
	other := func(line string) *hostfs.MemFS {
		return host("ubuntu-22.04", line).AddFile(program, "#!/bin/sh\n", 0o755, 0, 0)
	}
	for _, tc := range []struct {
		name  string
		m     *hostfs.MemFS
		known bool
	}{
		{"0755", at(0o755), true},
		{"0750", at(0o750), true},
		{"0555", at(0o555), true},
		{"0555, and audit 2.8", at(0o555).AddFile("/usr/sbin/auditd", "%s permissions should be 0750 or 0755 - line %d\x00", 0o755, 0, 0), false},
		{"0755, and audit 2.8", at(0o755).AddFile("/usr/sbin/auditd", "%s permissions should be 0750 or 0755 - line %d\x00", 0o755, 0, 0), true},
		{"0550, which the message of auditd has", at(0o550), false},
		{"0700", at(0o700), false},
		{"0775", at(0o775), false},
		{"0777", at(0o777), false},
		{"0644", at(0o644), false},
		{"another owner", at(0o755).SetOwner(program, 1000, 0), false},
		{"another group", at(0o755).SetOwner(program, 0, 1000), true},
		{"not there", host("ubuntu-22.04", line), false},
		{"a directory", host("ubuntu-22.04", line).AddDir(program, 0o755, 0, 0), false},
		{"a link, which auditd may not be allowed to follow", other("space_left_action = EXEC /usr/local/bin/l").AddSymlink("/usr/local/bin/l", "notify"), false},
		{"a link to nothing", other("space_left_action = exec /usr/local/bin/l").AddSymlink("/usr/local/bin/l", "none"), false},
		{"no path", other("space_left_action = exec notify"), false},
		{"no program", other("space_left_action = exec"), false},
		{"admin_space_left_action", other("admin_space_left_action = exec " + program), true},
		{"disk_full_action", other("disk_full_action = exec " + program), true},
		{"disk_error_action", other("disk_error_action = exec " + program), true},
		{"overflow_action, which has no exec", other("overflow_action = exec " + program), false},
		{"max_log_file_action, which has it from audit 4.1 on", other("max_log_file_action = exec " + program), false},
		{"the same place with SELinux", policy(at(0o755)).SetLabel(program, "unconfined_u:object_r:bin_t:s0"), true},
		{"moved there from /root", policy(at(0o755)).SetLabel(program, "unconfined_u:object_r:admin_home_t:s0"), false},
		{"in a directory with another label", policy(at(0o755)).SetLabel(program, "system_u:object_r:bin_t:s0").SetLabel("/usr/local/bin", "system_u:object_r:default_t:s0"), false},
		{"with SELinux, but without a label", policy(at(0o755)), false},
		{"another place", other("space_left_action = exec /opt/notify").AddFile("/opt/notify", "", 0o755, 0, 0), false},
		{"one that is made after the start", other("space_left_action = exec /run/notify").AddFile("/run/notify", "", 0o755, 0, 0), false},
		{"a path that is not the shortest", other("space_left_action = exec /usr/local/bin/../bin/notify"), false},
		{"the directory is a link", other("space_left_action = exec /usr/local/sbin/notify").AddSymlink("/usr/local/sbin", "bin"), false},
		{"one that deletes the rules", at(0o755).AddFile(program, "#!/bin/sh\n/sbin/auditctl -D\n", 0o755, 0, 0), false},
		{"auditctl itself", other("space_left_action = exec /usr/local/sbin/auditctl").AddFile("/usr/local/sbin/auditctl", "", 0o755, 0, 0), false},
		{"a unit that hides it", at(0o755).AddFile("/etc/systemd/system/auditd.service.d/x.conf", "[Service]\nInaccessiblePaths=/usr/local\n", 0o644, 0, 0), false},
		{"a unit that has other files there", at(0o755).AddFile("/etc/systemd/system/auditd.service.d/x.conf", "[Service]\nTemporaryFileSystem=/usr/local\n", 0o644, 0, 0), false},
		{"a unit that hides /home", at(0o755).AddFile("/etc/systemd/system/auditd.service.d/x.conf", "[Service]\nProtectHome=yes\n", 0o644, 0, 0), true},
		{"write_logs is off too", other(line + "\nwrite_logs = no"), false},
	} {
		a, complete, skipped := auditOf(t, tc.m)
		if complete != tc.known || tc.known && a.Paths["/etc/passwd"].Perms != "wa" || a.Problem != "" {
			t.Errorf("%s: complete %v %v, %+v", tc.name, complete, skipped, a)
		}
		if strings.Contains(strings.Join(skipped, " "), "notify") {
			t.Errorf("%s: the program is told: %v", tc.name, skipped)
		}
	}
}

// A program on a network share is not there yet when auditd starts.
func TestAuditdExecMounts(t *testing.T) {
	t.Parallel()
	m := auditdFS(t, "ubuntu-22.04", nil).AddFile("/usr/local/bin/notify", "", 0o755, 0, 0)
	for typ, want := range map[string]bool{"": true, "ext4": true, "nfs4": false, "fuse.sshfs": false, "autofs": false} {
		h := hostfs.NewTestHost(m, nil, false)
		h.Mounts = []hostfs.Mount{{Path: "/", Type: "overlay", ID: 1}}
		if typ != "" {
			h.Mounts = append(h.Mounts, hostfs.Mount{Path: "/usr/local", Type: typ, ID: 2, Parent: 1})
		}
		if got := auditdRuns(h, "space_left_action", "/usr/local/bin/notify"); got != want {
			t.Errorf("/usr/local on %q: %v, want %v", typ, got, want)
		}
	}
}
