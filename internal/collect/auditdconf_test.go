package collect

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

func auditdFacts(t *testing.T, m *hostfs.MemFS, live bool) (*Auditd, engine.Facts) {
	t.Helper()
	got, err := auditdCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, nil, live))
	if err != nil {
		t.Fatal(err)
	}
	return got.Value.(*Auditd), got
}

// auditdHost is a host with auditd, its log and the text as auditd.conf.
func auditdHost(text string) *hostfs.MemFS {
	return auditdWithoutLog(text).AddFile("/var/log/audit/audit.log", "", 0o600, 0, 0)
}

func auditdWithoutLog(text string) *hostfs.MemFS {
	return auditPrograms(auditDirs(hostfs.NewMemFS()), machineX86).AddFile(auditdConf, text, 0o640, 0, 0)
}

func TestAuditdSettings(t *testing.T) {
	t.Parallel()
	// The files of the packages.
	for name, want := range map[string]map[string]string{
		"rocky-9": {
			"local_events": "yes", "write_logs": "yes", "log_file": "/var/log/audit/audit.log", "log_group": "root", "log_format": "enriched",
			"flush": "incremental_async", "freq": "50", "max_log_file_action": "rotate", "name_format": "none",
			"space_left": "75", "space_left_action": "syslog", "admin_space_left": "50", "admin_space_left_action": "suspend", "action_mail_acct": "root",
			"disk_full_action": "suspend", "disk_error_action": "suspend", "overflow_action": "syslog",
		},
		"ubuntu-22.04": {"log_group": "adm", "log_format": "enriched", "space_left": "75", "disk_full_action": "suspend", "overflow_action": "syslog"},
	} {
		a, got := auditdFacts(t, auditPrograms(auditDirs(fixtureFS(t, "audit/"+name)), machineX86), true)
		if !got.Complete || len(a.Settings) != len(auditdSettingNames) {
			t.Fatalf("%s: %+v", name, got)
		}
		for key, value := range want {
			if s := a.Settings[key]; s.Value != value || !s.Explicit || !strings.HasPrefix(s.Source, auditdConf+":") {
				t.Errorf("%s: %s %+v, want %s", name, key, s, value)
			}
		}
	}
	long := strings.Repeat("a", 130)
	for _, tc := range []struct{ name, text, key, value, source string }{
		{"small letters, but not a name", "FLUSH = DATA\nlog_file = /var/log/Audit/a.log\n", "log_file", "/var/log/Audit/a.log", auditdConf + ":2"},
		{"a word of auditd", "Flush  =  DATA  \n", "flush", "data", auditdConf + ":1"},
		{"the last line counts", "freq = 50\n# freq = 1\nfreq = 0\n", "freq", "0", auditdConf + ":3"},
		{"a comment", "\n  # freq = 50\n", "freq", "", "no line of " + auditdConf + " sets freq"},
		{"no file text", "", "freq", "", "no line of " + auditdConf + " sets freq"},
		{"a program, whose name is not told", "space_left_action = EXEC /root/token-hunter2\n", "space_left_action", "exec", auditdConf + ":1"},
		{"a program for a setting that takes none", "overflow_action = exec /root/hunter2\n", "overflow_action", "invalid: a value that is not shown", auditdConf + ":1"},
		{"an account that auditd does not take", "action_mail_acct = a;hunter2\n", "action_mail_acct", "invalid: a value that is not shown", auditdConf + ":1"},
		{"a value that is too long", "action_mail_acct = " + long + "\n", "action_mail_acct", "invalid: a value that is not shown", auditdConf + ":1"},
		{"odd letters", "action_mail_acct = pass:hunter2\n", "action_mail_acct", "invalid: a value that is not shown", auditdConf + ":1"},
		{"no log at all", "write_logs = yes\nlog_format = NOLOG\n", "write_logs", "no", auditdConf + ":2: auditd writes no log with log_format = NOLOG"},
		{"NOLOG and then another format", "write_logs = yes\nlog_format = NOLOG\nlog_format = ENRICHED\n", "write_logs", "no", auditdConf + ":2: auditd writes no log with log_format = NOLOG"},
		{"NOLOG, another format and write_logs", "log_format = NOLOG\nlog_format = ENRICHED\nwrite_logs = yes\n", "write_logs", "yes", auditdConf + ":3"},
		{"NOLOG at the end, whatever write_logs is", "log_format = NOLOG\nwrite_logs = yes\n", "write_logs", "no", auditdConf + ":1: auditd writes no log with log_format = NOLOG"},
		{"a word in the wrong line", "log_format = hunter2\n", "log_format", "invalid: a value that is not shown", auditdConf + ":1"},
		{"a setting that is not told", "krb5_key_file = /root/hunter2\nfreq = 3\n", "freq", "3", auditdConf + ":2"},
	} {
		a, got := auditdFacts(t, auditdHost(tc.text), true)
		s := a.Settings[tc.key]
		if !got.Complete || s.Value != tc.value || s.Source != tc.source || s.Explicit != (tc.value != "") {
			t.Errorf("%s: %+v, %+v", tc.name, s, got)
		}
		if all := fmt.Sprintf("%+v %+v", a, got); strings.Contains(all, "hunter2") || strings.Contains(all, long) {
			t.Errorf("%s: %s", tc.name, all)
		}
	}
	// auditd does not start with these, or what it does is not known.
	for _, text := range []string{
		"freq=50\n", "freq 50\n", "freq =\n", "max_log_file = hunter2\n", "num_logs = 5000\n", "disp_qos = foo\n", "freq = 5 0\n", "freq = exec 0\n", "space_left_action = email x\n", "space_left_action = exec a b\n", "disk_ful_action = exec /usr/local/bin/x\n",
		"freq\t=\t50\n", "freq = 50\r\n", "freq = 50", "disk_ful_action = hunter2\nfreq = 1\n", "unknown = " + strings.Repeat("a", 160) + "\n", "#" + strings.Repeat("a", 160) + "x\nfreq = 1 hunter2\n",
	} {
		a, got := auditdFacts(t, auditdHost(text), true)
		if got.Complete || len(a.Settings) != 0 || len(got.Skipped) != 1 || strings.Contains(got.Skipped[0], "hunter2") {
			t.Errorf("%q: %+v %+v", text, a, got)
		}
	}
	for name, change := range map[string]func(m *hostfs.MemFS){
		"it cannot be read": func(m *hostfs.MemFS) { m.SetError(auditdConf, fs.ErrPermission) },
		"a link": func(m *hostfs.MemFS) {
			m.AddFile("/etc/real", "freq = 1\n", 0o640, 0, 0).AddSymlink(auditdConf, "/etc/real")
		},
		"of another user":        func(m *hostfs.MemFS) { m.AddFile(auditdConf, "freq = 1\n", 0o640, 1000, 0) },
		"all users may write it": func(m *hostfs.MemFS) { m.AddFile(auditdConf, "freq = 1\n", 0o666, 0, 0) },
	} {
		m := auditdHost("freq = 1\n")
		change(m)
		if a, got := auditdFacts(t, m, true); got.Complete || len(got.Skipped) != 1 {
			t.Errorf("%s: %+v %+v", name, a, got)
		}
	}
}

func TestAuditdConfNotThere(t *testing.T) {
	t.Parallel()
	// auditd has its own values without the file.
	m := auditPrograms(auditDirs(hostfs.NewMemFS()), machineX86).AddFile("/var/log/audit/audit.log", "", 0o600, 0, 0)
	if a, got := auditdFacts(t, m, true); !got.Complete || a.Settings["freq"].Value != "" || a.Settings["freq"].Explicit || a.Log["mode"].Value != "yes" {
		t.Errorf("no file: %+v %+v", a, got)
	}
	a, got := auditdFacts(t, hostfs.NewMemFS(), true)
	if !got.Complete || len(got.Unknown) > 0 || a.Log["mode"].Value != "no" || a.Log["group"].Value != "no" || a.Log["directory_owner"].Value != "no" || len(a.Settings) != len(auditdSettingNames) {
		t.Errorf("not installed: %+v %+v", a, got)
	}
	// What cannot be looked at may be there.
	if a, got := auditdFacts(t, hostfs.NewMemFS().SetError("/usr/sbin/auditd", fs.ErrPermission), true); a.Log["mode"].Value != "" || len(got.Unknown) != 3 {
		t.Errorf("cannot be read: %+v %+v", a, got)
	}
}

func TestAuditdLog(t *testing.T) {
	t.Parallel()
	const dir, log = "/var/log/audit", "/var/log/audit/audit.log"
	for _, tc := range []struct {
		name, conf string
		root       bool // a mounted root
		change     func(m *hostfs.MemFS)
		want       string // mode, group and directory_owner, "?" for one that is not known
		says       string
	}{
		{"as auditd makes them", "", false, func(*hostfs.MemFS) {}, "yes yes yes", dir + " is owned by root"},
		{"under --root", "", true, func(*hostfs.MemFS) {}, "yes yes yes", ""},
		{"no permission at all", "", false, func(m *hostfs.MemFS) { m.AddFile(log+".1", "", 0, 0, 0).AddFile(log+".2", "", 0o400, 0, 0) }, "yes yes yes", ""},
		{"the group can read it", "log_group = adm\n", false, func(m *hostfs.MemFS) { m.AddFile(log, "", 0o640, 0, 4) }, "no yes yes", log + " has mode 0640"},
		{"the group by its ID", "log_group = 4\n", false, func(m *hostfs.MemFS) { m.AddFile(log, "", 0o600, 0, 4) }, "yes yes yes", "the group of log_group"},
		{"another group", "log_group = adm\n", false, func(m *hostfs.MemFS) { m.AddFile(log, "", 0o600, 0, 5) }, "yes no yes", "with the ID 5"},
		{"root, although log_group is another", "log_group = adm\n", false, func(*hostfs.MemFS) {}, "yes yes yes", ""},
		{"a group and no log_group", "", false, func(m *hostfs.MemFS) { m.AddFile(log, "", 0o600, 0, 4) }, "yes no yes", ""},
		{"a group that is not in /etc/group", "log_group = audit\n", false, func(m *hostfs.MemFS) { m.AddFile(log, "", 0o600, 0, 5) }, "yes ? yes", "is not in /etc/group"},
		{"an old log", "", false, func(m *hostfs.MemFS) { m.AddFile(log+".1", "", 0o604, 0, 0) }, "no yes yes", log + ".1 has mode 0604"},
		{"the setuid bit", "", false, func(m *hostfs.MemFS) { m.AddFile(log+".1", "", 0o4600, 0, 0) }, "no yes yes", "mode 4600"},
		{"below", "", false, func(m *hostfs.MemFS) { m.AddDir(dir+"/old", 0o700, 0, 0).AddFile(dir+"/old/a", "", 0o644, 0, 0) }, "no yes yes", dir + "/old/a has"},
		{"too deep", "", false, func(m *hostfs.MemFS) { m.AddFile(dir+strings.Repeat("/d", 10)+"/a", "", 0o600, 0, 0) }, "? yes yes", "too many directories"},
		{"a link", "", false, func(m *hostfs.MemFS) { m.AddSymlink(dir+"/x", "/etc/passwd") }, "yes yes yes", ""},
		{"many", "", false, func(m *hostfs.MemFS) {
			for i := range 5 {
				m.AddFile(fmt.Sprintf("%s.%d", log, i), "", 0o644, 0, 0)
			}
		}, "no yes yes", "and 2 more"},
		{"the directory of another user", "", false, func(m *hostfs.MemFS) { m.AddDir(dir, 0o700, 5, 0) }, "yes yes no", "the user with the ID 5"},
		{"another file", "log_file = /data/audit/a.log\n", false, func(m *hostfs.MemFS) {
			m.AddDir("/data/audit", 0o700, 5, 0).AddFile("/data/audit/a.log", "", 0o604, 0, 7)
		}, "no no no", "/data/audit/a.log has mode 0604"},
		{"no log yet", "", false, func(*hostfs.MemFS) {}, "? ? yes", log + " does not exist"},
		{"no log under --root", "", true, func(*hostfs.MemFS) {}, "? ? ?", "mounted root"},
		{"no log under --root, and a directory of another user", "", true, func(m *hostfs.MemFS) { m.AddDir(dir, 0o700, 5, 0) }, "? ? no", ""},
		{"no directory", "log_file = /data/audit/a.log\n", false, func(*hostfs.MemFS) {}, "? ? ?", "/data/audit does not exist"},
		{"not a path", "log_file = audit.log\n", false, func(*hostfs.MemFS) {}, "? ? ?", "not one that auditd takes"},
		{"..", "log_file = /var/log/audit/../../../etc/shadow\n", false, func(*hostfs.MemFS) {}, "? ? ?", "not one that auditd takes"},
		{"a top directory", "log_file = /var/log/a.log\n", false, func(*hostfs.MemFS) {}, "? ? ?", "not one that auditd takes"},
		{"a value that is not shown", "log_file = /var/log/audit/a:b\n", false, func(*hostfs.MemFS) {}, "? ? ?", "not one that auditd takes"},
		{"the log is a link", "", false, func(m *hostfs.MemFS) { m.AddFile("/data/a.log", "", 0o644, 0, 0).AddSymlink(log, "/data/a.log") }, "? ? yes", "is a symbolic link"},
		{"the log is a directory", "", false, func(m *hostfs.MemFS) { m.AddDir(log, 0o700, 0, 0) }, "? ? yes", "not a regular file"},
		{"a directory that is a link of a user", "log_file = /data/a/l\n", false, func(m *hostfs.MemFS) {
			m.AddDir("/data/b", 0o700, 0, 0).AddFile("/data/b/l", "", 0o600, 0, 0).AddSymlink("/data/a", "b").SetOwner("/data/a", 1000, 1000)
		}, "? ? ?", "symbolic link of another user"},
		{"the directory cannot be read", "", false, func(m *hostfs.MemFS) { m.SetError(dir, fs.ErrPermission) }, "? ? yes", "permission denied"},
	} {
		m := auditdHost(tc.conf)
		if strings.HasPrefix(tc.name, "no log") {
			m = auditdWithoutLog(tc.conf)
		}
		tc.change(m)
		a, got := auditdFacts(t, m, !tc.root)
		var words []string
		for _, key := range []string{"mode", "group", "directory_owner"} {
			value := a.Log[key].Value
			if value == "" {
				value = "?"
			}
			words = append(words, value)
		}
		if have := strings.Join(words, " "); !got.Complete || have != tc.want || strings.Count(have, "?") != len(got.Unknown) || !strings.Contains(fmt.Sprintf("%+v %+v", a, got.Skipped), tc.says) {
			t.Errorf("%s: %q, want %q: %+v %+v", tc.name, have, tc.want, a.Log, got)
		}
		if len(got.Unknown) > 0 && len(got.Skipped) == 0 {
			t.Errorf("%s: no reason", tc.name)
		}
	}
	// Nothing is said about an image, which has no auditd that runs.
	h := hostfs.NewTestHost(auditdHost(""), nil, false)
	h.Image = true
	if got, err := (auditdCollector{}).Collect(t.Context(), h); err != nil || !got.Complete || len(got.Value.(*Auditd).Log) != 0 {
		t.Errorf("an image: %+v %v", got, err)
	}
}

// What somebody may have written into the files of the audit system by mistake is in no result: arguments of a program, a value with a password, the key of a
// rule, and the text of a line that cannot be read. The checks are decided, so the files were read.
func TestNoSecretOfTheAuditFiles(t *testing.T) {
	t.Parallel()
	conf, err := fixtureFS(t, "audit/rocky-9").ReadFile(auditdConf)
	if err != nil {
		t.Fatal(err)
	}
	const (
		extra = "# PLANTEDCOMMENT\n"
		rules = "-a always,exit -F arch=b64 -S umount2 -F auid>=1000 -F auid!=unset -k PLANTEDKEY\n-a always,exit -F arch=b32 -S umount2 -F auid>=1000 -F auid!=unset -F key=PLANTEDKEY2\n" +
			"-a always,exit -F arch=b64 -S chmod -F exe=/opt/PLANTEDEXE\n"
	)
	for _, tc := range []struct{ name, conf, rules, umount2 string }{
		{"as they are loaded", string(conf) + extra, rules, "PASS"},
		{"a line that is not read, and a program", string(conf) + extra + "space_left_action = exec /usr/local/bin/notify-PLANTEDPROGRAM\nkrb5_key_file = /etc/audit/PLANTEDKEYTAB\naction_mail_acct = alice:PLANTEDMAIL\n", rules + "--token PLANTEDTOKEN\n-a always,exit -F PLANTEDFIELD=PLANTEDVALUE -S PLANTEDCALL\n", "ERROR"},
		{"a program that auditd takes", string(conf) + extra + "space_left_action = exec /usr/local/bin/PLANTEDNOTIFY\n", rules, "PASS"},
		{"a line that auditd does not take", string(conf) + "action_mail_acct = PLANTEDWORD PLANTEDWORD2\n", rules, "ERROR"},
		{"a line without =", string(conf) + "PLANTEDLINE\n", rules, "ERROR"},
	} {
		m := auditdFS(t, "rocky-9", map[string]string{auditdConf: tc.conf, "/etc/audit/rules.d/a.rules": tc.rules}).AddFile("/var/log/audit/audit.log", "type=PLANTEDEVENT\n", 0o600, 0, 0).
			AddFile("/usr/local/bin/PLANTEDNOTIFY", "#!/bin/sh\n", 0o755, 0, 0).
			AddFile("/etc/os-release", "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.6\"\n", 0o644, 0, 0)
		res, err := builtinEngine(t).Scan(t.Context(), hostfs.NewTestHost(m, nil, false), engine.Options{Profile: "stig-rhel9"})
		if err != nil {
			t.Fatal(err)
		}
		doc, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		if i := strings.Index(string(doc), "PLANTED"); i >= 0 {
			t.Errorf("%s: %s", tc.name, doc[max(0, i-200):min(len(doc), i+60)])
		}
		for _, c := range res.Checks {
			if c.Params["group"] == "umount2" && string(c.Status) != tc.umount2 {
				t.Errorf("%s: %s %s", tc.name, c.Status, c.Reason)
			}
		}
	}
}
