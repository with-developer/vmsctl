package collect

import (
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// auditPackages are the fixtures of a host as the auditd package leaves it: the rules are loaded by auditd.service, or by
// audit-rules.service, which auditd.service pulls in (Requires= on Debian 13, Wants= on Rocky 10).
var auditPackages = []string{"ubuntu-22.04", "rocky-9", "debian-13", "rocky-10"}

const (
	auditdLink  = "/etc/systemd/system/multi-user.target.wants/auditd.service"
	auditdFile  = "/usr/lib/systemd/system/auditd.service"
	watchPasswd = "-w /etc/passwd -p wa -k identity\n"
)

// auditdFS is the host of a fixture, with auditd enabled and more files.
func auditdFS(t *testing.T, name string, files map[string]string) *hostfs.MemFS {
	t.Helper()
	m := auditPrograms(auditDirs(fixtureFS(t, "audit/"+name)), machineX86).AddSymlink(auditdLink, auditdFile)
	if strings.HasPrefix(name, "rocky") {
		m.AddSymlink("/usr/bin/awk", "gawk")
	} else {
		m.AddSymlink("/usr/bin/awk", "/etc/alternatives/awk").AddSymlink("/etc/alternatives/awk", "/usr/bin/mawk")
	}
	for f, content := range files {
		m.AddFile(f, content, 0o640, 0, 0)
	}
	return m
}

// Rules that nothing loads, or that are loaded with auditing turned off, record nothing, whatever they say.
func TestAuditNothingIsRecorded(t *testing.T) {
	t.Parallel()
	stig := map[string]string{"/etc/audit/rules.d/zz-stig.rules": watchPasswd}
	for _, name := range auditPackages {
		if a, complete, skipped := auditOf(t, auditdFS(t, name, stig)); !complete || a.Problem != "" || a.Paths["/etc/passwd"].Perms != "wa" {
			t.Errorf("%s: complete %v %v, %+v", name, complete, skipped, a)
		}
		for problem, change := range map[string]func(m *hostfs.MemFS){
			"auditd.service is masked": func(m *hostfs.MemFS) { m.AddSymlink("/etc/systemd/system/auditd.service", "/dev/null") },
			"/etc/audit/rules.d/10-no-audit.rules:2: -a task,never keeps every system call out of the audit log": func(m *hostfs.MemFS) {
				m.AddFile("/etc/audit/rules.d/10-no-audit.rules", "-D\n-a task,never\n", 0o640, 0, 0)
			},
		} {
			m := auditdFS(t, name, stig)
			change(m)
			if a, complete, skipped := auditOf(t, m); !complete || a.Problem != problem {
				t.Errorf("%s: complete %v %v, problem %q, want %q", name, complete, skipped, a.Problem, problem)
			}
		}
		// On Debian 13 auditd starts after the rules are loaded, and turns auditing on again.
		m := auditdFS(t, name, stig).AddFile("/etc/audit/rules.d/9-on.rules", "-e 1\n", 0o640, 0, 0).AddFile("/etc/audit/rules.d/99-off.rules", "-e 2\n-e 0\n", 0o640, 0, 0)
		off := "/etc/audit/rules.d/99-off.rules:2: -e 0 turns auditing off"
		if a, complete, skipped := auditOf(t, m); complete != (name != "debian-13") || complete && a.Problem != off {
			t.Errorf("%s: complete %v %v, problem %q, want %q", name, complete, skipped, a.Problem, off)
		}
		// Not enabled: the fixture has no link.
		m = fixtureFS(t, "audit/"+name).AddFile("/etc/audit/rules.d/zz-stig.rules", watchPasswd, 0o640, 0, 0)
		if a, complete, skipped := auditOf(t, m); !complete || a.Problem != "auditd.service is not enabled" {
			t.Errorf("%s, not enabled: complete %v %v, %+v", name, complete, skipped, a)
		}
	}
	for problem, m := range map[string]*hostfs.MemFS{
		"audit-rules.service is masked": auditdFS(t, "rocky-10", stig).AddSymlink("/etc/systemd/system/audit-rules.service", "/dev/null"),
		"auditd.service does not exist": bareFS(stig).AddFile("/usr/lib/systemd/system/ssh.service", "[Service]\nExecStart=/usr/sbin/sshd -D\n", 0o644, 0, 0),
	} {
		if a, complete, skipped := auditOf(t, m); !complete || a.Problem != problem {
			t.Errorf("complete %v %v, problem %q, want %q", complete, skipped, a.Problem, problem)
		}
	}
}

// The kernel's audit=0 turns auditing off for good, and the units of auditd do not start with it, whatever comes after it. Only a live
// host has the command line, and only that much of it is shown.
func TestAuditKernelCommandLine(t *testing.T) {
	t.Parallel()
	for cmdline, off := range map[string]bool{
		"BOOT_IMAGE=/vmlinuz ro audit=0\n": true, "audit=1 password=hunter2 audit=off": true,
		"audit=0 audit=1": true, "ro quiet xaudit=0 audit_backlog_limit=0": false, "": false,
	} {
		m := auditdFS(t, "rocky-9", map[string]string{"/etc/audit/rules.d/a.rules": watchPasswd, "/proc/cmdline": cmdline})
		for _, live := range []bool{true, false} {
			f, err := auditCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, nil, live))
			if err != nil || !f.Complete {
				t.Fatalf("%q: %v %+v", cmdline, err, f)
			}
			a := f.Value.(*Audit)
			if (a.Problem != "") != (off && live) || strings.Contains(a.Problem, "hunter2") {
				t.Errorf("%q, live %v: problem %q", cmdline, live, a.Problem)
			}
		}
	}
}

// An auditd that starts at boot and does not run now records nothing. Only a live host tells.
func TestAuditdStopped(t *testing.T) {
	t.Parallel()
	rules := map[string]string{"/etc/audit/rules.d/zz-stig.rules": watchPasswd}
	for _, name := range auditPackages {
		for units, problem := range map[string]string{
			"auditd.service loaded active running Security Auditing Service\n":                                                   "",
			"init.scope loaded active running       x\nauditd.service loaded inactive dead    start Security Auditing Service\n": "", // the system boots
			"auditd.service loaded inactive dead Security Auditing Service\n":                                                    "auditd.service starts at boot, but does not run now (dead)",
			"● auditd.service loaded failed failed Security Auditing Service\n":                                                  "auditd.service starts at boot, but does not run now (failed)",
			"auditd.service loaded activating auto-restart Security Auditing Service\n":                                          "auditd.service starts at boot, but does not run now (auto-restart)",
			"init.scope loaded active running System and Service Manager\n":                                                      "auditd.service starts at boot, but does not run now (dead)",
			"-": "",
			"?": "?",
		} {
			m := auditdFS(t, name, rules)
			if units != "-" { // systemd does not run
				m.AddDir("/run/systemd/system", 0o755, 0, 0)
			}
			runner := hostfs.RecordedRunner{"systemctl list-units": {Stdout: units}}
			if units == "?" {
				runner["systemctl list-units"] = hostfs.Recorded{ExitCode: 1}
			}
			f, err := auditCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, runner, true))
			if err != nil {
				t.Fatal(err)
			}
			a := f.Value.(*Audit)
			if f.Complete == (problem == "?") || f.Complete && (a.Problem != problem || (a.Paths["/etc/passwd"].Perms == "wa") != (problem == "")) {
				t.Errorf("%s, %q: complete %v %v, %+v", name, units, f.Complete, f.Skipped, a)
			}
			if a, complete, skipped := auditOf(t, m); !complete || a.Problem != "" {
				t.Errorf("%s, a mounted root: complete %v %v, %+v", name, complete, skipped, a)
			}
		}
	}
	// One that does not start at boot is not said to have stopped.
	m := fixtureFS(t, "audit/rocky-9").AddDir("/run/systemd/system", 0o755, 0, 0)
	f, err := auditCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, hostfs.RecordedRunner{"systemctl list-units": {}}, true))
	if err != nil || !f.Complete || f.Value.(*Audit).Problem != "auditd.service is not enabled" {
		t.Errorf("%v %+v", err, f)
	}
}

// Drop-ins can change what loads the rules. What is not one of the two known ways is not a pass, and not a failure either.
func TestAuditLoaders(t *testing.T) {
	t.Parallel()
	dropin := "/etc/systemd/system/auditd.service.d/local.conf"
	for _, tc := range []struct {
		name, fixture string
		file, content string
		known         bool
		path          string // the only path audited, when known
	}{
		{"auditctl -R in place of augenrules", "ubuntu-22.04", dropin, "[Service]\nExecStartPost=\nExecStartPost=-/sbin/auditctl -R /etc/audit/audit.rules\n", true, "/etc/direct"},
		{"nothing loads the rules in the unit", "ubuntu-22.04", dropin, "[Service]\nExecStartPost=\n", false, ""},
		{"a program that is not known", "ubuntu-22.04", dropin, "[Service]\nExecStartPost=\nExecStartPost=/usr/local/bin/load-rules\n", false, ""},
		{"another file", "ubuntu-22.04", dropin, "[Service]\nExecStartPost=\nExecStartPost=/sbin/auditctl -R /opt/x.rules\n", false, ""},
		{"rules deleted after they are loaded", "ubuntu-22.04", dropin, "[Service]\nExecStartPost=/sbin/auditctl -D\n", false, ""},
		{"a shell that runs auditctl", "ubuntu-22.04", dropin, "[Service]\nExecStartPost=/bin/sh -c 'sleep 1; auditctl -e 0'\n", false, ""},
		{"another program beside augenrules", "ubuntu-22.04", dropin, "[Service]\nExecStartPost=/usr/bin/logger started\n", true, "/etc/merged"},
		{"auditd leaves auditing as it is", "ubuntu-22.04", dropin, "[Service]\nExecStart=\nExecStart=/sbin/auditd -s nochange\n", false, ""},
		{"auditd with harmless options", "ubuntu-22.04", dropin, "[Service]\nExecStart=\nExecStart=/sbin/auditd -l -s enable\n", true, "/etc/merged"},
		{"a wrapper around auditd", "ubuntu-22.04", dropin, "[Service]\nExecStart=\nExecStart=/usr/local/bin/start\n", false, ""},
		{"a condition that cannot be judged", "ubuntu-22.04", dropin, "[Unit]\nConditionVirtualization=!container\n", false, ""},
		{"an ExecCondition", "ubuntu-22.04", dropin, "[Service]\nExecCondition=/bin/false\n", false, ""},
		{"another /etc", "ubuntu-22.04", dropin, "[Service]\nBindPaths=/opt/etc:/etc\n", false, ""},
		{"audit-rules.service that loads another file", "debian-13", "/etc/systemd/system/audit-rules.service.d/x.conf", "[Service]\nExecStart=\nExecStart=/usr/sbin/auditctl -R /opt/x\n", false, ""},
		{"audit-rules.service with auditctl -R", "rocky-10", "/etc/systemd/system/audit-rules.service.d/x.conf", "[Service]\nExecStart=\nExecStart=/usr/sbin/auditctl -R /etc/audit/audit.rules\n", true, "/etc/direct"},
	} {
		m := auditdFS(t, tc.fixture, map[string]string{
			"/etc/audit/rules.d/a.rules": "-w /etc/merged -p wa\n",
			"/etc/audit/audit.rules":     "-w /etc/deleted -p wa\n-D\n-w /etc/direct -p wa\n-e 2\n-w /etc/late -p wa\n",
			tc.file:                      tc.content,
		})
		a, complete, skipped := auditOf(t, m)
		if complete != tc.known || !complete && len(skipped) == 0 {
			t.Errorf("%s: complete %v %v, %+v", tc.name, complete, skipped, a)
		}
		if tc.known && (len(a.Paths) != 1 || a.Paths[tc.path].Perms != "wa" || a.Problem != "") {
			t.Errorf("%s: %+v", tc.name, a)
		}
	}
	// auditd is masked with audit-rules.service, which it requires, or only wants while it loads the rules itself.
	for fixture, problem := range map[string]string{"debian-13": "audit-rules.service is masked", "rocky-10": ""} {
		m := auditdFS(t, fixture, map[string]string{"/etc/audit/rules.d/a.rules": watchPasswd, dropin: "[Service]\nExecStartPost=/usr/sbin/augenrules --load\n"}).
			AddSymlink("/etc/systemd/system/audit-rules.service", "/dev/null")
		if a, complete, skipped := auditOf(t, m); !complete || a.Problem != problem || problem == "" && a.Paths["/etc/passwd"].Perms != "wa" {
			t.Errorf("%s, audit-rules.service masked: complete %v %v, %+v", fixture, complete, skipped, a)
		}
	}
	// auditd is enabled and loads the rules, and another unit deletes them.
	m := auditdFS(t, "rocky-9", map[string]string{"/etc/audit/rules.d/a.rules": watchPasswd}).AddFile("/etc/systemd/system/off.service", "[Service]\nExecStart=/sbin/auditctl -D\n", 0o644, 0, 0)
	if a, complete, _ := auditOf(t, m); !complete || a.Problem != "" {
		t.Errorf("a unit that is not enabled: %+v", a)
	}
	m.AddSymlink("/etc/systemd/system/multi-user.target.wants/off.service", "/etc/systemd/system/off.service")
	if a, complete, _ := auditOf(t, m); complete {
		t.Errorf("rules deleted by another unit: %+v", a)
	}
	// auditd is not enabled, and another unit loads the rules.
	m = fixtureFS(t, "audit/ubuntu-22.04").AddFile("/etc/systemd/system/rules.service", "[Service]\nExecStart=/sbin/auditctl -R /etc/audit/audit.rules\n", 0o644, 0, 0).
		AddSymlink("/etc/systemd/system/multi-user.target.wants/rules.service", "/etc/systemd/system/rules.service")
	if a, complete, _ := auditOf(t, m); complete {
		t.Errorf("rules loaded by another unit: %+v", a)
	}
	// The same with audit-rules.service, which Debian 13 enables by itself too: the rules are loaded, and no auditd turns auditing on.
	m = fixtureFS(t, "audit/debian-13").AddSymlink("/etc/systemd/system/multi-user.target.wants/audit-rules.service", "/usr/lib/systemd/system/audit-rules.service")
	if a, complete, _ := auditOf(t, m); complete {
		t.Errorf("audit-rules.service without auditd.service: %+v", a)
	}
}

// auditd and auditctl refuse to start without the rights of root. What CapabilityBoundingSet= leaves was read with systemd --test (252).
func TestAuditWithoutRights(t *testing.T) {
	t.Parallel()
	const rules = "/etc/systemd/system/audit-rules.service.d/x.conf"
	const auditd = "/etc/systemd/system/auditd.service.d/x.conf"
	for _, tc := range []struct {
		fixture, file, settings string
		known                   bool
	}{
		{"ubuntu-22.04", auditd, "User=nobody", false},
		{"ubuntu-22.04", auditd, "User=%i", false},
		{"ubuntu-22.04", auditd, "User=root", true},
		{"ubuntu-22.04", auditd, "User=nobody\nUser=", true},
		{"ubuntu-22.04", auditd, "User=0\nGroup=adm", true},
		{"ubuntu-22.04", auditd, "DynamicUser=yes", false},
		{"ubuntu-22.04", auditd, "DynamicUser=no", true},
		{"ubuntu-22.04", auditd, "PrivateUsers=true", false},
		{"ubuntu-22.04", auditd, "CapabilityBoundingSet=CAP_SYS_NICE", false},
		{"ubuntu-22.04", auditd, "CapabilityBoundingSet=~CAP_SYS_NICE", true},
		{"ubuntu-22.04", auditd, "CapabilityBoundingSet=~CAP_SYS_NICE \"CAP_AUDIT_CONTROL\"", false},
		{"ubuntu-22.04", auditd, "CapabilityBoundingSet=cap_audit_control CAP_SYS_NICE", true},
		{"ubuntu-22.04", auditd, "CapabilityBoundingSet=CAP_AUDIT_CONTROL\nCapabilityBoundingSet=CAP_SYS_NICE", true},
		{"ubuntu-22.04", auditd, "CapabilityBoundingSet=CAP_SYS_NICE\nCapabilityBoundingSet=CAP_AUDIT_CONTROL", true},
		{"ubuntu-22.04", auditd, "CapabilityBoundingSet=CAP_SYS_NICE\nCapabilityBoundingSet=~CAP_CHOWN", false},
		{"ubuntu-22.04", auditd, "CapabilityBoundingSet=~CAP_CHOWN\nCapabilityBoundingSet=CAP_SYS_NICE", true},
		{"ubuntu-22.04", auditd, "CapabilityBoundingSet=", false},
		{"ubuntu-22.04", auditd, "CapabilityBoundingSet=~\nCapabilityBoundingSet=CAP_SYS_NICE", false}, // "~" is every one again
		{"ubuntu-22.04", auditd, "CapabilityBoundingSet=CAP_SYS_NICE\nCapabilityBoundingSet=~", true},
		{"ubuntu-22.04", auditd, "CapabilityBoundingSet=\nCapabilityBoundingSet=~CAP_CHOWN", false},
		{"rocky-10", auditd, "User=nobody", false},
		{"rocky-10", rules, "User=nobody", false},
		{"debian-13", rules, "CapabilityBoundingSet=~CAP_AUDIT_CONTROL", false},
		{"debian-13", rules, "User=root", true},
	} {
		m := auditdFS(t, tc.fixture, map[string]string{"/etc/audit/rules.d/a.rules": watchPasswd, tc.file: "[Service]\n" + tc.settings + "\n"})
		if a, complete, skipped := auditOf(t, m); complete != tc.known || a.Problem != "" || !tc.known && !strings.Contains(strings.Join(skipped, ""), tc.file+":") {
			t.Errorf("%s, %s %q: complete %v %v, %+v", tc.fixture, tc.file, tc.settings, complete, skipped, a)
		}
	}
	// A running systemd says whether auditd runs.
	m := auditdFS(t, "ubuntu-22.04", map[string]string{"/etc/audit/rules.d/a.rules": watchPasswd, auditd: "[Service]\nUser=nobody\n"}).AddDir("/run/systemd/system", 0o755, 0, 0)
	for units, problem := range map[string]string{
		"auditd.service loaded failed failed x\n":  "auditd.service starts at boot, but does not run now (failed)",
		"auditd.service loaded active running x\n": "",
	} {
		f, err := auditCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, hostfs.RecordedRunner{"systemctl list-units": {Stdout: units}}, true))
		if err != nil || f.Value.(*Audit).Problem != problem {
			t.Errorf("%q: %v %+v", units, err, f)
		}
	}
}

// Without rules.d, augenrules loads audit.rules and fails: that stops auditd where the unit does not allow for it (Debian 13).
func TestAuditWithoutRulesDirectory(t *testing.T) {
	t.Parallel()
	for _, name := range auditPackages {
		m := auditDirs(hostfs.NewMemFS()).AddFile("/etc/audit/audit.rules", watchPasswd, 0o640, 0, 0).AddSymlink(auditdLink, auditdFile)
		for _, unit := range []string{auditdFile, "/usr/lib/systemd/system/audit-rules.service"} {
			if data, err := fixtureFS(t, "audit/"+name).ReadFile(unit); err == nil {
				m.AddFile(unit, string(data), 0o644, 0, 0)
			}
		}
		a, complete, skipped := auditOf(t, m)
		if complete != (name != "debian-13") || complete && a.Paths["/etc/passwd"].Perms != "wa" {
			t.Errorf("%s: complete %v %v, %+v", name, complete, skipped, a)
		}
	}
}

// Which files count when rules.d and audit.rules differ: augenrules makes audit.rules from rules.d at every boot.
func TestAuditRulesFilesThatDiffer(t *testing.T) {
	t.Parallel()
	merged, direct := "/etc/audit/rules.d/a.rules", "/etc/audit/audit.rules"
	enabled := func(m *hostfs.MemFS) *hostfs.MemFS {
		return m.AddFile(auditdFile, "[Service]\nExecStart=/sbin/auditd\nExecStartPost=-/sbin/augenrules --load\n", 0o644, 0, 0).AddSymlink(auditdLink, auditdFile)
	}
	for _, tc := range []struct {
		name    string
		m       *hostfs.MemFS
		problem string
		path    string // the only path audited
	}{
		{"a rule that is only in audit.rules is lost", auditdFS(t, "rocky-9", map[string]string{merged: "-w /a\n", direct: "-w /b\n"}), "", "/a"},
		{"no file in rules.d", enabled(bareFS(map[string]string{direct: "-w /b\n"})),
			"/etc/audit/rules.d has no .rules file, so augenrules empties /etc/audit/audit.rules at boot", ""},
		{"no file at all", enabled(bareFS(nil)), "", ""},
		{"no rules.d", enabled(auditDirs(hostfs.NewMemFS()).AddFile(direct, "-w /a\n-D\n-w /b\n", 0o640, 0, 0)), "", "/b"},
		{"no systemd, no file in rules.d", rulesFS(map[string]string{direct: "-w /b\n"}),
			"/etc/audit/rules.d has no .rules file, so augenrules empties /etc/audit/audit.rules at boot", ""},
	} {
		a, complete, skipped := auditOf(t, tc.m)
		if !complete || a.Problem != tc.problem || len(a.Paths) != min(1, len(tc.path)) || tc.path != "" && a.Paths[tc.path].Perms != "rwax" {
			t.Errorf("%s: complete %v %v, %+v", tc.name, complete, skipped, a)
		}
	}
}

// merge does what the augenrules of the distributions did with the same files. The lines were written by running them: gawk is that of
// Rocky 9, mawk that of Ubuntu 22.04, and stripsCR what later versions of the script add.
func TestAugenrulesMerge(t *testing.T) {
	t.Parallel()
	files := func(data ...string) (out []auditFile) {
		for _, d := range data {
			out = append(out, auditFile{"f", d})
		}
		return out
	}
	mawk, gawk := augenrules{}, augenrules{blanks: true, stripsCR: true}
	blanks := "-w /a\n  -D\n-D \n -e 0\n\t-b 1\n  # c\n-w /b\n-e 1\n"
	for _, tc := range []struct {
		name    string
		version augenrules
		files   []auditFile
		want    []string
	}{
		{"the last of each option, in its place", mawk, files("-w /a\n-e 0\n-b 1\n", "# c\n-f 1\n-D\n-w /b\n-e 2\n-b 2\n-f 2\n"), []string{"-D", "-b 2", "-f 2", "-w /a", "-w /b", "-e 2"}},
		{"blanks with mawk", mawk, files(blanks), []string{"-w /a", "  -D", "-D ", " -e 0", "\t-b 1", "  # c", "-w /b", "-e 1"}},
		{"blanks with gawk", gawk, files(blanks), []string{"-D ", "\t-b 1", "-w /a", "-w /b", "-e 1"}},
		{"-D with a key stays", gawk, files("-w /a\n-D -k x\n-w /b\n"), []string{"-w /a", "-D -k x", "-w /b"}},
		{"a file without a newline at its end", mawk, files("-w /a -p wa", "## x\n-w /b\n"), []string{"-w /a -p wa## x", "-w /b"}},
		{"carriage returns kept", mawk, files("-w /a -p wa\r\n-D\r\n-e 0\r\n"), []string{"-w /a -p wa\r", "-D\r", "-e 0\r"}},
		{"carriage returns taken out", augenrules{stripsCR: true}, files("-w /a -p wa\r\n-D\r\n-e 0\r\n"), []string{"-D", "-w /a -p wa", "-e 0"}},
	} {
		var got []string
		lines, _ := joinAuditFiles(tc.files)
		for _, l := range tc.version.merge(lines).lines() {
			got = append(got, l.text)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Where the versions of augenrules differ, the target's awk and script decide; without them the facts are incomplete.
func TestAuditVersionsOfAugenrules(t *testing.T) {
	t.Parallel()
	const file = "/etc/audit/rules.d/a.rules"
	rules := map[string]string{file: watchPasswd + " -D\n"}
	for fixture, perms := range map[string]string{"rocky-9": "wa", "ubuntu-22.04": ""} {
		if a, complete, skipped := auditOf(t, auditdFS(t, fixture, rules)); !complete || a.Paths["/etc/passwd"].Perms != perms {
			t.Errorf("%s: complete %v %v, %+v", fixture, complete, skipped, a)
		}
	}
	m := auditDirs(fixtureFS(t, "audit/rocky-9")).AddSymlink(auditdLink, auditdFile).AddFile(file, rules[file], 0o640, 0, 0)
	if a, complete, _ := auditOf(t, m); complete {
		t.Errorf("an awk that is not known: %+v", a)
	}
	rules = map[string]string{file: "-w /etc/passwd -p wa\r\n", "/usr/sbin/augenrules": "        sub(/\\r$/, \"\");\n"}
	if a, complete, skipped := auditOf(t, auditdFS(t, "rocky-9", rules)); !complete || a.Paths["/etc/passwd"].Perms != "wa" {
		t.Errorf("a script that takes carriage returns out: complete %v %v, %+v", complete, skipped, a)
	}
	// Most versions of the script split such a name at the blank.
	m = auditdFS(t, "rocky-9", map[string]string{"/etc/audit/rules.d/my own.rules": watchPasswd})
	if a, complete, _ := auditOf(t, m); complete {
		t.Errorf("a blank in the name of a file: %+v", a)
	}
}

// The order is that of ls -1v, seen on Ubuntu 22.04, Debian 13, CentOS 7 and Rocky 9, and of sort -V on Rocky 10.
func TestVersionOrder(t *testing.T) {
	t.Parallel()
	want := []string{"~q", "2", "9-x", "10-a", "30-stig.old", "30-stig", "99-z", "A", "a", "a-b", "a.9", "a.10", "a_b", "b", "zz-01", "zz-1", "_z"}
	for i := range want {
		want[i] += ".rules"
	}
	got := slices.Sorted(slices.Values(want))
	slices.SortFunc(got, versionOrder)
	if !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}
