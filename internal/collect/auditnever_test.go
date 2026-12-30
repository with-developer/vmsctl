package collect

import (
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

const (
	// neverWatch is for everyone, neverCommand for users who logged in.
	neverWatch   = "-w /etc/x -p wa\n"
	neverCommand = "-a always,exit -F path=/usr/bin/z -F perm=x -F auid>=1000 -F auid!=unset\n"
)

// neverFS is a host with the program /usr/bin/bash.
func neverFS(t *testing.T, rules string) *hostfs.MemFS {
	return directFS(t, rules).AddFile("/usr/bin/bash", "", 0o755, 0, 0)
}

// A never rule or an exclude rule that names no path leaves the rules alone whose events it cannot keep out. For the others the facts say
// for each path that it is not known, and never that it is audited.
func TestAuditRuleThatMaySpare(t *testing.T) {
	t.Parallel()
	const both = neverWatch + neverCommand
	for _, tc := range []struct {
		name, rules    string
		watch, command bool // whether it is known that they are audited
	}{
		{"none", both, true, true},

		{"the clock, set by chrony", "-a never,exit -F arch=b64 -S adjtimex -F auid=unset -F uid=root\n" + both, true, true},
		{"the clock, 32-bit", "-a never,exit -F arch=b32 -S clock_settime,settimeofday\n" + both, true, true},
		{"the network", "-a never,exit -F arch=b64 -S connect -S sendto\n" + both, true, true},
		{"70-einval.rules of the package", "-a never,exit -F arch=b64 -S rt_sigreturn\n-a always,exit -S all -F exit=-EINVAL -F key=einval-retcode\n" + both, true, true},
		{"a call that writes files", "-a never,exit -F arch=b64 -S adjtimex -S openat\n" + both, false, true},
		{"bind, which can make a file", "-a never,exit -F arch=b64 -S bind\n" + both, false, true},
		{"a call by its number", "-a never,exit -F arch=b64 -S 159\n" + both, false, false},
		{"no arch: the number is another call for the other programs", "-a never,exit -S adjtimex\n" + both, false, false},
		{"arch is another one", "-a never,exit -F arch!=b64 -S adjtimex\n" + both, false, false},
		{"audit adds the calls of the permissions", "-a never,exit -F arch=b64 -S adjtimex -F perm=wa\n" + both, false, true},
		{"all calls", "-a never,exit -S all\n" + both, false, false},
		{"running programs", "-a never,exit -F arch=b64 -S execve\n" + both, false, false},
		{"running programs, by perm=", "-a never,exit -F dir=/etc/y -F perm=x\n" + both, true, false},
		{"files of a directory, by perm=", "-a never,exit -F dir=/etc/y -F perm=wa\n" + both, false, true},
		{"files and programs of a directory", "-a never,exit -F dir=/etc/y -F perm=wax\n" + both, false, false},
		{"files of a directory, by the call", "-a never,exit -F arch=b64 -S openat -F dir=/etc/y\n" + both, false, true},
		{"audit adds execve for perm=x", "-a never,exit -F arch=b64 -S openat -F dir=/etc/y -F perm=x\n" + both, true, false},
		{"munmap, which is execve for 32-bit programs", "-a never,exit -S munmap -F dir=/etc/y\n" + both, false, false},

		{"nobody logged in", "-a never,exit -F auid=unset\n" + both, false, true},
		{"nobody logged in, as a number", "-a never,exit -F auid=-1\n" + both, false, true},
		{"nobody logged in, by the other name", "-a never,exit -F loginuid=4294967295 -F uid=root\n" + both, false, true},
		{"a system user", "-a never,exit -F auid=999\n" + both, false, true},
		{"system users", "-a never,exit -F auid<1000\n" + both, false, true},
		{"the first user as well", "-a never,exit -F auid<=1000\n" + both, false, false},
		{"one user", "-a never,exit -F auid=1000\n" + both, false, false},
		{"all but system users", "-a never,exit -F auid>=1000\n" + both, false, false},
		{"all who logged in", "-a never,exit -F auid!=unset\n" + both, false, false},
		{"a user name", "-a never,exit -F auid=root\n" + both, false, false},
		{"the user of the process, whoever logged in", "-a never,exit -F uid=0\n" + both, false, false},
		{"one kind of program", "-a never,exit -F arch=b32 -F uid=0\n" + both, false, false},

		{"after the rules", both + "-a never,exit -S all\n", true, true},
		{"between the rules", neverWatch + "-a never,exit -S all\n" + neverCommand, true, false},
		{"after them, but -A puts it first", both + "-A never,exit -F uid=0\n", false, false},
		{"-A, for nobody who logged in", both + "-A never,exit -F auid=unset\n", false, true},
		{"before a rule that -A puts first", "-a never,exit -F uid=0\n" + neverWatch + "-A" + neverCommand[2:], false, true},
		{"after them, but for an inode", both + "-a never,exit -F inode=5\n", false, false},
		{"deleted", "-a never,exit -S all\n-D\n" + both, true, true},
		{"the same path before and after it", neverWatch + "-a never,exit -F uid=0\n-w /etc/x -p wa -k again\n" + neverCommand, true, false},
		{"more permissions after it", neverWatch + "-a never,exit -F auid=unset\n-w /etc/x -p rwa\n" + neverCommand, false, true},
		{"64-bit before it, 32-bit after it", "-a always,exit -F arch=b64 -F path=/etc/x -F perm=wa\n-a never,exit -F arch=b64 -F uid=0\n-a always,exit -F arch=b32 -F path=/etc/x -F perm=wa\n", true, false},

		{"a program that is not there", "-a never,exit -F arch=b64 -S all -F exe=/usr/bin/vmtoolsd\n" + both, true, true},
		{"a program that is there", "-a never,exit -F exe=/usr/bin/bash\n" + both, false, false},
		{"all but a program that is not there", "-a never,exit -F exe!=/usr/bin/vmtoolsd\n" + both, false, false},
		{"a program that can come with the boot", "-i\n-a never,exit -F exe=/run/agent/bin\n" + both, false, false},

		{"a type of SELinux, without it", "-i\n-a never,exit -F subj_type=crond_t\n" + both, true, true},
		{"a user of SELinux, which Smack has too", "-i\n-a never,exit -F subj_user=x\n" + both, false, false},

		{"excluded: messages of sudo", "-i\n" + both + "-a always,exclude -F msgtype=USER_CMD -F exe=/usr/bin/bash\n", true, true},
		{"excluded: one user", "-i\n" + both + "-a always,exclude -F auid=1000\n", false, false},
		{"excluded: nobody logged in", "-i\n" + both + "-a never,exclude -F auid=unset\n", false, true},
		{"excluded: the paths", both + "-a always,exclude -F msgtype=PATH\n", false, false},
		{"excluded: the paths, nobody logged in, which not every kernel asks for", "-i\n" + both + "-a always,exclude -F msgtype=PATH -F auid=unset\n", false, false},
		{"excluded: a range", both + "-a always,exclude -F msgtype>=1300\n", false, false},
		{"excluded: a program that is not there", "-i\n" + both + "-a always,exclude -F exe=/usr/bin/vmtoolsd\n", true, true},
		{"excluded: a type, which the kernel passes over there", both + "-i\n-a always,exclude -F msgtype=SYSCALL -F subj_type=crond_t\n", false, false},

		{"-i, and a user that is not there", "-i\n-a never,exit -F arch=b64 -S adjtimex -F uid=chrony\n" + both, true, true},
		{"-i, and a system call that is not there", "-i\n-a never,exit -F arch=b64 -S nosuch\n" + both, false, true},
		{"-i, and rules that count for no path", "-i\n-a always,exit -S nosuch\n-a always,exit -S nosuch -F dir=/run/x -F perm=wa\n" + both, true, true},

		// An event can be about a file in the directory and about the one of the rule: a script in /dev/shm with #!/usr/bin/z.
		{"a directory", "-a never,exit -F dir=/etc/y\n" + both, false, false},
		{"a directory, nobody logged in", "-a never,exit -F dir=/etc/y -F auid=unset\n" + both, false, true},
		{"a directory, after them", both + "-a never,exit -F dir=/etc/y\n", true, true},
		{"a link to a directory, which has nothing in it", "-a never,exit -F dir=/bin\n" + both, true, true},
		{"-i, and a directory that comes with the boot", "-i\n-a never,exit -F arch=b64 -F dir=/dev/shm/\n" + both, false, false},
		{"-i, and a directory that comes with the boot, after them", "-i\n" + both + "-a never,exit -F dir=/dev/shm/\n-a never,exit -F dir=/var/run/lvm/\n", true, true},
	} {
		got := auditFacts(t, neverFS(t, tc.rules), true)
		a := got.Value.(*Audit)
		if !got.Complete {
			t.Errorf("%s: incomplete: %v", tc.name, got.Skipped)
			continue
		}
		if known := !slices.Contains(got.Unknown, "paths./etc/x"); known != tc.watch || known != (a.Paths["/etc/x"].Perms != "") {
			t.Errorf("%s: the watch is known: %v, %+v, %v", tc.name, known, a.Paths, got.Unknown)
		}
		if !strings.Contains(tc.rules, "/usr/bin/z") {
			continue
		}
		if known := !slices.Contains(got.Unknown, "user_paths./usr/bin/z"); known != tc.command || known != (a.UserPaths["/usr/bin/z"].Perms == "x") || known == slices.Contains(got.Unknown, "paths./usr/bin/z") {
			t.Errorf("%s: the command is known: %v, %+v, %v", tc.name, known, a.UserPaths, got.Unknown)
		}
		if (len(got.Unknown) == 0) != (len(got.Skipped) == 0) || strings.Contains(strings.Join(got.Skipped, ""), "bash") {
			t.Errorf("%s: %v because of %v", tc.name, got.Unknown, got.Skipped)
		}
	}
}

// What stays unknown for all paths: rules that may stop auditctl, and a path or a file system that is not known.
func TestAuditRuleThatMaySpareIncomplete(t *testing.T) {
	t.Parallel()
	for _, rules := range []string{
		"-a never,exit -F arch=b64 -S adjtimex -F uid=chrony\n",
		"-c\n-a never,exit -F arch=b64 -S adjtimex -F uid=chrony\n",
		"-a never,exit -F dir=/dev/shm/\n",
		"-i\n-a never,exit -F path=/run/x/y\n",
		"-i\n-a never,exit -F path=/etc/y -F uid=nosuch\n",
		"-i\n-a always,exit -F path=/etc/y -F perm=wa -F auid>=1000 -F auid!=unset -F key=" + strings.Repeat("k", 257) + "\n",
		"-i\n-a always,exit -F dir=/run/x -F perm=wa\n",
		"-i\n-a never,task -F auid=unset\n",
		"-a always,exclude -F auid=unset\n",
		"-i\n-a always,exclude -F msgtype=UNKNOWN[1300]\n", // the number of SYSCALL
		"-a always,exclude -F msgtype=USER_CMD -F exe=/usr/bin/bash\n",
		"-a never,exit -F uid=0\n-w /etc/x.perms -p wa\n",
	} {
		if got := auditFacts(t, neverFS(t, rules+neverWatch), true); got.Complete {
			t.Errorf("%q: %+v", rules, got)
		}
	}
}

// A policy of SELinux, or one that cannot be looked for, makes a filter by type count. So does a program in a directory that can be a
// file system that is not mounted under --root.
func TestAuditNeverRuleOfAnotherHost(t *testing.T) {
	t.Parallel()
	const cron, tools = "-i\n-a never,exit -F subj_type=crond_t\n" + neverWatch, "-a never,exit -F exe=/opt/tools/agent\n" + neverWatch
	for _, tc := range []struct {
		name, rules string
		live        bool
		change      func(m *hostfs.MemFS)
		known       bool
	}{
		{"no directory", cron, true, func(*hostfs.MemFS) {}, true},
		{"a directory without a policy", cron, true, func(m *hostfs.MemFS) { m.AddFile("/etc/selinux/semanage.conf", "", 0o644, 0, 0) }, true},
		{"a policy", cron, true, func(m *hostfs.MemFS) { m.AddFile("/etc/selinux/targeted/policy/policy.33", "", 0o644, 0, 0) }, false},
		{"a directory that cannot be read", cron, true, func(m *hostfs.MemFS) { m.SetError("/etc/selinux", hostfs.ErrUnsafeSymlink) }, false},
		{"an empty directory", tools, true, func(m *hostfs.MemFS) { m.AddDir("/opt/tools", 0o755, 0, 0) }, true},
		{"an empty directory under --root", tools, false, func(m *hostfs.MemFS) { m.AddDir("/opt/tools", 0o755, 0, 0) }, false},
		{"another program under --root", tools, false, func(m *hostfs.MemFS) { m.AddFile("/opt/tools/other", "", 0o755, 0, 0) }, true},
		{"a directory of a user", tools, true, func(m *hostfs.MemFS) { m.AddDir("/opt/tools", 0o755, 1000, 0) }, false},
		{"a directory that a group can write to", tools, true, func(m *hostfs.MemFS) { m.AddDir("/opt/tools", 0o775, 0, 50) }, false},
		{"a directory in one of a user", tools, true, func(m *hostfs.MemFS) { m.AddDir("/opt", 0o755, 1000, 0).AddDir("/opt/tools", 0o755, 0, 0) }, false},
		{"/run, which the boot fills", strings.Replace(tools, "/opt/tools", "/run", 1), true, func(*hostfs.MemFS) {}, false},
		{"/tmp", strings.Replace(tools, "/opt/tools", "/tmp", 1), true, func(m *hostfs.MemFS) { m.AddDir("/tmp", 0o1777, 0, 0) }, false},
		{"the program is a link to nothing", tools, true, func(m *hostfs.MemFS) { m.AddDir("/opt/tools", 0o755, 0, 0).AddSymlink("/opt/tools/agent", "gone") }, false},
	} {
		m := neverFS(t, tc.rules).AddFile("/etc/selinux.txt", "", 0o644, 0, 0)
		tc.change(m)
		got := auditFacts(t, m, tc.live)
		if known := len(got.Unknown) == 0; !got.Complete || known != tc.known || known != (got.Value.(*Audit).Paths["/etc/x"].Perms == "wa") {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}

// One such rule leaves the verdicts of the paths that it is not about: PASS with a rule, FAIL without one, and ERROR with the rule that is to
// blame only for the path whose events it may keep out.
func TestAuditNeverRuleVerdicts(t *testing.T) {
	t.Parallel()
	const rules = "-a always,exit -F path=/usr/bin/passwd -F perm=x -F auid>=1000 -F auid!=unset\n-a never,exit -F auid=unset\n" +
		"-a always,exit -F path=/usr/bin/chage -F perm=x -F auid>=1000 -F auid!=unset\n-w /etc/shadow -p wa\n"
	for profile, system := range map[string]struct{ fixture, release string }{
		"stig-ubuntu2204": {"ubuntu-22.04", "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"22.04\"\n"},
		"stig-rhel9":      {"rocky-9", "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.6\"\n"},
	} {
		m := auditdFS(t, system.fixture, map[string]string{"/etc/audit/rules.d/a.rules": rules}).AddFile("/etc/os-release", system.release, 0o644, 0, 0).
			AddFile("/var/log/audit/audit.log", "", 0o600, 0, 0)
		res, err := builtinEngine(t).Scan(t.Context(), hostfs.NewTestHost(m, nil, false), engine.Options{Profile: profile})
		if err != nil {
			t.Fatal(err)
		}
		got, counts := map[any]engine.CheckResult{}, map[engine.Status]int{}
		for _, c := range res.Checks {
			if strings.HasPrefix(c.ID, "audit.") {
				got[c.Params["path"]] = c
				counts[c.Status]++
			}
		}
		for path, want := range map[string]engine.Status{"/usr/bin/passwd": engine.StatusPass, "/usr/bin/chage": engine.StatusPass, "/usr/bin/chsh": engine.StatusFail, "/etc/passwd": engine.StatusFail, "/etc/shadow": engine.StatusError} {
			if got[path].Status != want {
				t.Errorf("%s, %s: %s (%s), want %s", profile, path, got[path].Status, got[path].Reason, want)
			}
		}
		if counts[engine.StatusError] != 1 || got["/etc/shadow"].Reason != "audit.paths./etc/shadow: not determined (/etc/audit/rules.d/a.rules:2: a never rule before the rule for a path may keep events of it out of the log)" {
			t.Errorf("%s: %v, %q", profile, counts, got["/etc/shadow"].Reason)
		}
	}
}

// Without -i auditctl stops at a filter by a label when the kernel has SELinux and no policy, so nothing after it is known to be loaded.
func TestAuditRuleByLabelWithoutPolicy(t *testing.T) {
	t.Parallel()
	const (
		chrony  = "-a never,exit -F arch=b64 -S adjtimex -F auid=unset -F uid=root -F subj_type=chronyd_t\n"
		on, off = "nodev\tselinuxfs\n", "nodev\tsysfs\n"
	)
	for _, tc := range []struct {
		name, rules string
		config      string // SELINUX of /etc/selinux/config
		policy      bool
		filesystems string // of the running kernel, "" under --root
		known       bool
	}{
		{"enforcing", chrony, "enforcing", true, on, true},
		{"permissive, under --root", chrony, "permissive", true, "", true},
		{"disabled", chrony, "disabled", true, on, false},
		{"disabled, under --root", chrony, "disabled", true, "", false},
		{"disabled, and the kernel has it off", chrony, "disabled", true, off, true},
		{"disabled, after -i", "-i\n" + chrony, "disabled", true, on, true},
		{"disabled, after -c", "-c\n" + chrony, "disabled", true, on, false},
		{"an always rule", "-a always,exit -S all -F obj_type=shadow_t\n", "disabled", true, on, false},
		{"a rule for messages", "-a never,user -F subj_type=crond_t\n", "disabled", true, on, false},
		{"a level", "-a always,exit -S all -F obj_lev_low=s0\n", "disabled", true, on, false},
		{"no label", "-a always,exit -S all -F obj_uid=0\n", "disabled", true, on, true},
		{"no policy", chrony, "enforcing", false, on, false},
		{"Ubuntu", chrony, "", false, off, true},
		{"Ubuntu with SELinux in the kernel", chrony, "", false, on, false},
		{"Ubuntu under --root", chrony, "", false, "", false},
		{"no mode", chrony, "", true, on, false},
	} {
		m := neverFS(t, tc.rules+neverWatch).AddDir("/sys/module", 0o755, 0, 0)
		if tc.config != "" {
			m.AddFile("/etc/selinux/config", "SELINUX="+tc.config+"\nSELINUXTYPE=targeted\n", 0o644, 0, 0)
		}
		if tc.policy {
			m.AddDir("/etc/selinux/targeted/policy", 0o755, 0, 0)
		}
		if tc.filesystems != "" {
			m.AddFile("/proc/filesystems", tc.filesystems, 0o444, 0, 0)
		}
		got := auditFacts(t, m, tc.filesystems != "")
		if got.Complete != tc.known || got.Complete && got.Value.(*Audit).Paths["/etc/x"].Perms != "wa" {
			t.Errorf("%s: %+v, %+v", tc.name, got, got.Value)
		}
	}
}
