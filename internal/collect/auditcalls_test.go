package collect

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// callsFS is a host of Enterprise Linux 9 with a policy of SELinux and a kernel that knows it, for a machine.
func callsFS(t *testing.T, machine byte, rules string) *hostfs.MemFS {
	t.Helper()
	m := auditPrograms(auditdFS(t, "rocky-9", map[string]string{"/etc/audit/rules.d/stig.rules": rules}), machine)
	return m.AddFile("/etc/selinux/config", "SELINUX=enforcing\nSELINUXTYPE=targeted\n", 0o644, 0, 0).
		AddFile("/etc/selinux/targeted/policy/policy.33", "", 0o644, 0, 0).AddDir("/usr/libexec/openssh", 0o755, 0, 0).AddFile("/usr/bin/bash", "", 0o755, 0, 0)
}

// callsOf returns the answers as "yes", "no" and "?" for one that is not known.
func callsOf(t *testing.T, m *hostfs.MemFS) (map[string]string, *Audit, []string) {
	t.Helper()
	got := auditFacts(t, m, false)
	a, out := got.Value.(*Audit), map[string]string{}
	if !got.Complete {
		return nil, a, got.Skipped
	}
	for key := range auditCalls {
		_, known := a.Calls[key]
		if known == slices.Contains(got.Unknown, "calls."+key) {
			t.Fatalf("%s: known %v, unknown %v", key, known, got.Unknown)
		}
		out[key] = "?"
		if known {
			out[key] = a.Calls[key].Value
		}
		if s := a.Calls[key]; known && (s.Source == "" || !s.Explicit) {
			t.Errorf("%s: %+v", key, s)
		}
	}
	return out, a, got.Skipped
}

func stigRules(t *testing.T) string {
	t.Helper()
	data, err := fixtureFS(t, "audit/stig-rhel-9").ReadFile("/etc/audit/rules.d/stig.rules")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// All rules of the fix texts together are what every group asks for, and each line that is taken away leaves one group without a rule.
func TestAuditCallsOfTheStig(t *testing.T) {
	t.Parallel()
	rules := stigRules(t)
	calls, a, skipped := callsOf(t, callsFS(t, machineX86, rules))
	for key, v := range calls {
		if v != "yes" {
			t.Errorf("%s: %s, %+v %v", key, v, a.Calls[key], skipped)
		}
	}
	if len(calls) != len(auditCalls) || a.Settings[auditFailure].Value != "2" || a.Settings[auditLocked].Value != "yes" || a.Settings[auditLoginUID].Value != "yes" {
		t.Errorf("%v, %+v %v", calls, a.Settings, skipped)
	}
	n := 0
	for line := range strings.Lines(rules) {
		if !strings.Contains(line, " -S ") {
			continue
		}
		n++
		calls, a, _ := callsOf(t, callsFS(t, machineX86, strings.Replace(rules, line, "", 1)))
		var missing []string
		for key, v := range calls {
			if v != "yes" {
				missing = append(missing, key)
			}
		}
		arch := "64-bit"
		if strings.Contains(line, "arch=b32") {
			arch = "32-bit"
		}
		if len(missing) != 1 || calls[missing[0]] != "no" || !strings.Contains(a.Calls[missing[0]].Source, arch) {
			t.Errorf("without %s: %v %+v", strings.TrimSpace(line), missing, a.Calls)
		}
	}
	if n != 29 {
		t.Errorf("%d rules for system calls", n)
	}
	// The rules of the packages have none of it.
	calls, a, _ = callsOf(t, callsFS(t, machineX86, ""))
	for key, v := range calls {
		if v != "no" {
			t.Errorf("as installed, %s: %+v", key, a.Calls[key])
		}
	}
	if a.Settings[auditFailure].Value != "1" || a.Settings[auditLocked].Value != "no" || a.Settings[auditLoginUID].Value != "no" {
		t.Errorf("as installed: %+v", a.Settings)
	}
}

// 64-bit ARM has no chmod, open or unlink for its own programs: a rule that names them stops auditctl, and none is needed for them.
func TestAuditCallsOnARM(t *testing.T) {
	t.Parallel()
	const users = " -F auid>=1000 -F auid!=unset\n"
	rules := "-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat" + users + "-a always,exit -F arch=b64 -S fchmod,fchmodat" + users +
		"-a always,exit -F arch=b32 -S umount" + users + "-a always,exit -F arch=b64 -S renameat,unlinkat" + users
	calls, a, skipped := callsOf(t, callsFS(t, machineARM, rules))
	if calls["chmod"] != "yes" || calls["umount"] != "yes" || calls["delete"] != "no" || calls["umount2"] != "no" {
		t.Errorf("%+v %v", a.Calls, skipped)
	}
	if calls, _, skipped := callsOf(t, callsFS(t, machineX86, rules)); calls["chmod"] != "no" || calls["umount"] != "yes" {
		t.Errorf("x86: %v %v", calls, skipped)
	}
	if calls, a, _ := callsOf(t, callsFS(t, machineARM, stigRules(t))); calls != nil {
		t.Errorf("the rules of the STIG as they are: %+v", a.Calls)
	}
	if calls, a, _ := callsOf(t, callsFS(t, machineARM, "-i\n"+stigRules(t))); calls["chmod"] != "?" || calls["module-load"] != "yes" {
		t.Errorf("the same after -i: %v %+v", calls, a.Calls)
	}
	m := callsFS(t, machineX86, rules).AddFile("/usr/sbin/auditctl", "#!/bin/sh\n", 0o755, 0, 0) // the machine is not known
	if calls, a, _ := callsOf(t, m); calls["chmod"] != "?" || calls["umount"] != "yes" {
		t.Errorf("another machine: %v %+v", calls, a.Calls)
	}
}

func TestAuditCallForms(t *testing.T) {
	t.Parallel()
	const users = " -F auid>=1000 -F auid!=unset"
	both := func(rule string) string {
		return strings.ReplaceAll(rule, "ARCH", "b64") + "\n" + strings.ReplaceAll(rule, "ARCH", "b32") + "\n"
	}
	umount2 := both("-a always,exit -F arch=ARCH -S umount2" + users)
	for _, tc := range []struct{ name, rules, group, want string }{
		{"as the STIG has it", umount2, "umount2", "yes"},
		{"a comment", "#" + strings.ReplaceAll(umount2, "\n", "\n#") + "\n", "umount2", "no"},
		{"exit,always", both("-a exit,always -F arch=ARCH -S umount2" + users), "umount2", "yes"},
		{"-A", both("-A always,exit -F arch=ARCH -S umount2" + users), "umount2", "yes"},
		{"-1", both("-a always,exit -F arch=ARCH -S umount2 -F auid>=1000 -F auid!=-1 -F key=k"), "umount2", "yes"},
		{"4294967295", both("-a always,exit -F arch=ARCH -S umount2 -F auid!=4294967295 -F auid>=1000 -k k"), "umount2", "yes"},
		{"loginuid", both("-a always,exit -F arch=ARCH -S umount2 -F loginuid>=1000 -F auid!=-1"), "umount2", "yes"},
		{"auid>999", both("-a always,exit -F arch=ARCH -S umount2 -F auid>999 -F auid!=-1"), "umount2", "yes"},
		{"auid>=500", both("-a always,exit -F arch=ARCH -S umount2 -F auid>=500 -F auid!=-1"), "umount2", "yes"},
		{"auid>=1001", both("-a always,exit -F arch=ARCH -S umount2 -F auid>=1001 -F auid!=-1"), "umount2", "no"},
		{"auid>1000", both("-a always,exit -F arch=ARCH -S umount2 -F auid>1000 -F auid!=-1"), "umount2", "no"},
		{"auid<=60000", both("-a always,exit -F arch=ARCH -S umount2 -F auid>=1000 -F auid<=60000"), "umount2", "no"},
		{"auid<4294967295", both("-a always,exit -F arch=ARCH -S umount2 -F auid>=1000 -F auid<4294967295"), "umount2", "?!"},
		{"auid=1000", both("-a always,exit -F arch=ARCH -S umount2 -F auid=1000"), "umount2", "no"},
		{"auid!=1000", both("-a always,exit -F arch=ARCH -S umount2 -F auid!=1000"), "umount2", "no"},
		{"auid=0", both("-a always,exit -F arch=ARCH -S umount2 -F auid=0"), "umount2", "no"},
		{"without the auid filters", both("-a always,exit -F arch=ARCH -S umount2"), "umount2", "yes"},
		{"without auid!=unset", both("-a always,exit -F arch=ARCH -S umount2 -F auid>=1000"), "umount2", "yes"},
		{"no arch", "-a always,exit -S umount2" + users + "\n", "umount2", "no"},
		{"no arch, and one for b32", "-a always,exit -S umount2" + users + "\n-a always,exit -F arch=b32 -S umount2" + users + "\n", "umount2", "yes"},
		{"all calls, no arch", "-a always,exit -S all" + users + "\n", "umount2", "yes"},
		{"no -S is all calls", "-a always,exit" + users + "\n", "umount2", "yes"},
		{"arch!=b64 is b32", "-a always,exit -F arch!=b64 -S all" + users + "\n-a always,exit -F arch=b64 -S umount2" + users + "\n", "umount2", "yes"},
		{"arch!= has the numbers of the other calls", "-a always,exit -F arch!=b32 -S umount2" + users + "\n-a always,exit -F arch=b32 -S umount2" + users + "\n", "umount2", "no"},
		{"the names of the machines", "-a always,exit -F arch=x86_64 -S umount2" + users + "\n-a always,exit -F arch=i386 -S umount2" + users + "\n", "umount2", "yes"},
		{"b64 alone", "-a always,exit -F arch=b64 -S umount2" + users + "\n", "umount2", "no"},
		{"b32 alone", "-a always,exit -F arch=b32 -S umount2" + users + "\n", "umount2", "no"},
		{"b32 alone, for a call that 64-bit programs do not have", "-a always,exit -F arch=b32 -S umount" + users + "\n", "umount", "yes"},
		{"by its name, and another by its number", both("-a always,exit -F arch=ARCH -S umount2,435" + users), "umount2", "yes"},
		{"by its number", both("-a always,exit -F arch=ARCH -S 166" + users), "umount2", "no"},
		{"only one that worked", both("-a always,exit -F arch=ARCH -S umount2 -F success=1" + users), "umount2", "no"},
		{"only one that failed", both("-a always,exit -F arch=ARCH -S umount2 -F exit=-EPERM" + users), "umount2", "no"},
		{"one user", both("-a always,exit -F arch=ARCH -S umount2 -F uid=0" + users), "umount2", "no"},
		{"one program", both("-a always,exit -F arch=ARCH -S umount2 -F exe=/usr/bin/bash" + users), "umount2", "no"},
		{"one directory", both("-a always,exit -F arch=ARCH -S umount2 -F dir=/etc/y" + users), "umount2", "no"},
		{"a permission", both("-a always,exit -F arch=ARCH -S umount2 -F perm=wa" + users), "umount2", "no"},
		{"another list", "-a always,user" + users + "\n", "umount2", "no"},
		{"deleted", "-w /etc/x -p wa\n", "umount2", "no"},

		{"several -S", both("-a always,exit -F arch=ARCH -S chmod -S fchmod -S fchmodat" + users), "chmod", "yes"},
		{"several rules", both("-a always,exit -F arch=ARCH -S chmod"+users) + both("-a always,exit -F arch=ARCH -S fchmodat,fchmod"+users), "chmod", "yes"},
		{"one call is missing", both("-a always,exit -F arch=ARCH -S chmod,fchmod" + users), "chmod", "no"},
		{"one call is missing for b32", "-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat" + users + "\n-a always,exit -F arch=b32 -S chmod,fchmod" + users + "\n", "chmod", "no"},

		{"xattr for users alone", both("-a always,exit -F arch=ARCH -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr" + users), "xattr", "no"},
		{"xattr for all", both("-a always,exit -F arch=ARCH -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr"), "xattr", "yes"},
		{"root by name", both("-a always,exit -F arch=ARCH -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr"+users) + both("-a always,exit -F arch=ARCH -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid=root"), "xattr", "yes"},

		{"denied, by number", both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit=-1"+users) + both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit=-13"+users), "denied-access", "yes"},
		{"EPERM alone", both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit=-EPERM" + users), "denied-access", "no"},
		{"the errors without their sign", both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit=EPERM"+users) + both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit=EACCES"+users), "denied-access", "no"},
		{"denied, by the number that success is not", both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit=-EPERM -F success<1"+users) + both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F success<1 -F exit=-EACCES"+users), "denied-access", "no"},
		{"another error", both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit=-ENOENT" + users), "denied-access", "no"},
		{"denied, and failed, which it is", both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit=-EPERM -F success=0"+users) + both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F success!=1 -F exit=-EACCES"+users), "denied-access", "yes"},
		{"all that fails, without the lines that the STIG asks for", both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F success=0" + users), "denied-access", "no"},

		{"elevated", both("-a always,exit -F arch=ARCH -S execve -C uid!=euid -F euid=0") + both("-a always,exit -F arch=ARCH -S execve -C egid!=gid -F egid=0"), "elevated", "yes"},
		{"by the user ID alone", both("-a always,exit -F arch=ARCH -S execve -C uid!=euid -F euid=0"), "elevated", "no"},
		{"the other way round", both("-a always,exit -F arch=ARCH -S execve -C uid=euid -F euid=0") + both("-a always,exit -F arch=ARCH -S execve -C gid!=egid -F egid=0"), "elevated", "no"},
		{"for users who logged in only", both("-a always,exit -F arch=ARCH -S execve -C uid!=euid -F euid=0"+users) + both("-a always,exit -F arch=ARCH -S execve -C gid!=egid -F egid=0"+users), "elevated", "no"},
		{"every program, without the lines that the STIG asks for", both("-a always,exit -F arch=ARCH -S execve"), "elevated", "no"},

		{"cron as root alone", both("-a always,exit -F arch=ARCH -S execve -F subj_type=crond_t -F euid=0"), "cron", "no"},
		{"cron", both("-a always,exit -F arch=ARCH -S execve -F subj_type=crond_t"), "cron", "yes"},
		{"another type", both("-a always,exit -F arch=ARCH -S execve -F subj_type=sshd_t"), "cron", "no"},

		// Another operator or value than the STIG's counts when all of its events pass, and only then.
		{"denied: every error, which has both", both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit!=0" + users), "denied-access", "yes"},
		{"denied: every number of an error, as they are the highest", both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit>0" + users), "denied-access", "yes"},
		{"denied: all but EPERM", both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit!=-EPERM" + users), "denied-access", "no"},
		{"denied: all but EACCES", both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit!=-13" + users), "denied-access", "no"},
		{"denied: no number is below 0 for the kernel", both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit<0" + users), "denied-access", "no"},
		{"denied: what works", both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit=0" + users), "denied-access", "no"},
		{"denied: EACCES and above it, which EPERM is", both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit>=-13" + users), "denied-access", "yes"},
		{"denied: above EACCES", both("-a always,exit -F arch=ARCH -S truncate,ftruncate,creat,open,openat,open_by_handle_at -F exit>-13" + users), "denied-access", "no"},
		{"elevated: up to 999", both("-a always,exit -F arch=ARCH -S execve -C uid!=euid -F euid<1000") + both("-a always,exit -F arch=ARCH -S execve -C gid!=egid -F egid<1000"), "elevated", "yes"},
		{"elevated: below 1", both("-a always,exit -F arch=ARCH -S execve -C uid!=euid -F euid<1") + both("-a always,exit -F arch=ARCH -S execve -C gid!=egid -F egid<1"), "elevated", "yes"},
		{"elevated: but root", both("-a always,exit -F arch=ARCH -S execve -C uid!=euid -F euid!=0") + both("-a always,exit -F arch=ARCH -S execve -C gid!=egid -F egid!=0"), "elevated", "no"},
		{"elevated: above 0", both("-a always,exit -F arch=ARCH -S execve -C uid!=euid -F euid>0") + both("-a always,exit -F arch=ARCH -S execve -C gid!=egid -F egid>0"), "elevated", "no"},
		{"elevated: below 0", both("-a always,exit -F arch=ARCH -S execve -C uid!=euid -F euid<0") + both("-a always,exit -F arch=ARCH -S execve -C gid!=egid -F egid<0"), "elevated", "no"},
		{"elevated: another user", both("-a always,exit -F arch=ARCH -S execve -C uid!=euid -F euid=1000") + both("-a always,exit -F arch=ARCH -S execve -C gid!=egid -F egid=1000"), "elevated", "no"},
		{"elevated: one of the two", both("-a always,exit -F arch=ARCH -S execve -C uid!=euid -F euid<1000") + both("-a always,exit -F arch=ARCH -S execve -C gid!=egid -F egid>0"), "elevated", "no"},
		{"every type but another one", both("-a always,exit -F arch=ARCH -S execve -F subj_type!=sshd_t"), "cron", "yes"},
		{"every type but that of cron", both("-a always,exit -F arch=ARCH -S execve -F subj_type!=crond_t"), "cron", "no"},

		{"auditctl stops before it", "-w /etc/x -p wa\n-w /etc/x -p wa\n" + umount2, "umount2", "no"},
		{"auditctl stops after it", umount2 + "-w /etc/x -p wa\n-w /etc/x -p wa\n", "umount2", "yes"},
		{"it is in a file after -e 2", "-e 2\n" + umount2, "umount2", "yes"},
		{"-a task,never", umount2 + "-a task,never\n", "umount2", "no"},
		{"-e 0", umount2 + "-e 0\n", "umount2", "no"},
	} {
		calls, a, skipped := callsOf(t, callsFS(t, machineX86, tc.rules))
		if tc.want == "?!" { // a value that auditctl may refuse
			if calls != nil {
				t.Errorf("%s: %+v", tc.name, a.Calls[tc.group])
			}
			continue
		}
		if calls[tc.group] != tc.want {
			t.Errorf("%s: %q, want %q: %+v %v", tc.name, calls[tc.group], tc.want, a.Calls[tc.group], skipped)
		}
	}
}

// A never rule counts in its place, and only for the events that it can match.
func TestAuditCallsAndNeverRules(t *testing.T) {
	t.Parallel()
	const (
		users = " -F auid>=1000 -F auid!=unset\n"
		rules = "-a always,exit -F arch=b64 -S umount2" + users + "-a always,exit -F arch=b32 -S umount2" + users
	)
	for _, tc := range []struct{ name, rules, want string }{
		{"the clock", "-a never,exit -F arch=b64 -S adjtimex -F auid=unset -F uid=root\n" + rules, "yes"},
		{"another call", "-a never,exit -F arch=b64 -S openat\n" + rules, "yes"},
		{"another call, no arch: it is another number for 32-bit programs", "-a never,exit -S openat\n" + rules, "?"},
		{"the numbers of other calls, by arch!=", "-a never,exit -F arch!=b64 -S getpeername\n" + rules, "?"},
		{"nobody logged in", "-a never,exit -F auid=unset\n" + rules, "yes"},
		{"system users", "-a never,exit -F auid<1000\n" + rules, "yes"},
		{"one user", "-a never,exit -F auid=1000\n" + rules, "?"},
		{"one program", "-a never,exit -F arch=b64 -S umount2 -F exe=/usr/bin/bash\n" + rules, "?"},
		{"a program that is not there", "-a never,exit -F arch=b64 -S umount2 -F exe=/usr/bin/gone\n" + rules, "yes"},
		{"a path", "-a never,exit -F path=/etc/x\n" + rules, "?"},
		{"a directory", "-a never,exit -F dir=/etc/y\n" + rules, "?"},
		{"running programs of a directory", "-a never,exit -F dir=/etc/y -F perm=x\n" + rules, "yes"},
		{"all of it", "-a never,exit -F arch=b32 -S umount2\n" + rules, "no"},
		{"all of the calls of these users", "-a never,exit -F auid>=1000\n" + rules, "no"},
		{"after them", rules + "-a never,exit -F arch=b32 -S umount2\n-a never,exit -F auid=1000\n", "yes"},
		{"after them, but -A", rules + "-A never,exit -F arch=b32 -S umount2\n", "no"},
		{"after them, but -A, for one user", rules + "-A never,exit -F auid=1000\n", "?"},
		{"before them, and they have -A", "-a never,exit -S all\n" + strings.ReplaceAll(rules, "-a always", "-A always"), "yes"},
		{"after a wider rule", "-a always,exit -S all\n-a never,exit -S all\n" + rules, "yes"},
		{"deleted by the file", "-D\n" + rules, "yes"},
		{"-i, and a type of SELinux", "-i\n-a never,exit -F subj_type=crond_t\n" + rules, "?"},
		{"-i, and a rule that may not be loaded", "-i\n-a never,exit -F arch=b64 -S umount2 -F uid=nobody2\n" + rules, "?"},
		{"-i, and it may not be loaded itself", "-i\n" + strings.ReplaceAll(rules, "umount2", "umount2,nosuch"), "?"},
		{"-i, and the same without it", "-i\n" + strings.ReplaceAll(rules, "umount2", "umount2,nosuch") + rules, "yes"},
		{"-i, it may not be loaded, and a never rule for all comes next", "-i\n" + strings.ReplaceAll(rules, "umount2", "umount2,nosuch") + "-a never,exit -S all\n" + rules, "?"},
		{"excluded: a harmless kind", "-a always,exclude -F msgtype=CWD\n" + rules, "yes"},
		{"excluded: the arguments of programs, which this has not", rules + "-a always,exclude -F msgtype=EXECVE\n", "yes"},
		{"excluded: the records of the calls", rules + "-a always,exclude -F msgtype=SYSCALL\n", "?"},
		{"excluded: one user", "-i\n" + rules + "-a always,exclude -F auid=1000\n", "?"},
		{"excluded: nobody logged in", "-i\n" + rules + "-a always,exclude -F auid=unset\n", "yes"},
	} {
		calls, a, skipped := callsOf(t, callsFS(t, machineX86, tc.rules))
		if calls["umount2"] != tc.want {
			t.Errorf("%s: %q, want %q: %+v %v", tc.name, calls["umount2"], tc.want, a.Calls["umount2"], skipped)
		}
		if tc.want == "?" && len(skipped) == 0 {
			t.Errorf("%s: no reason", tc.name)
		}
		if calls["chown"] != "no" && !strings.Contains(tc.rules, "-a always,exit -S all") {
			t.Errorf("%s: a group without a rule is %q", tc.name, calls["chown"])
		}
	}
}

// With a policy on the disk, but a kernel that was started with selinux=0, the rule is loaded and matches nothing.
func TestAuditCronWithoutSelinux(t *testing.T) {
	t.Parallel()
	const rules = "-a always,exit -F arch=b64 -S execve -F subj_type=crond_t\n-a always,exit -F arch=b32 -S execve -F subj_type=crond_t\n"
	for filesystems, want := range map[string]string{"nodev\tsysfs\n": "no", "nodev\tselinuxfs\n": "yes"} {
		m := callsFS(t, machineX86, rules).AddFile("/proc/filesystems", filesystems, 0o444, 0, 0).AddDir("/sys/module", 0o755, 0, 0).AddFile("/sys/fs/selinux/enforce", "1", 0o644, 0, 0)
		if got := auditFacts(t, m, true); got.Value.(*Audit).Calls["cron"].Value != want {
			t.Errorf("%q: %+v %v", filesystems, got.Value.(*Audit).Calls["cron"], got.Skipped)
		}
	}
}

// Without a policy no program has a type of SELinux, so a rule for one records nothing.
func TestAuditCronWithoutPolicy(t *testing.T) {
	t.Parallel()
	rules := map[string]string{"/etc/audit/audit.rules": "-i\n-a always,exit -S execve -F arch=b64 -F subj_type=crond_t\n"}
	rules["/etc/audit/audit.rules"] = "-i\n-a always,exit -F arch=b64 -S execve -F subj_type=crond_t\n-a always,exit -F arch=b32 -S execve -F subj_type=crond_t\n"
	m := directFS(t, rules["/etc/audit/audit.rules"])
	if a := auditFacts(t, m, false).Value.(*Audit); a.Calls["cron"].Value != "no" || !strings.Contains(a.Calls["cron"].Source, "no policy") {
		t.Errorf("%+v", a.Calls["cron"])
	}
	// With one, a kernel that may not have loaded it refuses the rule, and auditctl goes on.
	m.AddFile("/etc/selinux/targeted/policy/policy.33", "", 0o644, 0, 0)
	if got := auditFacts(t, m, false); !slices.Contains(got.Unknown, "calls.cron") {
		t.Errorf("%+v %+v", got, got.Value.(*Audit).Calls["cron"])
	}
}

func TestAuditSettings(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, rules, failure, immutable, loginuid string }{
		{"none", "-D\n", "1", "no", "no"},
		{"all", "-D\n-f 2\n--loginuid-immutable\n-e 2\n", "2", "yes", "yes"},
		{"-D comes after them", "-f 2\n--loginuid-immutable\n-D\n-e 2\n", "2", "yes", "yes"},
		{"the last -f counts", "-f 2\n-f 1\n", "1", "no", "no"},
		{"-e 1", "-e 1\n", "1", "no", "no"},
		{"a line after -e 2", "-e 2\n-w /etc/x -p wa\n", "1", "no", "no"},
		{"a comment after -e 2", "-e 2\n# end\n\n", "1", "yes", "no"},
		{"auditctl stops before them", "-f 2\n-w /etc/nosuch/x\n--loginuid-immutable\n-e 2\n", "2", "no", "no"},
		{"auditctl goes on", "-i\n-w /etc/nosuch/x\n--loginuid-immutable\n-e 2\n", "1", "yes", "yes"},
		{"turned off", "-f 2\n--loginuid-immutable\n-e 0\n", "none", "no", "no"},
	} {
		got := auditFacts(t, directFS(t, tc.rules), true)
		s := got.Value.(*Audit).Settings
		if !got.Complete || s[auditFailure].Value != tc.failure || s[auditLocked].Value != tc.immutable || s[auditLoginUID].Value != tc.loginuid {
			t.Errorf("%s: %+v %v", tc.name, s, got.Skipped)
		}
		for _, key := range slices.Collect(maps.Keys(s)) {
			if s[key].Source == "" {
				t.Errorf("%s: %s has no source", tc.name, key)
			}
		}
	}
	// augenrules puts -f first and -e last.
	a := auditFacts(t, callsFS(t, machineX86, "-e 2\n-f 2\n-w /etc/x -p wa\n--loginuid-immutable\n"), false).Value.(*Audit)
	if a.Settings[auditLocked].Value != "yes" || a.Settings[auditFailure].Value != "2" || a.Settings[auditLoginUID].Value != "yes" {
		t.Errorf("%+v", a.Settings)
	}
}
