package collect

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

const afterRule = "-w /etc/after -p wa\n"

// auditctl stops at a rule that is there already. What the kernel takes for the same rule was seen on Ubuntu 22.04.
func TestAuditSameRuleTwice(t *testing.T) {
	t.Parallel()
	const passwd = "-a always,exit -F path=/etc/passwd -F perm=wa -k a\n"
	for _, tc := range []struct {
		name, rules string
		stops       bool
	}{
		{"a watch", "-w /etc/passwd -p wa\n-w /etc/passwd -p wa\n", true},
		{"the permissions in another order", "-w /etc/passwd -p wa -k a\n-w /etc/passwd -p aw -k a\n", true},
		{"a watch and the same with -a", "-w /etc/passwd -p wa -k a\n" + passwd, true},
		{"with -S all", passwd + "-a exit,always -S all -F path=/etc/passwd -F perm=wa -F key=a\n", true},
		{"the key in another place", passwd + "-a always,exit -F path=/etc/passwd -F key=a -F perm=wa\n", true},
		{"-A and then -a", strings.Replace(passwd, "-a", "-A", 1) + passwd, true},
		{"a watch for a directory with and without /", "-w /etc/sudoers.d -p wa\n-w /etc/sudoers.d/ -p wa\n", true},
		{"a watch for a directory and dir=", "-w /etc/sudoers.d -p wa\n-a always,exit -F dir=/etc/sudoers.d -F perm=wa\n", true},
		{"unset and its numbers", "-a always,exit -F path=/bin/su -F perm=x -F auid>=1000 -F auid!=unset\n-a always,exit -F path=/bin/su -F perm=x -F auid>=1000 -F auid!=4294967295\n", true},
		{"the system calls in another order", "-a always,exit -F arch=b64 -S openat,unlinkat -S openat -k x\n-a always,exit -F arch=b64 -S unlinkat,openat -k x\n", true},
		{"a comparison the other way round", "-a always,exit -S all -C uid!=euid\n-a always,exit -S all -C euid!=uid\n", true},
		{"rules that audit no path", "-a always,exclude -F msgtype=CWD\n-a always,exclude -F msgtype=CWD\n", true},
		{"another key", "-w /etc/passwd -p wa -k a\n-w /etc/passwd -p wa -k b\n", false},
		{"other permissions", "-w /etc/passwd -p wa\n-w /etc/passwd -p w\n", false},
		{"the filters in another order", passwd + "-a always,exit -F perm=wa -F path=/etc/passwd -k a\n", false},
		{"-a and then -A", passwd + strings.Replace(passwd, "-a", "-A", 1), false},
		{"dir= with and without /", "-a always,exit -F dir=/etc/sudoers.d -F perm=wa\n-a always,exit -F dir=/etc/sudoers.d/ -F perm=wa\n", false},
		{"another name of the file", "-w /bin/su -p x\n-w /usr/bin/su -p x\n", false},
		{"for one machine and for all", passwd + "-a always,exit -F arch=b64 -F path=/etc/passwd -F perm=wa -k a\n", false},
		{"never and always for a kind of message", "-a always,exclude -F msgtype=CWD\n-a never,exclude -F msgtype=CWD\n", false},
		{"deleted in between", "-w /etc/passwd -p wa\n-D\n-w /etc/passwd -p wa\n", false},
	} {
		a, complete, skipped := auditOf(t, directFS(t, tc.rules+afterRule))
		if _, loaded := a.Paths["/etc/after"]; !complete || loaded == tc.stops || (a.Stopped != "") != tc.stops || a.Problem != "" {
			t.Errorf("%s: complete %v %v, %+v", tc.name, complete, skipped, a)
		}
	}
	a, _, _ := auditOf(t, directFS(t, "-w /etc/passwd -p wa\n-w /etc/passwd -p wa\n"+afterRule))
	if want := "/etc/audit/audit.rules:2: auditctl cannot load the rule (it is the same as /etc/audit/audit.rules:1)"; a.Stopped != want || a.Paths["/etc/passwd"].Perms != "wa" {
		t.Errorf("%+v, want stopped = %q", a, want)
	}
	// It is not known whether these are the same: the number of a name is not looked up, and versions of auditctl differ.
	for name, rules := range map[string]string{
		"a number and a name":              "-a always,exit -F uid=0 -F path=/etc/passwd\n-a always,exit -F uid=root -F path=/etc/passwd\n",
		"the system calls of a permission": "-a always,exit -F arch=b64 -F path=/etc/passwd -F perm=wa\n-a always,exit -F arch=b64 -S all -F path=/etc/passwd -F perm=wa\n",
		"a system call by its number":      "-a always,exit -F arch=b64 -S 59 -k x\n-a always,exit -F arch=b64 -S execve -k x\n",
	} {
		if a, complete, _ := auditOf(t, directFS(t, rules+afterRule)); complete {
			t.Errorf("%s: complete, %+v", name, a)
		}
	}
}

// directFS is a host where auditctl reads audit.rules as it is.
func directFS(t *testing.T, rules string) *hostfs.MemFS {
	t.Helper()
	return auditdFS(t, "ubuntu-22.04", map[string]string{
		"/etc/audit/audit.rules":                         rules,
		"/etc/systemd/system/auditd.service.d/load.conf": "[Service]\nExecStartPost=\nExecStartPost=-/sbin/auditctl -R /etc/audit/audit.rules\n",
	})
}

// A rule for a path in a directory that does not exist stops auditctl too.
func TestAuditMissingDirectory(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, rules string
		want        string // "loads", "stops" or "unknown"
	}{
		{"a watch", "-w /opt/none/x -p wa\n", "stops"},
		{"path=", "-a always,exit -F path=/opt/none/x -F perm=x\n", "stops"},
		{"dir=", "-a always,exit -F dir=/opt/none -F perm=wa\n", "stops"},
		{"a never rule", "-a never,exit -F path=/opt/none/x\n", "stops"},
		{"a file in place of the directory", "-w /opt/file/x -p wa\n", "stops"},
		{"no / at the start", "-w etc/passwd -p wa\n", "stops"},
		{"only the file is missing", "-w /opt/none -p wa\n", "loads"},
		{"dir= of a file", "-a always,exit -F dir=/opt/file -F perm=wa\n", "loads"},
		{"a link to nothing at the end", "-w /opt/link -p wa\n", "loads"},
		{"below a link to nothing", "-w /opt/link/x -p wa\n", "stops"},
		{"up and down again", "-w /etc/../etc/passwd -p wa\n", "loads"},
		{"/run, which every running system has", "-w /var/run/utmp -p wa\n", "loads"},
		{"a directory of /run", "-w /run/none/x -p wa\n", "unknown"},
		{"a directory of /tmp, which is not there itself", "-w /tmp/none/x -p wa\n", "unknown"},
		{"a program", "-a always,exit -S all -F exe=/opt/none/x\n", "stops"},
		{"a program that is not there", "-a always,exit -S all -F exe=/opt/none\n", "loads"},
		{"no / at the start of a program", "-a always,exit -S all -F exe=opt/x\n", "unknown"},
		{"a directory that cannot be looked at", "-w /opt/closed/a/x -p wa\n", "unknown"},
		{"too deep", "-w " + strings.Repeat("/..", 200) + "/etc/passwd -p wa\n", "unknown"},
		{"links in a circle", "-w /opt/circle/x -p wa\n", "unknown"},
	} {
		for _, live := range []bool{true, false} {
			m := directFS(t, tc.rules+afterRule).AddFile("/opt/file", "", 0o644, 0, 0).AddSymlink("/opt/link", "gone").AddSymlink("/opt/circle", "circle").
				SetError("/opt/closed", hostfs.ErrUnsafeSymlink)
			got := auditFacts(t, m, live)
			a := got.Value.(*Audit)
			_, loaded := a.Paths["/etc/after"]
			result := map[bool]string{true: "loads", false: "stops"}[loaded]
			if !got.Complete {
				result = "unknown"
			}
			if tc.name == "a file in place of the directory" && !live && result == "unknown" {
				continue // it is not known to be the one of the running system
			}
			if result != tc.want || loaded == (a.Stopped != "") {
				t.Errorf("%s, live %v: %s %v, want %s, %+v", tc.name, live, result, got.Skipped, tc.want, a)
			}
		}
	}
	// An empty directory can be where a file system goes that is not mounted under --root.
	m := directFS(t, "-w /srv/none/x -p wa\n"+afterRule).AddDir("/srv", 0o755, 0, 0)
	for _, live := range []bool{true, false} {
		if got := auditFacts(t, m, live); got.Complete != live {
			t.Errorf("an empty directory, live %v: %+v", live, got)
		}
	}
}

// After -i auditctl goes on, and after -c it does too and says that it failed: with audit 4 auditd does not start then.
func TestAuditGoesOnAfterErrors(t *testing.T) {
	t.Parallel()
	const twice = "-w /etc/passwd -p wa\n-w /etc/passwd -p wa\n"
	for _, tc := range []struct {
		name, rules string
		loaded      bool
		starts      bool // with audit 4, where auditd needs audit-rules.service
	}{
		{"neither", twice + afterRule, false, false},
		{"-i", "-i\n" + twice + afterRule, true, true},
		{"-c", "-c\n" + twice + afterRule, true, false},
		{"-i after the rule", twice + "-i\n" + afterRule, false, false},
		{"-i for a missing directory", "-i\n-w /opt/none/x -p wa\n" + afterRule, true, true},
		{"-c without an error", "-c\n" + afterRule, true, true},
	} {
		for _, name := range auditPackages {
			m := auditdFS(t, name, map[string]string{"/etc/audit/rules.d/a.rules": tc.rules})
			a, complete, skipped := auditOf(t, m)
			_, loaded := a.Paths["/etc/after"]
			_, before := a.Paths["/opt/none/x"]
			if !complete || loaded != tc.loaded || before || (a.Problem == "") != (tc.starts || name != "debian-13") {
				t.Errorf("%s, %s: complete %v %v, %+v", tc.name, name, complete, skipped, a)
			}
		}
	}
	if a, complete, _ := auditOf(t, directFS(t, "-i x\n"+afterRule)); complete {
		t.Errorf("-i with a word: %+v", a)
	}
}

// The kernel compares files, not the names that rules have for them. Seen with /bin/su and /usr/bin/su of a merged /usr.
func TestAuditNeverRuleForAnotherName(t *testing.T) {
	t.Parallel()
	// A never rule before the rule leaves it unknown when the never rule names a file or a directory that is followed, as one event
	// can name two files; a never rule for a link at the end does not reach it. A never rule after the rule does not matter.
	for _, tc := range []struct {
		never, always string
		before        bool // audited when the never rule comes first
	}{
		{"path=/bin/su", "/usr/bin/su", false},
		{"path=/usr/bin/su", "/bin/su", false},
		{"path=/usr/../bin/su", "/usr/bin/su", false},
		{"dir=/usr/bin", "/bin/su", false},
		{"dir=/usr", "/bin/su", false},
		{"dir=/bin/", "/usr/bin/su", false}, // the link is followed
		{"dir=/bin", "/usr/bin/su", true},   // the link itself, with nothing below it
		{"path=/bin", "/usr/bin/su", true},
		{"path=/usr/sbin/modprobe", "/sbin/modprobe", false},
		{"path=/sbin/modprobe", "/bin/kmod", true}, // a link at the end is not followed
		{"path=/bin/kmod", "/sbin/modprobe", false},
		{"path=/bin/other", "/usr/bin/su", false},
	} {
		for i, rules := range []string{
			"-a never,exit -F " + tc.never + "\n-w " + tc.always + " -p x\n",
			"-w " + tc.always + " -p x\n-a never,exit -F " + tc.never + "\n",
		} {
			m := rulesFS(map[string]string{"/etc/audit/rules.d/a.rules": rules, "/usr/bin/su": "", "/usr/bin/kmod": ""}).AddSymlink("/usr/sbin/modprobe", "../bin/kmod")
			a, complete, skipped := auditOf(t, m)
			want := i == 1 || tc.before
			if _, audited := a.Paths[tc.always]; !complete || audited != want {
				t.Errorf("%q: complete %v %v, %+v", rules, complete, skipped, a.Paths)
			}
		}
	}
	// A rule for a directory by a link to it audits the link only, and one with a never rule for something in it does not audit all.
	for rule, audited := range map[string]bool{
		"-w /srv/link -p wa": false, "-w /srv/link/ -p wa": false, "-a always,exit -F dir=/srv/link -F perm=wa": false, "-a always,exit -F dir=/srv/link/ -F perm=wa": true, "-w /srv/real -p wa": true,
		"-w /srv/real -p wa\n-a never,exit -F path=/srv/real/x": true, "-w /srv -p wa\n-a never,exit -F dir=/srv/link/": true, "-w /srv/real -p wa\n-a never,exit -F path=/srv/x": true,
	} {
		m := rulesFS(map[string]string{"/etc/audit/rules.d/a.rules": rule + "\n"}).AddDir("/srv/real", 0o755, 0, 0).AddSymlink("/srv/link", "real")
		if a, complete, skipped := auditOf(t, m); !complete || (len(a.Paths) == 1) != audited {
			t.Errorf("%q: complete %v %v, %+v", rule, complete, skipped, a.Paths)
		}
	}
	// A hard link is the same file as well; MemFS has none.
	st := &auditState{}
	st.reset()
	for i, name := range []string{"/srv/other", "/usr/bin/su"} {
		r, bad := parseAuditRule([]string{"-a", []string{"never,exit", "always,exit"}[i], "-F", "path=" + name, "-F", "perm=x"}, "f:1")
		if i == 0 {
			st.spare(r, r.events(), auditPlace{path: name, found: true, inode: [2]uint64{1, 7}})
		}
		if why := st.add(r, auditPlace{path: name, found: true, inode: [2]uint64{1, 7}}); bad != "" || why != "" {
			t.Fatal(bad, why)
		}
	}
	a := &Audit{Paths: map[string]AuditPath{}, UserPaths: map[string]AuditPath{}}
	if st.result(a, false); len(a.Paths) != 0 {
		t.Errorf("a never rule for a hard link: %+v", a)
	}
}

// Rules that auditctl refuses for their words are not read, so that a check cannot pass on the rules after them.
func TestAuditRulesWithWrongWords(t *testing.T) {
	t.Parallel()
	for _, rule := range []string{
		"-a always -F path=/etc/x", "-a always,entry -F path=/etc/x", "-a exit,exit -F path=/etc/x", "-a always,never,exit -F path=/etc/x",
		"-F path=/etc/x -a always,exit", "-a always,exit -k x -F path=/etc/x", "-a always,exit -F auid>=1000 -k x", "-a always,exit -p wa -F path=/etc/x",
		"-a always,exit -F bogus=1", "-a always,exit -F path", "-a always,exit -F path!=/etc/x", "-a always,exit -F path=/etc/x/", "-a always,exit -F path=/",
		"-a always,exit -F path=/etc/x -F path=/etc/y", "-a always,exit -F path=/etc/x -F dir=/etc/y", "-w /etc/x -p wa -F perm=r", "-w /etc/x -w /etc/y",
		"-a always,user -F path=/etc/x", "-a always,task -S all", "-w /etc/x -p wa -k " + strings.Repeat("k", 257), "-w /etc/x -p", "-f 5", "-b x", "-b", "--bogus=1",
	} {
		if a, complete, skipped := auditOf(t, rulesFS(map[string]string{"/etc/audit/rules.d/a.rules": rule + "\n"})); complete || len(skipped) == 0 {
			t.Errorf("%q: complete %v, %+v", rule, complete, a)
		}
	}
	for _, rule := range []string{"-b 8192", "-f 1", "-r 0", "--backlog_wait_time 60000", "--backlog_wait_time=0", "--loginuid-immutable", "-a always,exit -F path=/etc/x -p wa"} {
		if a, complete, skipped := auditOf(t, rulesFS(map[string]string{"/etc/audit/rules.d/a.rules": rule + "\n"})); !complete {
			t.Errorf("%q: %v, %+v", rule, skipped, a)
		}
	}
}

// auditctl stops at a name or a value that it does not know. All of these were tried on Ubuntu 22.04 (arm64); those that it takes are not
// all read, but none that it refuses.
func TestAuditValuesThatAuditctlRefuses(t *testing.T) {
	t.Parallel()
	const exit = "-a always,exit "
	for _, rule := range []string{
		exit + "-S opne", exit + "-S umount", exit + "-F arch=b64 -S chown", exit + "-F arch=b46 -S openat", exit + "-F arch>=b64 -S openat", exit + "-S 3000", exit + "-S openat,",
		exit + "-F msgtype=CWD", exit + "-F fstype=tracefs", "-a always,user -F perm=x", exit + "-F uid=nosuch -S openat", exit + "-F gid=nosuch -S openat", exit + "-F gid=-1 -S openat",
		exit + "-C foo=bar", exit + "-C uid=gid", exit + "-C uid!=uid", exit + "-C a0=a1", exit + "-C uid>=euid", exit + "-S all -F exe>/bin/su", exit + "-S all -F exe=/usr/bin/su -F exe=/usr/bin/sudo",
		exit + "-S all -F exe=/usr/bin/", exit + "-S openat -F exit=EFOO", exit + "-S openat -F success=no", exit + "-S openat -F a0=x", exit + "-S openat -F ppid=x", exit + "-S openat -F inode>5",
		exit + "-S openat -F filetype=files", exit + "-S openat -F uid&1000", exit + "-S openat -F uid&=1000", exit + "-S openat -F obj_user>x", exit + "-F key!=x -S openat",
		"-a always,exclude -F msgtype=FOO", "-a always,exclude -F euid=0", "-a always,exclude -F perm=x", "-a always,exclude -S openat", "-a never,user -F success=1", "-a never,user -S openat",
		"-a always,user -F auid>=1000 -k x", "-a always,task -F success=1", "-a always,task -S openat", "-a always,task -k x", "-a never,filesystem -F fstype=ext4", "-a never,filesystem -F uid=0",
		exit + "-S openat -F uid!=unset", exit + "-S openat -F euid=-1", exit + "-S openat -F uid=0xffffffff", exit + "-S openat -F gid=4294967295", exit + "-S openat -F auid<4294967295", exit + "-S openat -F auid>=unset",
		exit + "-F inode=5 -F path=/etc/x -F perm=wa", exit + "-F path=/etc/x -F inode=5", exit + "-S openat -F inode=5 -F inode=6",
		"-a never,filesystem -F fstype>1", "-e 3", "-e 2x", "-f 11",
		exit + "-S all,nosuch", exit + "-S nosuch,all", exit + "-S all -S nosuch", "--backlog_wait_time 60001", "--backlog_wait_time=700000", "--backlog_wait_time 60x",
		exit + "-S openat -F subj_role=x", "-a always,exclude -F subj_role=x", exit + "-S connect -F saddr_fam=2", exit + "-S openat2", "-a always,exclude -F msgtype=BPF", // without libaudit
		`-w /etc/a\ b -p wa`, `-w /etc/a\\b -p wa`, `-w /etc/ab\`, "#" + strings.Repeat("x", 6142) + "-D", strings.Repeat(" ", 6143) + "-D",
		exit + "-S openat" + strings.Repeat(" -F a0=1", 64),
	} {
		m := auditPrograms(directFS(t, rule+"\n"+afterRule), machineARM)
		if a, complete, skipped := auditOf(t, m); complete || len(skipped) != 1 {
			t.Errorf("%q: complete %v %v, %+v", rule, complete, skipped, a)
		}
	}
	for _, rule := range []string{
		exit + "-F arch=b32 -S chown,open,umount2,stime", exit + "-F arch=b32 -S umount", exit + "-F arch=aarch64 -S openat", exit + "-F arch=armv7l -S open", exit + "-F arch=i386 -S open", exit + "-F arch=B64 -S openat",
		exit + "-S 59", exit + "-F uid=root -S openat", exit + "-F gid=adm -S openat", exit + "-C uid!=euid", exit + "-C egid=sgid", exit + "-C auid!=obj_uid", exit + "-C gid!=obj_gid",
		exit + "-S openat -F exit=-EACCES", exit + "-S openat -F exit=-13", exit + "-S openat -F success=0", exit + "-S openat -F a0&07", exit + "-S openat -F a0=0x10", exit + "-S openat -F filetype=file",
		exit + "-S openat -F sessionid=1", exit + "-S openat -F inode=5", exit + "-S openat -F subj_type=x", exit + "-S openat -F obj_type=x", exit + "-S all -F exe=/usr/bin/su -F path=/etc/x",
		exit + "-S openat -F auid=-1", exit + "-S openat -F suid=-2", exit + "-S openat -F inode=5 -F exe=/bin/su",
		"-a always,exclude -F msgtype=cwd", "-a never,exclude -F msgtype=AVC", "-a never,user -F msgtype=1100", "-a never,user -F subj_type=crond_t", "-a always,task -F euid=0",
		exit + "-S all,openat", "--backlog_wait_time 60000", "-r 0",
		"-a never,filesystem -F fstype=tracefs", exit + "-F uid=0", exit + "-S all",
	} {
		m := auditPrograms(directFS(t, rule+"\n"+afterRule), machineARM).AddFile("/etc/selinux/config", "SELINUX=enforcing\n", 0o644, 0, 0).AddDir("/etc/selinux/targeted/policy", 0o755, 0, 0)
		if a, complete, skipped := auditOf(t, m); !complete || a.Paths["/etc/after"].Perms != "wa" {
			t.Errorf("%q: complete %v %v, %+v", rule, complete, skipped, a)
		}
	}
	// Without an auditctl to tell the machine, a system call has to be there on all of them.
	for rule, known := range map[string]bool{"-S openat": true, "-S open": false, "-F arch=b32 -S open": true, "-F arch=x86_64 -S openat": false} {
		m := directFS(t, exit+rule+"\n"+afterRule).AddFile("/usr/sbin/auditctl", "#!/bin/sh\n", 0o755, 0, 0)
		if a, complete, skipped := auditOf(t, m); complete != known {
			t.Errorf("%q: complete %v %v, %+v", rule, complete, skipped, a)
		}
	}
	// The name of the host's machine is the same as b64.
	if a, _, _ := auditOf(t, directFS(t, exit+"-F arch=x86_64 -S open\n"+exit+"-F arch=b64 -S open\n")); a.Stopped == "" {
		t.Errorf("%+v", a)
	}
}

// auditLibrary is libaudit with some names in its tables.
func auditLibrary(machine byte, names ...string) string {
	return "\x7fELF\x02\x01" + strings.Repeat("\x00", 12) + string([]byte{machine, 0}) + "\x00" + strings.Join(names, "\x00") + "\x00"
}

// Names that came after audit 2.8.5 are looked for in the libaudit of the host. The rules that come with audit 3.0 use openat2.
func TestAuditNamesOfTheLibrary(t *testing.T) {
	t.Parallel()
	const (
		opens  = "-a always,exit -F arch=b32 -S open,openat,openat2,open_by_handle_at -F exit=-EACCES -F auid>=1000 -F auid!=unset -F key=access\n"
		lib    = "/usr/lib/x86_64-linux-gnu/libaudit.so.1"
		other  = "/usr/local/lib/libaudit.so.1"
		rules  = "-a always,exclude -F msgtype=BPF\n-a always,exit -S connect -F saddr_fam=2\n"
		later  = "the rule is not read: it has a system call that auditctl may not know on this machine"
		source = "/etc/audit/audit.rules:1: "
	)
	captured, err := os.ReadFile("testdata/audit/ubuntu-22.04/libaudit.so.1") // the start of the library, and its tables around three names
	if err != nil {
		t.Fatal(err)
	}
	current := auditLibrary(machineX86, "openat2", "BPF", "saddr_fam")
	old := auditLibrary(machineX86, "openat")
	for _, tc := range []struct {
		name, rules string
		libraries   map[string]string
		skipped     string // the first message; "" when all is read
	}{
		{"known", opens + rules, map[string]string{lib: current}, ""},
		{"known, Red Hat", opens + rules, map[string]string{"/usr/lib64/libaudit.so.1": current, "/usr/lib/libaudit.so.1": auditLibrary(3)}, ""},
		{"audit 2.8", opens, map[string]string{lib: old}, source + later},
		{"no library", opens, nil, source + later},
		{"for another machine", opens, map[string]string{lib: auditLibrary(machineARM, "openat2")}, source + later},
		{"a part of a name only", opens, map[string]string{lib: auditLibrary(machineX86, "xopenat2", "openat2x")}, source + later},
		{"two that differ", opens, map[string]string{lib: current, other: old}, source + later},
		{"too large", opens, map[string]string{lib: current + strings.Repeat("x", auditMaxLibrary)}, source + later},
		{"a name that is not a system call", "-a always,exit -S BPF\n", map[string]string{lib: current}, source + later},
		{"a system call that is not a kind of message", "-a always,exclude -F msgtype=openat2\n", map[string]string{lib: current}, source + "the rule is not read: it has a kind of message that auditctl may not know, or not on this list"},
		{"known, as Ubuntu 22.04 has it", opens + rules, map[string]string{lib: string(captured)}, ""},
		{"a family that not every C library has", "-a always,exit -S connect -F saddr_fam=45\n", map[string]string{lib: current}, source + "the rule is not read: auditctl or the kernel may not take its saddr_fam= with this list, operator or value"},
	} {
		m := directFS(t, tc.rules+afterRule)
		for name, data := range tc.libraries {
			m.AddFile(name, data, 0o644, 0, 0)
		}
		a, complete, skipped := auditOf(t, m)
		if complete != (tc.skipped == "") || !complete && skipped[0] != tc.skipped || complete && a.Paths["/etc/after"].Perms != "wa" {
			t.Errorf("%s: complete %v %v, %+v", tc.name, complete, skipped, a)
		}
	}
	m := directFS(t, opens).AddFile(lib, current, 0o644, 0, 0).AddFile(other, current, 0o644, 0, 0).SetError(other, hostfs.ErrUnsafeSymlink)
	if a, complete, _ := auditOf(t, m); complete {
		t.Errorf("a library that cannot be read: %+v", a)
	}
}

// Above the limit of -r events are lost. The last one counts, and what records nothing at all is told in any case.
func TestAuditRateLimit(t *testing.T) {
	t.Parallel()
	for rules, want := range map[string]string{
		"-r 100\n": "unknown", "-r 0\n": "", "-r 100\n-r 0\n": "", "-r 0\n-r 100\n-D\n": "unknown", "-r 100\n-a task,never\n": "/etc/audit/audit.rules:2: -a task,never keeps every system call out of the audit log",
	} {
		a, complete, skipped := auditOf(t, directFS(t, rules+afterRule))
		if complete != (want != "unknown") || complete && a.Problem != want {
			t.Errorf("%q: complete %v %v, %+v", rules, complete, skipped, a)
		}
	}
	// A long comment is read as a whole, up to the length at which auditctl splits it.
	if a, complete, skipped := auditOf(t, directFS(t, "#"+strings.Repeat("x", 6141)+"\n"+afterRule)); !complete {
		t.Errorf("a long comment: %v, %+v", skipped, a)
	}
}

// The messages say what kind of thing is not read, and hold no word of the rule.
func TestAuditWhyARuleIsNotRead(t *testing.T) {
	t.Parallel()
	for rule, why := range map[string]string{
		"-a always,exit -S hunter2":              "it has a system call that auditctl may not know on this machine",
		"-a always,exclude -F msgtype=HUNTER2":   "it has a kind of message that auditctl may not know, or not on this list",
		"-a always,exit -F hunter2=1":            "a filter has a field, an operator or a value that is not known",
		"-a always,exit -S all -F uid=hunter2":   "auditctl or the kernel may not take its uid= with this list, operator or value",
		"-a always,exit -F arch=hunter2 -S open": "auditctl may not take its arch=",
		"-a always,exit -C hunter2!=uid":         "its -C is not one that auditctl takes",
		"-a always,hunter2":                      "its list or action is not known",
		"-w /etc/x --hunter2 x":                  "it has an option that is not known",
		"-a always,exit -k hunter2":              auditKeyPlace,
	} {
		a, complete, skipped := auditOf(t, directFS(t, rule+"\n"))
		if want := "/etc/audit/audit.rules:1: the rule is not read: " + why; complete || len(skipped) != 1 || skipped[0] != want {
			t.Errorf("%q: %v, want %q, %+v", rule, skipped, want, a)
		}
	}
}

// lstatFS counts how often files are looked up.
type lstatFS struct {
	hostfs.FS
	lstats int
}

func (c *lstatFS) Lstat(name string) (hostfs.FileInfo, error) {
	c.lstats++
	return c.FS.Lstat(name)
}

// Many rules for a directory that is far away do not look up the way there again and again, and a scan that is stopped ends.
func TestAuditManyRulesFarAway(t *testing.T) {
	t.Parallel()
	far := strings.Repeat("/d", 60)
	var b strings.Builder
	for i := range auditMaxRules {
		fmt.Fprintf(&b, "-w /l/%d -p wa\n", i)
		if i%100 == 0 {
			b.WriteString(" -D\n") // which does not make room for more rules
		}
	}
	m := directFS(t, b.String()+afterRule).AddDir(far, 0o755, 0, 0).AddSymlink("/l", far)
	fsys := &lstatFS{FS: m}
	got, err := auditCollector{}.Collect(t.Context(), hostfs.NewTestHost(fsys, nil, true))
	if err != nil || got.Complete || !strings.HasSuffix(got.Skipped[0], "more rules than are read") {
		t.Errorf("%v %v", got.Skipped, err)
	}
	if fsys.lstats > 2*auditMaxRules {
		t.Errorf("%d files looked up", fsys.lstats)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err = auditCollector{}.Collect(ctx, hostfs.NewTestHost(m, nil, true))
	if a := got.Value.(*Audit); err != nil || got.Complete || len(a.Paths) != 0 {
		t.Errorf("stopped: %+v %v", got, err)
	}
}

// After -e 2 the kernel takes no rules.
func TestAuditRulesAfterTheLock(t *testing.T) {
	t.Parallel()
	a, complete, skipped := auditOf(t, directFS(t, "-w /etc/passwd -p wa\n-e 2\n\n# the end\n"))
	if !complete || a.Stopped != "" || a.Paths["/etc/passwd"].Perms != "wa" {
		t.Errorf("complete %v %v, %+v", complete, skipped, a)
	}
	a, complete, skipped = auditOf(t, directFS(t, "-w /etc/passwd -p wa\n-e 2\n"+afterRule))
	want := "/etc/audit/audit.rules:3: auditctl cannot load the rule (-e 2 at /etc/audit/audit.rules:2 locks the rules)"
	if _, after := a.Paths["/etc/after"]; !complete || a.Stopped != want || after || a.Paths["/etc/passwd"].Perms != "wa" {
		t.Errorf("complete %v %v, %+v", complete, skipped, a)
	}
}

// With audit 4 auditd does not start when loading the rules fails, so it does not turn auditing on again either.
func TestAuditFailedAndTurnedOff(t *testing.T) {
	t.Parallel()
	m := auditdFS(t, "debian-13", map[string]string{"/etc/audit/rules.d/a.rules": "-c\n-w /etc/passwd -p wa\n-w /etc/passwd -p wa\n-e 0\n"})
	if a, complete, skipped := auditOf(t, m); !complete || !strings.Contains(a.Problem, "loading the rules fails") {
		t.Errorf("complete %v %v, %+v", complete, skipped, a)
	}
}

// Files that somebody else made can hold any number of lines. Nothing of them gets into the messages.
func TestAuditLimitsOfUntrustedFiles(t *testing.T) {
	// Not parallel: it measures time.
	start := time.Now()
	files := map[string]string{}
	for i := range auditMaxFiles {
		files[fmt.Sprintf("/etc/audit/rules.d/%d.rules", i)] = strings.Repeat("hunter2\n", auditMaxFileBytes/8)
	}
	if a, complete, skipped := auditOf(t, rulesFS(files)); complete || len(skipped) > auditMaxSkipped+auditMaxFiles+2 || strings.Contains(strings.Join(skipped, " ")+a.Stopped, "hunter2") {
		t.Errorf("complete %v, %d messages", complete, len(skipped))
	}
	// Rules that differ in one value only, and paths that are deep.
	var b strings.Builder
	for i := range auditMaxRules {
		fmt.Fprintf(&b, "-a always,exit -F path=%s/f -F perm=x -F uid=%d\n", strings.Repeat("/etc/..", 20), i)
	}
	if _, complete, skipped := auditOf(t, rulesFS(map[string]string{"/etc/audit/rules.d/a.rules": b.String()})); !complete {
		t.Errorf("many rules that are alike: %v", skipped)
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Errorf("it took %v", d)
	}
}
