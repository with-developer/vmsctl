package collect

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

func auditOf(t *testing.T, m *hostfs.MemFS) (*Audit, bool, []string) {
	t.Helper()
	got, err := auditCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	return got.Value.(*Audit), got.Complete, got.Skipped
}

// auditDirs adds the directories of the paths that the tests have rules for, with the links of a merged /usr.
func auditDirs(m *hostfs.MemFS) *hostfs.MemFS {
	for _, dir := range []string{
		"/etc/a", "/etc/audit", "/etc/cron.d", "/etc/security", "/etc/sudoers.d", "/etc/y", "/run", "/usr/bin", "/usr/lib/openssh", "/usr/sbin", "/var/log/journal", "/var/spool/cron",
	} {
		m.AddDir(dir, 0o755, 0, 0)
	}
	return m.AddSymlink("/bin", "usr/bin").AddSymlink("/sbin", "usr/sbin").AddSymlink("/var/run", "/run")
}

const (
	machineX86 = 62 // of an ELF file
	machineARM = 183
)

// auditPrograms adds auditctl and auditd, with as much of them as is looked at.
func auditPrograms(m *hostfs.MemFS, machine byte) *hostfs.MemFS {
	elf := "\x7fELF\x02\x01" + strings.Repeat("\x00", 12) + string([]byte{machine, 0})
	return m.AddFile("/usr/sbin/auditctl", elf, 0o755, 0, 0).AddDir("/var/log/audit", 0o750, 0, 0).
		AddFile("/etc/passwd", "root:x:0:0::/root:/bin/sh\n", 0o644, 0, 0).AddFile("/etc/group", "root:x:0:\nadm:x:4:\n", 0o644, 0, 0).
		AddFile("/usr/sbin/auditd", elf+"\x00"+strings.Join(auditdNewSettings, "\x00")+"\x00", 0o755, 0, 0)
}

// bareFS is a host with rules files that nothing loads.
func bareFS(files map[string]string) *hostfs.MemFS {
	m := auditDirs(hostfs.NewMemFS()).AddDir("/etc/audit/rules.d", 0o750, 0, 0).AddSymlink("/usr/bin/awk", "gawk")
	for name, content := range files {
		m.AddFile(name, content, 0o640, 0, 0)
	}
	return m
}

// rulesFS is a host without systemd, where the init script of Debian loads the rules.
func rulesFS(files map[string]string) *hostfs.MemFS {
	script, err := os.ReadFile("testdata/audit/ubuntu-22.04/etc/init.d/auditd")
	if err != nil {
		panic(err)
	}
	m := auditPrograms(bareFS(files), machineX86).AddFile("/usr/sbin/init", "", 0o755, 0, 0)
	return m.AddFile("/etc/init.d/auditd", string(script), 0o755, 0, 0).AddSymlink("/etc/rc3.d/S01auditd", "../init.d/auditd")
}

// The rules file that the packages of the distributions install sets how the audit system runs and audits nothing, and their units load
// it.
func TestAuditDefaultRulesOfThePackages(t *testing.T) {
	t.Parallel()
	for _, name := range auditPackages {
		a, complete, skipped := auditOf(t, auditdFS(t, name, nil))
		if !complete || !a.Present || a.Problem != "" || len(a.Paths) != 0 {
			t.Errorf("%s: complete %v %v, %+v", name, complete, skipped, a)
		}
	}
}

// What the fix text of the STIG asks for is read as the STIG's check reads it: the commands as rules for logged-in users, the files
// and the modules as watches.
func TestAuditStigRules(t *testing.T) {
	t.Parallel()
	rules, err := fixtureFS(t, "audit/stig-ubuntu-22.04").ReadFile("/etc/audit/rules.d/stig.rules")
	if err != nil {
		t.Fatal(err)
	}
	a, complete, skipped := auditOf(t, auditdFS(t, "ubuntu-22.04", map[string]string{"/etc/audit/rules.d/stig.rules": string(rules)}))
	if !complete {
		t.Fatalf("incomplete: %v", skipped)
	}
	for _, p := range []string{"/usr/bin/chage", "/usr/bin/sudo", "/bin/su", "/sbin/unix_update", "/usr/lib/openssh/ssh-keysign", "/usr/sbin/usermod"} {
		if got := a.UserPaths[p]; got.Perms != "x" || !strings.HasPrefix(got.Source, "/etc/audit/rules.d/stig.rules:") {
			t.Errorf("%s as a command rule: %+v", p, got)
		}
	}
	for p, want := range map[string]string{"/etc/passwd": "wa", "/etc/shadow": "wa", "/etc/sudoers.d": "wa", "/var/log/journal": "wa", "/var/run/utmp": "wa", "/usr/sbin/fdisk": "x", "/sbin/modprobe": "x", "/bin/kmod": "x", "/usr/bin/chage": "x"} {
		if got := a.Paths[p].Perms; got != want {
			t.Errorf("%s audits %q, want %q", p, got, want)
		}
	}
	if _, ok := a.UserPaths["/etc/passwd"]; ok || a.UserPaths["/usr/sbin/fdisk"].Perms != "" {
		t.Error("a watch counted as a rule for logged-in users")
	}
}

func TestAuditRuleForms(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, rules string
		path        string
		perms       string // in Paths
		user        bool   // in UserPaths
	}{
		{"a watch without -p audits everything", "-w /etc/x\n", "/etc/x", "rwax", false},
		{"a watch with -p", "-w /etc/x -p wa -k k\n", "/etc/x", "wa", false},
		{"a trailing slash does not matter", "-w /etc/sudoers.d/ -p wa\n", "/etc/sudoers.d", "wa", false},
		{"permissions of several rules add up", "-w /etc/x -p w\n-w /etc/x -p x\n", "/etc/x", "wx", false},
		{"dir= is a path", "-a always,exit -F dir=/etc/y -F perm=wa -k k\n", "/etc/y", "wa", false},
		{"the order of action and list does not matter", "-a exit,always -F path=/usr/bin/z -F perm=x -F auid>=1000 -F auid!=-1\n", "/usr/bin/z", "x", true},
		{"auid!=4294967295 is auid!=unset", "-a always,exit -F path=/usr/bin/z -F perm=x -F auid>=1000 -F auid!=4294967295\n", "/usr/bin/z", "x", true},
		{"without the auid filters it is not for logged-in users", "-a always,exit -F path=/usr/bin/z -F perm=x\n", "/usr/bin/z", "x", false},
		{"auid>=1000 alone is not enough", "-a always,exit -F path=/usr/bin/z -F perm=x -F auid>=1000\n", "/usr/bin/z", "x", false},
		{"a never rule audits nothing", "-a never,exit -F path=/usr/bin/z -F perm=x\n", "/usr/bin/z", "", false},
		{"a rule on another list audits nothing here", "-a always,user -F auid>=1000\n", "/usr/bin/z", "", false},
		{"-S all is the STIG's own form", "-a always,exit -S all -F path=/usr/bin/z -F perm=x -F auid>=1000 -F auid!=-1\n", "/usr/bin/z", "x", true},
		{"a rule for some system calls is not a rule for a path", "-a always,exit -F arch=b64 -S open -F path=/etc/x -F perm=wa\n", "/etc/x", "", false},
		{"narrowed to one user", "-a always,exit -F path=/etc/x -F perm=wa -F auid=1000\n", "/etc/x", "", false},
		{"narrowed to a uid", "-a always,exit -F path=/usr/bin/z -F perm=x -F auid>=1000 -F auid!=unset -F uid=0\n", "/usr/bin/z", "", false},
		{"narrowed to a failure", "-a always,exit -F path=/etc/x -F perm=wa -F success=0\n", "/etc/x", "", false},
		{"b32 alone leaves 64-bit programs out", "-a always,exit -F arch=b32 -F path=/usr/bin/z -F perm=x -F auid>=1000 -F auid!=unset\n", "/usr/bin/z", "", false},
		{"b64 alone leaves 32-bit programs out", "-a always,exit -F arch=b64 -F path=/etc/x -F perm=wa\n", "/etc/x", "", false},
		{"b32 and b64 are all programs", "-a always,exit -F arch=b32 -F path=/usr/bin/z -F perm=x -F auid>=1000 -F auid!=unset\n-a always,exit -F arch=b64 -F path=/usr/bin/z -F perm=x -F auid>=1000 -F auid!=unset\n", "/usr/bin/z", "x", true},
		{"b32 and b64 for other permissions", "-a always,exit -F arch=b32 -F path=/etc/x -F perm=wa\n-a always,exit -F arch=b64 -F path=/etc/x -F perm=rw\n", "/etc/x", "w", false},
		{"b32 for logged-in users and b64 for all", "-a always,exit -F arch=b32 -F path=/usr/bin/z -F perm=x -F auid>=1000 -F auid!=unset\n-a always,exit -F arch=b64 -F path=/usr/bin/z -F perm=x\n", "/usr/bin/z", "x", false},
		{"a watch covers what an arch leaves out", "-a always,exit -F arch=b32 -F path=/etc/x -F perm=wa\n-w /etc/x -p wa\n", "/etc/x", "wa", false},
		{"-F key= is -k", "-a always,exit -F path=/usr/bin/z -F perm=x -F auid>=1000 -F auid!=unset -F key=privileged\n", "/usr/bin/z", "x", true},
		{"a never rule for the directory above removes it", "-a never,exit -F dir=/etc/\n-w /etc/a/x -p wa\n", "/etc/a/x", "", false},
		{"a never rule for the directory above by its path leaves it unknown, one event can name both", "-a never,exit -F path=/etc\n-w /etc/x -p wa\n", "/etc/x", "", false},
		{"an exclude rule for one harmless kind of message", "-a always,exclude -F msgtype=CWD\n-w /etc/x -p wa\n", "/etc/x", "wa", false},
		{"never rules for pseudo-filesystems, of the package's examples", "-a never,filesystem -F fstype=tracefs\n-a never,filesystem -F fstype=debugfs\n-w /etc/x -p wa\n", "/etc/x", "wa", false},
		{"-e 2 comes last", "-e 2\n-w /etc/x -p wa\n", "/etc/x", "wa", false},
		{"a never rule for the path after it does not remove it", "-w /etc/x -p wa\n-a never,exit -F path=/etc/x\n", "/etc/x", "wa", false},
		{"a never rule for the path before it removes it too", "-a never,exit -F path=/etc/x\n-w /etc/x -p wa\n", "/etc/x", "", false},
		{"a never rule for another path leaves it", "-w /etc/x -p wa\n-a never,exit -F path=/etc/y\n", "/etc/x", "wa", false},
		{"a comment is not a rule", "# -w /etc/x -p wa\n", "/etc/x", "", false},
		{"-D comes first wherever it is", "-w /etc/x -p wa\n-D\n", "/etc/x", "wa", false},
		{"what follows -D counts", "-D\n-w /etc/x -p wa\n", "/etc/x", "wa", false},
	} {
		a, complete, skipped := auditOf(t, rulesFS(map[string]string{"/etc/audit/rules.d/a.rules": tc.rules}).AddSymlink("/etc/link", "x"))
		if !complete {
			t.Errorf("%s: incomplete: %v", tc.name, skipped)
		}
		if got := a.Paths[tc.path].Perms; got != tc.perms {
			t.Errorf("%s: Paths = %q, want %q", tc.name, got, tc.perms)
		}
		if _, ok := a.UserPaths[tc.path]; ok != tc.user {
			t.Errorf("%s: in UserPaths = %v, want %v", tc.name, ok, tc.user)
		}
	}
}

// Every .rules file counts, and audit.rules only when there is no .rules file in rules.d; -D of a later file deletes nothing of an
// earlier one, as augenrules puts it first.
func TestAuditFilesAndOrder(t *testing.T) {
	t.Parallel()
	a, _, _ := auditOf(t, rulesFS(map[string]string{
		"/etc/audit/rules.d/10-a.rules": "-w /etc/a -p wa\n",
		"/etc/audit/rules.d/99-b.rules": "-D\n-w /etc/b -p wa\n",
		"/etc/audit/rules.d/notes.txt":  "-w /etc/c -p wa\n",
		"/etc/audit/rules.d/.x.rules":   "-w /etc/c -p wa\n",
		"/etc/audit/audit.rules":        "-w /etc/d -p wa\n",
	}))
	if a.Paths["/etc/a"].Perms != "wa" || a.Paths["/etc/b"].Source != "/etc/audit/rules.d/99-b.rules:2" || len(a.Paths) != 2 {
		t.Errorf("paths = %+v", a.Paths)
	}
	a, complete, _ := auditOf(t, bareFS(nil).AddFile("/usr/sbin/init", "", 0o755, 0, 0))
	if a.Present || len(a.Paths) != 0 || !complete || a.Problem != "auditd is not installed" {
		t.Errorf("no audit: %+v, complete %v", a, complete)
	}
}

// A line that cannot be read may be the rule a check looks for, or a "-d" that removes it: the facts are incomplete, never a pass.
func TestAuditUnreadableLinesMakeTheFactsIncomplete(t *testing.T) {
	t.Parallel()
	for name, rules := range map[string]string{
		"a delete rule":                      "-w /etc/x -p wa\n-d always,exit -F path=/etc/x\n",
		"an include":                         "-R /etc/other.rules\n",
		"an unknown word":                    "-w /etc/x -p wa -Z\n",
		"a missing value":                    "-w\n",
		"a bad list":                         "-a always,bogus -F path=/x\n",
		"an unknown line":                    "something odd\n",
		"an option and a rule on one line":   "-e 1 -w /etc/x -p wa\n",
		"a delete after an option":           "-b 8192 -D\n",
		"a permission that auditctl refuses": "-w /etc/x -p wq\n",
		"a permission twice":                 "-w /etc/x -p ww\n",
		"a bad perm=":                        "-a always,exit -F path=/etc/x -F perm=z\n",
		"a rule inside a rule":               "-w /etc/x -a always,exit\n",
		"a rule for another machine":         "-a always,exit -F arch=aarch64 -F path=/etc/x -F perm=wa\n",
		"an arch after the system calls":     "-a always,exit -S all -F arch=b64 -F path=/etc/x -F perm=wa\n",
		"an arch for a watch":                "-w /etc/x -p wa -F arch=b64\n",
		"a never rule for some tasks":        "-a task,never -F uid=1000\n",
		"a never rule for a filesystem":      "-a never,filesystem -F fstype=0xEF53\n",
		"a bad -e":                           "-e 3\n",
		"a tab between the words":            "-w /etc/x\t-p wa\n",
		"a no-break space between the words": "-w /etc/x\u00a0-p wa -p\n",
		"a carriage return":                  "-w /etc/x -p wa\r\n",
		"spaces inside a field":              "-a always,exit -F path=/usr/bin/z -F perm=x -F auid >= 1000\n",
	} {
		a, complete, skipped := auditOf(t, rulesFS(map[string]string{"/etc/audit/rules.d/a.rules": rules}))
		if complete || len(skipped) == 0 {
			t.Errorf("%s: complete %v, skipped %v, %+v", name, complete, skipped, a)
		}
	}
}

// A never rule keeps out only the rules after it: the kernel takes the first rule that matches an event. A rule for the same path after a
// never rule for it is left out, and a rule after a never rule for a file (path=) leaves its path unknown whose events it may keep out,
// as an event can name two files (a script whose first line names another program).
func TestAuditNeverRuleOrder(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, rules string
		perms       map[string]string // in Paths, by path, "" when not audited or not known
	}{
		{"a watch before its never rule counts", "-w /etc/x -p wa\n-a never,exit -F path=/etc/x\n", map[string]string{"/etc/x": "wa"}},
		{"a watch after its never rule does not", "-a never,exit -F path=/etc/x\n-w /etc/x -p wa\n", map[string]string{"/etc/x": ""}},
		{"only the rule before the never counts", "-w /etc/x -p r\n-a never,exit -F path=/etc/x\n-w /etc/x -p w\n", map[string]string{"/etc/x": "r"}},
		{"a never rule for a file leaves later watches of another path unknown", "-a never,exit -F path=/usr/bin/passwd\n-w /etc/x -p wa\n", map[string]string{"/etc/x": ""}},
		{"a never rule for a file leaves a later always rule of another path unknown", "-a never,exit -F path=/usr/bin/passwd\n-a always,exit -F path=/usr/bin/z -F perm=x -F auid>=1000 -F auid!=unset\n", map[string]string{"/usr/bin/z": ""}},
		{"a never rule for a file after a watch of another path leaves it", "-w /etc/x -p wa\n-a never,exit -F path=/usr/bin/passwd\n", map[string]string{"/etc/x": "wa"}},
		{"a never rule for a directory before a later watch of another path leaves it unknown", "-a never,exit -F dir=/usr/bin/\n-w /etc/x -p wa\n", map[string]string{"/etc/x": ""}},
		{"a never rule for a file in a directory rule before it splits the rule", "-a never,exit -F path=/etc/a/x\n-a always,exit -F dir=/etc/a -F perm=wa\n", map[string]string{"/etc/a": ""}},
		{"a never rule for a file in a directory rule after it does not split it", "-a always,exit -F dir=/etc/a -F perm=wa\n-a never,exit -F path=/etc/a/x\n", map[string]string{"/etc/a": "wa"}},
		{"a never rule for the directory of a directory rule before it spares it", "-a never,exit -F dir=/etc/\n-a always,exit -F dir=/etc/a -F perm=wa\n", map[string]string{"/etc/a": ""}},
		{"a never rule that -A puts before a watch leaves it unknown", "-w /etc/x -p wa\n-A never,exit -F path=/etc/x\n", map[string]string{"/etc/x": ""}},
		{"and so does one for a link", "-w /etc/link -p wa\n-A never,exit -F path=/etc/link\n", map[string]string{"/etc/link": ""}},
		{"a never rule for a link after the watch does not matter", "-w /etc/link -p wa\n-a never,exit -F path=/etc/link\n", map[string]string{"/etc/link": "wa"}},
		{"-D comes first in its file, so a never rule before it in the same file still applies", "-a never,exit -F path=/etc/x\n-D\n-w /etc/x -p wa\n", map[string]string{"/etc/x": ""}},
	} {
		a, complete, skipped := auditOf(t, rulesFS(map[string]string{"/etc/audit/rules.d/a.rules": tc.rules}).AddSymlink("/etc/link", "x"))
		if !complete {
			t.Errorf("%s: incomplete: %v", tc.name, skipped)
		}
		for p, want := range tc.perms {
			if got := a.Paths[p].Perms; got != want {
				t.Errorf("%s: %s audits %q, want %q", tc.name, p, got, want)
			}
		}
	}
}

// A rules file that is a symbolic link is read (augenrules follows it), and a link to nowhere makes the facts incomplete.
func TestAuditSymlinkedRulesFile(t *testing.T) {
	t.Parallel()
	m := rulesFS(map[string]string{"/opt/hardening/stig.rules": "-w /etc/passwd -p wa\n"})
	m.AddSymlink("/etc/audit/rules.d/50-stig.rules", "/opt/hardening/stig.rules")
	a, complete, skipped := auditOf(t, m)
	if !complete || a.Paths["/etc/passwd"].Perms != "wa" {
		t.Errorf("a link to a rules file: complete %v %v, %+v", complete, skipped, a.Paths)
	}
	m = rulesFS(nil)
	m.AddSymlink("/etc/audit/rules.d/50-stig.rules", "/opt/missing.rules")
	if _, complete, _ = auditOf(t, m); complete {
		t.Error("a link to nowhere was taken as no rules")
	}
}

// More rules files than are read make the facts incomplete: the one that is left out may hold the rule, or a -D.
func TestAuditTooManyFiles(t *testing.T) {
	t.Parallel()
	files := map[string]string{}
	for i := 0; i < auditMaxFiles+5; i++ {
		files[fmt.Sprintf("/etc/audit/rules.d/%03d.rules", i)] = "-w /etc/x -p wa\n"
	}
	if _, complete, skipped := auditOf(t, rulesFS(files)); complete || len(skipped) == 0 {
		t.Errorf("complete %v, %v", complete, skipped)
	}
}

// A file over the limit is not read.
func TestAuditBigFileIsNotRead(t *testing.T) {
	t.Parallel()
	m := rulesFS(map[string]string{"/etc/audit/rules.d/a.rules": strings.Repeat("# padding\n", auditMaxFileBytes/9) + "-w /etc/x -p wa\n"})
	a, complete, _ := auditOf(t, m)
	if complete || len(a.Paths) != 0 {
		t.Errorf("complete %v, %+v", complete, a.Paths)
	}
}

func TestAuditLimits(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	for i := 0; i < auditMaxRules+10; i++ {
		fmt.Fprintf(&b, "-w /etc/f%d -p wa\n", i)
	}
	a, complete, skipped := auditOf(t, rulesFS(map[string]string{"/etc/audit/rules.d/a.rules": b.String()}))
	if complete || len(a.Paths) != auditMaxRules || len(skipped) == 0 {
		t.Errorf("complete %v, %d paths, %v", complete, len(a.Paths), skipped)
	}
	_, complete, _ = auditOf(t, rulesFS(map[string]string{"/etc/audit/rules.d/a.rules": "-w /etc/" + strings.Repeat("x", auditMaxLine) + " -p wa\n"}))
	if complete {
		t.Error("a line over the limit was read")
	}
}
