package collect

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// aideFiles are the files of Rocky Linux 9 with AIDE 0.19.2-7.el9 that the collector reads, and a database.
func aideFiles(t testing.TB) map[string]string {
	t.Helper()
	files := loadTree(t, "aide-rocky-9")
	f, err := os.Open("testdata/rocky-9-aide-rpmdb.sqlite.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	maps.Copy(files, map[string]string{
		usualRPMDB: string(data), "/var/lib/aide/aide.db.gz": "@@begin_db\n@@end_db\n", "/etc/shadow": "root:*:19820:0:99999:7:::\n", "/var/log/aide/aide.log": "x", "/var/spool/anacron/cron.daily": "20270101\n",
		"/usr/sbin/aide": "\x7fELF", "/usr/sbin/anacron": "\x7fELF", "/usr/sbin/crond": "\x7fELF", "/usr/sbin/sendmail": "\x7fELF", "/usr/bin/mail": "\x7fELF", "/usr/bin/nice": "\x7fELF", "/usr/bin/ionice": "\x7fELF",
		"/usr/bin/run-parts": "#!/usr/bin/bash\n", "/usr/bin/tee": "\x7fELF", "/usr/bin/sed": "\x7fELF", "/usr/bin/echo": "\x7fELF", "/usr/bin/true": "\x7fELF", "/usr/bin/kill": "\x7fELF", "/usr/bin/bash": "\x7fELF", "/usr/bin/sh": "\x00bash",
		"/bin": "\x00usr/bin", "/sbin": "\x00usr/sbin", "/usr/sbin/auditctl": "\x7fELF",
		"/etc/systemd/system/multi-user.target.wants/crond.service": "\x00/usr/lib/systemd/system/crond.service",
	})
	return files
}

// aideHostOf makes a host of files: content that starts with NUL is the target of a link, and a file below /usr/sbin, /usr/bin and /etc/cron.hourly and the like can be run.
func aideHostOf(files map[string]string) *hostfs.MemFS {
	m := hostfs.NewMemFS().AddDir("/etc/aide.d", 0o700, 0, 0)
	for name, content := range files {
		target, link := strings.CutPrefix(content, "\x00")
		mode := uint32(0o644)
		if strings.HasPrefix(name, "/usr/sbin/") || strings.HasPrefix(name, "/usr/bin/") || strings.HasPrefix(name, "/etc/cron.hourly/") || strings.HasPrefix(name, "/etc/cron.daily/") || strings.HasPrefix(name, "/etc/cron.monthly/") || strings.HasPrefix(name, "/opt/") || strings.HasPrefix(name, "/home/") || strings.HasPrefix(name, "/usr/local/") {
			mode = 0o755
		}
		switch {
		case content == "":
		case link:
			m.AddSymlink(name, target)
		default:
			m.AddFile(name, content, mode, 0, 0)
		}
	}
	return m
}

func aideFacts(t testing.TB, h *hostfs.Host) (*AIDE, engine.Facts) {
	t.Helper()
	f, err := aideCollector{}.Collect(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	return f.Value.(*AIDE), f
}

func TestAIDEAsInstalled(t *testing.T) {
	t.Parallel()
	files := aideFiles(t)
	a, f := aideFacts(t, &hostfs.Host{FS: aideHostOf(files)})
	if !a.Present || !f.Complete || len(f.Unknown)+len(f.Skipped) > 0 {
		t.Fatalf("got %+v, %v, %v", a, f.Unknown, f.Skipped)
	}
	with := map[string]int{}
	for _, s := range a.Selections {
		for _, name := range s.Attributes {
			with[name]++
		}
	}
	if len(a.Selections) < 20 || with["sha512"] == 0 || with["sha512"] == len(a.Selections) || with["acl"] == len(a.Selections) || with["xattrs"] == len(a.Selections) {
		t.Errorf("%d selections, with %v", len(a.Selections), with)
	}
	if len(a.AuditTools) != 6 {
		t.Errorf("audit tools: %+v", a.AuditTools)
	}
	for _, tool := range a.AuditTools {
		if !tool.Compared || !strings.HasPrefix(tool.Source, "/etc/aide.conf:") {
			t.Errorf("%+v", tool)
		}
	}
	if s := a.Check["scheduled"]; s.Value != "no" || !strings.HasPrefix(s.Source, "no cron job") {
		t.Errorf("check: %+v", s)
	}

	// The package of Enterprise Linux 9.0 to 9.7.
	data, err := os.ReadFile("testdata/aide-0.16.conf")
	if err != nil {
		t.Fatal(err)
	}
	files["/etc/aide.conf"] = string(data)
	c := readAIDEConfig(aideHostOf(files), "0.16-105.el9")
	if s, problem := c.auditTool("/usr/sbin/auditctl"); c.problem != "" || problem != "" || !s.Compared || len(c.selections()) < 20 {
		t.Errorf("0.16: %q, %q, %+v, %d selections", c.problem, problem, s, len(c.selections()))
	}
}

func TestAIDEFactsIncomplete(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		changes map[string]string
		image   bool
		want    string
	}{
		{"not installed", map[string]string{usualRPMDB: ""}, false, "present=false complete=true unknown=[] tools=0[] check=0"},
		{"changes that are not in the database of rpm yet", map[string]string{usualRPMDB + "-wal": "x"}, false, "present=false complete=false unknown=[] tools=0[] check=0"},
		{"no configuration", map[string]string{aideConfFile: ""}, false, "present=true complete=true unknown=[selections audit_tools check] tools=0[] check=0"},
		{"a line that AIDE refuses", map[string]string{aideConfFile: "/etc R\nnonsense\n"}, false, "present=true complete=true unknown=[selections audit_tools check] tools=0[] check=0"},
		{"a container image", nil, true, "present=true complete=true unknown=[] tools=6[] check=0"},
		{"an audit tool that is a link", map[string]string{"/usr/sbin/auditctl": "\x00/opt/auditctl"}, false, "present=true complete=true unknown=[] tools=5[audit_tools] check=1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			files := aideFiles(t)
			maps.Copy(files, tt.changes)
			a, f := aideFacts(t, &hostfs.Host{FS: aideHostOf(files), Image: tt.image})
			if got := fmt.Sprintf("present=%v complete=%v unknown=%v tools=%d%v check=%d", a.Present, f.Complete, f.Unknown, len(a.AuditTools), f.Partial, len(a.Check)); got != tt.want {
				t.Errorf("got  %s\nwant %s (%v)", got, tt.want, f.Skipped)
			}
		})
	}
}

// The answers are those of AIDE 0.19.2-7.el9 and 0.16-105.el9 of Rocky Linux 9, which were run with these lines and some ten thousand others.
func TestAIDEConfig(t *testing.T) {
	t.Parallel()
	const stig = "/usr/sbin/auditctl p+i+n+u+g+s+b+acl+xattrs+sha512\n"
	// What is there for /usr/sbin/auditctl: "yes", "no" with the line that decides, or "?" when AIDE refuses the configuration or vmsctl does not follow it.
	tests := []struct{ name, lines, want, old string }{
		{"the line of the STIG", stig, "yes 1", "yes 1"},
		{"no line", "/etc R+sha512\n", "no -", "no -"},
		{"a group", "MY = p+sha512\n/usr MY\n", "yes 2", "yes 2"},
		{"a group without", "MY = p+sha512\nMY = MY-sha512\n/usr MY\n", "no 3", "no 3"},
		{"a group that is not there", "/usr NOPE\n", "?", "?"},
		{"from left to right", "/usr sha512-R+p\n", "yes 1", "yes 1"},
		{"the group R", "/usr R\n", "no 1", "no 1"},
		{"the deepest directory counts", "/usr/sbin sha512\n/usr sha512\n/usr/sbin/a R\n", "no 3", "no 3"},
		{"the first line of a directory counts", "/usr/sbin/a sha512\n/usr/sbin/audit R\n", "yes 1", "yes 1"},
		{"left out", stig + "!/usr/sbin/audit\n", "no 2", "no 2"},
		{"left out before", "!/usr/sbin\n" + stig, "no 1", "no 1"},
		{"another name is left out", stig + "!/usr/sbin/auditctl2$\n", "yes 1", "yes 1"},
		{"a directory is left out with what is in it", stig + "-/usr/sbin$\n", "no 2", "?"},
		{"first only the directory, and then with what is in it", stig + "!/usr/sbin$\n-/usr/sbin$\n", "yes 1", "?"},
		{"only the directory is left out", stig + "!/usr/sbin$\n", "yes 1", "yes 1"},
		{"an equals line for the directory", "=/usr/sbin$ sha512\n", "no -", "no -"},
		{"for directories only", "/usr/sbin d sha512\n/usr R\n", "no 2", "no 2"},
		{"for files", "/usr/sbin f sha512\n", "yes 1", "? audit"},
		{"on a filesystem", "/usr/sbin f=xfs sha512\n", "? audit", "?"},
		{"a macro in the path", "@@define S sbin\n/usr/@@{S}/audit sha512\n", "yes 2", "yes 2"},
		{"a macro for the whole path", "@@define BIN /usr/sbin\n@@{BIN} sha512\n", "?", "yes 2"},
		{"a condition", "@@define A 1\n@@ifdef A\n/usr sha512\n@@endif\n", "yes 3", "yes 3"},
		{"a condition that is not met", "@@ifdef A\n/usr sha512\n@@endif\n/etc R\n", "no -", "no -"},
		{"0.16 reads the lines after else too", "@@define A 1\n@@ifdef A\n/usr sha512\n@@else\n!/usr/sbin\n@@endif\n", "yes 3", "no 5"},
		{"the name of the host", "@@ifhost a\n/usr sha512\n@@endif\n", "?", "?"},
		{"lines of a program", "@@x_include /etc/aide.d .*\n" + stig, "?", "?"},
		{"lines of another file", "@@include /etc/more.conf\n", "yes /etc/more.conf:1", "yes /etc/more.conf:1"},
		{"another file that is not there, in a condition that is not met", "@@ifdef A\n@@include /etc/none.conf\n@@endif\n" + stig, "yes 4", "?"},
		{"another file that is not there", "@@include /etc/none.conf\n" + stig, "?", "?"},
		{"lines of the files of a directory", "@@include /etc/aide.d .*\\.conf$\n", "yes /etc/aide.d/10.conf:1", "?"},
		{"everything is left out", "-/$\n" + stig, "no 1", "?"},
		{"two equal reports", "report_url=stdout\nreport_url=stdout\n" + stig, "yes 3", "?"},
		{"and another prefix", "@@include /etc/aide.d .*\\.conf$ /mnt\n", "no -", "?"},
		{"changes of sha512 are not reported", "report_ignore_changed_attrs = sha512\n" + stig, "no 2", "no 2"},
		{"in one of two reports", "report_url=stdout\nreport_ignore_changed_attrs = sha512\nreport_url=syslog:LOG_AUTH\n" + stig, "yes 4", "no 4"},
		{"a file that grows", "/usr sha512+growing+s\n", "no 1", "?"},
		{"an expression that vmsctl does not follow", "/usr/sbin/(?!x)a sha512\n", "? audit", "? audit"},
		{"an expression that AIDE refuses", "/usr/sbin/a( sha512\n/usr sha512\n", "?", "? audit"},
		{"an option that is not there", "no_such_option = 1\n" + stig, "?", "?"},
		{"a value that is not one", "report_level = all\n" + stig, "?", "?"},
		{"a comment after the line", "/usr sha512 # x\n", "?", "yes 1"},
		{"the line has no end", strings.TrimSpace(stig), "yes 1", "yes 1"},
		{"the line ends of Windows", "/etc R\r\n" + stig, "?", "?"},
		{"a checksum that the package of 0.19 does not have", "/etc p+whirlpool\n" + stig, "?", "?"},
		{"one that 0.16 has", "/etc p+tiger\n" + stig, "?", "yes 2"},
		{"next to another one", "/etc tiger+sha256+crc32\n" + stig, "yes 2", "yes 2"},
		{"one that no AIDE has", "/etc p+haval+sha256\n" + stig, "yes 2", "?"},
		{"the other one is taken away", "/etc crc32+sha512-sha512\n" + stig, "?", "yes 2"},
		{"in a group that no line has", "MY = crc32\n" + stig, "yes 2", "yes 2"},
		{"for the database", "database_attrs = tiger\n" + stig, "?", "yes 2"},
		{"for the database next to another one", "database_attrs = tiger+md5\n" + stig, "yes 2", "yes 2"},
		{"a tab before a value", "report_ignore_e2fsattrs=\tVNIE\n" + stig, "?", "yes 2"},
		{"a tab before an address", "report_url=\tstdout\n" + stig, "?", "?"},
		{"a tab before attributes", "MY=\tp\n" + stig, "yes 2", "yes 2"},
		{"another root", "root_prefix=/mnt\n" + stig, "?", "?"},
	}
	for _, tt := range tests {
		for version, want := range map[string]string{"0.19.2-7.el9": tt.want, "0.16-105.el9": tt.old} {
			t.Run(tt.name+" "+version, func(t *testing.T) {
				t.Parallel()
				m := hostfs.NewMemFS().AddFile(aideConfFile, tt.lines, 0o600, 0, 0).AddFile("/usr/sbin/auditctl", "x", 0o755, 0, 0).
					AddFile("/etc/more.conf", stig, 0o600, 0, 0).AddFile("/etc/aide.d/10.conf", stig, 0o600, 0, 0).AddFile("/etc/aide.d/20.txt", "nonsense\n", 0o600, 0, 0)
				c := readAIDEConfig(m, version)
				got := "?"
				if c.problem == "" {
					s, problem := c.auditTool("/usr/sbin/auditctl")
					if got = "no -"; problem != "" {
						got = "? audit"
					} else if !strings.HasPrefix(s.Source, "no line") {
						_, at, _ := strings.Cut(s.Source, "/etc/")
						got = map[bool]string{true: "yes ", false: "no "}[s.Compared] + strings.TrimPrefix("/etc/"+at, aideConfFile+":")
					}
				}
				if got != want {
					t.Errorf("got %q, want %q (%s)", got, want, c.problem)
				}
			})
		}
	}
}

func TestAIDESelections(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile(aideConfFile, "MY = p+acl\nreport_ignore_changed_attrs=acl\n/a MY+sha512\n!/b\n=/c$ f MY\n#/d R\n@@ifdef X\n/e R\n@@endif\n", 0o600, 0, 0)
	got, _ := json.Marshal(readAIDEConfig(m, "0.19.2-7.el9").selections())
	if want := `[{"source":"/etc/aide.conf:3","attributes":["p","sha512"],"unreported":["acl"]},{"source":"/etc/aide.conf:5","attributes":["p"],"unreported":["acl"]}]`; string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// What the commands print and send was compared with a run of the real programs of Rocky Linux 9 (cronie 1.5.7, crontabs 1.11) in a container.
func TestAIDEJobs(t *testing.T) {
	t.Parallel()
	const (
		job    = "/etc/cron.d/aide"
		daily  = "/etc/cron.daily/aide"
		mail   = " | /bin/mail -s \"$(hostname) - AIDE\" root@example.com\n"
		stig   = "#!/bin/bash\n\n/usr/sbin/aide --check | /bin/mail -s \"$HOSTNAME - Daily AIDE integrity check run\" root@example.com\n"
		direct = "05 4 * * * root /usr/sbin/aide --check\n"
		quiet  = "MAILTO=\"\"\n"

		root    = "/var/spool/cron/root"
		own     = "05 4 * * * /usr/sbin/aide --check\n"
		tab     = "/etc/anacrontab"
		tabLine = "1 5 cron.daily nice run-parts /etc/cron.daily\n"
	)
	var archive bytes.Buffer
	w := gzip.NewWriter(&archive)
	if _, err := w.Write([]byte("@@begin_db\n/etc 1\n@@end_db\n")); err != nil || w.Close() != nil {
		t.Fatal("no archive")
	}
	gz := archive.String()
	authselect := func(name string) string {
		data, err := os.ReadFile("testdata/authselect/" + name + "/etc/authselect/system-auth")
		if err != nil {
			data, err = os.ReadFile("testdata/authselect/" + name + "/etc/pam.d/system-auth")
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	// next is a host with a check and another job, whose script has these lines. The files of more are on it too.
	next := func(lines string, more ...string) map[string]string {
		files := map[string]string{job: direct, "/etc/cron.daily/0r": "#!/bin/sh\n" + lines, "/opt/rb": "#!/bin/sh\naide --init\n"}
		for i := 0; i < len(more); i += 2 {
			files[more[i]] = more[i+1]
		}
		return files
	}
	const may = "review | a job may put"
	tests := []struct {
		name  string
		files map[string]string
		want  string // the verdict, "?" for one that is not known, and a part of the reason
	}{
		{"nothing", nil, "no | no cron job"},
		{"the script of the STIG", map[string]string{daily: stig}, "yes | " + daily + ":3"},
		{"cron mails what a job prints", map[string]string{job: direct}, "yes | " + job + ":1"},
		{"in /etc/crontab", map[string]string{"/etc/crontab": "MAILTO=root\n" + direct}, "yes | /etc/crontab:2"},
		{"in the crontab of root", map[string]string{"/var/spool/cron/root": "05 4 * * * /usr/sbin/aide --check\n"}, "yes | /var/spool/cron/root:1"},
		{"another user", map[string]string{job: "05 4 * * * bob /usr/sbin/aide --check\n"}, "review | another user"},
		{"nobody gets the mail of cron", map[string]string{job: quiet + direct}, "no | nobody is told"},
		{"but the job mails itself", map[string]string{job: quiet + "05 4 * * * root /usr/sbin/aide --check" + mail}, "yes | " + job + ":2"},
		{"a script that mails nothing, in a directory that cron mails nothing of", map[string]string{"/etc/anacrontab": "MAILTO=\n1 5 cron.daily run-parts /etc/cron.daily\n", daily: "#!/bin/sh\n/usr/sbin/aide --check\n"}, "no | nobody is told"},
		{"its output is thrown away", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check > /dev/null\n"}, "no | nobody is told"},
		{"its errors too", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check >/dev/null 2>&1\n"}, "no | nobody is told"},
		{"only its errors are", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check 2>/dev/null\n"}, "yes | " + job},
		{"its output goes into a file", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check > /var/log/aide.txt\n"}, "review | "},
		{"into a file and a mail", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check | tee /var/log/aide.txt" + mail}, "yes | " + job},
		{"cron has no /usr/sbin in PATH", map[string]string{job: "05 4 * * * root aide --check\n"}, "no | PATH"},
		{"unless the crontab sets it", map[string]string{job: "PATH=/usr/sbin:/usr/bin\n05 4 * * * root aide --check\n"}, "yes | " + job + ":2"},
		{"a name of a crontab is not followed", map[string]string{job: "PATH=$PATH:/usr/sbin\n05 4 * * * root aide --check\n"}, "review | "},
		{"a path without its first slash", map[string]string{job: "05 4 * * * root usr/sbin/aide --check\n"}, "review | "},
		{"a path with more than it needs", map[string]string{job: "05 4 * * * root /usr/sbin//aide --check\n"}, "review | "},
		{"once a week", map[string]string{job: "0 0 * * 0 root /usr/sbin/aide --check\n"}, "yes | "},
		{"@weekly", map[string]string{job: "@weekly root /usr/sbin/aide --check\n"}, "yes | "},
		{"once a month", map[string]string{job: "0 0 1 * * root /usr/sbin/aide --check\n"}, "no | less than once a week"},
		{"on the 1st, 8th, 15th and 22nd", map[string]string{job: "0 0 1,8,15,22 * * root /usr/sbin/aide --check\n"}, "no | less than once a week"},
		{"on sundays of january", map[string]string{job: "0 0 * jan sun root /usr/sbin/aide --check\n"}, "no | less than once a week"},
		{"with days of the month and of the week", map[string]string{job: "0 0 1 * 7 root /usr/sbin/aide --check\n"}, "yes | "},
		{"only when both are met", map[string]string{job: "0 0 */2 * 7 root /usr/sbin/aide --check\n"}, "no | less than once a week"},
		{"every month, by anacron", map[string]string{"/etc/cron.monthly/aide": stig}, "no | less than once a week"},
		{"when the host starts", map[string]string{job: "@reboot root /usr/sbin/aide --check\n"}, "review | "},
		{"a time that is none", map[string]string{job: "0 24 * * * root /usr/sbin/aide --check\n"}, "review | "},
		{"a comment", map[string]string{job: "#" + direct}, "no | no cron job"},
		{"a last line without an end", map[string]string{job: strings.TrimSpace(direct)}, "review | "},
		{"a percent sign", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check | /bin/mail -s \"100%\" root\n"}, "review | "},
		{"a percent sign that is written out", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check | /bin/mail -s \"100\\%\" root\n"}, "yes | "},
		{"no database", map[string]string{daily: stig, "/var/lib/aide/aide.db.gz": ""}, "no | the database"},
		{"a report goes into a directory that is not there", map[string]string{daily: stig, "/var/log/aide/aide.log": ""}, "no | the directory of a report"},
		{"no program to mail with", map[string]string{daily: stig, "/usr/bin/mail": ""}, "no | no program mail"},
		{"mail cannot send", map[string]string{daily: stig, "/usr/sbin/sendmail": ""}, "review | "},
		{"cron cannot send", map[string]string{job: direct, "/usr/sbin/sendmail": ""}, "review | "},
		{"a mail for nobody", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check | mail -s AIDE\n"}, "review | "},
		{"a mail with options that are not followed", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check | mail -E root\n"}, "review | "},
		{"makes a database", map[string]string{job: "05 4 * * * root /usr/sbin/aide --init\n"}, "review | not one that vmsctl follows"},
		{"checks the configuration", map[string]string{job: "05 4 * * * root /usr/sbin/aide -D\n"}, "review | not one"},
		{"another configuration", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check --config /opt/x.conf\n"}, "review | "},
		{"the same configuration", map[string]string{job: "05 4 * * * root /usr/sbin/aide -c /etc/aide.conf -C\n"}, "yes | "},
		{"a part of the files", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check --limit /etc\n"}, "review | "},
		{"with nice", map[string]string{job: "MAILTO=root,security@example.com\n05 4 * * * root nice -n 19 /usr/sbin/aide --check\n"}, "yes | "},
		{"an update, which fails when both databases are one file", map[string]string{job: "05 4 * * * root /usr/sbin/aide --update\n"}, "review | "},
		{"without a command AIDE checks", map[string]string{job: "05 4 * * * root /usr/sbin/aide\n"}, "review | not one"},
		{"after another command", map[string]string{job: "05 4 * * * root sleep 60 && /usr/sbin/aide --check\n"}, "review | "},
		{"a wrapper", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\necho start\n/usr/sbin/aide --check\necho end\n"}, "yes | /opt/check:3"},
		{"a wrapper with a condition", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\nif [ -x /usr/sbin/aide ]; then\n/usr/sbin/aide --check" + mail + "fi\n"}, "review | "},
		{"a wrapper that ends before", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\nexit 0\n/usr/sbin/aide --check\n"}, "review | "},
		{"a wrapper that ends itself before", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\nkill $$\n/usr/sbin/aide --check\n"}, "review | "},
		{"a wrapper that ends when a command fails", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\nset -e\n/opt/other\n/usr/sbin/aide --check\n", "/opt/other": "\x7fELF"}, "review | "},
		{"a wrapper that ends at a variable that is not set", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\nset -u\n/usr/sbin/aide --check | mail -s \"$NAME\" root\n"}, "review | "},
		{"a wrapper that makes the database first", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\n/usr/sbin/aide --init\nmv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz\n/usr/sbin/aide --check\n"}, "review | "},
		{"with the address of the database in a variable", map[string]string{daily: "#!/bin/sh\nDB=/var/lib/aide/aide.db\n/usr/sbin/aide --init > /dev/null\n/usr/bin/mv -f \"$DB.new.gz\" \"$DB.gz\"\n/usr/sbin/aide --check\n", "/usr/bin/mv": "\x7fELF"}, "review | "},
		{"another job that makes the database", map[string]string{job: direct + "0 4 * * * root /usr/sbin/aide --init\n"}, "review | "},
		{"another job that makes it in a way that is not followed", map[string]string{job: direct + "0 4 * * * root /usr/sbin/aide --init && mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz\n"}, "review | "},
		{"a program before the check", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\n/opt/other\n/usr/sbin/aide --check\n", "/opt/other": "\x7fELF"}, "review | "},
		{"a variable that has to be set", map[string]string{daily: "#!/bin/sh\n: \"${NAME:?not set}\"\n" + stig}, "review | "},
		{"an argument that has to be there", map[string]string{daily: "#!/bin/sh\nLOG=${1:?usage}\n" + stig}, "review | "},
		{"a value that cannot be had", map[string]string{daily: "#!/bin/sh\nset -e\nNAME=$(cat /etc/name)\n" + stig}, "review | "},
		{"a file that cannot be made", map[string]string{daily: "#!/bin/sh\n: > /var/none/x\n" + stig}, "review | "},
		{"a variable that cannot be set", map[string]string{daily: "#!/bin/sh\nUID=0\n" + stig}, "review | "},
		{"a comment that ends with a backslash", map[string]string{daily: "#!/bin/sh\n# off \\\nexit 0\n" + stig}, "review | "},
		{"two backslashes", map[string]string{daily: "#!/bin/sh\necho off \\\\\nexit 0\n" + stig}, "review | "},
		{"a command in two lines", map[string]string{daily: "#!/bin/sh\nHOST=\"$(hostname)\"\n/usr/sbin/aide --check | \\\n  /bin/mail -s \"${HOST}\" root\n"}, "review | not one"},
		{"a script that a shell is told to run", map[string]string{job: "05 4 * * * root /bin/bash /var/check.sh\n", "/var/check.sh": "/usr/sbin/aide --check" + mail}, "review | not known (/var/check.sh:1)"},
		{"a script behind another program", map[string]string{job: "05 4 * * * root flock -n /run/x /opt/check\n", "/opt/check": stig, "/usr/bin/flock": "\x7fELF"}, "review | /opt/check:3"},
		{"a shell runs a script that makes the database", map[string]string{job: direct + "0 4 * * * root /bin/bash /opt/re.sh\n", "/opt/re.sh": "/usr/sbin/aide --init\nmv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz\n"}, "review | "},
		{"a timer that makes the database", map[string]string{job: direct, "/usr/lib/systemd/system/x.timer": "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n", "/usr/lib/systemd/system/x.service": "[Service]\nType=oneshot\nExecStart=/usr/sbin/aide --init\n", "/etc/systemd/system/timers.target.wants/x.timer": "\x00/usr/lib/systemd/system/x.timer"}, "review | a job may put"},
		{"a timer with a script that makes the database", map[string]string{job: direct, "/usr/lib/systemd/system/x.timer": "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n", "/usr/lib/systemd/system/x.service": "[Service]\nType=oneshot\nExecStart=/bin/bash /opt/re.sh\n", "/opt/re.sh": "aide --init\n", "/etc/systemd/system/timers.target.wants/x.timer": "\x00/usr/lib/systemd/system/x.timer"}, "review | a job may put"},
		{"another language makes the database", map[string]string{job: direct, "/etc/cron.hourly/re": "#!/usr/bin/python3\nos.system('aide --init; mv /a /b')\n"}, "review | a job may put"},
		{"another job copies the database", map[string]string{job: direct + "0 4 * * * root /usr/bin/cp /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz\n"}, "review | a job may put"},
		{"PATH is set and exported", map[string]string{daily: "#!/bin/sh\nPATH=/usr/sbin:/usr/bin; export PATH\naide --check\n"}, "review | "},
		{"PATH is exported afterwards", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\nPATH=/usr/sbin:/usr/bin\nexport PATH\naide --check\n"}, "yes | "},
		{"PATH may come from another file", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\n. /etc/profile\naide --check\n"}, "review | "},
		{"PATH is set for the command", map[string]string{job: "05 4 * * * root PATH=/usr/sbin:/usr/bin aide --check\n"}, "review | "},
		{"scripts that have nothing to do with it", map[string]string{"/etc/cron.daily/b": "#!/bin/sh\n[ -x /etc/cron.daily/b ] || exit 0\ncp -p /etc/shadow /root/b && echo ok\n/opt/a\n", "/opt/a": "#!/bin/sh\n/opt/b\n", "/opt/b": "#!/bin/sh\n/usr/bin/kill 1\n"}, "no | no cron job"},
		{"many lines", map[string]string{daily: "#!/bin/sh\n" + strings.Repeat("/usr/bin/true\n", 50000) + "\n\n"}, "no | no cron job"},
		{"a blank before the name of the shell", map[string]string{daily: "#! /bin/sh\n" + strings.TrimPrefix(stig, "#!/bin/bash\n")}, "yes | "},
		{"two commands of AIDE", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check -C\n"}, "review | "},
		{"a home that is not there", map[string]string{job: "HOME=/var/none\n" + direct}, "review | "},
		{"a home that is there", map[string]string{job: "HOME=/var/log\n" + direct}, "yes | "},
		{"a file for the shell to read first", map[string]string{job: "BASH_ENV=/etc/x\nSHELL=/bin/bash\n" + direct}, "review | "},
		{"a wrapper that makes the next database afterwards", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\n/usr/sbin/aide --check\n/usr/sbin/aide --init\nmv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz\n"}, "yes | /opt/check:2"},
		{"a wrapper with a function of this name", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\n/usr/sbin/aide() { true; }\n/usr/sbin/aide --check\n"}, "review | "},
		{"a wrapper in Python", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/usr/bin/python3\nimport os\nos.system('/usr/sbin/aide --check')\n"}, "review | "},
		{"a wrapper that reads a file", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\n/usr/sbin/aide --check > /var/log/out\nmail -s AIDE root < /var/log/out\n"}, "review | "},
		{"a wrapper that wraps another", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\n/opt/inner\n", "/opt/inner": "#!/bin/bash\nPATH=/usr/sbin:/bin\naide --check\n"}, "review | not one"},
		{"a wrapper whose PATH the other one does not get", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\nTOOL=/usr/sbin/aide\n/opt/inner\n", "/opt/inner": "#!/bin/sh\n$TOOL --check\n"}, "review | "},
		{"wrappers that never end", map[string]string{job: "05 4 * * * root /opt/check\n", "/opt/check": "#!/bin/sh\n/opt/check\n"}, "no | no cron job"},
		{"a script that cannot be run", map[string]string{"/etc/cron.daily/aide": "", "/etc/cron.weekly/aide": stig}, "no | no cron job"},
		{"a script without a first line", map[string]string{daily: strings.TrimPrefix(stig, "#!/bin/bash\n")}, "review | "},
		{"a script that run-parts skips", map[string]string{daily + ".rpmsave": stig}, "no | no cron job"},
		{"a list of scripts that do not run", map[string]string{daily: stig, "/etc/cron.daily/jobs.deny": "aide\n"}, "review | "},
		{"no anacron", map[string]string{daily: stig, "/usr/sbin/anacron": ""}, "no | no cron job"},
		{"the job of anacron is changed", map[string]string{daily: stig, "/etc/cron.hourly/0anacron": "#!/bin/sh\nif true; then\n/usr/sbin/anacron -s\nfi\n"}, "review | "},
		{"crond throws the output away", map[string]string{job: direct, "/etc/sysconfig/crond": "CRONDARGS=\"-m off\"\n"}, "review | "},
		{"which does not matter for a job that mails itself", map[string]string{daily: stig, "/etc/sysconfig/crond": "CRONDARGS=\"-m off\"\n"}, "review | "},
		{"the timer of the package", map[string]string{"/usr/lib/systemd/system/aide-check.timer": "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n", "/usr/lib/systemd/system/aide-check.service": "[Service]\nType=oneshot\nExecStart=/usr/sbin/aide --check\n", "/etc/systemd/system/timers.target.wants/aide-check.timer": "\x00/usr/lib/systemd/system/aide-check.timer"}, "review | a timer of systemd"},
		{"the timer of the package is not enabled", map[string]string{"/usr/lib/systemd/system/aide-check.timer": "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n", "/usr/lib/systemd/system/aide-check.service": "[Service]\nType=oneshot\nExecStart=/usr/sbin/aide --check\n"}, "no | no cron job"},
		{"the report does not go to the standard output", map[string]string{job: direct, aideConfFile: "database_in=file:/var/lib/aide/aide.db.gz\nreport_url=file:/var/log/aide/aide.log\n/etc R\n"}, "review | "},
		{"the database is on another host", map[string]string{job: direct, aideConfFile: "database_in=https://db.example/aide.db\n/etc R\n"}, "review | "},
		// What was wrongly taken for a check that somebody hears of, each time seen with the real programs.
		{"crond runs in a cluster", map[string]string{root: strings.TrimSpace(own) + mail, "/etc/sysconfig/crond": "CRONDARGS=\"-c\"\n"}, "review | not known"},
		{"the password of root has expired", map[string]string{root: own, "/etc/shadow": "root:!*:18262:0:60:7:::\n"}, "no | has expired"},
		{"root has to change the password", map[string]string{root: own, "/etc/shadow": "root:!*:0:0:99999:7:::\n"}, "no | has expired"},
		{"the account of root has expired", map[string]string{root: own, "/etc/shadow": "root:!*:19820:0:99999:7::1:\n"}, "no | has expired"},
		{"which does not matter for the system's own jobs", map[string]string{job: direct, "/etc/shadow": "root:!*:0:0:99999:7::1:\n"}, "yes | "},
		{"the password of root is only locked", map[string]string{root: own, "/etc/shadow": "root:!$6$a$b:19820:0:99999:7:::\n"}, "yes | " + root},
		{"root is not in /etc/shadow", map[string]string{root: own, "/etc/shadow": "bin:*:19820:0:99999:7:::\n"}, "review | not known"},
		{"a rule for who may log in from where", map[string]string{root: own, "/etc/security/access.conf": "# x\n+:root:LOCAL\n-:ALL:ALL\n"}, "review | not known"},
		{"in another file", map[string]string{root: own, "/etc/security/access.d/x.conf": "-:ALL:ALL\n"}, "review | not known"},
		{"such a rule does not matter for the system's own jobs", map[string]string{job: direct, "/etc/security/access.conf": "-:ALL:ALL\n"}, "yes | "},
		{"cron asks for the time of the day", map[string]string{root: own, "/etc/pam.d/crond": "account required pam_time.so\naccount include system-auth\n"}, "review | not known"},
		{"every service does", map[string]string{root: own, "/etc/pam.d/system-auth": "account required pam_unix.so\naccount required pam_time.so\n"}, "review | not known"},
		{"cron does something else when a job starts", map[string]string{root: own, "/etc/pam.d/crond": "account include system-auth\nsession required pam_exec.so /opt/x\n"}, "review | not known"},
		{"the accounts of authselect with SSSD", map[string]string{root: own, "/etc/pam.d/system-auth": authselect("el9-sssd")}, "yes | " + root},
		{"with faillock", map[string]string{root: own, "/etc/pam.d/system-auth": authselect("el9-sssd-stig")}, "yes | " + root},
		{"with smart cards only, which keep root out", map[string]string{root: own, "/etc/pam.d/system-auth": authselect("with-smartcard-required")}, "review | not known"},
		{"a program for the session", map[string]string{root: own, "/etc/pam.d/system-auth": authselect("el9-sssd") + "session required pam_exec.so /bin/false\n"}, "review | not known"},
		{"a module for the session that is not there", map[string]string{root: own, "/etc/pam.d/system-auth": authselect("el9-sssd") + "session required pam_notthere.so\n"}, "review | not known"},
		{"one for the credentials", map[string]string{root: own, "/etc/pam.d/system-auth": "auth required pam_notthere.so\n" + authselect("el9-sssd")}, "review | not known"},
		{"they do not matter for the system's own jobs", map[string]string{job: direct, "/etc/pam.d/system-auth": "session required pam_deny.so\n"}, "yes | "},
		{"too many files", map[string]string{root: own, "/etc/security/limits.d/x.conf": "* hard core 0\nroot - nofile unlimited\n"}, "review | not known"},
		{"the limits of the STIG", map[string]string{root: own, "/etc/security/limits.d/x.conf": "* hard maxlogins 10\n* hard core 0 # x\nroot - nofile 65536\n"}, "yes | " + root},
		{"anacron never finds its hours", map[string]string{daily: stig, tab: "START_HOURS_RANGE=22-3\n" + tabLine}, "review | not known"},
		{"hours of no length", map[string]string{daily: stig, tab: "START_HOURS_RANGE=4-4\n" + tabLine}, "review | not known"},
		{"hours that no day has", map[string]string{daily: stig, tab: tabLine + "START_HOURS_RANGE=25-30\n"}, "review | not known"},
		{"a table of anacron as it usually is", map[string]string{daily: stig, tab: "SHELL=/bin/sh\nPATH=/sbin:/bin:/usr/sbin:/usr/bin\nMAILTO=root\nRANDOM_DELAY=45\nSTART_HOURS_RANGE=3-22\n\n" + tabLine}, "yes | " + daily},
		{"anacron keeps the quotes of PATH", map[string]string{daily: stig, tab: "PATH=\"/usr/sbin:/usr/bin\"\n" + tabLine}, "review | not known"},
		{"a delay that anacron does not take", map[string]string{daily: stig, tab: "1 99999999999 cron.daily nice run-parts /etc/cron.daily\n"}, "review | not known"},
		{"two jobs of anacron with one name", map[string]string{daily: stig, tab: "1 5 cron.daily /usr/bin/true\n" + tabLine}, "review | not known"},
		{"cron starts anacron outside of its hours", map[string]string{daily: stig, "/etc/cron.hourly/0anacron": "", job: "30 23 * * * root /usr/sbin/anacron -s\n"}, "review | not known"},
		{"cron starts anacron every few days", map[string]string{tab: "5 0 chk /usr/sbin/aide --check\n", "/etc/cron.hourly/0anacron": "", job: "0 4 * * 1,4 root /usr/sbin/anacron -s\n"}, "review | not known"},
		{"errors go into a directory that is not there", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check 2>/var/none/err\n"}, "review | not one"},
		{"errors go into a file", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check 2>>/var/log/aide/err" + mail}, "review | not one"},
		{"those of mail", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check | mail -s x root 2>/var/none/err\n"}, "review | not one"},
		{"those of run-parts", map[string]string{job: "30 4 * * 0 root run-parts /opt 2>/var/none/err\n", "/opt/x": stig}, "review | not known"},
		{"those of a wrapper", map[string]string{job: "05 4 * * * root /opt/check 2>/var/none/err\n", "/opt/check": stig}, "review | not known"},
		{"errors go with the rest", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check 2>&1 | tee -a /var/log/aide/x.log 2>/dev/null | mail -s \"AIDE $(date +\\%F)\" root 2>&1\n"}, "yes | "},
		{"ionice is not there", map[string]string{job: "05 4 * * * root /usr/sbin/ionice -c3 /usr/sbin/aide --check\n"}, "review | not one"},
		{"nice is not there", map[string]string{job: "05 4 * * * root /usr/local/bin/nice -n 19 /usr/sbin/aide --check" + mail}, "review | not one"},
		{"an option of ionice for nice", map[string]string{job: "05 4 * * * root nice -c3 /usr/sbin/aide --check\n"}, "review | not one"},
		{"a value that nice does not take", map[string]string{job: "05 4 * * * root nice -n low /usr/sbin/aide --check\n"}, "review | not one"},
		{"an option of nice for ionice", map[string]string{job: "05 4 * * * root ionice -19 /usr/sbin/aide --check\n"}, "review | not one"},
		{"a class that ionice does not have", map[string]string{job: "05 4 * * * root ionice -c 4 /usr/sbin/aide --check\n"}, "review | not one"},
		{"a priority that ionice does not have", map[string]string{job: "05 4 * * * root ionice -c 2 -n x /usr/sbin/aide --check\n"}, "review | not one"},
		{"nice and ionice", map[string]string{job: "05 4 * * * root nice -n 19 ionice -c2 -n7 /usr/sbin/aide --check\n"}, "yes | "},
		{"ionice before a wrapper", map[string]string{job: "05 4 * * * root ionice -c 3 nice /opt/check\n", "/opt/check": stig}, "yes | /opt/check:3"},
		{"a report goes into a directory", map[string]string{job: direct, aideConfFile: "database_in=file:/var/lib/aide/aide.db.gz\nreport_url=stdout\nreport_url=file:/var/log/aide\n/etc R\n"}, "review | may end at once"},
		{"with a slash at its end", map[string]string{job: direct, aideConfFile: "database_in=file:/var/lib/aide/aide.db.gz\nreport_url=stdout\nreport_url=file:/var/log/aide/\n/etc R\n"}, "review | may end at once"},
		{"a report goes where there are no files", map[string]string{job: direct, aideConfFile: "database_in=file:/var/lib/aide/aide.db.gz\nreport_url=stdout\nreport_url=file:/proc/x\n/etc R\n", "/proc/1": "x"}, "review | may end at once"},
		{"the report of cron does not say that sha512 changed", map[string]string{job: direct, aideConfFile: "database_in=file:/var/lib/aide/aide.db.gz\nreport_url=file:/var/log/aide/aide.log\nreport_ignore_changed_attrs=sha512\nreport_url=stdout\n/etc R\n"}, "review | every change"},
		{"only the report in the file does not", map[string]string{job: direct, aideConfFile: "database_in=file:/var/lib/aide/aide.db.gz\nreport_url=stdout\nreport_ignore_changed_attrs=sha512\nreport_url=file:/var/log/aide/aide.log\n/etc R\n"}, "yes | "},
		{"the database is cut off", map[string]string{job: direct, "/var/lib/aide/aide.db.gz": "@@begin_db\n/etc 1"}, "review | not complete"},
		{"the database is no archive to its end", map[string]string{job: direct, "/var/lib/aide/aide.db.gz": gz[:len(gz)-9]}, "review | not complete"},
		{"the database is an archive", map[string]string{job: direct, "/var/lib/aide/aide.db.gz": gz}, "yes | "},
		{"a script without a first line makes the database", map[string]string{job: direct + "0 4 * * * root /opt/re\n", "/opt/re": "/usr/sbin/aide --init\nmv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz\n"}, "review | a job may put"},
		{"run-parts starts one", map[string]string{job: direct, "/etc/cron.hourly/re": "/usr/sbin/aide --init\n"}, "review | a job may put"},
		{"another user makes the database", map[string]string{job: direct, "/etc/cron.d/ops": "20 4 * * * ops sudo /usr/sbin/aide --init && sudo mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz\n"}, "review | a job may put"},
		{"from a crontab of its own", map[string]string{job: direct, "/var/spool/cron/ops": "20 4 * * * sudo /opt/re\n", "/opt/re": "#!/bin/sh\naide --init\n"}, "review | a job may put"},
		{"a variable has the command", map[string]string{daily: stig, "/etc/cron.daily/0": "#!/bin/sh\nMODE=--init\n/usr/sbin/aide $MODE\n"}, "review | a job may put"},
		{"a variable has the whole command", map[string]string{daily: stig, "/etc/cron.daily/0": "#!/bin/sh\nDO=\"/usr/sbin/aide --init\"\n$DO\n"}, "review | a job may put"},
		{"PATH is set by printf", map[string]string{daily: "#!/bin/bash\nprintf -v PATH %s /none\n/usr/sbin/aide --check\n"}, "review | not known"},
		{"tee does something else", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check | tee --version" + mail}, "review | not one"},
		{"an option that tee does not have", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check | tee -q /var/log/aide/x.log" + mail}, "review | not one"},
		{"a sender for mail", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check | mail -s x -r aide root\n"}, "review | not one"},
		{"the line before goes on", map[string]string{daily: "#!/bin/sh\necho start \\\n/usr/sbin/aide --check\n"}, "review | not one"},
		{"so does a variable", map[string]string{daily: "#!/bin/sh\nA=b\\\n/usr/sbin/aide --check\n"}, "review | not one"},
		{"a crontab with the line ends of Windows", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check\r\n"}, "review | not one"},
		{"a script with them", map[string]string{daily: "#!/bin/sh\n/usr/sbin/aide --check\r\n"}, "review | not one"},
		{"the table of anacron with them", map[string]string{daily: stig, tab: "START_HOURS_RANGE=3-22\r\n" + tabLine}, "review | not known"},
		{"cron starts anacron without options", map[string]string{daily: stig, "/etc/cron.hourly/0anacron": "", job: "0 4 * * * root /usr/sbin/anacron\n"}, "review | not known"},
		{"which makes the database", map[string]string{job: direct + "0 4 * * * root /usr/sbin/anacron\n", "/etc/cron.hourly/0anacron": "", "/etc/cron.daily/re": "#!/bin/sh\n/usr/sbin/aide --init\n"}, "review | a job may put"},
		{"a program with the name of AIDE", map[string]string{job: "0 4 * * * root /opt/aide-check\n", "/opt/aide-check": "\x7fELF"}, "review | not a script"},
		{"next to a check", map[string]string{job: direct + "0 4 * * * root /opt/aide-update\n", "/opt/aide-update": "\x7fELF"}, "review | a job may put"},
		{"a script that is too long", map[string]string{job: direct + "0 4 * * * root /opt/re\n", "/opt/re": "#!/bin/sh\n" + strings.Repeat("# x\n", 300000) + "aide --init\n"}, "? | too long"},
		{"a large program", map[string]string{job: direct + "0 4 * * * root /opt/x\n", "/opt/x": "\x7fELF" + strings.Repeat("x", 2<<20)}, "yes | "},
		{"the database has another name", map[string]string{job: direct + "0 4 * * * root /usr/bin/cp /srv/fim/new.gz /srv/fim/db.gz\n", "/srv/fim/db.gz": gz, aideConfFile: "database_in=file:/srv/fim/db.gz\n/etc R\n"}, "review | a job may put"},
		{"which a script moves from its directory", map[string]string{job: direct + "0 4 * * * root /opt/re\n", "/opt/re": "#!/bin/sh\ncd /srv/fim\nmv -f new.gz db.gz\n", "/srv/fim/db.gz": gz, aideConfFile: "database_in=file:/srv/fim/db.gz\n/etc R\n"}, "review | a job may put"},
		{"a program for the mail that may be elsewhere", map[string]string{daily: "#!/bin/sh\n. /opt/env\n/usr/sbin/aide --check | mailx -s x root\n"}, "review | not known"},
		{"a shell gets a file that nobody may read", map[string]string{job: "0 4 * * * root bash /opt/b.sh /etc/shadow\n", "/opt/b.sh": "echo\n"}, "no | no cron job"},
		{"a timer without a database", map[string]string{"/var/lib/aide/aide.db.gz": "", "/usr/lib/systemd/system/x.timer": "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n", "/usr/lib/systemd/system/x.service": "[Service]\nType=oneshot\nExecStart=/usr/sbin/aide --check\n", "/etc/systemd/system/timers.target.wants/x.timer": "\x00/usr/lib/systemd/system/x.timer"}, "no | the database"},
		{"cron does not put in the old PATH", map[string]string{daily: stig, job: "PATH=$PATH:/usr/sbin\n0 4 * * * root /usr/bin/run-parts /etc/cron.daily\n", "/etc/cron.hourly/0anacron": ""}, "review | not known"},
		{"run-parts has no sed", map[string]string{daily: stig, job: "PATH=/usr/sbin\n0 4 * * * root /usr/bin/run-parts /etc/cron.daily\n", "/etc/cron.hourly/0anacron": ""}, "review | not known"},
		{"run-parts has one", map[string]string{daily: stig, job: "PATH=/usr/sbin:/usr/bin\n0 4 * * * root /usr/bin/run-parts /etc/cron.daily\n", "/etc/cron.hourly/0anacron": ""}, "yes | " + daily},
		{"the settings of run-parts end it", map[string]string{daily: stig, "/etc/sysconfig/run-parts": "exit 0\n"}, "review | not known"},
		{"or only have it wait", map[string]string{daily: stig, "/etc/sysconfig/run-parts": "# x\nRANDOMIZE=1\nRANDOMTIME=600"}, "yes | " + daily},
		{"a directory next to the crontabs", map[string]string{job: direct, "/etc/cron.d/old/aide": direct}, "yes | " + job},
		{"a script reads the one that makes the database", next(". /etc/lib.inc\n", "/etc/lib.inc", "aide --init\n"), may},
		{"it is in the directory", next("cd /opt\n./rb\n"), may},
		{"in one below it", next("cd /opt\ncd sub\n./x\n", "/opt/sub/x", "#!/bin/sh\naide --init\n"), may},
		{"in one line", map[string]string{job: direct + "0 4 * * * root cd /opt && ./rb\n", "/opt/rb": "aide --init\n"}, may},
		{"with a shell of its own", next("su - root -c 'cd /opt; ./rb'\n"), may},
		{"in PATH", next("PATH=/opt:/usr/bin\nrb -x\n"), may},
		{"in the PATH of one command", next("PATH=/opt:$PATH rb\n"), may},
		{"in that of the crontab", map[string]string{job: direct, "/etc/cron.d/b": "PATH=/usr/bin:/opt\n0 4 * * * root rb 2>&1\n", "/opt/rb": "aide --init\n"}, may},
		{"by a variable", next("D=/opt\nif true; then $D/rb; fi\n"), may},
		{"in the home directory", next("~/bin/rb\n", "/root/bin/rb.sh", "x", "/opt/rb", ""), may},
		{"in Python", next("python3 -W ignore /etc/rb.py\n", "/etc/rb.py", "os.system('aide --init')\n"), may},
		{"in Perl, from the directory", next("cd /etc/x; nice -n 5 /usr/bin/perl rb.pl\n", "/etc/x/rb.pl", "system 'aide --init';\n"), may},
		{"a shell with an option", next("bash -e /etc/rb\n", "/etc/rb", "aide --init\n"), may},
		{"a system's program", next("rb x\n", "/opt/rb", "", "/usr/bin/rb", "#!/usr/bin/python3\n# aide\n"), may},
		{"a name that is not known", next("X=$(cat /x)\n$X --all\n"), may},
		{"a part of it is not", next(". /etc/x/$1\n"), may},
		{"a path that is not there", next("cd x\n./y\n"), may},
		{"a shell reads what a program prints", next("cat /x | sh\n"), may},
		{"a module of Python", next("python3 -m x\n"), may},
		{"after the check in the same script", map[string]string{daily: strings.TrimSpace(stig) + "\n$X\n./y\n"}, "yes | " + daily},
		{"with sudo by another user", map[string]string{job: direct + "0 4 * * * ops sudo ./y\n"}, may},
		{"another user", map[string]string{job: direct + "0 4 * * * ops cd x && ./y $Z\n"}, "yes | " + job},
		{"after a variable", map[string]string{job: direct + "0 4 * * * root LANG=C $X\n"}, may},
		{"by sudo", next("/usr/bin/sudo -u root ./y\n"), may},
		{"by timeout", next("timeout 60 $X\n"), may},
		{"by flock", next("flock /etc/passwd ./y\n", "/etc/passwd", "x\n"), may},
		{"by su", next("su - root -c \"$X\"\n"), may},
		{"in Perl with a directory", next("perl -I /opt/lib /etc/rb.pl\n", "/opt/lib/x", "x", "/etc/rb.pl", "aide --init\n"), may},
		{"in PHP with its settings", next("php -c /etc/php.ini /etc/rb.php\n", "/etc/php.ini", "x\n", "/etc/rb.php", "aide --init\n"), may},
		{"in Ruby with a module", next("ruby -r json /etc/rb.rb\n", "/etc/rb.rb", "aide --init\n"), may},
		{"a variable is set twice", next("X=/opt/rb\nif [ -n \"$1\" ]; then\nX=/bin/true\nfi\n$X\n"), may},
		{"or in a line that is not followed", next("X=/bin/true\n[ -n \"$1\" ] && X=/srv/x\n$X\n"), may},
		{"a file sets PATH", next(". /etc/x\nrebuild\n", "/etc/x", "PATH=$PATH:/srv/tools\n"), may},
		{"and there is a function", next(". /etc/x\nrebuild() {\n  echo a\n}\nexport A=$B\nrebuild\n", "/etc/x", "PATH=$PATH:/srv/tools\n"), "yes | " + job},
		{"a timer starts it", map[string]string{job: direct, "/usr/local/sbin/rb": "#!/bin/sh\naide --init\n", "/usr/lib/systemd/system/x.timer": "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n", "/usr/lib/systemd/system/x.service": "[Service]\nType=oneshot\nExecStart=/bin/sh -c 'rb'\n", "/etc/systemd/system/timers.target.wants/x.timer": "\x00/usr/lib/systemd/system/x.timer"}, may},
		{"the timer of a package with another command", map[string]string{job: direct, "/usr/lib/systemd/system/x.timer": "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n", "/usr/lib/systemd/system/x.service": "[Service]\nType=oneshot\nExecStart=/usr/bin/true\n", "/etc/systemd/system/x.service.d/a.conf": "[Service]\nExecStart=\nExecStart=/bin/sh -c './y'\n", "/etc/systemd/system/timers.target.wants/x.timer": "\x00/usr/lib/systemd/system/x.timer"}, may},
		{"sudo in the script of another user", map[string]string{job: direct + "0 4 * * * ops /opt/x\n", "/opt/x": "#!/bin/sh\n$Y\nsudo ./y\n"}, may},
		{"in the home directory of another user", map[string]string{job: direct + "0 4 * * * ops bin/x\n", "/home/ops/bin/x": "#!/bin/sh\nsudo aide --init\n"}, may},
		{"in a directory that is not known", next("cd \"$X\" && ./run\n", "/opt/run", "#!/bin/sh\n"), may},
		{"in that of the script", next("cd \"$(dirname \"$0\")\" && ./run\n", "/etc/cron.daily/run", "#!/bin/sh\n"), "yes | " + job},
		{"a pattern of case", next("case \"$(date +%u)\" in\n7) ;;\n*) $X ;;\nesac\n"), may},
		{"a list of words, a number and a test", next("A=$(( $B - $C ))\nF=($A $B)\nG=($(ls /x))\n[[ $A && $B || -n $C ]] && exit\necho \"$(date)\" $X\nset -o pipefail\nbash -o pipefail /opt/none\n"), "yes | " + job},
		{"a command over two lines", next("rsync -a \\\n  $X \\\n  $Y\n"), "yes | " + job},
		{"and another command in it", next("rsync -a \\\n  $X && \\\n  $Y\n"), may},
		{"files that are not there do not run", next(". /etc/default/x\n[ -x /opt/y ] && /opt/y\nbash /opt/z\n"), "yes | " + job},
		{"files that only are arguments", next("tar -czf /b.tgz etc/x ./y /etc/shadow 2>&1 | tee \"$X\"\ncp /etc/aaa $Y > $Z/log 2>&1\nsystemctl restart php\nfind . -name '*.sh' -type f\n"), "yes | " + job},
		{"the program of awk", next("x=$(awk '$1 == \"nodev\" && $2 != \"zfs\" { print $2 }' < /proc/filesystems)\nsed -e 's/a/b/;s/c/d/' /etc/x\necho \"(a) b; c/d\"\n"), "yes | " + job},
		{"what scripts of packages have", next("if [ -e /etc/sysconfig/x ]; then\n  . /etc/sysconfig/x\nfi\nNICE=/usr/bin/nice\n$NICE -n 10 /usr/sbin/x $OPTS >/dev/null 2>&1\nfor d in /var/{cache/man,catman}/{cat?,local/cat?}; do\n  if [ -d \"$d\" ]; then\n    /usr/sbin/x \"$flags\" -f 30d \"$d\"\n  fi\ndone\n[ $? != 0 ] && /usr/bin/logger -t x \"ALERT [$EXIT]\"\nexit 0\n",
			"/etc/sysconfig/x", "OPTS=\"-c /x\"\n", "/usr/sbin/x", "#!/bin/sh\n$ECHO a\n. $CONF\n"), "yes | " + job},
		{"the crontab line of the STIG", map[string]string{job: "05 4 * * * root /usr/sbin/aide --check | /bin/mail -s \"$HOSTNAME - Daily AIDE integrity check run\" root@example.com\n"}, "yes | " + job},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			files := aideFiles(t)
			maps.Copy(files, tt.files)
			h := &hostfs.Host{FS: aideHostOf(files)}
			a, f := aideFacts(t, h)
			s := a.Check["scheduled"]
			if len(f.Unknown) > 0 {
				s.Value, s.Source = "?", strings.Join(f.Skipped, "; ")
			}
			verdict, why, _ := strings.Cut(tt.want, " | ")
			if s.Value != verdict || !strings.Contains(s.Source, why) {
				t.Errorf("got %+v, want %s", s, tt.want)
			}
		})
	}

	t.Run("modes", func(t *testing.T) {
		t.Parallel()
		for mode, want := range map[uint32]string{0o644: "yes", 0o600: "yes", 0o664: "no", 0o755: "no"} {
			m := aideHostOf(aideFiles(t)).AddFile(job, direct, mode, 0, 0)
			if a, _ := aideFacts(t, &hostfs.Host{FS: m}); a.Check["scheduled"].Value != want {
				t.Errorf("%o: got %+v, want %s", mode, a.Check["scheduled"], want)
			}
		}
		files := aideFiles(t)
		files[job], files["/opt/re"] = direct+"0 4 * * * root /opt/re\n", "#!/bin/sh\n"
		m := aideHostOf(files).SetError("/opt/re", os.ErrPermission)
		if _, f := aideFacts(t, &hostfs.Host{FS: m}); fmt.Sprint(f.Unknown) != "[check.scheduled]" {
			t.Errorf("a script that cannot be read, next to a check: %v", f.Unknown)
		}
		m = aideHostOf(files).SetError(job, os.ErrPermission)
		if _, f := aideFacts(t, &hostfs.Host{FS: m}); fmt.Sprint(f.Unknown) != "[check.scheduled]" {
			t.Errorf("a crontab that cannot be read: %v", f.Unknown)
		}
	})
}

// The configuration can hold the password of a database and a crontab that of anything: no text of theirs comes out, also not of lines that AIDE or cron refuse.
func TestAIDESecrets(t *testing.T) {
	t.Parallel()
	const s = "PLANTEDSECRET"
	conf := []string{
		"database_in=https://aide:" + s + "@db.example/aide.db", "database_in=http://db.example/?token=" + s + " x", "database_in=" + s, "database_in=file:" + s, "database=https://aide:" + s + "@db.example", "database_out=ftp://a:" + s + "@x/",
		"report_url=https://a:" + s + "@logs.example", "report_url=syslog:" + s, "report_url=" + s, "report_url=file:/var/log/none/" + s + "/x", "@@define " + s + " 1", "@@define PASS " + s, "@@define PASS " + s + " " + s, "@@define PASS \"" + s + "\" x",
		"@@define P " + s + "\n/usr/@@{P} sha512", "@@define P " + s + "\n@@if @@{P} version_ge 1\n@@endif", "@@ifhost " + s, "@@ifdef " + s + "\n@@endif", "@@if exists /" + s + "\n@@endif", "@@x_include /opt/run " + s, "@@x_include_setenv TOKEN " + s, "@@include /opt/" + s,
		"@@include /opt " + s, "@@include /etc/aide.d " + s + "( x", "@@undef " + s, "@@" + s, "# " + s, s, s + " = R", s + " = " + s, "password_" + s + "=1", "verbose=" + s, "log_level=" + s, "config_version=" + s, "root_prefix=/" + s, "/usr/" + s + " sha512",
		"/usr " + s, "!/usr/" + s, "-/" + s + "(", "/usr f=" + s + " R", "=/" + s + " R",
	}
	jobs := []string{
		"/usr/sbin/aide --check --config /" + s, "TOKEN=" + s + " /usr/sbin/aide --check", "/usr/sbin/aide --check | curl -u a:" + s + " -T - https://x", "/usr/sbin/aide --check | mail -s " + s + " root", "/usr/sbin/aide --check | mail -s x " + s + "@example.com",
		"/usr/sbin/aide --check -B \"database_in=https://a:" + s + "@db\"", "/opt/" + s + " aide", "/opt/check " + s, "aide-" + s, "MYAIDE=aide" + s, "export A=aide" + s, "/usr/sbin/aide --check > /tmp/" + s, "wget --password=" + s + " x; aide --check", "echo '" + s, "nice " + s + " aide", "run-parts /" + s, "run-parts /opt/loop/" + s, "/opt/loop/" + s, "T=" + s + "; run-parts /opt/loop/$T", "/usr/sbin/aide --init --after " + s, "/usr/sbin/anacron -s " + s,
	}
	look := func(name string, changes map[string]string) {
		t.Helper()
		files := aideFiles(t)
		files["/opt/loop"] = "\x00/opt/loop"
		maps.Copy(files, changes)
		a, f := aideFacts(t, &hostfs.Host{FS: aideHostOf(files)})
		data, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		if out := string(data) + fmt.Sprint(f.Unknown, f.Partial, f.Skipped, f.Notes); strings.Contains(out, s) {
			t.Errorf("%s comes out: %s", name, out)
		}
	}
	for _, line := range conf {
		for _, rest := range []string{"", "/usr sha512\n"} {
			look(line, map[string]string{aideConfFile: line + "\n" + rest, "/etc/cron.d/aide": "0 1 * * * root /usr/sbin/aide --check\n"})
		}
	}
	for _, command := range jobs {
		look(command, map[string]string{"/etc/cron.d/aide": "MAILTO=" + s + "\nPASS=" + s + "\n0 1 * * * root " + command + "\n", "/opt/check": "#!/bin/sh\n" + command + "\n"})
		look(command+" in a script", map[string]string{"/etc/cron.daily/x": "#!/bin/bash\n" + s + "=" + s + "\n" + command + "\n", "/opt/check": "#!/usr/bin/perl\n" + command + "\n"})
		look(command+" in anacrontab", map[string]string{"/etc/anacrontab": "A=" + s + "\n1 5 " + s + " " + command + "\n"})
		look(command+" for another user", map[string]string{"/etc/crontab": "0 1 * * * " + s + " " + command + "\n* * " + s + " * * root " + command + "\n"})
	}
}

func FuzzAIDEConfig(f *testing.F) {
	for _, name := range []string{"testdata/aide-rocky-9/etc/aide.conf", "testdata/aide-0.16.conf"} {
		data, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(data))
	}
	for _, s := range []string{"@@{0}\n", "@@define A a\n@@if @@{A} version_ge 0.19\n/usr/[a-z]{2} f,d=xfs R+sha512-p\n@@else\n@@endif\n", "database_in=file:///x\nreport_url=stdout\n!/usr/(?!x)\n-/usr\\ b$\n=/ H\n", "@@include /etc .*\\.conf /x\n"} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, text string) {
		m := hostfs.NewMemFS().AddFile(aideConfFile, text, 0o600, 0, 0).AddFile("/usr/sbin/auditctl", "x", 0o755, 0, 0)
		for _, version := range []string{"0.19.2-7.el9", "0.16-105.el9"} {
			if c := readAIDEConfig(m, version); c.problem == "" {
				c.selections()
				c.auditTool("/usr/sbin/auditctl")
			}
		}
	})
}

func FuzzAIDEJobs(f *testing.F) {
	files := aideFiles(f)
	for _, s := range []string{
		files["/etc/anacrontab"], files["/etc/cron.hourly/0anacron"], "MAILTO=\"\"\n5-50/3 1,2 * jan-mar sun root PATH=/x /usr/sbin/aide --check 2>&1 | tee /x | mail -s \"a\\% $(x)\" root\n", "#!/bin/sh -e\nset -u\nexport A='b'\n\"$A\" aide\\\n x\nif [ 1 ]; then\n/opt/check\nfi\n",
		"@daily root nice -n 5 run-parts /opt\n* * * * * root /opt/check\n",
	} {
		f.Add(s)
	}
	files[aideConfFile] = "/etc R\n"
	f.Fuzz(func(t *testing.T, text string) {
		m := aideHostOf(files).AddFile("/etc/cron.d/x", text, 0o644, 0, 0).AddFile("/opt/check", text, 0o755, 0, 0).AddFile("/etc/anacrontab", text, 0o644, 0, 0).AddFile("/etc/cron.daily/x", text, 0o755, 0, 0)
		_, _ = aideCollector{}.Collect(t.Context(), &hostfs.Host{FS: m})
	})
}
