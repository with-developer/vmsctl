package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

func collectRsyslog(t *testing.T, m *hostfs.MemFS) (*Rsyslog, bool) {
	t.Helper()
	f, err := rsyslogCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	return f.Value.(*Rsyslog), f.Complete
}

func rules(r *Rsyslog) string {
	var out []string
	for _, x := range r.Rules {
		out = append(out, x.Selector+" -> "+x.Target)
	}
	return strings.Join(out, "; ")
}

// The packaged configurations of Ubuntu 24.04 (legacy selectors in an included file) and Rocky Linux 9
// (selectors with RainerScript actions).
func TestRsyslogPackagedConfigurations(t *testing.T) {
	t.Parallel()
	r, complete := collectRsyslog(t, fixtureFS(t, "ubuntu-24.04"))
	want := "auth,authpriv.* -> /var/log/auth.log; *.*;auth,authpriv.none -> /var/log/syslog; kern.* -> /var/log/kern.log; mail.* -> /var/log/mail.log; mail.err -> /var/log/mail.err; *.emerg -> :omusrmsg:"
	if !r.Present || !complete || rules(r) != want {
		t.Errorf("ubuntu: %s (complete %v)", rules(r), complete)
	}
	r, complete = collectRsyslog(t, fixtureFS(t, "rocky-9"))
	want = "*.info;mail.none;authpriv.none;cron.none -> /var/log/messages; authpriv.* -> /var/log/secure; mail.* -> /var/log/maillog; cron.* -> /var/log/cron; *.emerg -> action omusrmsg; uucp,news.crit -> /var/log/spooler; local7.* -> /var/log/boot.log"
	if !r.Present || !complete || rules(r) != want {
		t.Errorf("rocky: %s (complete %v)", rules(r), complete)
	}
}

func TestRsyslogForms(t *testing.T) {
	t.Parallel()
	r, complete := collectRsyslog(t, hostfs.NewMemFS().AddFile(rsyslogConf, `# comment
$ModLoad imuxsock
module(load="imuxsock")
global(workDirectory="/var/lib/rsyslog")
auth.*   -/var/log/auth.log
authpriv.*;kern.none	@@loghost.example.org:514
*.* action(type="omfwd" target="loghost" port="514")
if $syslogseverity <= 3 then /var/log/errors.log
input(type="imudp" port="514")
`, 0o644, 0, 0))
	want := "auth.* -> /var/log/auth.log; authpriv.*;kern.none -> @@loghost.example.org:514; *.* -> action omfwd"
	if !complete || rules(r) != want {
		t.Errorf("%s (complete %v)", rules(r), complete)
	}
}

func TestRsyslogIncludeForms(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile(rsyslogConf, "include(mode=\"optional\" file=\"/etc/extra.conf\")\n", 0o644, 0, 0).
		AddFile("/etc/extra.conf", "mail.* /var/log/mail.log\n", 0o644, 0, 0)
	if r, complete := collectRsyslog(t, m); !complete || rules(r) != "mail.* -> /var/log/mail.log" {
		t.Errorf("%s (complete %v)", rules(r), complete)
	}
	// A chain deeper than the limit is reported, not dropped silently.
	deep := hostfs.NewMemFS().AddFile(rsyslogConf, "$IncludeConfig /etc/r1.conf\n", 0o644, 0, 0)
	for i := 1; i <= 10; i++ {
		deep.AddFile(fmt.Sprintf("/etc/r%d.conf", i), fmt.Sprintf("$IncludeConfig /etc/r%d.conf\n", i+1), 0o644, 0, 0)
	}
	if _, complete := collectRsyslog(t, deep); complete {
		t.Error("a too deep include chain must make the facts incomplete")
	}
}

func TestRsyslogIncludes(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile(rsyslogConf, "$IncludeConfig /etc/rsyslog.d/*.conf\ninclude(file=\"/etc/extra.conf\" mode=\"optional\")\ninclude(file=\"/etc/rsyslog.conf\")\n", 0o644, 0, 0).
		AddDir("/etc/rsyslog.d", 0o755, 0, 0).
		AddFile("/etc/rsyslog.d/10.conf", "kern.* /var/log/kern.log\n", 0o644, 0, 0).
		// rsyslog's glob(3) skips hidden files: an editor's lock, a broken link, is not read.
		AddFile("/etc/rsyslog.d/.20.conf", "auth.* /var/log/hidden.log\n", 0o644, 0, 0).
		AddSymlink("/etc/rsyslog.d/.#10.conf", "user@host.1234").
		AddFile("/etc/extra.conf", "mail.* /var/log/mail.log\n", 0o644, 0, 0)
	r, complete := collectRsyslog(t, m)
	if !complete || rules(r) != "kern.* -> /var/log/kern.log; mail.* -> /var/log/mail.log" {
		t.Errorf("%s (complete %v)", rules(r), complete)
	}
	// A directory stands for its files.
	for _, line := range []string{"$IncludeConfig /etc/rsyslog.d/", "$IncludeConfig /etc/rsyslog.d", "include(file=\"/etc/rsyslog.d/\")"} {
		m.AddFile(rsyslogConf, line+"\n", 0o644, 0, 0)
		if r, complete := collectRsyslog(t, m); !complete || rules(r) != "kern.* -> /var/log/kern.log" {
			t.Errorf("%s: %s (complete %v)", line, rules(r), complete)
		}
	}
	// Links that go round do not end in a loop.
	round := hostfs.NewMemFS().AddFile(rsyslogConf, "$IncludeConfig /etc/rsyslog.d/\n", 0o644, 0, 0).AddSymlink("/etc/rsyslog.d/a", ".")
	if _, complete := collectRsyslog(t, round); complete {
		t.Error("directories within each other must make the facts incomplete")
	}
	// A glob that matches nothing is fine; an unreadable included file is not.
	bad := hostfs.NewMemFS().AddFile(rsyslogConf, "$IncludeConfig /etc/rsyslog.d/*.conf\n", 0o644, 0, 0).
		AddDir("/etc/rsyslog.d", 0o755, 0, 0).
		AddFile("/etc/rsyslog.d/a.conf", "kern.* /x\n", 0o644, 0, 0).SetError("/etc/rsyslog.d/a.conf", fsErrPermission)
	if _, complete := collectRsyslog(t, bad); complete {
		t.Error("an unreadable included file must make the facts incomplete")
	}
	if r, complete := collectRsyslog(t, hostfs.NewMemFS()); r.Present || !complete {
		t.Errorf("%+v complete %v", r, complete)
	}
}

func FuzzRsyslogConfig(f *testing.F) {
	f.Add([]byte(loadTree(f, "ubuntu-24.04")["/etc/rsyslog.conf"]))
	f.Add([]byte("auth.* action(type=\"omfile\" file=\"/x\")\n$IncludeConfig /etc/*.conf\ninclude(file=\"\n"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = rsyslogCollector{}.Collect(context.Background(), hostfs.NewTestHost(hostfs.NewMemFS().AddFile(rsyslogConf, string(data), 0o644, 0, 0), nil, false))
	})
}

// A legacy module action can carry a password in its arguments: only the module is kept.
func TestRsyslogKeepsNoActionArguments(t *testing.T) {
	t.Parallel()
	r, _ := collectRsyslog(t, hostfs.NewMemFS().AddFile(rsyslogConf, "*.* :ommysql:dbhost,Syslog,rsyslog,Sup3r-Secret-Pw\n*.emerg :omusrmsg:*\nauth.* action(type=\"omelasticsearch\" uid=\"u\" pwd=\"Sup3r-Secret-Pw\")\nkern.* >dbhost,Syslog,rsyslog,Sup3r-Secret-Pw;tpl\n", 0o644, 0, 0))
	if rules(r) != "*.* -> :ommysql:; *.emerg -> :omusrmsg:; auth.* -> action omelasticsearch; kern.* -> >" {
		t.Errorf("rules %s", rules(r))
	}
	data, _ := json.Marshal(r)
	if strings.Contains(string(data), "Sup3r-Secret-Pw") {
		t.Errorf("a password is in the facts: %s", data)
	}
}
