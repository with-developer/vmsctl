package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

func collectPostfix(t *testing.T, m *hostfs.MemFS) *Postfix {
	t.Helper()
	f, err := postfixCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	if !f.Complete {
		t.Errorf("incomplete: %v", f.Skipped)
	}
	return f.Value.(*Postfix)
}

func postfixConf(text string) *hostfs.MemFS {
	return hostfs.NewMemFS().AddFile(postfixMainCF, text, 0o644, 0, 0)
}

// The packaged main.cf of Ubuntu 24.04 (Postfix 3.8) and Rocky Linux 9 (3.5).
func TestPostfixDistributionDefaults(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"ubuntu-24.04", "rocky-9"} {
		t.Run(name, func(t *testing.T) {
			p := collectPostfix(t, fixtureFS(t, name))
			if !p.Present || len(p.RelayProblems) != 0 {
				t.Fatalf("present %v, problems %v", p.Present, p.RelayProblems)
			}
			if v := p.Settings["disable_vrfy_command"]; v.Value != "no" || v.Explicit {
				t.Errorf("disable_vrfy_command = %+v, want the default no", v)
			}
		})
	}
	p := collectPostfix(t, fixtureFS(t, "ubuntu-24.04"))
	if v := p.Settings["smtpd_relay_restrictions"]; !strings.HasPrefix(v.Value, "permit_mynetworks") || !strings.HasSuffix(v.Source, "main.cf:36") || !v.Explicit {
		t.Errorf("smtpd_relay_restrictions = %+v", v)
	}
}

func TestPostfixParsing(t *testing.T) {
	t.Parallel()
	p := collectPostfix(t, postfixConf(`# comment
disable_vrfy_command = yes
mynetworks = 127.0.0.0/8
	[::1]/128
debugger_command =
	 PATH=/bin
	 ddd $daemon_directory/$process_name
not a setting line
disable_vrfy_command = no
  # an indented comment line is a comment too
`))
	if v := p.Settings["disable_vrfy_command"]; v.Value != "no" || !v.Explicit || !strings.HasSuffix(v.Source, "main.cf:9") {
		t.Errorf("the last assignment wins: %+v", v)
	}
	if v := p.Settings["mynetworks"]; v.Value != "127.0.0.0/8 [::1]/128" {
		t.Errorf("a continuation line is part of the value: %q", v.Value)
	}
	if _, ok := p.Settings["debugger_command"]; ok {
		t.Error("only the parameters the checks read are kept")
	}
}

// A line that is not an assignment ends the logical line before it, so indented
// text after it is not glued to the last setting.
func TestPostfixStrayLineEndsContinuation(t *testing.T) {
	t.Parallel()
	p := collectPostfix(t, postfixConf("disable_vrfy_command = yes\nnot an assignment\n   indented junk\n"))
	if v := p.Settings["disable_vrfy_command"]; v.Value != "yes" {
		t.Errorf("disable_vrfy_command = %q", v.Value)
	}
}

// main.cf may hold credentials: nothing but the parameters read is kept.
func TestPostfixKeepsNoCredentials(t *testing.T) {
	t.Parallel()
	p := collectPostfix(t, postfixConf("smtp_sasl_password_maps = static:user:Sup3r-Secret-Pw\nrelayhost = [smtp.example.org]:587\n"))
	for name, v := range p.Settings {
		if strings.Contains(v.Value, "Sup3r-Secret-Pw") {
			t.Errorf("%s holds a credential", name)
		}
	}
	if _, ok := p.Settings["smtp_sasl_password_maps"]; ok {
		t.Error("smtp_sasl_password_maps was kept")
	}
}

func TestPostfixVRFYValues(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"yes": "yes", "YES": "yes", "Yes": "yes", "on": "yes", "true": "yes", "1": "yes", "no": "no", "off": "no", "0": "no", "$other": postfixMacroValue, "maybe": postfixNoBool, "": postfixNoBool} {
		p := collectPostfix(t, postfixConf("disable_vrfy_command = "+in+"\n"))
		if got := p.Settings["disable_vrfy_command"].Value; got != want {
			t.Errorf("disable_vrfy_command = %s gives %q, want %q", in, got, want)
		}
	}
	p := collectPostfix(t, postfixConf("vrfy = yes\ndisable_vrfy_command = $vrfy\n"))
	if got := p.Settings["disable_vrfy_command"].Value; got != "yes" {
		t.Errorf("a macro gives %q", got)
	}
}

// A value that refers to itself many times does not grow without bound.
func TestPostfixMacroExpansionIsBounded(t *testing.T) {
	t.Parallel()
	refs := strings.Repeat("$a ", 300)
	conf := "a = " + refs + "\nsmtpd_relay_restrictions = " + refs + "\n"
	f, err := postfixCollector{}.Collect(context.Background(), hostfs.NewTestHost(postfixConf(conf), nil, false))
	if err != nil || f.Value.(*Postfix) == nil {
		t.Fatal(err)
	}
}

// takeSubmission takes the comments off the options of the submission services that a packaged master.cf has, as an administrator does.
func takeSubmission(master string) string {
	var out []string
	in := false
	for l := range strings.Lines(master) {
		if bare, ok := strings.CutPrefix(l, "#"); ok {
			if len(bare) > 0 && bare[0] != ' ' {
				f := strings.Fields(bare)
				in = len(f) == 8 && slices.Contains([]string{"submission", "submissions", "smtps"}, f[0])
			}
			if in && !strings.HasPrefix(bare, "   ") {
				l = bare
			}
		} else {
			in = false
		}
		out = append(out, l)
	}
	return strings.Join(out, "")
}

// The submission services of the packaged master.cf of Ubuntu 24.04 and Rocky Linux 9 are judged with their options. In containers with these
// files, a client outside mynetworks got "Relay access denied" or "Access denied" for a recipient of another domain on every port; with
// mynetworks = 0.0.0.0/0, port 25 took the mail.
func TestPostfixSubmissionServices(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"ubuntu-24.04", "rocky-9"} {
		tree := loadTree(t, name)
		master := takeSubmission(tree[postfixMasterCF])
		if n := strings.Count(master, "\n  -o smtpd_relay_restrictions="); n != 2 {
			t.Fatalf("%s: %d submission services in %s", name, n, master)
		}
		scan := func(main string) (*Postfix, engine.Facts) {
			f := postfixFacts(t, postfixConf(tree[postfixMainCF]+main).AddFile(postfixMasterCF, master, 0o644, 0, 0))
			return f.Value.(*Postfix), f
		}
		p, f := scan("\ndisable_vrfy_command = yes\n")
		if !p.Present || len(p.RelayProblems)+len(p.RelayReview)+len(f.Skipped)+len(f.Unknown)+len(f.Partial) != 0 || !f.Complete || p.Settings["disable_vrfy_command"].Value != "yes" {
			t.Errorf("%s: %+v", name, f)
		}
		p, f = scan("\nmynetworks = 0.0.0.0/0\n")
		if len(p.RelayProblems) != 1 || !strings.HasPrefix(p.RelayProblems[0], "mynetworks trusts every address (/etc/postfix/main.cf:") || len(f.Skipped) != 0 {
			t.Errorf("%s: an open relay: %+v", name, f)
		}
	}
}

func postfixFacts(t *testing.T, m *hostfs.MemFS) engine.Facts {
	t.Helper()
	f, err := postfixCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// A service is judged with its options laid over main.cf. The services were tried on Postfix 3.8 (Ubuntu 24.04) with a client outside
// mynetworks: the ones that relayed its mail are a problem or unknown here.
func TestPostfixServiceOptions(t *testing.T) {
	t.Parallel()
	const main = "mynetworks = 127.0.0.0/8\nsmtpd_relay_restrictions = permit_mynetworks, defer_unauth_destination\n"
	for _, tt := range []struct{ name, main, master, problem, unknown string }{
		{"a filter that hands the mail back", "", "127.0.0.1:10025 inet n - n - - smtpd\n  -o content_filter=\n  # Postfix 2.10 and later\n  -o smtpd_relay_restrictions=\n  -o smtpd_recipient_restrictions=permit_mynetworks,reject\n  -o mynetworks=127.0.0.0/8\n", "", ""},
		{"commas do not end an option", "", "x inet n - n - - smtpd -o smtpd_relay_restrictions=permit_mynetworks,reject,mynetworks=0.0.0.0/0\n", "", ""},
		{"trusts everyone", "", "2526 inet n - n - - smtpd -o mynetworks=0.0.0.0/0\n", "the 2526 service: mynetworks trusts every address (/etc/postfix/master.cf:1)", ""},
		{"behind postscreen", "", "smtp inet n - n - 1 postscreen\nsmtpd pass - - n - - smtpd -o mynetworks=0.0.0.0/0\n", "the smtpd service: mynetworks trusts every address (/etc/postfix/master.cf:2)", ""},
		{"only one of two is open", "", "a inet n - n - - smtpd -o mynetworks=10.0.0.0/8\nb inet n - n - - smtpd -o mynetworks=0.0.0.0/0\n", "the b service: mynetworks", ""},
		{"no guard is left", "", "a inet n - n - - smtpd -o smtpd_relay_restrictions= -o smtpd_recipient_restrictions=permit_sasl_authenticated\n", "the a service: smtpd_relay_restrictions lets mail", ""},
		{"a list without its guard", "smtpd_relay_restrictions =\nsmtpd_recipient_restrictions = reject_unauth_destination\n", "a inet n - n - - smtpd -o smtpd_recipient_restrictions=\n", "the a service: smtpd_relay_restrictions lets mail for any destination through", ""},
		{"a file that trusts everyone", "", "a inet n - n - - smtpd -o mynetworks=/etc/postfix/all\n", "the a service: mynetworks trusts every address (/etc/postfix/all:2)", ""},
		{"a parameter of main.cf", "mua = permit_sasl_authenticated,reject\n", "a inet n - n - - smtpd -o smtpd_relay_restrictions=$mua\n", "", ""},
		{"a parameter that is an option too", "mua = permit_sasl_authenticated,reject\n", "a inet n - n - - smtpd -o smtpd_relay_restrictions=$mua -o mua=permit\n", "the a service: smtpd_relay_restrictions lets mail", ""},
		{"the last option of a name", "", "a inet n - n - - smtpd -o mynetworks=0.0.0.0/0 -o mynetworks=10.0.0.0/8\nb inet n - n - - smtpd -o mynetworks=10.0.0.0/8 -o mynetworks=0/0\n", "the b service:", ""},
		{"an open main.cf stays open", "mynetworks = 0.0.0.0/0\n", "a inet n - n - - smtpd -o mynetworks=127.0.0.0/8\n", "mynetworks trusts every address (/etc/postfix/main.cf:3)", ""},
		{"every domain, which main.cf refused", "relay_domains = static:all\nsmtpd_relay_restrictions = permit_mynetworks, reject\n", "a inet n - n - - smtpd -o smtpd_relay_restrictions=reject_unauth_destination\n", "the a service: relay_domains has every domain", ""},
		{"smtpd does not decide the relay domains", "", "a inet n - n - - smtpd -o relay_domains=static:all\n", "", ""},
		{"trivial-rewrite does", "", "rewrite unix - - n - - trivial-rewrite -o relay_domains=static:all\n", "", "/etc/postfix/master.cf:1: the rewrite service overrides relay_domains"},
		{"a restriction class", "", "a inet n - n - - smtpd -o { smtpd_relay_restrictions = own, reject } -o smtpd_restriction_classes=own -o own=permit\n", "", "the a service: the restriction lists have a value that cannot be followed"},
		{"a table that lets everyone in", "", "a inet n - n - - smtpd -o { smtpd_relay_restrictions = check_client_access static:permit, reject }\n", "", "the a service: the restriction lists have a value that cannot be followed"},
		{"such a table, behind proxymap", "", "a inet n - n - - smtpd -o smtpd_relay_restrictions=check_client_access,proxy:static:OK,reject\n", "", "the a service: the restriction lists have a value that cannot be followed"},
		{"a file that is not there", "", "a inet n - n - - smtpd -o mynetworks=/etc/postfix/missing\n", "", "the a service: mynetworks names a file that cannot be read (/etc/postfix/master.cf:1)"},
		{"an open service and one that is not known", "", "a inet n - n - - smtpd -o mynetworks=/etc/postfix/missing\nb inet n - n - - smtpd -o mynetworks=0/0\n", "the b service: mynetworks", "the a service: mynetworks names"},
		{"a chain of parameters too long to follow", "a = $b\nb = $c\nc = $d\nd = $e\ne = $f\nmynetworks = $a\n", "a inet n - n - - smtpd -o f=0/0\n", "", "the a service: mynetworks has a value that cannot be followed"},
		{"a parameter that main.cf names", "nets = 10.0.0.0/8\nmynetworks = $nets\n", "a inet n - n - - smtpd -o nets=0.0.0.0/0\n", "the a service: mynetworks trusts every address (/etc/postfix/master.cf:1)", ""},
		{"an entry that a later one replaces", "", "a inet n - n - - smtpd -o mynetworks=0.0.0.0/0\na inet n - n - - smtpd\n", "", ""},
		{"the later one is open", "", "a inet n - n - - smtpd\na inet n - n - - smtpd -o mynetworks=0.0.0.0/0\n", "the a service: mynetworks trusts every address (/etc/postfix/master.cf:2)", ""},
		{"the same name of another type", "", "a inet n - n - - smtpd -o mynetworks=0.0.0.0/0\na unix - - n - - smtp\n", "the a service: mynetworks trusts every address (/etc/postfix/master.cf:1)", ""},
		{"a delivery agent", "", "smtp unix - - n - - smtp -o mynetworks=0.0.0.0/0\n", "", ""},
		{"the arguments of another program", "", "x unix - n n - - pipe argv=/bin/x -o mynetworks=0.0.0.0/0\n", "", ""},
	} {
		f := postfixFacts(t, postfixConf(main+tt.main).AddFile(postfixMasterCF, tt.master, 0o644, 0, 0).AddFile("/etc/postfix/all", "10.0.0.0/8\n0.0.0.0/0\n", 0o644, 0, 0))
		problems, unknown := strings.Join(f.Value.(*Postfix).RelayProblems, "\n"), strings.Join(f.Skipped, "\n")
		if !strings.HasPrefix(problems, tt.problem) || (problems == "") != (tt.problem == "") || strings.Contains(problems, "\n") {
			t.Errorf("%s: problems %q, want %q", tt.name, problems, tt.problem)
		}
		if !strings.HasPrefix(unknown, tt.unknown) || (unknown == "") != (tt.unknown == "") || (len(f.Partial) == 0) != (tt.unknown == "") || !f.Complete {
			t.Errorf("%s: unknown %q (partial %v, complete %v), want %q", tt.name, unknown, f.Partial, f.Complete, tt.unknown)
		}
	}
}

// Postfix puts daemon_directory before the command of master.cf. On Postfix 3.5 (Rocky Linux 9) with daemon_directory = /usr/libexec/postfix,
// the services of ./smtpd, .//smtpd, /smtpd and ../postfix/smtpd were smtpd and had their options, ../other/smtpd was the program of the
// other directory, and that of /usr/libexec/postfix/smtpd did not start.
func TestPostfixProgramPaths(t *testing.T) {
	t.Parallel()
	const relay = "smtpd_relay_restrictions = permit_mynetworks, defer_unauth_destination\n"
	const main = relay + "smtpd_client_restrictions = permit_mynetworks, reject\nmynetworks = 127.0.0.0/8\ndisable_vrfy_command = yes\n"
	const packaged = "daemon_directory = /usr/libexec/postfix\n"
	for _, tt := range []struct {
		main, command string
		same          bool
	}{
		{packaged, "smtpd", true},
		{"", "./smtpd", true},
		{"", ".//smtpd", true},
		{"", "/smtpd", true},
		{packaged, "../postfix/smtpd", true},
		{packaged, "../../libexec/./postfix/smtpd", true},
		{"base = /usr/libexec\ndaemon_directory = $base/postfix/\n", "../postfix/smtpd", true},
		{packaged, "../other/smtpd", false},
		{packaged, "sub/smtpd", false},
		{packaged, "/usr/libexec/postfix/smtpd", false},
		{packaged, "sub/../smtpd", false}, // sub can be a link
		{"", "../postfix/smtpd", false},   // the default depends on the build
		{"daemon_directory = ${x?/usr/libexec}/postfix\n", "../postfix/smtpd", false},
		{"daemon_directory = /opt/link/postfix\n", "../postfix/smtpd", false},
		{"daemon_directory = /opt/closed/postfix\n", "../postfix/smtpd", false}, // may be behind a link
		{"daemon_directory = /opt" + strings.Repeat("/x", 3000) + "/postfix\n", "../postfix/smtpd", false},
	} {
		scan := func(options string) (*Postfix, engine.Facts) {
			f := postfixFacts(t, postfixConf(main+tt.main).AddFile(postfixMasterCF, "a inet n - n - - "+tt.command+options+"\n", 0o644, 0, 0).
				AddSymlink("/opt/link", "/usr/libexec").SetError("/opt/closed", fs.ErrPermission))
			return f.Value.(*Postfix), f
		}
		p, f := scan(" -o mynetworks=0.0.0.0/0 -o disable_vrfy_command=no")
		if v := p.Settings["disable_vrfy_command"]; len(p.RelayProblems) != 1 || len(p.ClientProblems) != 1 || v.Value != "no" || !strings.HasSuffix(v.Source, "master.cf:1") {
			t.Errorf("%q, %s: the options are not seen: %+v", tt.main, tt.command, f)
		}
		p, f = scan("")
		if len(p.RelayProblems)+len(p.ClientProblems)+len(p.RelayReview) != 0 || p.Settings["disable_vrfy_command"].Value != "yes" {
			t.Errorf("%q, %s: %+v", tt.main, tt.command, f)
		}
		if known := len(f.Skipped)+len(f.Partial)+len(f.Unknown) == 0; known != tt.same {
			t.Errorf("%q, %s: known %v, want %v: %+v", tt.main, tt.command, known, tt.same, f)
		}
		if !tt.same && (!slices.Equal(f.Partial, []string{"relay_problems", "client_problems"}) || !slices.Equal(f.Unknown, []string{"settings.disable_vrfy_command"}) || len(f.Skipped) != 1) {
			t.Errorf("%q, %s: %+v", tt.main, tt.command, f)
		}
	}
}

// Another instance, with an smtpd that may not be that of Postfix in one of the two.
func TestPostfixProgramPathsOfInstances(t *testing.T) {
	t.Parallel()
	const own, other = "26 inet n - n - - smtpd\n", "26 inet n - n - - ../other/smtpd\n"
	for _, tt := range []struct {
		first, second, vrfy, value string
		unknown                    int
		skipped                    string
	}{
		{other, own, "no", "no", 0, "/etc/postfix/master.cf:1: the smtpd of the 26 service"},
		{other, own, "yes", "yes", 1, "/etc/postfix/master.cf:1: the smtpd of the 26 service"},
		{own, other, "yes", "yes", 1, "the instance in /etc/postfix-b: /etc/postfix-b/master.cf:1: the smtpd of the 26 service"},
	} {
		f := postfixFacts(t, postfixConf("disable_vrfy_command = yes\nmulti_instance_wrapper = x\nmulti_instance_directories = /etc/postfix-b\n").
			AddFile(postfixMasterCF, tt.first, 0o644, 0, 0).
			AddFile("/etc/postfix-b/main.cf", "multi_instance_enable = yes\ndisable_vrfy_command = "+tt.vrfy+"\n", 0o644, 0, 0).
			AddFile("/etc/postfix-b/master.cf", tt.second, 0o644, 0, 0))
		v := f.Value.(*Postfix).Settings["disable_vrfy_command"]
		if v.Value != tt.value || len(f.Unknown) != tt.unknown || !strings.HasPrefix(f.Skipped[0], tt.skipped) {
			t.Errorf("%+v: %+v, %+v", tt, v, f)
		}
		if n := strings.Count(strings.Join(f.Skipped, "\n"), "may not be that of"); n != 1 {
			t.Errorf("%+v: said %d times: %q", tt, n, f.Skipped)
		}
	}
}

// The other programs that are told by their name.
func TestPostfixProgramPathsOfOthers(t *testing.T) {
	t.Parallel()
	const everyone = "relay_domains =\nsmtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination\nvirtual_mailbox_domains = static:all\nvirtual_transport = out\n"
	for _, tt := range []struct{ name, main, master, problem, review, unknown string }{
		{"the SMTP client", everyone, "out unix - - n - - ./smtp\n", "virtual_mailbox_domains has every domain and virtual_transport sends the mail on", "", ""},
		{"an SMTP client of another directory", everyone, "out unix - - n - - ../other/smtp\n", "", "virtual_mailbox_domains has every domain, so mail", ""},
		{"trivial-rewrite", "", "rewrite unix - - n - - ./trivial-rewrite -o relay_domains=static:all\n", "", "", "/etc/postfix/master.cf:1: the rewrite service overrides relay_domains"},
		{"trivial-rewrite of another directory", "", "rewrite unix - - n - - ../other/trivial-rewrite\n", "", "", "/etc/postfix/master.cf:1: the trivial-rewrite of the rewrite service may not be that of daemon_directory"},
		{"postscreen", "", "smtp inet n - n - 1 ./postscreen\n", "", "", ""},
		{"postscreen of another directory", "", "smtp inet n - n - 1 ../other/postscreen\n", "", "the smtp service is not smtpd", ""},
		{"qmqpd", "", "628 inet n - n - - ./qmqpd\n", "", "the 628 service is not smtpd", ""},
		{"smtpd is off, but not all of it", "master_service_disable = smtp/inet\nmynetworks = 0.0.0.0/0\n", "smtp inet n - n - - smtpd\n25 inet n - n - - ./smtpd\n", "mynetworks trusts every address", "", ""},
		{"all of it is off", "master_service_disable = inet\nmynetworks = 0.0.0.0/0\n", "smtp inet n - n - - ./smtpd\n", "", "", ""},
	} {
		m := postfixConf(tt.main).AddFile(postfixMasterCF, tt.master, 0o644, 0, 0).AddFile("/etc/os-release", "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.6\n", 0o644, 0, 0)
		f := postfixFacts(t, m)
		p := f.Value.(*Postfix)
		for _, c := range []struct {
			got  []string
			want string
		}{{p.RelayProblems, tt.problem}, {p.RelayReview, tt.review}, {f.Skipped, tt.unknown}} {
			if got := strings.Join(c.got, "\n"); !strings.HasPrefix(got, c.want) || (got == "") != (c.want == "") {
				t.Errorf("%s: %q, want %q", tt.name, got, c.want)
			}
		}
	}
}

// A table of a service that can let everyone in asks for a review, and does not pass.
func TestPostfixServiceTableReview(t *testing.T) {
	t.Parallel()
	f := postfixFacts(t, postfixConf("smtpd_relay_restrictions = reject_unauth_destination\n").AddFile(postfixMasterCF,
		"a inet n - n - - smtpd\n  -o { smtpd_relay_restrictions = check_client_access cidr:/etc/postfix/c, reject }\n", 0o644, 0, 0))
	if p := f.Value.(*Postfix); len(p.RelayReview) != 1 || !strings.HasPrefix(p.RelayReview[0], "the a service: the restriction lists have a cidr, regexp or pcre table") || len(p.RelayProblems)+len(f.Skipped)+len(f.Partial) != 0 {
		t.Errorf("%+v", f)
	}
}

// VRFY is answered when one smtpd service does.
func TestPostfixVRFYOfServices(t *testing.T) {
	t.Parallel()
	const plain, off, on = " inet n - n - - smtpd\n", " inet n - n - - smtpd -o disable_vrfy_command=yes\n", " inet n - n - - smtpd -o { disable_vrfy_command = no }\n"
	for _, tt := range []struct{ name, main, master, want, source string }{
		{"options of other parameters", "yes", "smtp" + plain + "a inet n - n - - smtpd -o mynetworks=10.0.0.0/8 -o smtpd_banner=x\n", "yes", "main.cf:1"},
		{"a service that answers", "yes", "smtp" + plain + "a" + on, "no", "master.cf:2"},
		{"the first that answers", "yes", "smtp" + off + "a" + on + "b" + plain, "no", "master.cf:2"},
		{"one that does not, next to one that does", "no", "smtp" + plain + "a" + off, "no", "main.cf:1"},
		{"the same, the other way round", "no", "a" + off + "smtp" + plain, "no", "main.cf:1"},
		{"no service answers", "no", "smtp" + off + "a" + off, "yes", "master.cf:1"},
		{"the default", "", "smtp" + off + "a" + plain, "no", "default (postconf(5))"},
		{"a parameter that main.cf names", "$v\nv = yes", "smtp" + plain + "a inet n - n - - smtpd -o v=no\n", "no", "master.cf:2"},
		{"a macro that is not followed", "yes", "smtp" + plain + "a inet n - n - - smtpd -o disable_vrfy_command=${stress?yes}\n", "", "master.cf:2"},
		{"such a macro, next to one that answers", "yes", "smtp inet n - n - - smtpd -o disable_vrfy_command=${stress?yes}\na" + on, "no", "master.cf:2"},
		{"no smtpd", "yes", "smtp unix - - n - - smtp -o disable_vrfy_command=no\n", "yes", "main.cf:1"},
	} {
		conf := ""
		if tt.main != "" {
			conf = "disable_vrfy_command = " + tt.main + "\n"
		}
		f := postfixFacts(t, postfixConf(conf).AddFile(postfixMasterCF, tt.master, 0o644, 0, 0))
		v := f.Value.(*Postfix).Settings["disable_vrfy_command"]
		if len(f.Unknown) > 0 && len(f.Skipped) == 1 && len(f.Partial) == 0 {
			v.Value = "" // not known
		}
		if v.Value != tt.want || !strings.HasSuffix(v.Source, tt.source) || !f.Complete || (len(f.Unknown) != 0) != (tt.want == "") {
			t.Errorf("%s: %+v (unknown %v), want %s from %s", tt.name, v, f.Unknown, tt.want, tt.source)
		}
	}
}

// Without master.cf the services are not known, so nothing passes; a problem of main.cf is one still.
func TestPostfixUnreadableMaster(t *testing.T) {
	t.Parallel()
	f := postfixFacts(t, postfixConf("mynetworks = 0.0.0.0/0\n").AddDir(postfixMasterCF, 0o755, 0, 0))
	if p := f.Value.(*Postfix); !p.Present || len(p.RelayProblems) != 1 || !slices.Equal(f.Partial, []string{"relay_problems", "client_problems"}) || !slices.Equal(f.Unknown, []string{"settings.disable_vrfy_command"}) || len(f.Skipped) != 1 {
		t.Errorf("%+v", f)
	}
}

func TestPostfixRelayProblems(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, conf string
		want       int
	}{
		{"defaults", "myhostname = x\n", 0},
		{"the usual relay restrictions", "smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated defer_unauth_destination\n", 0},
		{"every address is trusted", "mynetworks = 0.0.0.0/0\n", 1},
		{"every address, other spellings", "mynetworks = 127.0.0.0/8, 0/0\n", 1},
		{"the prefix of an address with no network bits", "mynetworks = 10.0.0.0/0 [::]/0\n", 1},
		{"a narrow network", "mynetworks = 10.0.0.0/8\n", 0},
		{"an excluded entry", "mynetworks = !0.0.0.0/0 127.0.0.0/8\n", 0},
		{"a bare permit as the relay restrictions", "smtpd_relay_restrictions = permit\n", 1},
		{"a list with no guard ends in a permit", "smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated\n", 1},
		{"a recipient list with no guard does not open the default relay restrictions", "smtpd_recipient_restrictions = permit_mynetworks\n", 0},
		{"a permit after the guard", "smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination, permit\n", 0},
		{"a permit before the guard", "smtpd_relay_restrictions = permit_mynetworks, permit, reject_unauth_destination\n", 1},
		{"a bare reject makes a later permit unreachable", "smtpd_relay_restrictions = permit_mynetworks, reject, permit\n", 0},
		{"a bare defer", "smtpd_relay_restrictions = permit_sasl_authenticated, defer\n", 0},
		{"the guard in the recipient list closes an open relay list", "smtpd_relay_restrictions = permit\nsmtpd_recipient_restrictions = reject_unauth_destination\n", 0},
		{"open in both lists", "smtpd_relay_restrictions = permit\nsmtpd_recipient_restrictions = permit\n", 1},
		{"an open relay list, a recipient list that does not decide", "smtpd_relay_restrictions = permit\nsmtpd_recipient_restrictions = reject_non_fqdn_recipient\n", 1},
		{"permit_mynetworks is not a bare permit", "smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination\n", 0},
		{"a macro", "relay_list = permit\nsmtpd_relay_restrictions = $relay_list\n", 1},
		{"a macro in braces", "relay_list = permit_mynetworks reject_unauth_destination\nsmtpd_relay_restrictions = ${relay_list}, permit\n", 0},
		{"both problems", "mynetworks = 0.0.0.0/0\nsmtpd_relay_restrictions = permit\n", 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := collectPostfix(t, postfixConf(tt.conf)).RelayProblems; len(got) != tt.want {
				t.Errorf("problems %q, want %d", got, tt.want)
			}
		})
	}
}

// What the lists of main.cf name is read, or said to be unknown. The kinds of patterns were tried on Postfix 3.7 (Debian 12) with a
// client outside mynetworks and a recipient in another domain: what relayed the mail there is a problem or unknown here.
func TestPostfixMatchLists(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"/etc/postfix/all":       "# comment\n10.0.0.0/8\n0.0.0.0/0\n",
		"/etc/postfix/nested":    "192.0.2.0/24 /etc/postfix/all\n",
		"/etc/postfix/narrow":    "#0.0.0.0/0\n10.0.0.0/8 [2001:db8::]/32\n",
		"/etc/postfix/comments":  "10.0.0.0/8 #was 0.0.0.0/0\n  # was 0.0.0.0/0, office: Seoul\n",
		"/etc/postfix/not-all":   "!0.0.0.0/0\n",
		"/etc/postfix/loop":      "/etc/postfix/loop /etc/postfix/loop\n",
		"/etc/postfix/domains":   "example.org\nstatic:x\n",
		"/etc/postfix/all.cidr":  "# comment\n10.0.0.0/8 OK\n  and more\n::/0 REJECT\n",
		"/etc/postfix/own.cidr":  "10.0.0.0/8 OK\n 0.0.0.0/0 is the rest of the line before\n",
		"/etc/postfix/if.cidr":   "if 10.0.0.0/8\n0.0.0.0/0 OK\nendif\n192.0.2.1 OK\n",
		"/etc/postfix/past.cidr": "if 10.0.0.0/8\n10.1.0.0/16 OK\nendif\n0.0.0.0/0 OK\n",
		"/etc/postfix/not.cidr":  "!10.0.0.0/8 OK\n",
		"/etc/postfix/half.cidr": "128.0.0.0/1 OK\n",
	}
	const tables = "the restriction lists have a cidr, regexp or pcre table before they refuse mail for other destinations, which is not followed"
	for _, tt := range []struct{ conf, problem, unknown string }{
		{"mynetworks = /etc/postfix/all", "mynetworks trusts every address (/etc/postfix/all:3)", ""},
		{"mynetworks = 127.0.0.0/8, $config_directory/all", "/etc/postfix/all:3", ""},
		{"mynetworks = 127.0.0.0/8, ${config_directory}/nested", "/etc/postfix/all:3", ""},
		{"config_directory = /etc/postfix/\nmynetworks = $(config_directory)/all", "/etc/postfix/all:3", ""},
		{"mynetworks = /etc/postfix/narrow", "", ""},
		{"mynetworks = /etc/postfix/comments", "", ""},
		{"mynetworks = 10.0.0.0/8 # was 0.0.0.0/0", "", ""},
		{"mynetworks = !/etc/postfix/all 127.0.0.0/8", "", ""},
		{"mynetworks = !/etc/postfix/not-all", "/etc/postfix/not-all:1", ""},
		{"mynetworks = !!0.0.0.0/0", "main.cf:1", ""},
		{"mynetworks = 0.0.0.0/1 128.0.0.0/1", "mynetworks trusts a large part of all addresses (/etc/postfix/main.cf:1)", ""},
		{"mynetworks = 0.0.0.0/1 /etc/postfix/all", "mynetworks trusts every address (/etc/postfix/all:3)", ""},
		{"mynetworks = 0.0.0.0/0 0.0.0.0/1", "mynetworks trusts every address", ""},
		{"mynetworks = [2000::]/3", "mynetworks trusts a large part of all addresses", ""},
		{"mynetworks = 0.0.0.0/00", "mynetworks trusts every address (/etc/postfix/main.cf:1)", ""},
		{"mynetworks = 16.0.0.0/4 [fd00::]/8", "", ""},
		{"mynetworks = cidr:/etc/postfix/half.cidr", "a large part of all addresses (/etc/postfix/half.cidr:1)", ""},
		{"mynetworks = /etc/postfix/missing", "", "names a file that cannot be read (/etc/postfix/main.cf:1)"},
		{"mynetworks = /etc/postfix/missing 0.0.0.0/0", "main.cf:1", "names a file that cannot be read"},
		{"mynetworks = /etc/postfix/sasl_passwd", "", "vmsctl does not read its contents"},
		{"mynetworks = /etc/postfix/loop", "", "names too many files"},
		{"mynetworks = cidr:/etc/postfix/all.cidr", "/etc/postfix/all.cidr:4", ""},
		{"mynetworks = proxy:cidr:/etc/postfix/all.cidr", "/etc/postfix/all.cidr:4", ""},
		{"mynetworks = !cidr:/etc/postfix/all.cidr", "", ""},
		{"mynetworks = cidr:/etc/postfix/own.cidr", "", ""},
		{"mynetworks = cidr:/etc/postfix/if.cidr", "", "condition that is not followed (/etc/postfix/if.cidr:2)"},
		{"mynetworks = cidr:/etc/postfix/past.cidr", "/etc/postfix/past.cidr:4", ""},
		{"mynetworks = cidr:/etc/postfix/not.cidr", "", "pattern that is not followed (/etc/postfix/not.cidr:1)"},
		{"mynetworks = cidr:/etc/postfix/missing", "", "cidr table that cannot be read"},
		{"mynetworks = cidr:{ {0.0.0.0/0 OK} }", "", "has a cidr table, which is not followed"},
		{"mynetworks = static:all", "mynetworks trusts every address (/etc/postfix/main.cf:1)", ""},
		{"mynetworks = hash:/etc/postfix/networks, [::1]/128", "", ""},
		{"mynetworks = ${default_database_type}:$config_directory/networks", "", ""},
		{"mynetworks = regexp:/etc/postfix/networks", "", "has a regexp table, which is not followed"},
		{"mynetworks = proxy:mysql:/etc/postfix/networks.cf", "", "has a mysql table, which is not followed"},
		{"mynetworks = 127.0.0.0/8 $mynetworks_more", "", ""},
		{"mynetworks = ${x?0.0.0.0/0}", "", "has a value that cannot be followed"},
		{"mynetworks = 0.0.0.0/$bits", "", "has a value that cannot be followed"},
		{"a = $b\nb = $c\nc = $d\nd = $e\ne = $f\nf = $g\ng = 0/0\nmynetworks = $a", "", "has a value that cannot be followed"},
		{"relay_domains = static:all", "relay_domains has every domain, so mail for any destination is relayed (/etc/postfix/main.cf:1)", ""},
		{"relay_domains = /etc/postfix/domains", "/etc/postfix/domains:2", ""},
		{"relay_domains = $mydestination, localhost.$mydomain, hash:/etc/postfix/relay", "", ""},
		{"relay_domains = inline:{ example.org=x, example.net=static:x }", "", ""},
		{"relay_domains = !static:all, example.org", "", ""},
		{"relay_domains = 0.0.0.0/0", "", ""}, // a domain of that name, which no recipient has
		{"relay_domains = regexp:/etc/postfix/relay", "", "relay_domains has a regexp table, which is not followed"},
		{"relay_domains = cidr:/etc/postfix/all.cidr", "", "relay_domains has a cidr table, which is not followed"},
		{"relay_domains = Secret,x:y", "", "relay_domains has a table that is not followed (/etc/postfix/main.cf:1)"},
		{"relay_domains = Sup3r.Secret:y", "", "relay_domains has a table that is not followed"},
		{"mynetworks = { 127.0.0.0/8 0.0.0.0/0 }", "", "has a value that cannot be followed"}, // Postfix 2 has no braces
		{"smtpd_relay_restrictions = ${x? permit } reject_unauth_destination", "", "the restriction lists have a value that cannot be followed"},
		{"smtpd_relay_restrictions = ${x ? { permit } : { reject }}, reject_unauth_destination", "", "the restriction lists have a value"},
		{"smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination, ${x?permit}", "", ""},
		{"smtpd_relay_restrictions = ${x?permit}\nsmtpd_recipient_restrictions = reject_unauth_destination", "", ""},
		{"smtpd_relay_restrictions = $undefined permit", "smtpd_relay_restrictions lets mail", ""},
		{"relay_domains = static:all\nsmtpd_relay_restrictions = reject_unauth_destination ${x?reject}", "", "the restriction lists have a value"},
		{"smtpd_relay_restrictions = permit_mynetworks, check_policy_service unix:$queue_directory/private/p, reject_unauth_destination", "", ""},
		{"smtpd_relay_restrictions = check_client_access ${default_database_type}:$data_directory/x check_sender_access hash:${x?y:z} permit", "smtpd_relay_restrictions lets mail", ""},
		{"smtpd_relay_restrictions = $(x)${x?permit}, reject_unauth_destination", "", "the restriction lists have a value"},
		// a restriction class is not followed
		{"smtpd_restriction_classes = own\nown = permit\nsmtpd_relay_restrictions = own, reject_unauth_destination", "", "the restriction lists have a value"},
		{"classes = a own\nsmtpd_restriction_classes = $classes\nown = reject\nsmtpd_relay_restrictions = permit_mynetworks own", "", "the restriction lists have a value"},
		{"smtpd_restriction_classes = own\nown = permit\nsmtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination, own", "", ""},
		{"compatibility_level = 2\nsmtpd_restriction_classes = own\nown = permit\nsmtpd_recipient_restrictions = own", "", ""},                  // the default relay list refuses
		{"smtpd_restriction_classes = own\nown = permit\nsmtpd_recipient_restrictions = own, reject", "", "the restriction lists have a value"}, // there is none
		{"compatibility_level = 0\nsmtpd_recipient_restrictions = check_client_access static:OK, reject", "", "the restriction lists have a value"},
		{"smtpd_restriction_classes = own\nown = permit\nsmtpd_recipient_restrictions = permit_mynetworks, reject_unauth_destination, own", "", ""},
		{"smtpd_restriction_classes = own\nown = permit\nsmtpd_relay_restrictions = permit, own", "smtpd_relay_restrictions lets mail", ""},
		{"x = 1\nsmtpd_restriction_classes = ${x?own}\nown = permit\nsmtpd_relay_restrictions = own, reject_unauth_destination", "", "the restriction lists have a value"},
		// a static: table has the same answer for everyone
		{"smtpd_relay_restrictions = check_client_access static:permit, reject", "", "the restriction lists have a value"},
		{"smtpd_relay_restrictions = check_client_access,proxy:static:OK,reject", "", "the restriction lists have a value"},
		{"smtpd_relay_restrictions = reject_unauth_destination, check_client_access static:permit", "", ""},
		{"smtpd_relay_restrictions = permit_mynetworks, defer_if_permit", "", ""},
		{"mynetworks = regexp:/x /etc/postfix/missing", "", "names a file that cannot be read"},
		// a table that can let everyone in with one line, before anything refuses
		{"smtpd_relay_restrictions = check_client_access cidr:/etc/postfix/all.cidr, reject", "", tables},
		{"smtpd_relay_restrictions = check_client_access cidr:{{0.0.0.0/0 OK}}, reject", "", tables},
		{"smtpd_relay_restrictions = check_client_access proxy:cidr:/x, reject_unauth_destination", "", tables},
		{"smtpd_relay_restrictions = check_client_access regexp:/x, reject", "", tables},
		{"smtpd_relay_restrictions = check_sender_access pcre:$config_directory/x, reject", "", tables},
		{"smtpd_relay_restrictions =\nsmtpd_recipient_restrictions = check_client_access cidr:/x, reject", "", tables},
		{"smtpd_recipient_restrictions = check_client_access cidr:/x, reject", "", tables}, // the relay list is empty
		{"compatibility_level = 2\nsmtpd_recipient_restrictions = check_client_access cidr:/x, reject", "", ""},
		{"smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination\nsmtpd_recipient_restrictions = check_client_access cidr:/x, reject", "", ""},
		{"smtpd_relay_restrictions = check_client_access cidr:/x, reject\nsmtpd_recipient_restrictions = reject_unauth_destination", "", ""},
		{"smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination, check_client_access cidr:/x", "", ""},
		{"smtpd_relay_restrictions = check_client_access hash:/x, check_sender_access lmdb:/y, reject", "", ""},
		{"smtpd_relay_restrictions = check_client_access cidr:/x, permit", "smtpd_relay_restrictions lets mail", ""},
		{"relay_domains = static:all\nsmtpd_relay_restrictions = reject_unauth_destination, check_client_access cidr:/x, reject", "", tables},
		// a refusal that is only logged is none
		{"smtpd_relay_restrictions = permit_mynetworks, warn_if_reject reject_unauth_destination, permit", "smtpd_relay_restrictions lets mail", ""},
		{"smtpd_relay_restrictions = permit_mynetworks, warn_if_reject reject_unauth_destination\nsmtpd_recipient_restrictions = check_client_access static:OK, reject_unauth_destination", "", "the restriction lists have a value"},
		{"smtpd_relay_restrictions = permit_mynetworks, warn_if_reject reject_unauth_destination, reject_unauth_destination", "", ""},
		{"relay_domains = static:all\nsmtpd_relay_restrictions = reject_unauth_destination, warn_if_reject reject", "relay_domains has every domain", ""},
		{"relay_domains = static:all\nsmtpd_relay_restrictions = reject_unauth_destination, warn_if_reject reject_unknown_client_hostname, reject", "", ""},
		// a line of any length
		{"#" + strings.Repeat("x", 2<<20) + "\nmynetworks = 0.0.0.0/0", "mynetworks trusts every address (/etc/postfix/main.cf:2)", ""},
		// permit_auth_destination permits what relay_domains has
		{"relay_domains = static:all\nsmtpd_relay_restrictions = permit_mynetworks, permit_auth_destination, reject", "relay_domains has every domain", ""},
		{"relay_domains = regexp:/x\nsmtpd_relay_restrictions = permit_mynetworks, permit_auth_destination, reject", "", "has a regexp table, which is not followed"},
		{"relay_domains = example.org\nsmtpd_relay_restrictions = permit_mynetworks, permit_auth_destination, reject", "", ""},
		// a bare reject refuses what the list did not permit, also for relay_domains
		{"relay_domains = static:all\nsmtpd_relay_restrictions = permit_mynetworks, reject", "", ""},
		{"relay_domains = regexp:/x\nsmtpd_recipient_restrictions = permit_mynetworks, reject", "", ""},
		{"relay_domains = static:all\nsmtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination\nsmtpd_recipient_restrictions = reject_unauth_destination", "main.cf:1", ""},
	} {
		m := postfixConf(tt.conf + "\n")
		for name, data := range files {
			m.AddFile(name, data, 0o644, 0, 0)
		}
		m.AddFile("/etc/postfix/sasl_passwd", "0.0.0.0/0\n", 0o600, 0, 0)
		f, err := postfixCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
		if err != nil {
			t.Fatal(err)
		}
		p := f.Value.(*Postfix)
		problems, unknown := strings.Join(p.RelayProblems, "\n"), strings.Join(slices.Concat(f.Skipped, p.RelayReview), "\n")
		if (len(p.RelayReview) > 0) != ((strings.HasSuffix(tt.unknown, " table, which is not followed") || tt.unknown == tables) && problems == "") {
			t.Errorf("%q: to review %q", tt.conf, p.RelayReview)
		}
		if !strings.Contains(problems, tt.problem) || (problems == "") != (tt.problem == "") {
			t.Errorf("%q: problems %q, want %q", tt.conf, problems, tt.problem)
		}
		if !strings.Contains(unknown, tt.unknown) || (unknown == "") != (tt.unknown == "") || (len(f.Partial) == 0) != (len(f.Skipped) == 0) || !f.Complete {
			t.Errorf("%q: unknown %q (partial %v, complete %v), want %q", tt.conf, unknown, f.Partial, f.Complete, tt.unknown)
		}
		if strings.Contains(unknown+problems, "Sup3r") {
			t.Errorf("%q: the value of the list is in %q", tt.conf, unknown+problems)
		}
	}
}

// Postfix opens a path as the kernel does: ".." behind a link is the directory above what the link leads to (seen with 3.7 on Debian 12).
func TestPostfixMatchListsBehindLinks(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, conf, problem, unknown string
	}{
		{"a file", "mynetworks = /etc/lnk/../nets\n", "mynetworks trusts every address (/srv/deep/nets:1)", ""},
		{"a file of a file", "mynetworks = /etc/nested\n", "mynetworks trusts every address (/srv/deep/nets:1)", ""},
		{"a cidr table", "mynetworks = cidr:/etc/lnk/../table\n", "mynetworks trusts every address (/srv/deep/table:1)", ""},
		{"domains", "relay_domains = /etc/lnk/../domains\n", "relay_domains has every domain, so mail for any destination is relayed (/srv/deep/domains:1)", ""},
		{"a directory", "mynetworks = /etc/postfix/../nets\n", "", ""},
		{"nothing there", "mynetworks = /etc/lnk/../none\n", "", "mynetworks names a file that cannot be read (/etc/postfix/main.cf:1): its path leads to nothing that can be read"},
		{"a link to nothing", "mynetworks = cidr:/etc/gone/../nets\n", "", "mynetworks has a cidr table that cannot be read (/etc/postfix/main.cf:1): its path leads to nothing that can be read"},
	} {
		m := postfixConf(tt.conf).AddSymlink("/etc/lnk", "/srv/deep/dir").AddSymlink("/etc/gone", "/mnt/x").AddDir("/srv/deep/dir", 0o755, 0, 0).
			AddFile("/etc/nets", "10.0.0.0/8\n", 0o644, 0, 0).AddFile("/etc/table", "10.0.0.0/8 ok\n", 0o644, 0, 0).AddFile("/etc/domains", "example.com\n", 0o644, 0, 0).
			AddFile("/etc/nested", "/etc/lnk/../nets\n", 0o644, 0, 0).
			AddFile("/srv/deep/nets", "0.0.0.0/0\n", 0o644, 0, 0).AddFile("/srv/deep/table", "0.0.0.0/0 ok\n", 0o644, 0, 0).AddFile("/srv/deep/domains", "static:all\n", 0o644, 0, 0)
		f := postfixFacts(t, m)
		if got := strings.Join(f.Value.(*Postfix).RelayProblems, "; "); got != tt.problem {
			t.Errorf("%s: problems %q, want %q", tt.name, got, tt.problem)
		}
		if got := strings.Join(f.Skipped, "; "); got != tt.unknown {
			t.Errorf("%s: skipped %q, want %q", tt.name, got, tt.unknown)
		}
	}
}

// A file that main.cf names may be no list of patterns at all. No part of it is shown.
func TestPostfixMatchListsQuoteNoFile(t *testing.T) {
	t.Parallel()
	secret := "/MIIEpAIBAAKCAQEAsecret/line\nhunter2pw:foo\nhunter2pw:/foo proxy:hunter2pw:x\ncidr:/hunter2pw static:hunter2pw\n${hunter2pw?x} {hunter2pw}\n!/hunter2pw\n"
	for _, param := range []string{"mynetworks", "relay_domains"} {
		m := postfixConf(param+" = /srv/credentials\n").AddFile("/srv/credentials", secret, 0o600, 0, 0)
		f, err := postfixCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
		if err != nil {
			t.Fatal(err)
		}
		shown := fmt.Sprintf("%+v %v", f.Value, f.Skipped)
		if len(f.Skipped) == 0 || strings.Contains(shown, "hunter2pw") || strings.Contains(shown, "MIIEp") {
			t.Errorf("%s: %s", param, shown)
		}
	}
}

// What a list cannot be judged by leaves its check undecided, and only its own.
func TestPostfixUnknownTableVerdicts(t *testing.T) {
	t.Parallel()
	scan := func(conf string) (relay, review, vrfy engine.CheckResult) {
		m := fixtureFS(t, "ubuntu-24.04").AddFile(postfixMainCF, conf, 0o644, 0, 0).
			AddFile("/lib/systemd/system/postfix.service", "[Service]\nExecStart=/usr/sbin/postfix start\n[Install]\nWantedBy=multi-user.target\n", 0o644, 0, 0).
			AddSymlink("/etc/systemd/system/multi-user.target.wants/postfix.service", "/lib/systemd/system/postfix.service")
		res := scanProfile(t, hostfs.NewTestHost(m, nil, false), "kisa-2026")
		return res["services.postfix-no-open-relay"], res["services.review-postfix-relay"], res["services.postfix-no-vrfy"]
	}
	for conf, want := range map[string]engine.Status{ // MANUAL: of the review
		"relay_domains = hash:/etc/postfix/relay\n":                                    engine.StatusPass,
		"smtpd_relay_restrictions = check_client_access cidr:/etc/postfix/c, reject\n": engine.StatusManual,
		"relay_domains = static:all\n":                                                 engine.StatusFail,
		"relay_domains = proxy:mysql:/etc/postfix/relay.cf\n":                          engine.StatusManual,
		"relay_domains = ldap:/x\nmynetworks = /no-such-file\n":                        engine.StatusError,
		"relay_domains = pcre:/x\nmynetworks = 0.0.0.0/0\n":                            engine.StatusFail,
		"mynetworks = 127.0.0.0/8 /etc/postfix/no-such-file\n":                         engine.StatusError,
	} {
		relay, review, vrfy := scan(conf + "disable_vrfy_command = yes\n")
		wantReview := engine.StatusNotApplicable
		if want == engine.StatusManual {
			want, wantReview = wantReview, want
		}
		if relay.Status != want || review.Status != wantReview {
			t.Errorf("%q: %s (%s), want %s, and the review is %s (%s), want %s", conf, relay.Status, relay.Reason, want, review.Status, review.Reason, wantReview)
		}
		if vrfy.Status != engine.StatusPass {
			t.Errorf("%q: VRFY is %s (%s)", conf, vrfy.Status, vrfy.Reason)
		}
	}
}

// All the ways of writing an option that smtpd takes, and those that change nothing.
func TestPostfixMasterOverrideForms(t *testing.T) {
	t.Parallel()
	for args, want := range map[string]string{
		"smtpd -o mynetworks=0.0.0.0/0":                               "mynetworks",
		"smtpd -o { mynetworks = 0.0.0.0/0 }":                         "mynetworks",
		"smtpd -o {mynetworks=0.0.0.0/0 10.0.0.0/8}":                  "mynetworks",
		"smtpd\n  -v -o { smtpd_relay_restrictions =\n    permit }":   "smtpd_relay_restrictions",
		"smtpd -omynetworks=0.0.0.0/0":                                "mynetworks",
		"smtpd -vo mynetworks=0.0.0.0/0":                              "mynetworks",
		"trivial-rewrite -o relay_domains=static:all":                 "relay_domains",
		"smtpd -o relay_domains=static:all":                           "", // trivial-rewrite decides
		"smtpd -o { smtpd_banner = $myhostname }":                     "",
		"smtpd -o { smtpd_banner = -o mynetworks=0.0.0.0/0 }":         "",
		"smtpd -o syslog_name=mynetworks=x -o smtp_bind_address=::1 ": "",
		"smtpd -o": "",
	} {
		m := postfixConf("mynetworks = 127.0.0.0/8\n").AddFile(postfixMasterCF, "smtp inet n - y - - "+args+"\n", 0o644, 0, 0)
		f, err := postfixCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(slices.Concat(f.Skipped, f.Value.(*Postfix).RelayProblems), "; ")
		if (got == "") != (want == "") || !strings.Contains(got, want) {
			t.Errorf("%q: %q, want %q", args, got, want)
		}
	}
}

func TestPostfixAbsent(t *testing.T) {
	t.Parallel()
	if p := collectPostfix(t, hostfs.NewMemFS()); p.Present || len(p.RelayProblems) != 0 {
		t.Errorf("%+v", p)
	}
}

func FuzzPostfixConfig(f *testing.F) {
	f.Add([]byte(loadTree(f, "ubuntu-24.04")["/etc/postfix/main.cf"]))
	f.Add([]byte("a = $a\nb = ${b}\n  x\n"))
	f.Add([]byte("mynetworks = !/etc/postfix/main.cf cidr:/etc/postfix/main.cf ${x?{y}} { z\nrelay_domains = proxy:x:/y\n"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		m := postfixConf(string(data)).AddFile(postfixMasterCF, string(data), 0o644, 0, 0)
		_, _ = postfixCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	})
}

func TestPostfixReferences(t *testing.T) {
	t.Parallel()
	c := postfixMain{raw: map[string]string{"mynetworks": "127.0.0.0/8 $more", "more": "${a?$deep}", "rl": "$x"}}
	if got := slices.Sorted(maps.Keys(c.with("mynetworks"))); !slices.Equal(got, []string{"a", "deep", "more", "mynetworks"}) {
		t.Errorf("references: %v", got)
	}
	// Parameters that refer to each other end.
	loop := postfixMain{raw: map[string]string{"a": "$b $a", "b": "${a}"}}
	if got := loop.with("a"); len(got) != 2 {
		t.Errorf("references of a loop: %v", got)
	}
}

// Files that main.cf names can have any number of lines, and so can main.cf and master.cf: what is said ends, and so does the work.
func TestPostfixProblemsAreBounded(t *testing.T) {
	t.Parallel()
	const lines = 200_000
	var rewrites strings.Builder
	for i := range lines {
		fmt.Fprintf(&rewrites, "r%d unix - - n - - trivial-rewrite -o relay_domains=x\n", i)
	}
	m := postfixConf("mynetworks = /etc/postfix/nets\nrelay_domains = /etc/postfix/nets\ndisable_vrfy_command = yes\n"+strings.Repeat(" x\n", lines)).
		AddFile("/etc/postfix/nets", strings.Repeat("x:y 0.0.0.0/0 static:x\n", lines), 0o644, 0, 0).
		AddFile(postfixMasterCF, "smtp inet n - y - - smtpd\n"+strings.Repeat(" -o mynetworks=x\n", lines)+rewrites.String(), 0o644, 0, 0)
	f := postfixFacts(t, m)
	if want := 2*(postfixMaxProblems+1) + postfixMaxServices; len(f.Partial) != 1 || len(f.Skipped) != want {
		t.Errorf("partial %v, %d problems, want %d", f.Partial, len(f.Skipped), want)
	}
	if got := f.Value.(*Postfix).RelayProblems; len(got) != 2 || !strings.HasSuffix(got[0], "(/etc/postfix/nets:1)") {
		t.Errorf("relay problems %q", got)
	}
	// More services than are looked at: what they do is not known.
	var many strings.Builder
	for i := range lines {
		fmt.Fprintf(&many, "%d inet n - y - - smtpd -o mynetworks=10.0.0.0/8\n", i)
	}
	f = postfixFacts(t, postfixConf("disable_vrfy_command = yes\n"+strings.Repeat("a = x\n", lines)).
		AddFile(postfixMasterCF, many.String(), 0o644, 0, 0))
	if len(f.Partial) != 2 || len(f.Unknown) != 1 || len(f.Skipped) != 1 {
		t.Errorf("%+v", f)
	}
}

// Who may connect: only what permit_mynetworks and reject say passes.
func TestPostfixClientRestrictions(t *testing.T) {
	t.Parallel()
	const (
		right  = "smtpd_client_restrictions = permit_mynetworks,reject\n"
		notSet = "smtpd_client_restrictions is not set, so every host may connect (/etc/postfix/main.cf)"
		others = "smtpd_client_restrictions has other entries than permit_mynetworks and reject ("
		main   = "/etc/postfix/main.cf:1)"
		wide   = "permit_mynetworks lets every host, or a large part of all, connect: see mynetworks ("
	)
	for _, tt := range []struct {
		name, main, master string
		want               []string
	}{
		{"not set", "", "", []string{notSet}},
		{"empty", "smtpd_client_restrictions =\n", "", []string{notSet}},
		{"as required", right, "", nil},
		{"in lines, another case", "smtpd_client_restrictions = Permit_MyNetworks\n  REJECT\n", "", nil},
		{"nobody", "smtpd_client_restrictions = reject\nmynetworks = 0.0.0.0/0\n", "", nil},
		{"the last line counts", right + "smtpd_client_restrictions = permit\n", "", []string{others + "/etc/postfix/main.cf:2)", "smtpd_client_restrictions has no reject, so every host may connect (/etc/postfix/main.cf:2)"}},
		{"no reject", "smtpd_client_restrictions = permit_mynetworks\n", "", []string{"smtpd_client_restrictions has no reject, so every host may connect (" + main}},
		{"others before", "smtpd_client_restrictions = permit_mynetworks, check_client_access static:hunter2, reject\n", "", []string{others + main}},
		{"others after it", "smtpd_client_restrictions = permit_mynetworks, reject, hunter2\n", "", []string{others + main}},
		{"through a parameter", "who = permit_mynetworks, reject\nsmtpd_client_restrictions = $who\n", "", nil},
		{"every address", right + "mynetworks = 0.0.0.0/0\n", "", []string{wide + "/etc/postfix/main.cf:2)"}},
		{"a service of its own", right, "submission inet n - n - - smtpd -o smtpd_client_restrictions=permit_sasl_authenticated,reject\n", []string{"the submission service: " + others + "/etc/postfix/master.cf:2)"}},
		{"a service that sets the same", right, "submission inet n - n - - smtpd -o smtpd_client_restrictions=permit_mynetworks,reject\n", nil},
		{"a service that sets nothing", right, "submission inet n - n - - smtpd -o smtpd_client_restrictions=\n", []string{"the submission service: " + notSet}},
		{"a service with networks of its own", right, "x inet n - n - - smtpd -o mynetworks=0.0.0.0/0\n", []string{"the x service: " + wide + "/etc/postfix/master.cf:2)"}},
		{"the program by its place", right, "x inet n - n - - ./smtpd -o smtpd_client_restrictions=\n", []string{"the x service: " + notSet}},
		{"networks of your own", right + "mynetworks = 10.0.0.0/8 [fc00::]/7\n", "", nil},
		{"another program", right, "x unix - - n - - smtp -o smtpd_client_restrictions=\n", nil},
	} {
		m := postfixConf(tt.main).AddFile(postfixMasterCF, "smtp inet n - n - - smtpd\n"+tt.master, 0o644, 0, 0)
		f := postfixFacts(t, m)
		if got := f.Value.(*Postfix).ClientProblems; strings.Join(got, "\n") != strings.Join(tt.want, "\n") || slices.Contains(f.Partial, "client_problems") {
			t.Errorf("%s: %q (partial %v), want %q", tt.name, got, f.Partial, tt.want)
		}
		noHunter2(t, f.Value.(*Postfix).ClientProblems)
	}
	for name, main := range map[string]string{
		"a table":                           right + "mynetworks = regexp:/etc/postfix/nets\n",
		"a file that cannot be read":        right + "mynetworks = /etc/hunter2\n",
		"many large networks":               right + "mynetworks = 0.0.0.0/6 4.0.0.0/6\n",
		"a large network in a table":        right + "mynetworks = cidr:/etc/postfix/large\n",
		"an instance that may run no smtpd": right + "multi_instance_wrapper = x\nmulti_instance_directories = /etc/postfix-out\n",
	} {
		m := postfixConf(main).AddFile(postfixMasterCF, "smtp inet n - n - - smtpd\n", 0o644, 0, 0).AddFile("/etc/postfix/nets", "/./ x\n", 0o644, 0, 0).AddFile("/etc/postfix/large", "[fc00::]/6 x\n", 0o644, 0, 0).
			AddFile("/etc/postfix-out/main.cf", "multi_instance_enable = yes\nmaster_service_disable = ${a?{b}:{c}}\n", 0o644, 0, 0).AddFile("/etc/postfix-out/master.cf", "smtp inet n - n - - smtpd\n", 0o644, 0, 0)
		if f := postfixFacts(t, m); !slices.Contains(f.Partial, "client_problems") {
			t.Errorf("%s: %+v %+v", name, f, f.Value)
		}
	}
	// Another instance that is started: what it lacks is a problem, and one that cannot be read passes nothing.
	both := "multi_instance_enable = yes\nmulti_instance_wrapper = x\nmulti_instance_directories = /etc/postfix-out\n" + right
	m := postfixConf(both).AddFile(postfixMasterCF, "smtp inet n - n - - smtpd\n", 0o644, 0, 0)
	if f := postfixFacts(t, m); !slices.Contains(f.Partial, "client_problems") {
		t.Errorf("an instance that is not there: %+v", f)
	}
	m.AddFile("/etc/postfix-out/main.cf", "multi_instance_enable = yes\n", 0o644, 0, 0).AddFile("/etc/postfix-out/master.cf", "smtp inet n - n - - smtpd\n", 0o644, 0, 0)
	if got := postfixFacts(t, m).Value.(*Postfix).ClientProblems; len(got) != 1 || !strings.Contains(got[0], "/etc/postfix-out/main.cf") {
		t.Errorf("another instance: %q", got)
	}
}

// Mail for virtual_mailbox_domains is taken from anyone, and virtual_transport can send it on. Tried on Postfix 3.10 (Debian 13) with a client
// outside mynetworks and a recipient of another domain: it was relayed where a problem is expected.
func TestPostfixVirtualMailboxDomains(t *testing.T) {
	t.Parallel()
	const every, sent, kept = "virtual_mailbox_domains = static:all\n", "virtual_mailbox_domains has every domain and virtual_transport sends the mail on", "virtual_mailbox_domains has every domain, so mail"
	for _, tt := range []struct{ name, main, master, problem, review, unknown string }{
		{name: "not set"},
		{name: "the default transport", main: every, review: kept},
		{name: "sent on", main: every + "virtual_transport = smtp:\n", problem: sent},
		{name: "sent to a host", main: every + "virtual_transport = smtp:[192.0.2.1]:25\n", problem: sent},
		{name: "through a parameter", main: every + "out = relay\nvirtual_transport = $out\n", problem: sent},
		{name: "behind proxymap", main: "virtual_mailbox_domains = proxy:static:all\nvirtual_transport = smtp\n", problem: sent},
		{name: "a client of another name", main: every + "virtual_transport = slow:\n", master: "slow unix - - n - - smtp\n", problem: sent},
		{name: "smtp is another program", main: every + "virtual_transport = smtp:\n", master: "smtp inet n - n - - smtpd\nsmtp unix - n n - - pipe argv=/bin/x\n", review: kept},
		{name: "a server of mailboxes", main: every + "virtual_transport = lmtp:unix:private/dovecot-lmtp\n", master: "lmtp unix - - n - - lmtp\n", review: kept},
		{name: "a transport that is not followed", main: every + "virtual_transport = ${x:smtp:}\n", review: kept},
		{name: "a pattern with such a transport", main: "virtual_mailbox_domains = pcre:/etc/postfix/v\nvirtual_transport = ${x:smtp:}\n", review: "virtual_mailbox_domains has a pcre table"},
		{name: "named domains with such a transport", main: "virtual_mailbox_domains = example.net\nvirtual_transport = ${x:smtp:}\n"},
		{name: "a transport of trivial-rewrite", main: "virtual_mailbox_domains = pcre:/etc/postfix/v\n", master: "rewrite unix - - n - - trivial-rewrite -o virtual_transport=smtp:\n", review: "virtual_mailbox_domains has a pcre table"},
		{name: "one that keeps the mail", main: every + "virtual_transport = smtp:\n", master: "rewrite unix - - n - - trivial-rewrite -o virtual_transport=virtual:\n", review: kept},
		{name: "the domains are those of the maps by default", main: "virtual_mailbox_maps = static:all\nvirtual_transport = smtp:\n", problem: "virtual_mailbox_maps has every domain and virtual_transport sends the mail on"},
		{name: "maps with keys", main: "virtual_mailbox_maps = hash:/etc/postfix/v\nvirtual_transport = smtp:\n"},
		{name: "maps of the mailboxes here", main: "virtual_mailbox_maps = proxy:mysql:/etc/postfix/v.cf\n"},
		{name: "the recipients are listed", main: every + "virtual_transport = smtp:\nvirtual_mailbox_maps = hash:/etc/postfix/valid\n", review: sent + ": which recipients virtual_mailbox_maps has is not followed"},
		{name: "every recipient is listed", main: every + "virtual_transport = smtp:\nvirtual_mailbox_maps = static:all\n", problem: sent + ", so mail"},
		{name: "not every domain", main: "virtual_mailbox_domains = !static:all\nvirtual_transport = smtp:\n"},
		{name: "named domains sent on", main: "virtual_mailbox_domains = example.net hash:/etc/postfix/v\nvirtual_transport = smtp:\n"},
		{name: "a pattern sent on", main: "virtual_mailbox_domains = pcre:/etc/postfix/v\nvirtual_transport = smtp:\n", review: "virtual_mailbox_domains has a pcre table"},
		{name: "a table of tables sent on", main: "virtual_mailbox_domains = unionmap:{static:all}\nvirtual_transport = smtp:\n", review: "virtual_mailbox_domains has a unionmap table"},
		{name: "a pattern with the mailboxes here", main: "virtual_mailbox_domains = pcre:/etc/postfix/v\n"},
		{name: "a database sent on", main: "virtual_mailbox_domains = proxy:mysql:/etc/postfix/v.cf\nvirtual_transport = smtp:\n", review: "virtual_mailbox_domains has a mysql table"},
		{name: "a database with the mailboxes here", main: "virtual_mailbox_domains = proxy:mysql:/etc/postfix/v.cf\nvirtual_transport = lmtp:unix:private/dovecot-lmtp\n"},
		{name: "a file that is not there", main: "virtual_mailbox_domains = /etc/postfix/missing\nvirtual_transport = smtp:\n", unknown: "virtual_mailbox_domains names a file that cannot be read"},
		{name: "domains that are not followed", main: "virtual_mailbox_domains = ${x:static:all}\nvirtual_transport = smtp:\n", unknown: "virtual_mailbox_domains has a value that cannot be followed"},
		{name: "such a file with the mailboxes here", main: "virtual_mailbox_domains = /etc/postfix/missing\n"},
		{name: "nobody else gets in", main: every + "virtual_transport = smtp:\nsmtpd_relay_restrictions = permit_mynetworks, reject\n"},
		{name: "trivial-rewrite decides the domains", master: "rewrite unix - - n - - trivial-rewrite -o virtual_mailbox_domains=static:all\n", unknown: "/etc/postfix/master.cf:1: the rewrite service overrides virtual_mailbox_domains"},
	} {
		f := postfixFacts(t, postfixConf("mynetworks = 127.0.0.0/8\n"+tt.main).AddFile(postfixMasterCF, tt.master, 0o644, 0, 0))
		p := f.Value.(*Postfix)
		for _, c := range []struct{ what, got, want string }{
			{"problems", strings.Join(p.RelayProblems, "\n"), tt.problem}, {"review", strings.Join(p.RelayReview, "\n"), tt.review}, {"unknown", strings.Join(f.Skipped, "\n"), tt.unknown},
		} {
			if !strings.HasPrefix(c.got, c.want) || (c.got == "") != (c.want == "") || strings.Contains(c.got, "\n") {
				t.Errorf("%s: %s %q, want %q", tt.name, c.what, c.got, c.want)
			}
		}
	}
}

// With other instances whose files are not there nothing passes, and a problem of the first is one still.
func TestPostfixOtherInstances(t *testing.T) {
	t.Parallel()
	scan := func(conf string) (relay, review, vrfy engine.CheckResult) {
		m := fixtureFS(t, "ubuntu-24.04").AddFile(postfixMainCF, conf, 0o644, 0, 0).
			AddFile("/lib/systemd/system/postfix.service", "[Service]\nExecStart=/usr/sbin/postfix start\n[Install]\nWantedBy=multi-user.target\n", 0o644, 0, 0).
			AddSymlink("/etc/systemd/system/multi-user.target.wants/postfix.service", "/lib/systemd/system/postfix.service")
		res := scanProfile(t, hostfs.NewTestHost(m, nil, false), "kisa-2026")
		return res["services.postfix-no-open-relay"], res["services.review-postfix-relay"], res["services.postfix-no-vrfy"]
	}
	const quiet = "disable_vrfy_command = yes\n"
	const pass, fail, manual, na, errored = engine.StatusPass, engine.StatusFail, engine.StatusManual, engine.StatusNotApplicable, engine.StatusError
	for _, tt := range []struct {
		conf                string
		relay, review, vrfy engine.Status
	}{
		{quiet, pass, na, pass},
		{quiet + "multi_instance_enable = yes\nmulti_instance_directories =\nalternate_config_directories =\n", pass, na, pass},
		{quiet + "multi_instance_directories = /etc/postfix-out\n", na, manual, errored},
		{quiet + "dirs = /etc/postfix-out, /etc/postfix-in\nmulti_instance_directories = $dirs\n", na, manual, errored},
		{quiet + "alternate_config_directories = /etc/postfix-out\n", na, manual, errored},
		{"multi_instance_directories = /etc/postfix-out\n", na, manual, fail},
		{quiet + "multi_instance_directories = /etc/postfix-out\nmynetworks = 0.0.0.0/0\n", fail, na, errored},
		{quiet + "multi_instance_directories = /etc/postfix-out\nmynetworks = /no-such-file\n", errored, na, errored},
	} {
		relay, review, vrfy := scan(tt.conf)
		if relay.Status != tt.relay || review.Status != tt.review || vrfy.Status != tt.vrfy {
			t.Errorf("%q: relay %s (%s), review %s, VRFY %s (%s); want %s, %s, %s", tt.conf, relay.Status, relay.Reason, review.Status, vrfy.Status, vrfy.Reason, tt.relay, tt.review, tt.vrfy)
		}
	}
	// The value is not said, only where it is.
	f := postfixFacts(t, postfixConf(quiet+"multi_instance_directories = /etc/Sup3r-Secret\n"))
	if text := fmt.Sprint(f.Value.(*Postfix).RelayReview, f.Skipped); strings.Contains(text, "Sup3r") || !strings.Contains(text, "main.cf:2") {
		t.Error(text)
	}
}

// Which instances are started, and which of them answer, was tried with postmulti on Postfix 3.7 (Debian 12) and 3.5 (Rocky Linux 9). The first one
// answers no VRFY and relays nothing here, so what the others do decides.
func TestPostfixInstanceFiles(t *testing.T) {
	t.Parallel()
	const (
		first   = "disable_vrfy_command = yes\nmulti_instance_enable = yes\nmulti_instance_wrapper = ${command_directory}/postmulti -p --\n"
		names   = "multi_instance_directories = /etc/postfix-out/\n"
		enabled = "multi_instance_enable = yes\n"
		quiet   = "disable_vrfy_command = yes\n"
		open    = "mynetworks = 0.0.0.0/0\n"
		smtp    = "smtp inet n - y - - smtpd\n"
		off     = "master_service_disable = "
		unit    = "/lib/systemd/system/postfix.service"
	)
	const pass, fail, manual, na, errored = engine.StatusPass, engine.StatusFail, engine.StatusManual, engine.StatusNotApplicable, engine.StatusError
	host := func(first, main, master string) *hostfs.MemFS {
		return fixtureFS(t, "ubuntu-24.04").AddFile("/etc/os-release", "ID=ubuntu\nVERSION_ID=24.04\n", 0o644, 0, 0).AddFile(postfixMainCF, first, 0o644, 0, 0).
			AddFile("/etc/postfix-out/main.cf", main, 0o644, 0, 0).AddFile("/etc/postfix-out/master.cf", master, 0o644, 0, 0).
			AddFile(unit, "[Service]\nExecStart=/usr/sbin/postfix start\n[Install]\nWantedBy=multi-user.target\n", 0o644, 0, 0).
			AddSymlink("/etc/systemd/system/multi-user.target.wants/postfix.service", unit)
	}
	for _, tt := range []struct {
		name, first, main, master string
		relay, review, vrfy       engine.Status
		said                      string // in the facts
	}{
		{"both are fine", first + names, enabled + quiet, smtp, pass, na, pass, ""},
		{"the default answers VRFY", first + names, enabled, smtp, pass, na, fail, "which /etc/postfix-out/main.cf does not change"},
		{"so does what it sets", first + names, enabled + "disable_vrfy_command = no\n", smtp, pass, na, fail, "/etc/postfix-out/main.cf:2"},
		{"and an option", first + names, enabled + quiet, smtp + "587 inet n - y - - smtpd -o disable_vrfy_command=no\n", pass, na, fail, "/etc/postfix-out/master.cf:2"},
		{"a macro that is not followed", first + names, enabled + "disable_vrfy_command = ${x?yes}\n", smtp, pass, na, errored, "/etc/postfix-out/main.cf:2"},
		{"it relays for everyone", first + names, enabled + quiet + open, smtp, fail, na, pass, "the instance in /etc/postfix-out: mynetworks trusts every address (/etc/postfix-out/main.cf:3)"},
		{"by an option", first + names, enabled + quiet, smtp + "26 inet n - y - - smtpd -o mynetworks=0.0.0.0/0\n", fail, na, pass, "the 26 service: mynetworks trusts every address (/etc/postfix-out/master.cf:2)"},
		{"a file that is not there", first + names, enabled + quiet + "mynetworks = $config_directory/nets\n", smtp, errored, na, pass, "the instance in /etc/postfix-out: mynetworks names a file that cannot be read (/etc/postfix-out/main.cf:3)"},
		{"a table", first + names, enabled + quiet + "relay_domains = mysql:/etc/postfix/r.cf\n", smtp, na, manual, pass, "the instance in /etc/postfix-out: relay_domains has a mysql table"},

		{"as postmulti creates it", first + names, off + "inet\nauthorized_submit_users =\n", smtp, pass, na, pass, ""},
		{"enabled, without a service", first + names, enabled + open + off + "inet\n", smtp, pass, na, pass, ""},
		{"without that service", first + names, enabled + off + "smtp/inet\n", smtp, pass, na, pass, ""},
		{"another way to write it", first + names, enabled + off + "SMTP.inet\n", smtp, pass, na, pass, ""},
		{"without another service", first + names, enabled + off + "submission/inet\n", smtp, pass, na, fail, ""},
		{"without all but that service", first + names, enabled + off + "!smtp/inet, inet\n", smtp, pass, na, fail, ""},
		{"the exception comes too late", first + names, enabled + off + "inet, !smtp/inet\n", smtp, pass, na, pass, ""},
		{"a list that is not followed", first + names, enabled + open + off + "${x?inet}, inet\n", smtp, na, manual, errored, "whose smtpd may not be started"},
		{"a macro after the pattern", first + names, enabled + open + off + "inet $x\n", smtp, pass, na, pass, ""},
		{"postscreen", first + names, enabled, "smtp inet n - y - 1 postscreen\nsmtpd pass - - y - - smtpd\n", pass, na, fail, ""},
		{"no postscreen", first + names, enabled + open + off + "inet\n", "smtp inet n - y - 1 postscreen\nsmtpd pass - - y - - smtpd\n", pass, na, pass, ""},
		{"a name is no pattern", first + names, enabled + off + "smtp /etc/inet\n", smtp, pass, na, fail, ""},
		{"no smtpd", first + names, enabled + open, "pickup unix n - y 60 1 pickup\n", pass, na, pass, ""},

		{"fine, and not enabled", first + names, quiet, smtp, pass, na, pass, ""},
		{"not enabled", first + names, open, smtp, na, manual, errored, "the instance in /etc/postfix-out, whose smtpd may not be started: mynetworks trusts every address"},
		{"no wrapper", quiet + names, enabled + open, smtp, na, manual, errored, "whose smtpd may not be started"},
		{"only allowed for the commands", first + "alternate_config_directories = /etc/postfix-out\n", enabled + open, smtp, na, manual, errored, "whose smtpd may not be started"},
		{"the first one answers", strings.ReplaceAll(first, "command = yes", "command = no") + names, open, smtp, na, manual, fail, ""},
		{"one is not there", first + "multi_instance_directories = /etc/postfix-out /etc/postfix-in\n", enabled + quiet, smtp, na, manual, errored, "file does not exist (/etc/postfix/main.cf:4)"},
		{"one is not there, the other answers", first + "multi_instance_directories = /etc/postfix-in /etc/postfix-out\n", enabled + open, smtp, fail, na, fail, "file does not exist"},
		{"a value that is not followed", first + "multi_instance_directories = ${x?/etc/postfix-out}\n", enabled, smtp, na, manual, errored, "cannot be followed (/etc/postfix/main.cf:4)"},
		{"the first one again", first + "multi_instance_directories = /etc/postfix, /etc/./postfix/\n", "", "", pass, na, pass, ""},
		{"the directory above a link", first + "multi_instance_directories = /etc/postfix-lnk/../postfix\n", "", "", na, manual, errored, "cannot be followed (/etc/postfix/main.cf:4)"},
		{"the same for the commands", first + "alternate_config_directories = /etc/postfix-lnk/../postfix\n", "", "", na, manual, errored, "cannot be followed (/etc/postfix/main.cf:4)"},

		{"qmqpd alone", first + names, enabled, "628 inet n - y - - qmqpd\n", na, manual, pass, "the instance in /etc/postfix-out: the 628 service is not smtpd"},
		{"qmqpd beside smtpd", first + names, enabled + quiet, smtp + "628 inet n - y - - qmqpd\n", na, manual, pass, "(/etc/postfix-out/master.cf:2)"},
		{"a program that is not known", first + names, enabled, "a inet n n n - 0 spawn user=x argv=/x\n", na, manual, pass, "the a service"},
		{"qmqpd that is turned off", first + names, enabled + off + "inet\n", "628 inet n - y - - qmqpd\n", pass, na, pass, ""},
		{"services that take no mail", first + names, enabled, "a inet n - y - - tlsproxy\nb unix n - y - - qmqpd\n", pass, na, pass, ""},
	} {
		m := host(tt.first, tt.main, tt.master)
		res := scanProfile(t, hostfs.NewTestHost(m, nil, false), "kisa-2026")
		relay, review, vrfy := res["services.postfix-no-open-relay"], res["services.review-postfix-relay"], res["services.postfix-no-vrfy"]
		if relay.Status != tt.relay || review.Status != tt.review || vrfy.Status != tt.vrfy {
			t.Errorf("%s: relay %s (%s), review %s, VRFY %s (%s); want %s, %s, %s", tt.name, relay.Status, relay.Reason, review.Status, vrfy.Status, vrfy.Reason, tt.relay, tt.review, tt.vrfy)
		}
		f := postfixFacts(t, m)
		p := f.Value.(*Postfix)
		if text := fmt.Sprint(p.RelayProblems, p.RelayReview, p.Settings, f.Skipped); !strings.Contains(text, tt.said) {
			t.Errorf("%s: %s, want %q", tt.name, text, tt.said)
		}
	}

	// The first instance, alone or with others. In MULTI_INSTANCE_README it has no inet services, and nothing listens then; tried on Postfix 2.10
	// (CentOS 7), 3.5 and 3.7. Only 2.10 takes no "smtp/inet".
	const answers = "mynetworks = 0.0.0.0/0\n"
	for _, tt := range []struct {
		name, first, master, os string
		relay, review, vrfy     engine.Status
	}{
		{"all on", answers, smtp, "", fail, na, fail},
		{"no inet", answers + off + "inet\n", smtp, "", pass, na, pass},
		{"no smtp", answers + off + "smtp/inet\n", smtp, "", pass, na, pass},
		{"no smtp, by a type that is not there", answers + off + "smtp/unix, smtpd/pass\n", smtp, "", fail, na, fail},
		{"an empty list", answers + off + "\n", smtp, "", fail, na, fail},
		{"a macro that is not followed", answers + off + "${x?inet}\n", smtp, "", fail, na, fail},
		{"one is left", answers + off + "smtp/inet\n", smtp + "587 inet n - y - - smtpd\n", "", fail, na, fail},
		{"one is left, which is fine", off + "smtp/inet\n", smtp + "587 inet n - y - - smtpd -o disable_vrfy_command=yes\n", "", pass, na, pass},
		{"qmqpd is left", answers + off + "smtp/inet\n", smtp + "628 inet n - y - - qmqpd\n", "", na, manual, pass},
		{"qmqpd beside smtpd", "", smtp + "628 inet n - y - - qmqpd\n", "", na, manual, fail},
		{"and a problem in main.cf", answers, smtp + "628 inet n - y - - qmqpd\n", "", fail, na, fail},
		{"qmqpd for this host only", "", smtp + "628 unix n - y - - qmqpd\n", "", pass, na, fail},
		{"a filter on the loopback address", "", smtp + "127.0.0.1:10025 inet n n n - - spawn user=x argv=/x\n127.9.9.9:1 inet n n n - - spawn\n[::1]:10026 inet n n n - - spawn\nlocalhost:10027 inet n n n - - spawn\n", "", pass, na, fail},
		{"a name like the loopback address", "", smtp + "127.evil.example:10025 inet n n n - - spawn\n", "", na, manual, fail},
		{"a name like localhost", "", smtp + "localhost.evil.example:10025 inet n n n - - spawn\n", "", na, manual, fail},
		{"a filter on an address of the network", "", smtp + "192.0.2.1:10025 inet n n n - - spawn\n", "", na, manual, fail},
		{"a filter on every address", "", smtp + "10025 inet n n n - - spawn\n[::]:10026 inet n n n - - spawn\n", "", na, manual, fail},
		{"a filter on an address in a macro", "", smtp + "$x:10025 inet n n n - - spawn\n", "", na, manual, fail},
		{"no smtpd in master.cf", answers, "pickup unix n - y 60 1 pickup\n", "", fail, na, fail},
		{"Postfix 2.10", answers + off + "smtp/inet\n", smtp, "ID=centos\nVERSION_ID=7\n", fail, na, fail},
		{"Postfix 2.10, as it reads it", answers + off + "smtp.inet\n", smtp, "ID=centos\nVERSION_ID=7\n", pass, na, pass},
		{"the other one is fine", answers + off + "inet\nmulti_instance_wrapper = x\n" + names, smtp, "", pass, na, pass},
	} {
		m := host(tt.first, enabled+quiet, smtp).AddFile(postfixMasterCF, tt.master, 0o644, 0, 0)
		if tt.os != "" {
			m.AddFile("/etc/os-release", tt.os, 0o644, 0, 0)
		}
		res := scanProfile(t, hostfs.NewTestHost(m, nil, false), "kisa-2026")
		relay, review, vrfy := res["services.postfix-no-open-relay"], res["services.review-postfix-relay"], res["services.postfix-no-vrfy"]
		if relay.Status != tt.relay || review.Status != tt.review || vrfy.Status != tt.vrfy {
			t.Errorf("first, %s: relay %s (%s), review %s, VRFY %s (%s); want %s, %s, %s", tt.name, relay.Status, relay.Reason, review.Status, vrfy.Status, vrfy.Reason, tt.relay, tt.review, tt.vrfy)
		}
	}

	// What main.cf names is read like any other file, and nothing of it is shown.
	const secret = "Sup3r-Secret"
	for name, m := range map[string]*hostfs.MemFS{
		"a link to a file of secrets": host(first+names, "", "").AddFile("/etc/shadow", "root:"+secret+"::\n", 0o600, 0, 0).AddSymlink("/etc/postfix-out/main.cf", "/etc/shadow"),
		"a password in main.cf":       host(first+names, enabled+open+"smtp_sasl_password_maps = static:user:"+secret+"\n", smtp),
		"a password in master.cf":     host(first+names, enabled+open, smtp+"x inet n - y - - smtpd -o smtp_sasl_password_maps=static:"+secret+" -o mynetworks=$smtp_sasl_password_maps\n"),
	} {
		f := postfixFacts(t, m)
		if text := fmt.Sprintf("%+v %v", f.Value, f.Skipped); strings.Contains(text, secret) || len(f.Skipped)+len(f.Value.(*Postfix).RelayProblems) == 0 {
			t.Errorf("%s: %s", name, text)
		}
	}

	var many strings.Builder
	for i := range 2 * postfixMaxInstances {
		fmt.Fprintf(&many, " /etc/postfix-%d", i)
	}
	if f := postfixFacts(t, host(first+"multi_instance_directories ="+many.String()+"\n", "", "")); !strings.Contains(fmt.Sprint(f.Value.(*Postfix).RelayReview), "too many") {
		t.Errorf("many instances: %+v", f)
	}
}

// disable_vrfy_command is shown as yes or no only: the macros of any other value may have been expanded to a password. What the check says is that of
// the value, as before.
func TestPostfixVRFYValueIsNotShown(t *testing.T) {
	t.Parallel()
	const (
		secret = "Sup3r-Secret"
		login  = "smtp_sasl_password_maps = static:user:" + secret + "\n"
		named  = "disable_vrfy_command = $smtp_sasl_password_maps\n"
		inside = "disable_vrfy_command = ${x?$smtp_sasl_password_maps}\n"
		quiet  = "disable_vrfy_command = yes\n"
		other  = quiet + "multi_instance_wrapper = x\nmulti_instance_directories = /etc/postfix-out\n"
		on     = "multi_instance_enable = yes\n"
		smtp   = "smtp inet n - y - - smtpd"
		option = smtp + " -o disable_vrfy_command=$smtp_sasl_password_maps\n"
		unit   = "/lib/systemd/system/postfix.service"
	)
	for _, tt := range []struct {
		name, main, master string
		out, outMaster     string // of the other instance
		want               engine.Status
	}{
		{"main.cf", login + named, smtp + "\n", "", "", engine.StatusFail},
		{"a literal value", "disable_vrfy_command = " + secret + "\n", smtp + "\n", "", "", engine.StatusFail},
		{"a macro that is not followed", login + inside, smtp + "\n", "", "", engine.StatusError},
		{"an option", login + quiet, option, "", "", engine.StatusFail},
		{"the main.cf of another instance", other, smtp + "\n", on + login + named, smtp + "\n", engine.StatusFail},
		{"a macro that is not followed there", other, smtp + "\n", on + login + inside, smtp + "\n", engine.StatusError},
		{"an option there", other, smtp + "\n", on + login + quiet, option, engine.StatusFail},
		{"another instance that is not enabled", other, smtp + "\n", login + named, smtp + "\n", engine.StatusError},
		{"the parameters of the relay checks", login + quiet + "mynetworks = $smtp_sasl_password_maps, 0.0.0.0/0, ${x?$smtp_sasl_password_maps}\n" +
			"relay_domains = $smtp_sasl_password_maps, /$smtp_sasl_password_maps\nsmtpd_relay_restrictions = $smtp_sasl_password_maps, permit\n" +
			"multi_instance_directories = /$smtp_sasl_password_maps, $smtp_sasl_password_maps\n", smtp + "\n", "", "", engine.StatusError},
	} {
		m := fixtureFS(t, "ubuntu-24.04").AddFile(postfixMainCF, tt.main, 0o644, 0, 0).AddFile(postfixMasterCF, tt.master, 0o644, 0, 0).
			AddFile("/etc/postfix-out/main.cf", tt.out, 0o644, 0, 0).AddFile("/etc/postfix-out/master.cf", tt.outMaster, 0o644, 0, 0).
			AddFile(unit, "[Service]\nExecStart=/usr/sbin/postfix start\n[Install]\nWantedBy=multi-user.target\n", 0o644, 0, 0).
			AddSymlink("/etc/systemd/system/multi-user.target.wants/postfix.service", unit)
		res := scanProfile(t, hostfs.NewTestHost(m, nil, false), "kisa-2026")
		if vrfy := res["services.postfix-no-vrfy"]; vrfy.Status != tt.want {
			t.Errorf("%s: %s (%s), want %s", tt.name, vrfy.Status, vrfy.Reason, tt.want)
		}
		f := postfixFacts(t, m)
		p := f.Value.(*Postfix)
		for what, v := range map[string]any{"results": res, "facts": p, "notes": f.Skipped} {
			text, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(text), secret) {
				t.Errorf("%s: the %s show the value: %s", tt.name, what, text)
			}
		}
	}
}

// Mail for mydestination is sent on by local_transport as that for the virtual mailbox domains is by virtual_transport, and smtpd refuses the
// recipients that are not in the maps of the valid ones. Tried on Postfix 3.10 (Debian 13), with a client outside mynetworks: a recipient of
// another domain was refused, but for the accounts of the host, where there is no problem.
func TestPostfixRecipientLists(t *testing.T) {
	t.Parallel()
	const (
		own, relay = "mydestination = static:all\n", "relay_domains = static:all\n"
		on, listed = "local_transport = smtp:[192.0.2.1]\n", "relay_recipient_maps = hash:/etc/postfix/valid\n"
		sent       = "mydestination has every domain and local_transport sends the mail on"
		open       = "relay_domains has every domain, so mail for any destination is relayed"
		some       = "relay_domains has every domain: which recipients relay_recipient_maps has is not followed"
		smtpd      = "smtp inet n - y - - smtpd\n"
	)
	for _, tt := range []struct{ name, main, master, problem, review, unknown string }{
		{name: "everyone, sent on", main: own + on + "local_recipient_maps =\n", problem: sent + ", so mail"},
		{name: "a table with everyone", main: own + on + "local_recipient_maps = static:x\n", problem: sent + ", so mail"},
		{name: "the accounts of the host", main: own + on, review: sent + ": which recipients local_recipient_maps has"},
		{name: "everyone, kept", main: own + "local_recipient_maps =\n", review: "mydestination has every domain, so mail for any destination is accepted: where local_transport and"},
		{name: "the accounts, kept", main: own},
		{name: "a pattern, sent on", main: "mydestination = pcre:/etc/postfix/d\nlocal_recipient_maps =\n" + on, review: "mydestination has a pcre table"},
		{name: "a pattern, kept", main: "mydestination = pcre:/etc/postfix/d\nlocal_recipient_maps =\n"},
		{name: "the default, sent on", main: "local_recipient_maps =\n" + on},
		{name: "the default as it is written", main: "mydestination = $myhostname, localhost.$mydomain, localhost\nlocal_recipient_maps =\n" + on},
		{name: "a file that is not there", main: "mydestination = /etc/mailname, localhost\n" + on, unknown: "mydestination names a file that cannot be read"},
		{name: "such a file, kept", main: "mydestination = /etc/mailname, localhost\n"},
		{name: "no local mail", main: "mydestination =\nlocal_transport = error:no local mail\n"},
		{name: "trivial-rewrite has the transport", main: own + "local_recipient_maps =\n", master: "rewrite unix - - y - - trivial-rewrite -o local_transport=smtp:\n", review: "mydestination has every domain, so mail"},
		{name: "trivial-rewrite has the domains", master: "rewrite unix - - y - - trivial-rewrite -o mydestination=static:all -o local_transport=smtp:\n", unknown: "/etc/postfix/master.cf:1: the rewrite service overrides mydestination"},

		{name: "the accounts, which are not asked", main: own + on + "smtpd_reject_unlisted_recipient = no\n", problem: sent + ", so mail"},
		{name: "the accounts, which are not asked, kept", main: own + "smtpd_reject_unlisted_recipient = no\n", review: "mydestination has every domain, so mail"},
		{name: "aliases for everyone", main: own + on + "alias_maps = static:x\n", problem: sent + ", so mail"},
		{name: "the default as it is written, kept", main: own + "local_recipient_maps = proxy:unix:passwd.byname $alias_maps\n"},
		{name: "a table that is not followed, kept", main: own + "local_recipient_maps = pcre:/etc/postfix/r\n", review: "mydestination has every domain, so mail"},
		{name: "the accounts, a transport that is not followed", main: own + "local_transport = $default_transport\n", review: "mydestination has every domain, so mail"},
		{name: "the accounts, trivial-rewrite has the transport", main: own, master: "rewrite unix - - y - - trivial-rewrite -o local_transport=smtp:\n", review: "mydestination has every domain, so mail"},
		{name: "trivial-rewrite has another name", main: "mydestination = $myhostname, localhost\n", master: "rewrite unix - - y - - trivial-rewrite -o myhostname=a.example\n"},

		{name: "relayed for the recipients of a table", main: relay + listed, review: some},
		{name: "for everyone, an empty list", main: relay + "relay_recipient_maps =\n", problem: open},
		{name: "for everyone, a table with everyone", main: relay + "relay_recipient_maps = static:x\n", problem: open},
		{name: "a list that is not asked", main: relay + listed + "smtpd_reject_unlisted_recipient = no\n", problem: open},
		{name: "a list that a restriction asks", main: relay + listed + "smtpd_reject_unlisted_recipient = no\nsmtpd_recipient_restrictions = reject_unlisted_recipient\n", review: some},
		{name: "in any case", main: relay + listed + "smtpd_reject_unlisted_recipient = NO\nsmtpd_recipient_restrictions = Reject_Unlisted_Recipient\n", review: some},
		{name: "a restriction that only logs", main: relay + listed + "smtpd_reject_unlisted_recipient = no\nsmtpd_recipient_restrictions = warn_if_reject reject_unlisted_recipient\n", problem: open},
		{name: "a restriction that comes too late", main: relay + listed + "smtpd_reject_unlisted_recipient = no\nsmtpd_recipient_restrictions = permit_auth_destination, reject_unlisted_recipient\n", problem: open},
		{name: "a check that is turned off", main: relay + listed + "receive_override_options = no_header_body_checks, no_unknown_recipient_checks\n", problem: open},
		{name: "a list that is another, empty one", main: relay + "relay_recipient_maps = $virtual_mailbox_maps\n", problem: open},
		{name: "a list that is another one", main: relay + "relay_recipient_maps = $all\nall = pgsql:/etc/postfix/r.cf\n", review: some},
		{name: "a service that turns the check off", main: relay + listed, master: smtpd + "a inet n - y - - smtpd -o receive_override_options=no_unknown_recipient_checks\n", problem: "the a service: " + open},
		{name: "named domains and recipients", main: "relay_domains = example.net\n" + listed},
		{name: "virtual recipients that are not asked", main: "virtual_mailbox_domains = static:all\nvirtual_transport = smtp:\nvirtual_mailbox_maps = hash:/etc/postfix/v\nsmtpd_reject_unlisted_recipient = no\n",
			problem: "virtual_mailbox_domains has every domain and virtual_transport sends the mail on, so mail"},
		{name: "a service without the list", main: relay + listed, master: "smtp inet n - y - - smtpd -o relay_recipient_maps=\n", problem: "the smtp service: " + open},
		{name: "a service that does not ask it", main: relay + listed, master: smtpd + "a inet n - y - - smtpd -o smtpd_reject_unlisted_recipient=no\n", problem: "the a service: " + open},
		{name: "a filter that hands the mail back", main: relay + listed, master: smtpd + "127.0.0.1:10025 inet n - y - - smtpd -o relay_recipient_maps= -o local_recipient_maps= -o smtpd_relay_restrictions=permit_mynetworks,reject\n", review: some},
		{name: "the same with named domains", main: "relay_domains = example.net\n" + listed, master: smtpd + "127.0.0.1:10025 inet n - y - - smtpd -o relay_recipient_maps= -o local_recipient_maps=\n"},
	} {
		f := postfixFacts(t, postfixConf("mynetworks = 127.0.0.0/8\n"+tt.main).AddFile(postfixMasterCF, tt.master, 0o644, 0, 0))
		p := f.Value.(*Postfix)
		for _, c := range []struct{ what, got, want string }{
			{"problems", strings.Join(p.RelayProblems, "\n"), tt.problem}, {"review", strings.Join(p.RelayReview, "\n"), tt.review}, {"unknown", strings.Join(f.Skipped, "\n"), tt.unknown},
		} {
			// What main.cf has asks for a review too, which is with what is skipped when a service is open.
			if c.what == "unknown" && strings.HasPrefix(tt.problem, "the ") && c.got != "" {
				c.want = some
			}
			if !strings.HasPrefix(c.got, c.want) || (c.got == "") != (c.want == "") || strings.Contains(c.got, "\n") {
				t.Errorf("%s: %s %q, want %q", tt.name, c.what, c.got, c.want)
			}
		}
	}
}
