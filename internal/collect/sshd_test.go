package collect

import (
	"context"
	"io/fs"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// A Debian 12 style configuration: drop-in directory included first, a
// Match block at the end.
func sshdFixture() *hostfs.MemFS {
	return hostfs.NewMemFS().
		AddFile("/usr/sbin/sshd", "", 0o755, 0, 0).
		AddFile("/etc/ssh/sshd_config", `Include /etc/ssh/sshd_config.d/*.conf
# PermitRootLogin prohibit-password
PermitRootLogin yes
PasswordAuthentication=no
AllowUsers alice
AllowUsers bob
UsePAM yes

Match Address 10.0.0.0/8
    PermitRootLogin Yes
    X11Forwarding no
`, 0o644, 0, 0).
		AddFile("/etc/ssh/sshd_config.d/50-hardening.conf", "PermitRootLogin no\nMaxAuthTries 3\n", 0o644, 0, 0)
}

// sshdT is what `sshd -T` prints for that configuration (trimmed).
const sshdT = `port 22
permitrootlogin no
maxauthtries 3
passwordauthentication no
pubkeyauthentication yes
allowusers alice
allowusers bob
usepam yes
x11forwarding no
`

func TestSSHDLive(t *testing.T) {
	h := hostfs.NewTestHost(sshdFixture(), hostfs.RecordedRunner{"sshd -T": {Stdout: sshdT}}, true)
	f, err := sshdCollector{}.Collect(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	s := f.Value.(*SSHD)
	want := map[string]facts.Setting{
		// The drop-in is read first, so its value wins over the main file.
		"permitrootlogin":        {Value: "no", Explicit: true, Source: "/etc/ssh/sshd_config.d/50-hardening.conf:1"},
		"maxauthtries":           {Value: "3", Explicit: true, Source: "/etc/ssh/sshd_config.d/50-hardening.conf:2"},
		"passwordauthentication": {Value: "no", Explicit: true, Source: "/etc/ssh/sshd_config:4"},
		"pubkeyauthentication":   {Value: "yes", Source: "sshd -T (default)"},
		"allowusers":             {Value: "alice bob", Explicit: true, Source: "/etc/ssh/sshd_config:5"},
	}
	if !s.Present || !f.Complete {
		t.Fatalf("present %v complete %v", s.Present, f.Complete)
	}
	for k, w := range want {
		if s.Config[k] != w {
			t.Errorf("%s = %+v, want %+v", k, s.Config[k], w)
		}
	}
	if len(s.Match) != 1 {
		t.Fatalf("match blocks = %+v", s.Match)
	}
	m := s.Match[0]
	if m.Criteria != "Address 10.0.0.0/8" || m.Source != "/etc/ssh/sshd_config:9" ||
		m.Settings["permitrootlogin"].Value != "yes" || m.Settings["x11forwarding"].Value != "no" {
		t.Errorf("match = %+v", m)
	}
}

// On a mounted root no command runs: only explicit values are known, and
// defaults stay unknown (absent).
func TestSSHDMountedRoot(t *testing.T) {
	f, err := sshdCollector{}.Collect(context.Background(), hostfs.NewTestHost(sshdFixture(), nil, false))
	if err != nil {
		t.Fatal(err)
	}
	s := f.Value.(*SSHD)
	if s.Config["permitrootlogin"].Value != "no" || !s.Config["permitrootlogin"].Explicit {
		t.Errorf("permitrootlogin = %+v", s.Config["permitrootlogin"])
	}
	if _, ok := s.Config["pubkeyauthentication"]; ok {
		t.Error("a default must stay unknown without sshd -T")
	}
}

// OpenSSH 8.7 and later split values with argv_split: quotes group, and a
// word starting with # is a comment (reproduced with sshd -T on debian:12).
func TestSSHDValueSplitting(t *testing.T) {
	m := hostfs.NewMemFS().AddFile("/etc/ssh/sshd_config",
		"PermitRootLogin no   # KISA U-01\nUsePAM 'yes'\nBanner \"/etc/issue net\" # quoted path\nAllowUsers alice bob#2\nMatch User admin\n  PermitRootLogin no # also here\n", 0o644, 0, 0)
	f, err := sshdCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	s := f.Value.(*SSHD)
	for key, want := range map[string]string{"permitrootlogin": "no", "usepam": "yes", "banner": "/etc/issue net", "allowusers": "alice bob#2"} {
		if s.Config[key].Value != want {
			t.Errorf("%s = %q, want %q", key, s.Config[key].Value, want)
		}
	}
	if len(s.Match) != 1 || s.Match[0].Settings["permitrootlogin"].Value != "no" {
		t.Errorf("match = %+v", s.Match)
	}
}

func TestSSHDNotInstalled(t *testing.T) {
	f, err := sshdCollector{}.Collect(context.Background(), hostfs.NewTestHost(hostfs.NewMemFS(), nil, true))
	if err != nil || f.Value.(*SSHD).Present {
		t.Errorf("no sshd: %+v, %v", f.Value, err)
	}
}

// A server that has not started yet has no host keys, or no privilege
// separation directory, and sshd -T refuses to print: the explicit values of the
// files still count, and the defaults stay unknown.
func TestSSHDNeverStarted(t *testing.T) {
	for _, stderr := range []string{
		"sshd: no hostkeys available -- exiting.",
		"Missing privilege separation directory: /run/sshd",
	} {
		h := hostfs.NewTestHost(sshdFixture(), hostfs.RecordedRunner{"sshd -T": {ExitCode: 255, Stderr: stderr}}, true)
		f, err := sshdCollector{}.Collect(context.Background(), h)
		if err != nil {
			t.Fatalf("%q: %v", stderr, err)
		}
		s := f.Value.(*SSHD)
		if s.Config["permitrootlogin"].Value != "no" || !s.Config["permitrootlogin"].Explicit || !f.Complete {
			t.Errorf("%q: permitrootlogin = %+v, complete %v", stderr, s.Config["permitrootlogin"], f.Complete)
		}
		if _, ok := s.Config["pubkeyauthentication"]; ok {
			t.Errorf("%q: a default must stay unknown without sshd -T", stderr)
		}
	}
}

// Any other failure of sshd -T (an invalid configuration, a crash) fails the
// collector: its output would have decided the values.
func TestSSHDCommandFailure(t *testing.T) {
	for _, stderr := range []string{
		"/etc/ssh/sshd_config line 3: Bad configuration option: Foo",
		"sshd: Could not load host key: /etc/ssh/ssh_host_rsa_key",
	} {
		h := hostfs.NewTestHost(sshdFixture(), hostfs.RecordedRunner{"sshd -T": {ExitCode: 255, Stderr: stderr}}, true)
		if _, err := (sshdCollector{}).Collect(context.Background(), h); err == nil {
			t.Errorf("%q: a failing sshd -T must fail the collector, not fall back to guesses", stderr)
		}
	}
}

func TestSSHDUnreadableInclude(t *testing.T) {
	m := sshdFixture().SetError("/etc/ssh/sshd_config.d", fs.ErrPermission)
	f, err := sshdCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	// The unreadable drop-in could set anything: the facts are incomplete.
	if f.Complete || len(f.Skipped) == 0 {
		t.Errorf("complete %v, skipped %v", f.Complete, f.Skipped)
	}
}

// An included file's Match block ends with the file, as in sshd; hidden
// files are not included.
func TestSSHDIncludeScope(t *testing.T) {
	m := hostfs.NewMemFS().
		AddFile("/usr/sbin/sshd", "", 0o755, 0, 0).
		AddFile("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nUsePAM yes\n", 0o644, 0, 0).
		AddFile("/etc/ssh/sshd_config.d/10-sftp.conf", "Match Group sftponly\n    ForceCommand internal-sftp\n", 0o644, 0, 0).
		AddFile("/etc/ssh/sshd_config.d/.05-disabled.conf", "PermitRootLogin yes\n", 0o644, 0, 0)
	f, err := sshdCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	s := f.Value.(*SSHD)
	if s.Config["permitrootlogin"].Value != "no" || s.Config["usepam"].Value != "yes" {
		t.Errorf("global config = %+v", s.Config)
	}
	if len(s.Match) != 1 || len(s.Match[0].Settings) != 1 {
		t.Errorf("match = %+v", s.Match)
	}
}

// A keyword renamed by OpenSSH is stored under the name sshd -T prints.
func TestSSHDKeywordAliases(t *testing.T) {
	m := hostfs.NewMemFS().AddFile("/usr/sbin/sshd", "", 0o755, 0, 0).
		AddFile("/etc/ssh/sshd_config", "ChallengeResponseAuthentication no\nPubkeyAcceptedKeyTypes ssh-ed25519\n", 0o644, 0, 0)
	f, err := sshdCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	s := f.Value.(*SSHD)
	if v := s.Config["kbdinteractiveauthentication"]; v.Value != "no" || !v.Explicit {
		t.Errorf("kbdinteractiveauthentication = %+v", v)
	}
	if v := s.Config["pubkeyacceptedalgorithms"]; v.Value != "ssh-ed25519" || !v.Explicit {
		t.Errorf("pubkeyacceptedalgorithms = %+v", v)
	}
}

// How sshd reads a line, as OpenSSH 8.0 (Rocky Linux 8), 8.9, 9.6 and 10.2 do
// with these files (sshd -T -C user=root). In each, the file that a Match
// block includes allows root logins, or the line itself does.
func TestSSHDIncludeForms(t *testing.T) {
	const pass, fail, unsure = engine.StatusPass, engine.StatusFail, engine.StatusError
	const match = "Match user root\n  "
	e := builtinEngine(t)
	for name, tc := range map[string]struct {
		lines            string
		now, old, either engine.Status // OpenSSH 8.7 and later, before it, and not known (a mounted root)
	}{
		"plain":                 {match + `Include /etc/ssh/a.conf`, fail, fail, fail},
		"double quotes":         {match + `Include "/etc/ssh/a b/x.conf"`, fail, fail, fail},
		"single quotes":         {match + `Include '/etc/ssh/a b/x.conf'`, fail, pass, unsure},
		"an escaped space":      {match + `Include /etc/ssh/a\ b/x.conf`, fail, unsure, unsure},
		"quotes inside a word":  {match + `Include /etc/ssh/"a b"/*.conf`, fail, pass, unsure},
		"with a comment":        {match + `Include "/etc/ssh/a b/x.conf" # why`, fail, fail, fail},
		"=":                     {match + `Include="/etc/ssh/a b/x.conf"`, fail, fail, fail},
		"relative":              {match + `Include "a b/x.conf"`, fail, fail, fail},
		"the second":            {match + `Include /none "a b/x.conf"`, fail, fail, fail},
		"an escaped *":          {match + `Include "/etc/ssh/s\*r.conf"`, fail, fail, fail},
		"[!x]":                  {match + `Include /etc/ssh/a[!c]b.conf`, fail, fail, fail},
		"[^x]":                  {match + `Include /etc/ssh/a[^c]b.conf`, fail, fail, fail},
		"a file with a slash":   {match + `Include /etc/ssh/a.conf/`, pass, pass, pass},
		"a directory":           {match + `Include /etc/ssh/sub`, pass, pass, pass},
		".. after nothing":      {match + `Include /etc/ssh/none/../a.conf`, pass, pass, pass},
		".. after a pattern":    {match + `Include /etc/ssh/s*/../a.conf`, unsure, unsure, unsure},
		"a value not closed":    {match + `PermitRootLogin "no`, unsure, pass, unsure}, // the old one refuses it,
		"a value with a #":      {match + `PermitRootLogin no#x`, fail, pass, unsure},
		"a class":               {match + `Include /etc/ssh/a[[:punct:]]b.conf`, unsure, unsure, unsure},
		"[ not closed":          {match + `Include /etc/ssh/a[b.conf`, unsure, unsure, unsure},
		"# in a word":           {match + `Include /etc/ssh/a.conf#x`, pass, fail, unsure},
		"~ is not a home":       {match + `Include ~/t.conf`, fail, fail, fail},
		".. after a directory":  {match + `Include /etc/ssh/sub/../a.conf`, fail, fail, fail},
		".. after a link":       {match + `Include /etc/ssh/link/../up.conf`, unsure, unsure, unsure},
		"a quoted Include":      {match + `"Include" /etc/ssh/a.conf`, fail, fail, fail},
		"a quoted keyword":      {match + `"PermitRootLogin" yes`, fail, fail, fail},
		"= before the keyword":  {match + `= PermitRootLogin yes`, fail, fail, fail},
		"a quoted Match":        {"\"Match\" user root\nPermitRootLogin yes", fail, fail, fail},
		"a quote not closed":    {match + `Include "/etc/ssh/a b/x.conf`, unsure, unsure, unsure},
		"an empty argument":     {match + `Include "" /etc/ssh/none`, unsure, unsure, unsure},
		"no argument":           {match + `Include`, unsure, unsure, unsure},
		"nothing there":         {match + `Include "/etc/ssh/none/*.conf" # it's (fine)`, pass, pass, pass},
		"a commented-out line":  {match + `  #Include /etc/ssh/a.conf`, pass, pass, pass},
		"a hidden file by name": {match + `Include "/etc/ssh/a b/.h.conf"`, fail, fail, fail},
	} {
		t.Run(name, func(t *testing.T) {
			for version, want := range map[string]engine.Status{"now": tc.now, "old": tc.old, "": tc.either} {
				m := hostfs.NewMemFS().AddFile("/usr/sbin/sshd", "", 0o755, 0, 0).
					AddFile("/etc/ssh/sshd_config", "PermitRootLogin no\n"+tc.lines+"\n", 0o600, 0, 0).
					AddDir("/etc/ssh/sub/d", 0o755, 0, 0).AddSymlink("/etc/ssh/link", "/etc/ssh/sub/d")
				for _, file := range []string{"/etc/ssh/a b/x.conf", "/etc/ssh/a b/.h.conf", "/etc/ssh/a.conf", "/etc/ssh/a-b.conf", "/etc/ssh/acb.conf", "/etc/ssh/s*r.conf", "/etc/ssh/sub/up.conf", "/~/t.conf"} {
					m.AddFile(file, "PermitRootLogin yes\n", 0o600, 0, 0)
				}
				out := "permitrootlogin no\n"
				if version == "old" {
					out += "challengeresponseauthentication no\n"
				}
				h := hostfs.NewTestHost(m, hostfs.RecordedRunner{"sshd -T": {Stdout: out}}, true)
				if version == "" {
					h = hostfs.NewTestHost(m, nil, false)
				}
				if c := scanChecks(t, e, h)["ssh.match-permit-root-login"]; c.Status != want {
					t.Errorf("version %q: %s, want %s (%s)", version, c.Status, want, c.Reason)
				}
			}
		})
	}
}

// An -o option is read as a line of the file is.
func TestSSHDOptionQuotes(t *testing.T) {
	for line, want := range map[string]string{
		`"PermitRootLogin" yes`:  "yes",
		`= PermitRootLogin=yes`:  "yes",
		`PermitRootLogin 'yes'`:  "yes",
		`PermitRootLogin yes #x`: "yes",
		`PermitRootLogin "yes`:   "",
		`"PermitRootLogin yes`:   "",
	} {
		o := sshdOptions{set: map[string]facts.Setting{}, unknown: map[string]string{}}
		problem := o.setting(commandArg{text: line, open: -1})
		if got := o.set["permitrootlogin"].Value; got != want || (problem == "") != (want != "") {
			t.Errorf("%s: %q, want %q (%s)", line, got, want, problem)
		}
	}
}
