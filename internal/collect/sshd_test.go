package collect

import (
	"context"
	"io/fs"
	"slices"
	"strings"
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
	t.Parallel()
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

// The global lines that the server does not use because an earlier one has another value.
func TestSSHDOverridden(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/ssh/sshd_config", `Include /etc/ssh/sshd_config.d/*.conf
X11Forwarding yes
PermitRootLogin NO
ClientAliveInterval 10m
LoginGraceTime 2m
Port 22
Port 2222
#MaxAuthTries 9
Match User bob
  X11Forwarding yes
  X11Forwarding no
  MaxAuthTries 5
`, 0o644, 0, 0).
		AddFile("/etc/ssh/sshd_config.d/10-a.conf", "X11Forwarding no\nPermitRootLogin no\nMaxAuthTries 3\nClientAliveInterval 600\nLoginGraceTime 1m\n", 0o644, 0, 0).
		AddFile("/etc/ssh/sshd_config.d/20-b.conf", "MaxAuthTries 4\nX11Forwarding no\n", 0o644, 0, 0)
	f, err := sshdCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	want := []SSHDOverridden{
		{Keyword: "maxauthtries", Value: "4", Source: "/etc/ssh/sshd_config.d/20-b.conf:1"},
		{Keyword: "x11forwarding", Value: "yes", Source: "/etc/ssh/sshd_config:2"},
		{Keyword: "logingracetime", Value: "2m", Source: "/etc/ssh/sshd_config:5"},
	}
	if got := f.Value.(*SSHD).Overridden; !slices.Equal(got, want) {
		t.Errorf("overridden = %+v, want %+v", got, want)
	}
}

// On a mounted root no command runs: only explicit values are known, and
// defaults stay unknown (absent).
func TestSSHDMountedRoot(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
	f, err := sshdCollector{}.Collect(context.Background(), hostfs.NewTestHost(hostfs.NewMemFS(), nil, true))
	if err != nil || f.Value.(*SSHD).Present {
		t.Errorf("no sshd: %+v, %v", f.Value, err)
	}
}

// A server that is not started, as one with a socket before the first login
// (Ubuntu 24.04), has no privilege separation directory, or no host keys, and
// sshd -T refuses to print. sshd -G prints the same without them (reproduced
// with OpenSSH 9.6, 9.9, 10.0 and 10.2). Before 9.3 there is none: the explicit
// values of the files still count, and the defaults stay unknown.
func TestSSHDNotStarted(t *testing.T) {
	t.Parallel()
	const usage = "unknown option -- G\nOpenSSH_9.2p1 Debian-2+deb12u10, OpenSSL 3.0.22 25 Aug 2026\nusage: sshd [-46DdeiqTtV] [-C connection_spec]\n"
	const defaults = "passwordauthentication yes\nkbdinteractiveauthentication no\npermitemptypasswords no\nciphers aes256-ctr\nmacs hmac-sha2-512\nkexalgorithms curve25519-sha256\n"
	const pass, fail, unsure = engine.StatusPass, engine.StatusFail, engine.StatusError
	const missing, noKeys = "Missing privilege separation directory: /run/sshd\r\n", "sshd: no hostkeys available -- exiting.\r\n"
	e := builtinEngine(t)
	for name, tc := range map[string]struct {
		refusal string // of sshd -T
		print   hostfs.Recorded
		config  string
		// of the checks for root logins, empty passwords and algorithms
		root, empty, weak engine.Status
		reason            string // of the check for algorithms
	}{
		"sshd -G, root allowed":       {missing, hostfs.Recorded{Stdout: "permitrootlogin prohibit-password\n" + defaults}, "", fail, pass, pass, ""},
		"sshd -G, root not allowed":   {missing, hostfs.Recorded{Stdout: "permitrootlogin no\n" + defaults}, "PermitRootLogin no\n", pass, pass, pass, ""},
		"sshd -G, no host keys":       {noKeys, hostfs.Recorded{Stdout: "permitrootlogin yes\n" + defaults}, "", fail, pass, pass, ""},
		"sshd -G, a bad file":         {missing, hostfs.Recorded{ExitCode: 255, Stderr: "/etc/ssh/sshd_config line 1: invalid quotes"}, "Banner \"x\n", unsure, unsure, unsure, "sshd -G exited with 255: /etc/ssh/sshd_config line 1: invalid quotes"},
		"no sshd -G, nothing set":     {missing, hostfs.Recorded{ExitCode: 1, Stderr: usage}, "", unsure, unsure, unsure, "is not started and its directory /run/sshd is not there: start the server and scan again"},
		"no sshd -G, root allowed":    {missing, hostfs.Recorded{ExitCode: 1, Stderr: usage}, "PermitRootLogin yes\n", fail, unsure, unsure, "/run/sshd"},
		"no sshd -G, all is set":      {noKeys, hostfs.Recorded{ExitCode: 1, Stderr: usage}, "PermitRootLogin no\nPermitEmptyPasswords no\nCiphers aes256-ctr\nMACs hmac-sha2-512\nKexAlgorithms curve25519-sha256\n", pass, pass, pass, ""},
		"no sshd -G and no host keys": {noKeys, hostfs.Recorded{ExitCode: 1, Stderr: usage}, "PermitRootLogin no\n", pass, unsure, unsure, "has no host keys, which its first start makes"},
	} {
		t.Run(name, func(t *testing.T) {
			m := hostfs.NewMemFS().AddFile("/usr/sbin/sshd", "", 0o755, 0, 0).AddFile("/etc/ssh/sshd_config", tc.config, 0o644, 0, 0)
			got := scanChecks(t, e, hostfs.NewTestHost(m, hostfs.RecordedRunner{"sshd -T": {ExitCode: 255, Stderr: tc.refusal}, "sshd -G": tc.print}, true))
			for ref, want := range map[string]engine.Status{"ssh.permit-root-login": tc.root, "ssh.permit-empty-passwords": tc.empty, "ssh.weak-algorithms": tc.weak} {
				if c := got[ref]; c.Status != want {
					t.Errorf("%s = %s, want %s (%s)", ref, c.Status, want, c.Reason)
				}
			}
			if c := got["ssh.weak-algorithms"]; !strings.Contains(c.Reason, tc.reason) {
				t.Errorf("reason %q, want %q", c.Reason, tc.reason)
			}
			if c := got["ssh.permit-empty-passwords"]; c.Status == pass && tc.print.ExitCode == 0 && c.Evidence[0].Source != "sshd -G (default)" {
				t.Errorf("evidence %+v", c.Evidence)
			}
		})
	}
}

// Any other failure of sshd -T (an invalid configuration, a crash) fails the
// collector: its output would have decided the values.
func TestSSHDCommandFailure(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

// The reason names what applies: to the user, to the server, and to the fact.
func TestSSHDNotStartedReasons(t *testing.T) {
	t.Parallel()
	const note = "sshd -T does not tell the defaults"
	e := builtinEngine(t)
	for name, tc := range map[string]struct {
		change func(*hostfs.MemFS)
		want   string // in the reason of the check for empty passwords
		note   bool
	}{
		"no keys": {func(*hostfs.MemFS) {}, "start the server and scan again", true},
		"keys that cannot be read": {func(m *hostfs.MemFS) {
			m.AddFile("/etc/ssh/ssh_host_rsa_key", "", 0o600, 0, 0)
		}, "run vmsctl as root", true},
		"another program is the server": {func(m *hostfs.MemFS) {
			m.AddFile("/opt/sbin/sshd", "", 0o755, 0, 0)
			m.AddFile(unitDir+"ssh.service", "", 0o644, 0, 0) // masked
			enable(m, "own.service", "[Service]\nExecStart=/opt/sbin/sshd -D -f /etc/ssh/sshd_config\n")
		}, "its default is not known", false},
		"two servers": {func(m *hostfs.MemFS) {
			m.AddFile("/etc/default/ssh", "SSHD_OPTS=-oPermitEmptyPasswords=no\n", 0o644, 0, 0)
			enable(m, "ssh2.service", secondUnit+"\n")
		}, "and a default that is not known)", true},
	} {
		t.Run(name, func(t *testing.T) {
			h := sshdHost(t, "ubuntu-22.04", func(m *hostfs.MemFS) {
				m.AddFile("/etc/os-release", "ID=ubuntu\nVERSION_ID=20.04\n", 0o644, 0, 0) // whose defaults are not in sshdDefaults
				tc.change(m)
			})
			h = hostfs.NewTestHost(h.FS, hostfs.RecordedRunner{"sshd -T": {ExitCode: 1, Stderr: "sshd: no hostkeys available -- exiting."}}, true)
			c := scanChecks(t, e, h)["ssh.permit-empty-passwords"]
			if c.Status != engine.StatusError || !strings.Contains(c.Reason, tc.want) || strings.Contains(c.Reason, note) != tc.note {
				t.Errorf("%s: %s", c.Status, c.Reason)
			}
		})
	}
}

// An -o option is read as a line of the file is.
func TestSSHDOptionQuotes(t *testing.T) {
	t.Parallel()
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
