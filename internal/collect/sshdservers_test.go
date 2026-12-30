package collect

import (
	"io/fs"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
	"github.com/with-developer/vmsctl/profiles"
	builtin "github.com/with-developer/vmsctl/rules"
)

// sshdHost is a captured distribution whose files forbid root logins and
// passwords, with what its `sshd -T` prints for them.
func sshdHost(t *testing.T, distro string, change func(*hostfs.MemFS)) *hostfs.Host {
	t.Helper()
	out, err := os.ReadFile("testdata/sshd/" + distro + ".sshd-T.txt")
	if err != nil {
		t.Fatal(err)
	}
	m := fixtureFS(t, "sshd/"+distro).
		AddFile("/usr/sbin/sshd", "", 0o755, 0, 0).
		AddFile("/etc/os-release", "ID="+strings.Split(distro, "-")[0]+"\nVERSION_ID=\""+strings.Split(distro, "-")[1]+"\"\n", 0o644, 0, 0)
	config, err := m.ReadFile("/etc/ssh/sshd_config")
	if err != nil {
		t.Fatal(err)
	}
	m.AddFile("/etc/ssh/sshd_config", "PermitRootLogin no\nPasswordAuthentication no\n"+string(config), 0o600, 0, 0)
	if change != nil {
		change(m)
	}
	lines := strings.Split(string(out), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "permitrootlogin ") || strings.HasPrefix(l, "passwordauthentication ") {
			lines[i] = strings.Fields(l)[0] + " no"
		}
	}
	return hostfs.NewTestHost(m, hostfs.RecordedRunner{"sshd -T": {Stdout: strings.Join(lines, "\n")}}, true)
}

func sshdFacts(t *testing.T, h *hostfs.Host) (*SSHD, engine.Facts) {
	t.Helper()
	f, err := sshdCollector{}.Collect(t.Context(), h)
	if err != nil {
		t.Fatal(err)
	}
	return f.Value.(*SSHD), f
}

const (
	unitDir    = "/etc/systemd/system/"
	altConfig  = "/etc/ssh/alt.conf"
	secondUnit = "[Service]\nExecStart=/usr/sbin/sshd -D -p 2222 "
)

func enable(m *hostfs.MemFS, unit, text string) {
	m.AddFile(unitDir+unit, text, 0o644, 0, 0).AddSymlink(unitDir+"multi-user.target.wants/"+unit, unitDir+unit)
}

// The verdicts of two checks for the ways to start a server whose files are
// fine. Each was reproduced on the distribution with systemd running.
func TestSSHDStartVerdicts(t *testing.T) {
	t.Parallel()
	e := builtinEngine(t)
	const pass, fail, unsure = engine.StatusPass, engine.StatusFail, engine.StatusError
	options := func(file, text string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile(file, text, 0o644, 0, 0) }
	}
	const ubuntu, rocky = "ubuntu-22.04", "rocky-8"
	tests := map[string]struct {
		distro   string
		change   func(*hostfs.MemFS)
		root, pw engine.Status
		source   string // in the evidence of the root login check
	}{
		"stock, Ubuntu 22.04":  {ubuntu, nil, pass, pass, "/etc/ssh/sshd_config:1"},
		"stock, Ubuntu 26.04":  {"ubuntu-26.04", nil, pass, pass, "/etc/ssh/sshd_config:1"},
		"stock, Rocky Linux 8": {rocky, nil, pass, pass, "/etc/ssh/sshd_config:1"},

		"SSHD_OPTS":                      {ubuntu, options("/etc/default/ssh", "# x\nSSHD_OPTS=\"-o PermitRootLogin=yes -oPasswordAuthentication=yes\"\n"), fail, fail, "/etc/default/ssh:2"},
		"OPTIONS":                        {rocky, options("/etc/sysconfig/sshd", "OPTIONS=\"-oPermitRootLogin=yes\"\n"), fail, pass, "/etc/sysconfig/sshd:1"},
		"a harmless option":              {ubuntu, options("/etc/default/ssh", "SSHD_OPTS=-4\n"), pass, pass, "/etc/ssh/sshd_config:1"},
		"a stricter option":              {rocky, options("/etc/sysconfig/sshd", "OPTIONS='-o PermitRootLogin=no'\n"), pass, pass, "/etc/sysconfig/sshd:1"},
		"an option that is not known":    {ubuntu, options("/etc/default/ssh", "SSHD_OPTS=-Z\n"), unsure, unsure, ""},
		"a variable that cannot be read": {ubuntu, func(m *hostfs.MemFS) { m.SetError("/etc/default/ssh", fs.ErrPermission) }, unsure, unsure, ""},

		"a drop-in with -f": {ubuntu, func(m *hostfs.MemFS) {
			m.AddFile(unitDir+"ssh.service.d/x.conf", "[Service]\nExecStart=\nExecStart=/usr/sbin/sshd -D -f "+altConfig+"\n", 0o644, 0, 0).
				AddFile(altConfig, "PermitRootLogin yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n", 0o600, 0, 0)
		}, fail, pass, altConfig + ":1"},
		"-f with a file that is fine": {ubuntu, func(m *hostfs.MemFS) {
			m.AddFile("/etc/default/ssh", "SSHD_OPTS=-f"+altConfig+"\n", 0o644, 0, 0).
				AddFile(altConfig, "PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n", 0o600, 0, 0)
		}, pass, pass, altConfig + ":1"},
		"-f with a missing file":  {ubuntu, options("/etc/default/ssh", "SSHD_OPTS=-f"+altConfig+"\n"), unsure, unsure, ""},
		"-f with a relative path": {ubuntu, options("/etc/default/ssh", "SSHD_OPTS=-falt.conf\n"), unsure, unsure, ""},

		"a second server with another file": {ubuntu, func(m *hostfs.MemFS) {
			m.AddFile(altConfig, "PermitRootLogin yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n", 0o600, 0, 0)
			enable(m, "ssh2.service", secondUnit+"-f "+altConfig+"\n")
		}, unsure, pass, ""}, // they agree on passwords
		"a second server that is as strict": {ubuntu, func(m *hostfs.MemFS) { enable(m, "ssh2.service", secondUnit+"\n") }, pass, pass, "/etc/ssh/sshd_config:1"},
		"two servers that both allow it": {ubuntu, func(m *hostfs.MemFS) {
			m.AddFile("/etc/default/ssh", "SSHD_OPTS=-oPermitRootLogin=yes\n", 0o644, 0, 0)
			enable(m, "ssh2.service", secondUnit+"-o 'PermitRootLogin yes'\n")
		}, fail, pass, "/etc/default/ssh:1"},
		"an unreadable unit": {ubuntu, func(m *hostfs.MemFS) {
			enable(m, "ssh2.service", secondUnit)
			m.SetError(unitDir+"ssh2.service", fs.ErrPermission)
		}, unsure, unsure, ""},
		"an unreadable unit that is not enabled": {ubuntu, func(m *hostfs.MemFS) {
			m.AddFile(unitDir+"ssh2.service", secondUnit, 0o600, 0, 0).SetError(unitDir+"ssh2.service", fs.ErrPermission)
		}, pass, pass, "/etc/ssh/sshd_config:1"},
		"a second server that is not enabled": {ubuntu, func(m *hostfs.MemFS) {
			m.AddFile(unitDir+"ssh2.service", secondUnit+"-o PermitRootLogin=yes\n", 0o644, 0, 0)
		}, pass, pass, "/etc/ssh/sshd_config:1"},
		"a second server under another name": {ubuntu, func(m *hostfs.MemFS) {
			m.AddSymlink("/usr/sbin/sshd-second", "sshd")
			enable(m, "second.service", "[Service]\nExecStart=/usr/sbin/sshd-second -D -p 2222 -o PermitRootLogin=yes -oPasswordAuthentication=yes\n")
		}, unsure, unsure, ""},
		"a second server through a shell": {ubuntu, func(m *hostfs.MemFS) {
			enable(m, "x.service", "[Service]\nExecStart=/bin/sh -c 'exec /usr/sbin/sshd -D -oPermitRootLogin=yes'\n")
		}, unsure, unsure, ""},
		"a template's instance": {rocky, func(m *hostfs.MemFS) {
			m.AddFile(unitDir+"sshdx@.service", secondUnit+"-o PermitRootLogin=%i\n", 0o644, 0, 0).
				AddSymlink(unitDir+"multi-user.target.wants/sshdx@yes.service", unitDir+"sshdx@.service")
		}, unsure, pass, ""},
		"the socket's service": {ubuntu, func(m *hostfs.MemFS) {
			m.AddFile("/etc/default/ssh", "SSHD_OPTS=-oPermitRootLogin=yes\n", 0o644, 0, 0).
				AddFile(unitDir+"ssh.service", "", 0o644, 0, 0). // masked
				AddSymlink(unitDir+"sockets.target.wants/ssh.socket", "/lib/systemd/system/ssh.socket")
		}, fail, pass, "/etc/default/ssh:1"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := scanChecks(t, e, sshdHost(t, tc.distro, tc.change))
			for ref, want := range map[string]engine.Status{"ssh.permit-root-login": tc.root, "ssh.password-authentication": tc.pw} {
				if c := got[ref]; c.Status != want {
					t.Errorf("%s = %s, want %s (%s)", ref, c.Status, want, c.Reason)
				}
			}
			if c := got["ssh.permit-root-login"]; tc.source != "" && (len(c.Evidence) == 0 || c.Evidence[0].Source != tc.source) {
				t.Errorf("evidence %+v, want the source %s", c.Evidence, tc.source)
			}
		})
	}
}

// compiledBuiltins compiles the built-in checks once for the whole package: it takes far longer than a scan, and an engine
// has no state of its scans.
var compiledBuiltins = sync.OnceValues(func() (*engine.Engine, error) {
	content, err := engine.Load(builtin.FS, profiles.FS)
	if err != nil {
		return nil, err
	}
	return engine.New(content, All()...)
})

// builtinEngine scans with the built-in checks and all collectors. The tests share it.
func builtinEngine(t *testing.T) *engine.Engine {
	t.Helper()
	e, err := compiledBuiltins()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// scanChecks scans a host and returns the results of the checks by their id.
func scanChecks(t *testing.T, e *engine.Engine, h *hostfs.Host) map[string]engine.CheckResult {
	t.Helper()
	res, err := e.Scan(t.Context(), h, engine.Options{Profiles: []string{"kisa-2026", "essentials"}})
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]engine.CheckResult{}
	for _, c := range res.Checks {
		checks[c.Ref] = c
	}
	return checks
}

// parseSSHD reads options as sshd gets them from a unit; "?" stands for a
// value that is not known.
func parseSSHD(line string) (sshdOptions, bool, string) {
	var args []commandArg
	for _, a := range splitArgs(line, "/f:1") {
		if a.text == "''" {
			a.text = ""
		}
		a.open = strings.IndexByte(a.text, '?')
		args = append(args, a)
	}
	return parseSSHDOptions(args)
}

// The forms of options, and which one wins, as OpenSSH 8.9, 9.9 and 10.0 print
// with `sshd -T` for the same command line.
func TestSSHDOptionForms(t *testing.T) {
	t.Parallel()
	for line, want := range map[string]string{
		"":                                      "",
		"-D -e -4":                              "addressfamily=inet",
		"-De4":                                  "addressfamily=inet",
		"-o PermitRootLogin=yes":                "permitrootlogin=yes",
		"-oPermitRootLogin=yes":                 "permitrootlogin=yes",
		"-DoPermitRootLogin=Yes":                "permitrootlogin=yes",
		`-o "PermitRootLogin yes"`:              "permitrootlogin=yes",
		`-o "  permitrootlogin   =   yes "`:     "permitrootlogin=yes",
		`-o PERMITROOTLOGIN=without-password`:   "permitrootlogin=prohibit-password",
		"-oUsePAM=no -oUsePAM=yes":              "usepam=no", // the first one wins
		"-oAllowUsers=a -o 'AllowUsers b c'":    "allowusers=a b c",
		"-p 22 -p 2222 -o Port=1":               "port=22 2222",
		"-o Port=1 -p22":                        "port=22",
		"-oPort=1 -oPort=2":                     "port=1 2",
		"-q -oLogLevel=VERBOSE":                 "loglevel=QUIET",
		"-oLogLevel=VERBOSE -q":                 "loglevel=QUIET",
		"-d":                                    "loglevel=DEBUG",
		"-ddd":                                  "loglevel=DEBUG3",
		"-g 0 -oLoginGraceTime=60":              "logingracetime=0",
		"-g2m":                                  "logingracetime=120",
		"-oLoginGraceTime=1h30m":                "logingracetime=5400",
		"-oClientAliveInterval=5m":              "clientaliveinterval=300",
		"-h /k1 -h/k2":                          "hostkey=/k1 /k2",
		"-f /etc/a -f/etc/b":                    "file=/etc/b",
		"-u0 -b 1024 -k1 -C user=x -E /l -c /c": "",
		"-oChallengeResponseAuthentication=yes": "kbdinteractiveauthentication=yes",
		"-oPermitRootLogin=?":                   "permitrootlogin?",
		"-oPermitRootLogin=yes -oPermitRootLogin=?": "permitrootlogin=yes",
		"-oPermitRootLogin=? -oPermitRootLogin=no":  "permitrootlogin?",
		"-oAllowUsers=a -oAllowUsers=?":             "allowusers?",
		"-oAuthorizedKeysFile=?/k":                  "authorizedkeysfile=?/k", // tells one server from another
		"-oLoginGraceTime=5 -g?":                    "logingracetime?",

		"-t": "no server", "-T -oUsePAM=no": "no server", "-DG": "no server",

		"?":                     "an option that is not known at /f:1",
		"-?":                    "an option that is not known at /f:1",
		"-o?":                   "an -o option that is not known at /f:1",
		"-oUse?":                "an -o option that is not known at /f:1",
		"-f ?":                  "a configuration file (-f) that is not known at /f:1",
		"-Z":                    "an option that vmsctl does not know at /f:1",
		"-o":                    "an option without its argument at /f:1",
		"-D extra":              "an argument that sshd does not take at /f:1",
		"-D -- -oUsePAM=no":     "an argument that sshd does not take at /f:1",
		"-oInclude=/etc/x":      "an -o option that sshd does not take at /f:1",
		`-o "Match all"`:        "an -o option that sshd does not take at /f:1",
		"-oPermitRootLogin":     "an -o option that sshd does not take at /f:1",
		"-oPermitRootLogin=":    "an -o option that sshd does not take at /f:1",
		"-o 'not/keyword=pass'": "an -o option that sshd does not take at /f:1",
	} {
		o, server, problem := parseSSHD(line)
		var got []string
		if o.file != "" {
			got = append(got, "file="+o.file)
		}
		for key, set := range o.set {
			if got = append(got, key+"="+set.Value); set.Source != "/f:1" || !set.Explicit {
				t.Errorf("%s: %+v", line, set)
			}
		}
		for key := range o.unknown {
			got = append(got, key+"?")
		}
		slices.Sort(got)
		result := strings.Join(got, " ")
		if problem != "" {
			result = problem
		} else if !server {
			result = "no server"
		}
		if result != want {
			t.Errorf("%s: %q, want %q", line, result, want)
		}
	}
}

// sshdConfigValue is a value with its source, or why it is not there.
func sshdConfigValue(s *SSHD, f engine.Facts, key string) string {
	if slices.Contains(f.Unknown, "config") || slices.Contains(f.Unknown, "config."+key) {
		return "unknown"
	}
	set, ok := s.Config[key]
	if !ok {
		return "absent"
	}
	return set.Value + " at " + set.Source
}

// An option wins over the file, its lists add to the file's, and a Match block
// wins over the option.
func TestSSHDOptionsOverFile(t *testing.T) {
	t.Parallel()
	h := sshdHost(t, "ubuntu-22.04", func(m *hostfs.MemFS) {
		m.AddFile("/etc/default/ssh", "SSHD_OPTS=\"-oUsePAM=no -oAllowUsers=root -oX11Forwarding=no\"\n", 0o644, 0, 0).
			AddFile("/etc/ssh/sshd_config", "PermitRootLogin no\nAllowUsers alice\nMatch User root\n  PermitRootLogin yes\n  X11Forwarding yes\n", 0o600, 0, 0)
	})
	h.Runner = hostfs.RecordedRunner{"sshd -T": {Stdout: "permitrootlogin no\nusepam no\nallowusers alice\nx11forwarding yes\nmaxauthtries 6\n"}}
	s, f := sshdFacts(t, h)
	if !f.Complete || len(f.Partial)+len(f.Unknown) > 0 {
		t.Errorf("complete %v, partial %v, unknown %v, skipped %v", f.Complete, f.Partial, f.Unknown, f.Skipped)
	}
	for key, want := range map[string]string{
		"usepam": "no at /etc/default/ssh:1", "allowusers": "root alice at /etc/default/ssh:1", "x11forwarding": "no at /etc/default/ssh:1",
		"permitrootlogin": "no at /etc/ssh/sshd_config:1", "maxauthtries": "6 at sshd -T (default)",
	} {
		if got := sshdConfigValue(s, f, key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	if len(s.Match) != 1 || s.Match[0].Settings["permitrootlogin"].Value != "yes" || s.Match[0].Settings["x11forwarding"].Value != "yes" {
		t.Errorf("match = %+v", s.Match)
	}
}

// RHEL 8 passes the system's crypto policy as options, which sshd -T does not
// see.
func TestSSHDCryptoPolicy(t *testing.T) {
	t.Parallel()
	s, f := sshdFacts(t, sshdHost(t, "rocky-8", nil))
	got := sshdConfigValue(s, f, "ciphers")
	if !f.Complete || !strings.HasPrefix(got, "aes256-gcm@openssh.com,") || !strings.HasSuffix(got, "at /etc/crypto-policies/back-ends/opensshserver.config:1") {
		t.Errorf("ciphers = %s (%v)", got, f.Skipped)
	}
}

// A list that starts with +, - or ^ changes the defaults of the installed
// version. sshd -T prints what comes out of it for its own file; for an option
// and another file it tells the defaults, when its file does not set the
// list. Otherwise the server's list is not known (#695). The lists are what
// OpenSSH 9.2 (Debian 12) prints.
func TestSSHDAlgorithmChanges(t *testing.T) {
	t.Parallel()
	const defaults = "ciphers chacha20-poly1305@openssh.com,aes128-ctr,aes256-ctr\nmacs hmac-sha2-256\nkexalgorithms curve25519-sha256\n"
	const rest = "MACs hmac-sha2-256\nKexAlgorithms curve25519-sha256\n"
	const pass, fail, unsure = engine.StatusPass, engine.StatusFail, engine.StatusError
	const only = " only changes the default of ciphers, which is not known"
	e := builtinEngine(t)
	for name, tc := range map[string]struct {
		live          bool // sshd -T prints the defaults
		options, file string
		other         string // the file of a second server
		ciphers       string // the value, or why it is not known
		want          engine.Status
	}{
		"root, others added":                   {false, "", "Ciphers +aes128-cbc\n" + rest, "", "(/etc/ssh/sshd_config:1" + only, unsure},
		"root, others put first":               {false, "", "Ciphers ^aes256-ctr\n" + rest, "", "(/etc/ssh/sshd_config:1" + only, unsure},
		"root, some taken out":                 {false, "", "Ciphers -3des-cbc\n" + rest, "", "(/etc/ssh/sshd_config:1" + only, unsure},
		"root, a weak one added":               {false, "", "Ciphers +aes128-cbc,3des-cbc\n", "", "", fail},
		"root, a list of its own":              {false, "", "Ciphers aes256-ctr\n" + rest, "", "aes256-ctr", pass},
		"root, as an option":                   {false, "-oCiphers=+aes128-cbc", "Ciphers aes256-ctr\n" + rest, "", "(/etc/default/ssh:1" + only, unsure},
		"root, a weak one as option":           {false, "-oCiphers=^3des-cbc", "Ciphers aes256-ctr\n" + rest, "", "", fail},
		"root, two servers":                    {false, "", "Ciphers +aes128-cbc\n" + rest, "Ciphers ^aes256-ctr\n" + rest, "(/etc/ssh/sshd_config:1" + only, unsure},
		"root, the second one adds a weak one": {false, "", "Ciphers +aes128-cbc\n" + rest, "Ciphers +3des-cbc\n" + rest, "", fail},
		"root, one of two adds":                {false, "", "Ciphers aes256-ctr\n" + rest, "Ciphers +aes128-cbc\n" + rest, "config.ciphers: not determined", unsure},
		"live, added":                          {true, "-oCiphers=+aes128-cbc,aes256-ctr", "", "", "chacha20-poly1305@openssh.com,aes128-ctr,aes256-ctr,aes128-cbc", pass},
		"live, put first":                      {true, "-oCiphers=^aes256-ctr,aes128-cbc", "", "", "aes256-ctr,aes128-cbc,chacha20-poly1305@openssh.com,aes128-ctr", pass},
		"live, taken out":                      {true, "-oCiphers=-aes128-ctr,3des-cbc", "", "", "chacha20-poly1305@openssh.com,aes256-ctr", pass},
		"live, a pattern taken out":            {true, "-oCiphers=-*-cbc", "", "", "(/etc/default/ssh:1" + only, unsure},
		"live, a weak one added":               {true, "-oCiphers=+3des-cbc", "", "", "chacha20-poly1305@openssh.com,aes128-ctr,aes256-ctr,3des-cbc", fail},
		"live, the file sets it too":           {true, "-oCiphers=+aes128-cbc", "Ciphers aes256-ctr\n", "", "(/etc/default/ssh:1" + only, unsure},
		"live, two servers that differ":        {true, "", "", "Ciphers +aes128-cbc\n", "config.ciphers: not determined", unsure},
		"live, another file":                   {true, "-f " + altConfig, "", "Ciphers +aes128-cbc\n", "chacha20-poly1305@openssh.com,aes128-ctr,aes256-ctr,aes128-cbc", pass},
	} {
		t.Run(name, func(t *testing.T) {
			h := sshdHost(t, "ubuntu-22.04", func(m *hostfs.MemFS) {
				m.AddFile("/etc/ssh/sshd_config", tc.file, 0o644, 0, 0).AddFile(altConfig, tc.other, 0o644, 0, 0).
					AddFile("/etc/default/ssh", "SSHD_OPTS=\""+tc.options+"\"\n", 0o644, 0, 0)
				if tc.other != "" && tc.options == "" {
					enable(m, "ssh2.service", secondUnit+"-f "+altConfig+"\n")
				}
			})
			h.Runner = hostfs.RecordedRunner{}
			if tc.live {
				h.Runner = hostfs.RecordedRunner{"sshd -T": {Stdout: defaults}}
			}
			c := scanChecks(t, e, h)["ssh.weak-algorithms"]
			if c.Status != tc.want {
				t.Errorf("%s, want %s (%s)", c.Status, tc.want, c.Reason)
			}
			s, f := sshdFacts(t, h)
			switch set, ok := s.Config["ciphers"]; {
			case tc.want == unsure:
				if ok || !strings.Contains(c.Reason, tc.ciphers) {
					t.Errorf("ciphers = %+v, reason %q, want %q", set, c.Reason, tc.ciphers)
				}
			case tc.ciphers == "": // the list that adds it is shown first
				if first := c.Evidence[1]; ok || first.Key != `sshd.algorithm_changes["ciphers"]` || !strings.Contains(first.Text, "3des-cbc") || first.Source == "" {
					t.Errorf("ciphers = %+v, evidence %+v", set, c.Evidence)
				}
			case set.Value != tc.ciphers || len(s.AlgorithmChanges) > 0:
				t.Errorf("ciphers = %+v, changes %+v (%v)", set, s.AlgorithmChanges, f.Skipped)
			}
			// The other checks of the server do not mind.
			for _, ref := range []string{"ssh.client-alive", "ssh.password-authentication"} {
				if c := scanChecks(t, e, h)[ref]; c.Status == unsure && tc.other == "" && !strings.HasSuffix(c.Reason, "its default is not known") {
					t.Errorf("%s: %s", ref, c.Reason)
				}
			}
		})
	}
}

// Before OpenSSH 8.7, ChallengeResponseAuthentication is a keyword of its own
// and turns on the keyboard-interactive one (OpenSSH 8.0 of Rocky Linux 8).
func TestSSHDChallengeResponseOption(t *testing.T) {
	t.Parallel()
	for options, want := range map[string]string{
		"": "no", "-oChallengeResponseAuthentication=yes": "yes", "-oKbdInteractiveAuthentication=yes": "yes", "-oUsePAM=yes": "no",
	} {
		s, f := sshdFacts(t, sshdHost(t, "rocky-8", func(m *hostfs.MemFS) { m.AddFile("/etc/sysconfig/sshd", "OPTIONS="+options+"\n", 0o644, 0, 0) }))
		if got := s.Config[sshdKbd].Value; got != want || !f.Complete {
			t.Errorf("%q: %s, want %s (%v)", options, got, want, f.Skipped)
		}
	}
	// With another file, the default of the first (yes) counts.
	s, _ := sshdFacts(t, sshdHost(t, "rocky-8", func(m *hostfs.MemFS) {
		m.AddFile("/etc/sysconfig/sshd", "OPTIONS=-f"+altConfig+"\n", 0o644, 0, 0).AddFile(altConfig, "PermitRootLogin no\n", 0o600, 0, 0)
	}))
	if got := s.Config[sshdKbd]; got.Value != "yes" {
		t.Errorf("with -f: %+v", got)
	}
}

// Another file's settings, with the defaults that sshd -T tells: not those
// that the usual file sets.
func TestSSHDOtherFile(t *testing.T) {
	t.Parallel()
	change := func(m *hostfs.MemFS) {
		m.AddFile("/etc/default/ssh", "SSHD_OPTS=-f"+altConfig+"\n", 0o644, 0, 0).AddFile(altConfig, "UsePAM no\nMatch User x\n  Banner none\n", 0o600, 0, 0)
	}
	s, f := sshdFacts(t, sshdHost(t, "ubuntu-22.04", change))
	for key, want := range map[string]string{
		"usepam": "no at " + altConfig + ":1", "maxauthtries": "6 at sshd -T (default)",
		"permitrootlogin": "absent", // set in the usual file, so its default is not known
	} {
		if got := sshdConfigValue(s, f, key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	if len(s.Match) != 1 || s.Match[0].Source != altConfig+":2" {
		t.Errorf("match = %+v", s.Match)
	}
	// The usual file is not used: that sshd -T fails on it changes nothing but the defaults.
	h := sshdHost(t, "ubuntu-22.04", change)
	h.Runner = hostfs.RecordedRunner{"sshd -T": {ExitCode: 255, Stderr: "bad configuration"}}
	if s, f = sshdFacts(t, h); sshdConfigValue(s, f, "usepam") != "no at "+altConfig+":1" || sshdConfigValue(s, f, "maxauthtries") != "absent" {
		t.Errorf("without sshd -T: %+v", s.Config)
	}
	// -f none is a server without a file.
	s, f = sshdFacts(t, sshdHost(t, "ubuntu-22.04", func(m *hostfs.MemFS) { m.AddFile("/etc/default/ssh", "SSHD_OPTS=-fnone\n", 0o644, 0, 0) }))
	if len(s.Match) != 0 || sshdConfigValue(s, f, "permitrootlogin") != "absent" || sshdConfigValue(s, f, "maxauthtries") != "6 at sshd -T (default)" {
		t.Errorf("-f none: %+v", s.Config)
	}
}

// Two servers: what they do not agree on is not known, and what tells them
// apart is listed for both.
func TestSSHDTwoServers(t *testing.T) {
	t.Parallel()
	s, f := sshdFacts(t, sshdHost(t, "ubuntu-22.04", func(m *hostfs.MemFS) {
		enable(m, "ssh2.service", secondUnit+"-oUsePAM=no -oMaxAuthTries=${X}\nPassEnvironment=X\n")
	}))
	for key, want := range map[string]string{
		"port": "22 2222 at sshd -T (default)", "permitrootlogin": "no at /etc/ssh/sshd_config:1", "usepam": "unknown", "maxauthtries": "unknown",
	} {
		if got := sshdConfigValue(s, f, key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	reason := strings.Join(f.Skipped, "\n")
	for _, want := range []string{"ssh.service and of ssh2.service", "usepam (yes at /etc/ssh/sshd_config:", "no at " + unitDir + "ssh2.service:2)", "maxauthtries (set at " + unitDir + "ssh2.service:2 to a value that is not known)"} {
		if !strings.Contains(reason, want) {
			t.Errorf("the reason lacks %q: %s", want, reason)
		}
	}
	if len(f.Partial) > 0 {
		t.Errorf("partial %v", f.Partial)
	}
}

// Every other way to start a server that is seen.
func TestSSHDServersSeen(t *testing.T) {
	t.Parallel()
	masked := func(m *hostfs.MemFS) { m.AddSymlink(unitDir+"ssh.service", "/dev/null") }
	inetd := func(line string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { masked(m); m.AddFile(inetdConf, line+"\n", 0o644, 0, 0) }
	}
	xinetd := func(service string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) {
			masked(m)
			m.AddFile("/etc/xinetd.conf", "service ssh\n{\n socket_type = stream\n disable = no\n"+service+"\n}\n", 0o644, 0, 0)
		}
	}
	script := func(file, text string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile(file, text, 0o644, 0, 0) }
	}
	// The unit starts something else; the server's own way of starting is not known.
	unit := func(service string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile(unitDir+"ssh.service", "[Service]\n"+service+"\n", 0o644, 0, 0) }
	}
	for name, tc := range map[string]struct {
		change func(*hostfs.MemFS)
		want   string // of usepam
		reason string
	}{
		"inetd":              {inetd("ssh stream tcp nowait root /usr/sbin/sshd sshd -i -oUsePAM=no"), "no at /etc/inetd.conf:1", ""},
		"inetd, tcpd":        {inetd("ssh stream tcp nowait root /usr/sbin/tcpd /usr/sbin/sshd -i -oUsePAM=no"), "no at /etc/inetd.conf:1", ""},
		"inetd, tcpd, name":  {inetd("ssh stream tcp nowait root /usr/sbin/tcpd sshd -i -oUsePAM=no"), "no at /etc/inetd.conf:1", ""},
		"inetd, quotes":      {inetd(`ssh stream tcp nowait root /usr/sbin/sshd sshd -i -o "UsePAM no"`), "no at /etc/inetd.conf:1", "ssh starts sshd with an -o option that sshd does not take at /etc/inetd.conf:1"},
		"inetd, a quote":     {inetd("ssh stream tcp nowait root /usr/sbin/sshd sshd -i -h /etc/it's -oUsePAM=no"), "unknown", "the SSH server of ssh (inetd) and of ssh (inetd) has usepam (yes at /etc/ssh/sshd_config:87, no at /etc/inetd.conf:1)"},
		"inetd, a name":      {inetd("ssh stream tcp nowait root /opt/wrapper sshd -i -oUsePAM=no"), "unknown", "inetd ssh (/etc/inetd.conf:1) starts sshd through another program, so its options are not known"},
		"inetd, sh":          {inetd("ssh stream tcp nowait root /bin/sh sh -c 'exec /usr/sbin/sshd -i -oUsePAM=no'"), "unknown", "inetd ssh (/etc/inetd.conf:1) starts sshd through another program, so its options are not known"},
		"inetd, a server":    {inetd("ssh stream tcp nowait root /usr/sbin/sshd in.telnetd -i -oUsePAM=no -oForceCommand=/usr/sbin/in.telnetd"), "no at /etc/inetd.conf:1", ""},
		"xinetd":             {xinetd(" server = /usr/sbin/sshd\n server_args = -i -oUsePAM=no"), "no at /etc/xinetd.conf:1", ""},
		"xinetd, NAMEINARGS": {xinetd(" flags = REUSE NAMEINARGS\n server = /usr/sbin/sshd\n server_args = sshd -oUsePAM=no"), "no at /etc/xinetd.conf:1", ""},
		"xinetd, unknown":    {xinetd(" server = /usr/sbin/sshd\n server_args = -Z"), "unknown", "ssh starts sshd with an option that vmsctl does not know"},

		"a link":             {unit("ExecStart=/opt/a -D -oUsePAM=no"), "no at " + unitDir + "ssh.service:2", ""},
		"a copy":             {unit("ExecStart=/opt/copy -D -oUsePAM=no"), "no at " + unitDir + "ssh.service:2", ""},
		"an older copy":      {unit("ExecStart=/usr/sbin/sshd-old -D -oUsePAM=no"), "unknown", "ssh.service starts /usr/sbin/sshd-old, which may be an SSH server"},
		"a shell's prefix":   {unit("ExecStart=|/usr/sbin/sshd -t && exec /usr/sbin/sshd -oUsePAM=no"), "unknown", "a shell runs the command line"},
		"env":                {unit("ExecStart=/usr/bin/env A=1 /usr/sbin/sshd -D"), "unknown", "ssh.service starts sshd through another program (" + unitDir + "ssh.service:2)"},
		"another program":    {unit("ExecStart=/opt/start-ssh"), "yes at", "ssh.service does not start sshd itself"},
		"a build in /opt":    {unit("ExecStart=/opt/ssh/sbin/sshd -D"), "unknown", "ssh.service starts /opt/ssh/sbin/sshd, and which configuration file that reads is not known"},
		"a root of its own":  {unit("RootDirectory=/srv/x\nExecStart=/usr/sbin/sshd -D"), "unknown", "it has a file tree of its own (" + unitDir + "ssh.service:2)"},
		"/etc by specifier":  {unit("BindReadOnlyPaths=/srv/ssh:%E/ssh\nRootDirectory=\nExecStart=/usr/sbin/sshd -D"), "unknown", "it has a file tree of its own (" + unitDir + "ssh.service:2)"},
		"another root":       {unit("BindPaths=/srv/x:/:rbind\nExecStart=/usr/sbin/sshd -D"), "unknown", "it has a file tree of its own"},
		"no other root":      {unit("RootImage=/x\nRootImage=\nRootDirectory=/\nBindPaths=/srv/x:/srv/y\nExecStart=/usr/sbin/sshd -D"), "yes at", ""},
		"a refused line":     {unit("ExecStart=/usr/sbin/sshd \"-D"), "unknown", "systemd cannot read the command line"},
		"a test before it":   {unit("ExecStartPre=/usr/sbin/sshd -t -oUsePAM=no\nExecStart=/usr/sbin/sshd -D"), "yes at", ""},
		"a server before it": {unit("ExecStartPre=/usr/sbin/sshd -oUsePAM=no\nExecStart=/usr/sbin/sshd -D"), "unknown", "usepam ("},
	} {
		s, f := sshdFacts(t, sshdHost(t, "ubuntu-22.04", func(m *hostfs.MemFS) {
			m.AddFile("/usr/sbin/sshd", "the server", 0o755, 0, 0).AddFile("/opt/copy", "the server", 0o755, 0, 0).AddFile("/usr/sbin/sshd-old", "old", 0o755, 0, 0).
				AddSymlink("/opt/a", "b").AddSymlink("/opt/b", "/usr/sbin/sshd").AddSymlink("/opt/start-ssh", "start-ssh")
			tc.change(m)
		}))
		if got := sshdConfigValue(s, f, "usepam"); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: usepam = %q, want %q", name, got, tc.want)
		}
		if reason := strings.Join(f.Skipped, "\n"); !strings.Contains(reason, tc.reason) || tc.reason == "" && reason != "" {
			t.Errorf("%s: reason %q, want %q", name, reason, tc.reason)
		}
	}

	// Without systemd units, the init script starts the server: that of Debian 12, and a short one as Red Hat's was.
	debian, err := os.ReadFile("testdata/sshd/debian-12/etc/init.d/ssh")
	if err != nil {
		t.Fatal(err)
	}
	const redHat = "#!/bin/bash\n# config: /etc/ssh/sshd_config\nSSHD=/usr/sbin/sshd\n[ -f /etc/sysconfig/sshd ] && . /etc/sysconfig/sshd\nstart()\n{\n\t[ -x $SSHD ] || exit 5\n\techo -n $\"Starting $prog: \"\n\t$SSHD $OPTIONS && success || failure\n}\n"
	own := func(script string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile("/etc/init.d/ssh", script, 0o755, 0, 0) }
	}
	for name, tc := range map[string]struct {
		change       func(*hostfs.MemFS)
		want, reason string
	}{
		"script, Debian":               {script("/etc/default/ssh", "SSHD_OPTS=-oUsePAM=no\n"), "no at /etc/default/ssh:1", ""},
		"script, Red Hat":              {script("/etc/sysconfig/sshd", "OPTIONS=\"-oUsePAM=no\"\n"), "no at /etc/sysconfig/sshd:1", ""},
		"script, export":               {script("/etc/default/ssh", "export SSHD_OPTS=-oUsePAM=no\n"), "unknown", "are not known (/etc/default/ssh:1)"},
		"script, conditional":          {script("/etc/default/ssh", "[ -x /x ] || SSHD_OPTS=-oUsePAM=no\n"), "unknown", "are not known (/etc/default/ssh:1)"},
		"script, appended":             {script("/etc/default/ssh", "SSHD_OPTS=\nSSHD_OPTS+=' -oUsePAM=no'\n"), "unknown", "are not known (/etc/default/ssh:2)"},
		"script, two in one":           {script("/etc/default/ssh", "SSHD_OPTS=-4; SSHD_OPTS=-oUsePAM=no\n"), "unknown", "are not known (/etc/default/ssh:1)"},
		"script, sourced":              {script("/etc/default/ssh", "# SSHD_OPTS\n[ -f /etc/x ] && . /etc/x\n"), "unknown", "are not known (/etc/default/ssh:2)"},
		"script, stock":                {script("/etc/default/ssh", "# Options to pass to sshd\nSSHD_OPTS=\n"), "yes at", ""},
		"script, unknown":              {script("/etc/default/ssh", "SSHD_OPTS=\"$MORE -oUsePAM=no\"\n"), "unknown", "are not known (/etc/default/ssh:1)"},
		"script, options of its own":   {own(strings.ReplaceAll(string(debian), "-- $SSHD_OPTS", "-- $SSHD_OPTS -o UsePAM=no")), "unknown", "are not known (/etc/init.d/ssh:85)"},
		"script, continued":            {own("SSHD_OPTS=\"$SSHD_OPTS $2\"\n/usr/sbin/sshd \\\n  -oUsePAM=no $SSHD_OPTS\n"), "unknown", "are not known (/etc/init.d/ssh:2)"},
		"script, its own variable":     {own("SSHD_OPTS=-oUsePAM=no\n/usr/sbin/sshd $SSHD_OPTS\n"), "unknown", "are not known (/etc/init.d/ssh:1)"},
		"script, without the variable": {own("/usr/sbin/sshd\n"), "unknown", "are not known (/etc/init.d/ssh:1)"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/init.d/ssh", string(debian), 0o755, 0, 0).AddFile("/usr/sbin/sshd", "", 0o755, 0, 0).AddFile("/etc/ssh/sshd_config", "UsePAM yes\n", 0o644, 0, 0).
			AddSymlink("/etc/rc2.d/S01ssh", "../init.d/ssh")
		if strings.Contains(name, "Red Hat") {
			m = hostfs.NewMemFS().AddFile("/usr/sbin/sshd", "", 0o755, 0, 0).AddFile("/etc/ssh/sshd_config", "UsePAM yes\n", 0o644, 0, 0).
				AddFile("/etc/rc.d/init.d/sshd", redHat, 0o755, 0, 0).AddSymlink("/etc/rc.d/rc3.d/S55sshd", "../init.d/sshd")
		}
		tc.change(m)
		s, f := sshdFacts(t, hostfs.NewTestHost(m, nil, false))
		reason := strings.Join(f.Skipped, "\n")
		if got := sshdConfigValue(s, f, "usepam"); !strings.HasPrefix(got, tc.want) || !strings.Contains(reason, tc.reason) || tc.reason == "" && reason != "" {
			t.Errorf("%s: usepam = %q, reason %q", name, got, reason)
		}
	}
}

// The unit that systemd-sysv-generator writes for an init script (captured on
// Debian 12 with ssh.service taken away) starts what the script starts.
func TestSSHDGeneratedUnit(t *testing.T) {
	t.Parallel()
	for options, want := range map[string]string{"SSHD_OPTS=": "yes at /etc/ssh/sshd_config:1", "SSHD_OPTS=-oUsePAM=no": "no at /etc/default/ssh:1"} {
		m := fixtureFS(t, "sshd/debian-12").AddFile("/usr/sbin/sshd", "", 0o755, 0, 0).AddFile("/etc/ssh/sshd_config", "UsePAM yes\n", 0o600, 0, 0).
			AddFile("/etc/default/ssh", options+"\n", 0o644, 0, 0)
		s, f := sshdFacts(t, hostfs.NewTestHost(m, nil, true))
		if got := sshdConfigValue(s, f, "usepam"); got != want || !f.Complete {
			t.Errorf("%s: usepam = %q, want %q (%v)", options, got, want, f.Skipped)
		}
	}
}

// Other programs may name a path that ends in sshd, or start the server after
// another command.
func TestSSHDMentions(t *testing.T) {
	t.Parallel()
	for line, want := range map[string]bool{
		"/bin/mkdir -p /run/sshd":      false,
		"/bin/cp /etc/pam.d/sshd /tmp": false,
		"/bin/sh -c 'mkdir -p /run/sshd; pkill sshd; systemctl restart sshd'": false,
		"/bin/sh -c 'ssh-keygen -A && sshd -D'":                               true,
		"/bin/sh -c 'if true; then A=1 exec sshd -D; fi'":                     true,
		"/bin/sh -c 'ssh-keygen -A;/usr/sbin/sshd'":                           true,
		"/usr/bin/env -i A=1 sshd -D":                                         true,
		"/sbin/ip netns exec mgmt /usr/sbin/sshd -D":                          true,
		"/usr/bin/python3 -m x /usr/sbin/sshd":                                true,
	} {
		_, f := sshdFacts(t, sshdHost(t, "ubuntu-22.04", func(m *hostfs.MemFS) {
			m.AddDir("/run/sshd", 0o755, 0, 0).AddFile("/etc/pam.d/sshd", "x", 0o644, 0, 0)
			enable(m, "x.service", "[Service]\nExecStart="+line+"\n")
		}))
		if got := len(f.Partial) > 0; got != want {
			t.Errorf("%s: starts sshd %v, want %v", line, got, want)
		}
	}
}

// The active units count too (systemctl start, systemd-run), and when they
// are not known a server can hide.
func TestSSHDActiveServers(t *testing.T) {
	t.Parallel()
	const transient = "/run/systemd/transient/run-u5.service"
	booted := func(m *hostfs.MemFS) {
		m.AddDir("/run/systemd/system", 0o755, 0, 0).AddFile(transient, "[Service]\nExecStart=\nExecStart=@\"/usr/sbin/sshd\" \"/usr/sbin/sshd\" \"-o\" \"UsePAM no\"\n", 0o644, 0, 0)
	}
	h := sshdHost(t, "ubuntu-22.04", booted)
	runner := h.Runner.(hostfs.RecordedRunner)
	runner["systemctl list-units"] = hostfs.Recorded{Stdout: "ssh.service loaded active running OpenBSD Secure Shell server\nrun-u5.service loaded active running x\n"}
	s, f := sshdFacts(t, h)
	if got := sshdConfigValue(s, f, "usepam"); got != "unknown" || !strings.Contains(strings.Join(f.Skipped, " "), "no at "+transient+":3") {
		t.Errorf("usepam = %q, skipped %v", got, f.Skipped)
	}
	runner["systemctl list-units"] = hostfs.Recorded{ExitCode: 1}
	if _, f = sshdFacts(t, h); !slices.Equal(f.Partial, []string{"config", "match", "overridden", "algorithm_changes"}) {
		t.Errorf("without the active units: partial %v", f.Partial)
	}
}

// A server whose files are not there is still a server.
func TestSSHDPresentElsewhere(t *testing.T) {
	t.Parallel()
	for service, want := range map[string]bool{
		"RootDirectory=/srv/jail\nExecStart=/usr/sbin/sshd -D": true,
		"ExecStart=/bin/sh -c 'exec /opt/ssh/sbin/sshd -D'":    true,
		"ExecStart=/usr/bin/other":                             false,
	} {
		m := hostfs.NewMemFS()
		enable(m, "x.service", "[Service]\n"+service+"\n")
		s, f := sshdFacts(t, hostfs.NewTestHost(m, nil, false))
		if s.Present != want || want != slices.Contains(f.Unknown, "config") {
			t.Errorf("%s: present %v, unknown %v", service, s.Present, f.Unknown)
		}
	}
}

// The reason that two servers do not agree on a keyword names the places, and
// not a value that can hold a secret.
func TestSSHDTwoServersSecrets(t *testing.T) {
	t.Parallel()
	_, f := sshdFacts(t, sshdHost(t, "ubuntu-22.04", func(m *hostfs.MemFS) {
		m.AddFile(altConfig, "ForceCommand /bin/x PLANTED\nMaxAuthTries 3\n", 0o600, 0, 0).AddFile("/etc/tok.env", "T=PLANTED\n", 0o600, 0, 0)
		enable(m, "ssh2.service", "[Service]\nEnvironmentFile=/etc/tok.env\nExecStart=/usr/sbin/sshd -D -f "+altConfig+" -o \"AuthorizedKeysCommand=/bin/x ${T}\"\n")
	}))
	reason := strings.Join(f.Skipped, "\n")
	for _, want := range []string{"authorizedkeyscommand (the default, set at /etc/tok.env:1)", "forcecommand (the default, set at " + altConfig + ":1)", "maxauthtries (6 at sshd -T (default), 3 at " + altConfig + ":2)"} {
		if !strings.Contains(reason, want) {
			t.Errorf("the reason lacks %q: %s", want, reason)
		}
	}
	if strings.Contains(reason, "PLANTED") {
		t.Errorf("a secret is shown: %s", reason)
	}
}

// The variables of an environment file and the options that are not settings
// can hold secrets: neither the facts nor the reasons show them.
func TestSSHDOptionSecrets(t *testing.T) {
	t.Parallel()
	for _, options := range []string{
		"SSHD_OPTS=-Z$TOKEN", "SSHD_OPTS=PLANTED", "SSHD_OPTS=\"-o PLANTED/x=1\"", "SSHD_OPTS=\"-o UsePAM=no -xPLANTED\"", "SSHD_OPTS='-D PLANTED'", "SSHD_OPTS=-D",
	} {
		s, f := sshdFacts(t, sshdHost(t, "ubuntu-22.04", func(m *hostfs.MemFS) {
			m.AddFile("/etc/default/ssh", "TOKEN=PLANTED\n"+options+"\n", 0o644, 0, 0)
			enable(m, "x.service", "[Service]\nEnvironment=KEY=PLANTED\nExecStart=/bin/sh -c 'KEY=PLANTED exec /usr/sbin/sshd'\n")
			enable(m, "ssh3.service", secondUnit+"--token PLANTED\n")
		}))
		text := strings.Join(f.Skipped, "\n")
		for key, set := range s.Config {
			text += "\n" + key + "=" + set.Value + set.Source
		}
		if strings.Contains(text, "PLANTED") {
			t.Errorf("%s: a secret is shown: %s", options, text)
		}
		if len(f.Partial)+len(f.Unknown) == 0 {
			t.Errorf("%s: known", options)
		}
	}
}
