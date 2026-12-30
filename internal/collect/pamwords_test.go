package collect

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// What libpam makes of the words of a rule (_pam_StrTok).
func TestPAMFields(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][]string{
		"auth\trequired  pam_x.so a=b":                    {"auth", "required", "pam_x.so", "a=b"},
		"auth required pam_x.so a\r":                      {"auth", "required", "pam_x.so", "a\r"},
		"auth required\r pam_x.so a\vb":                   {"auth", "required\r", "pam_x.so", "a\vb"},
		"\r":                                              {"\r"},
		"auth [success = 1  default=ignore] pam_x.so":     {"auth", "[success = 1  default=ignore]", "pam_x.so"},
		"auth [default=die]pam_x.so":                      {"auth", "[default=die]", "pam_x.so"},
		"auth [default=die]\r":                            {"auth", "[default=die]", "\r"},
		"auth required pam_x.so [deny=3] [a = b c] [":     {"auth", "required", "pam_x.so", "deny=3", "a = b c", ""},
		`auth required pam_x.so [..[..\]..]..`:            {"auth", "required", "pam_x.so", "..[..]..", ".."},
		"auth required pam_x.so sql=[not a bracket] here": {"auth", "required", "pam_x.so", "sql=[not", "a", "bracket]", "here"},
	} {
		if got := pamFields(text); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// Controls as _pam_parse_control reads them: one that it cannot read makes
// every result a failure.
func TestPAMBracketActions(t *testing.T) {
	t.Parallel()
	for control, want := range map[string]string{ // the actions for success, auth_err and ignore
		"[success=1 default=ignore]":      "1 ignore ignore",
		"[success = 1 default = ignore]":  "1 ignore ignore",
		"[success=\r1\vdefault=ignore\r]": "1 ignore ignore",
		"[success=1default=ignore]":       "1 ignore ignore",
		"default=die":                     "die die die",
		"default=die]":                    "bad bad bad",
		"[default=die success=ok]":        "ok die die",
		"[default=die default=ok]":        "die die die",
		"[success=ok success=bad]":        "bad bad bad",
		"[default=DIE]":                   "bad bad bad",
		"[DEFAULT=die]":                   "bad bad bad",
		"[success=ok Default=die]":        "bad bad bad",
		"[success=0 default=ignore]":      "bad bad bad",
		"[success=okay default=ignore]":   "bad bad bad",
		"[success default=ignore]":        "bad bad bad",
		"[success=99999999999]":           "bad bad bad",
		"[]":                              "bad bad bad",
	} {
		if got := pamAction(control, "success") + " " + pamAction(control, "auth_err") + " " + pamAction(control, "ignore"); got != want {
			t.Errorf("%q: %s, want %s", control, got, want)
		}
	}
}

// Lockouts that the words of a line take away, and those that they do not, as
// tried with wrong passwords: libpam 1.3.1 (Ubuntu 20.04), 1.4.0 (Ubuntu
// 22.04), 1.5.1 (Rocky Linux 9) and 1.7.0 (Debian 13).
func TestPAMLockoutWords(t *testing.T) {
	t.Parallel()
	const (
		tally  = "auth required pam_tally2.so %\nauth sufficient pam_unix.so\nauth required pam_deny.so\n"
		debian = "auth [success=1 default=ignore] pam_unix.so\nauth [default=die] pam_faillock.so authfail\nauth sufficient pam_faillock.so authsucc\nauth required pam_deny.so\n"
	)
	tally2 := func(args string) string { return strings.Replace(tally, "%", args, 1) }
	change := func(old, now string) string {
		if !strings.Contains(debian, old) {
			t.Fatalf("no %q", old)
		}
		return strings.Replace(debian, old, now, 1)
	}
	for name, tc := range map[string]struct {
		login, conf string
		want        string // "locks", or a part of the reason
		settings    string // deny, fail_interval, unlock_time
	}{
		"as it is":                {debian, "", "locks", "3 900 600"},
		"authfail and a CR":       {change("authfail\n", "authfail\r\n"), "", "the line at /etc/pam.d/login:2 ends in a carriage return", ""},
		"CRLF":                    {strings.ReplaceAll(debian, "\n", "\r\n"), "", "ends in a carriage return", ""},
		"a module and a CR":       {change("pam_deny.so\n", "pam_deny.so\r\n"), "", "locks", ""},
		"permit and a CR":         {strings.Replace(debian, "auth required pam_deny.so\n", "auth requisite pam_deny.so\nauth required pam_permit.so\r\n", 1), "", "locks", ""},
		"a number and a CR":       {strings.ReplaceAll(strings.ReplaceAll(debian, "authfail\n", "authfail deny=5\r\n"), "authsucc\n", "authsucc deny=5\r\n"), "", "locks", "5 900 600"},
		"never and a CR":          {strings.ReplaceAll(strings.ReplaceAll(debian, "authfail\n", "authfail unlock_time=never\r\n"), "authsucc\n", "authsucc unlock_time=never\r\n"), "", "locks", "3 900 600"},
		"faillock.conf with CRLF": {debian, "deny = 5\r\nunlock_time = never\r\n", "locks", "5 900 0"},
		"faillock, deny = 100":    {strings.ReplaceAll(strings.ReplaceAll(debian, "authfail\n", "authfail deny = 100\n"), "authsucc\n", "authsucc deny = 100\n"), "", "locks", "3 900 600"},
		"faillock, [deny=100]":    {strings.ReplaceAll(strings.ReplaceAll(debian, "authfail\n", "authfail [deny=100]\n"), "authsucc\n", "authsucc [deny=100]\n"), "", "locks", "100 900 600"},

		"[default=DIE]":              {change("default=die", "default=DIE"), "", "a wrong password reaches the authsucc line at /etc/pam.d/login:3, which clears the count", ""},
		"[DEFAULT=die]":              {change("default=die", "DEFAULT=die"), "", "which clears the count", ""},
		"[default=ignore]":           {change("default=die", "default=ignore"), "", "which clears the count", ""},
		"blanks around =":            {change("[success=1 default=ignore]", "[success = 1 default = ignore]"), "", "locks", ""},
		"case of types and keywords": {change("auth sufficient", "AUTH Sufficient"), "", "locks", ""},

		"tally2, deny = 5":       {tally2("onerr=fail deny = 5 unlock_time=900"), "", "locks", "0  900"},
		"tally2, deny":           {tally2("deny"), "", "locks", "0  0"},
		"tally2, deny =5":        {tally2("deny =5"), "", "locks", "0  0"},
		"tally2, DENY=5":         {tally2("DENY=5"), "", "locks", "0  0"},
		"tally2, deny= 5":        {tally2("deny= 5"), "", "deny= of pam_tally2.so at /etc/pam.d/login:1 is not a number, so the module fails", ""},
		"tally2, unlock_time=x":  {tally2("deny=5 unlock_time=x"), "", "is not a number", ""},
		"tally2, deny=5 and CR":  {tally2("deny=5\r"), "", "locks", "5  0"},
		"tally2, [deny=5]":       {tally2("[deny=5]"), "", "locks", "5  0"},
		"tally2, deny=5x":        {tally2("deny=5x"), "", "locks", "5  0"},
		"tally2, deny=65541":     {tally2("deny=65541"), "", "locks", "5  0"},
		"tally2, magic_root=1":   {tally2("deny=5 magic_root=1"), "", "locks", "5  0"},
		"tally2, flags":          {tally2("deny=5 even_deny_root audit silent no_log_info"), "", "locks", "5  0"},
		"a line with nothing":    {debian + "\r\n", "", "", ""},
		"an unknown type":        {debian + "auth\r required pam_permit.so\n", "", "", ""},
		"a bracket too much":     {debian + "auth required] pam_permit.so\n", "", "", ""},
		"an include and a CR":    {"@include common-auth\r\n" + debian, "", "", ""},
		"an include, and a word": {"@Include common-auth x\n", "", "locks", ""},
	} {
		m := lockHost(tc.login, tc.conf).AddFile("/etc/pam.d/common-auth", debian, 0o644, 0, 0)
		if tc.want == "" { // the stack is not known
			f, err := collect(t, pamCollector{}, m)
			if err != nil || f.Complete || !strings.Contains(strings.Join(f.Skipped, "; "), "\r") && !strings.Contains(strings.Join(f.Skipped, "; "), "malformed rule") {
				t.Errorf("%s: %v, complete %v, %q", name, err, f.Complete, f.Skipped)
			}
			continue
		}
		got, p := lockoutState(t, m, "login")
		if tc.want == "locks" && got != "locks" || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
		if s := p.Settings["deny"].Value + " " + p.Settings["fail_interval"].Value + " " + p.Settings["unlock_time"].Value; tc.settings != "" && s != tc.settings {
			t.Errorf("%s: settings %q, want %q", name, s, tc.settings)
		}
	}
	flags := map[string]facts.Setting{}
	addArgs(flags, PAMRule{Module: "pam_tally2.so", Args: []string{"even_deny_root", "audit", "silent", "quiet=1", "deny", "=", "5"}}, tally2Args)
	if len(flags) != 3 || flags["even_deny_root"].Value != "1" || flags["audit"].Value != "1" || flags["silent"].Value != "1" {
		t.Errorf("flags of pam_tally2: %+v", flags)
	}
}

// Whether root can set a weak password, or one that it had, as tried with
// passwd on the same distributions.
func TestPAMPasswordWords(t *testing.T) {
	t.Parallel()
	const unix = "password [success=1 default=ignore] pam_unix.so use_authtok sha512\npassword requisite pam_deny.so\npassword required pam_permit.so\n"
	host := func(passwd string) *hostfs.MemFS {
		return pwqualityHost(t, modernPwquality).AddFile("/etc/pam.d/passwd", passwd, 0o644, 0, 0).
			AddFile("/usr/lib64/security/pam_pwhistory.so", "/etc/security/pwhistory.conf\n", 0o755, 0, 0)
	}
	for args, want := range map[string]bool{
		"enforce_for_root": true, "enforce_for_root=1": true, "ENFORCE_FOR_ROOT": true, "[enforce_for_root]": true, "enforce_for_root = 1": true,
		"enforce_for_root\r": false, "": false,
	} {
		p := pamFacts(t, host("password requisite pam_pwquality.so retry=3 "+args+"\n"+unix)).PasswordQuality
		if _, got := p.Settings["enforce_for_root"]; got != want || p.Module != "pam_pwquality.so" {
			t.Errorf("pam_pwquality %q: enforced %v (%+v), want %v", args, got, p, want)
		}
	}
	conf := host("password requisite pam_pwquality.so\n"+unix).AddFile("/etc/security/pwquality.conf", "enforce_for_root\r\nminlen = 12\r\n", 0o644, 0, 0)
	if p := pamFacts(t, conf).PasswordQuality; p.Settings["enforce_for_root"].Value != "1" || p.Settings["minlen"].Value != "12" {
		t.Errorf("libpwquality takes CRLF in pwquality.conf: %+v", p)
	}
	// Unless it has use_authtok, pam_unix asks for the password again after a module that refused the first one, and stores it.
	for word, want := range map[string]string{
		"use_authtok": "pam_pwquality.so", "use_authtok=1": "pam_pwquality.so", "[use_authtok]": "pam_pwquality.so",
		"use_authtok\r": "", "use_authtok\v": "", "use_authtoken": "", "use_authtoken=1": "", "USE_AUTHTOK": "", "": "",
	} {
		m := host("password required pam_pwquality.so\npassword required pam_unix.so sha512 " + word + "\n")
		if p := pamFacts(t, m).PasswordQuality; p.Module != want {
			t.Errorf("pam_unix %q after a required pam_pwquality: %+v, want module %q", word, p, want)
		}
	}
	// "sha512" and a CR is sha512.
	if p := pamFacts(t, host(strings.Replace(unix, "sha512", "sha512\r", 1))); p.Effective["password_hash"].Value != "sha512" {
		t.Errorf("sha512 and a CR: %+v", p.Effective)
	}
	defs := host(strings.Replace(unix, " sha512", "", 1)).AddFile("/etc/login.defs", "ENCRYPT_METHOD SHA512\r\n", 0o644, 0, 0)
	if p := pamFacts(t, defs); p.Effective["password_hash"].Value != "sha512" {
		t.Errorf("ENCRYPT_METHOD and a CR: %+v", p.Effective)
	}

	for _, tc := range []struct {
		args, conf, remember string
		root                 bool
	}{
		{"remember=4 enforce_for_root", "", "4", true},
		{"remember=4 enforce_for_root\r", "", "4", false},
		{"remember=4 enforce_for_root=1", "", "4", false},
		{"remember=4 ENFORCE_FOR_ROOT", "", "4", true},
		{"enforce_for_root remember=4\r", "", "4", true},
		{"remember = 4 enforce_for_root", "", "10", true},
		{"REMEMBER=4 enforce_for_root", "", "4", true},
		{"remember=x enforce_for_root", "", "0", true},
		{"[remember=4] [enforce_for_root]", "", "4", true},
		{"", "enforce_for_root\nremember = 5\n", "5", true},
		{"", "enforce_for_root\r\nremember = 5\r\n", "5", false},
		{"", "enforce_for_root = no\r\nremember = 5\r\n", "5", true},
		{"", "enforce_for_root\v\nremember = 5\n", "5", false},
		{"", "enforce_for_root # all\nremember\n", "10", true},
		{"", "enforce_for_root\nremember = x\nremember = 5\n", "10", true},
		{"", "enforce_for_root\nremember == 5\n", "5", true},
	} {
		p := pamFacts(t, host("password required pam_pwhistory.so "+tc.args+"\n"+unix).AddFile("/etc/security/pwhistory.conf", tc.conf, 0o644, 0, 0)).PasswordHistory
		if _, root := p.Settings["enforce_for_root"]; p.Module != "pam_pwhistory.so" || root != tc.root || p.Settings["remember"].Value != tc.remember {
			t.Errorf("pam_pwhistory %q, conf %q: %+v; want remember %s, root %v", tc.args, tc.conf, p, tc.remember, tc.root)
		}
	}
}

// A credential that is not written as the module takes it is still one, and so
// is a command of pam_exec behind a stray CR.
func TestPAMRedactsSplitSecrets(t *testing.T) {
	t.Parallel()
	for args, want := range map[string]string{
		"secret=Hunter2 debug":                   "secret=<redacted> debug",
		"secret=Hunter2\r":                       "secret=<redacted>",
		"debug secret = Hunter2 x":               "debug <redacted>",
		"secret =Hunter2 debug":                  "<redacted>",
		"secret= Hunter2 debug":                  "<redacted>",
		"secret = = Hunter2":                     "<redacted>",
		"secret \r= Hunter2":                     "<redacted>",
		"secret\r=Hunter2":                       "<redacted>",
		"debug\vsecret =Hunter2":                 "<redacted>",
		"password=[my Hunter2]":                  "<redacted>",
		`password="my Hunter2"`:                  "<redacted>",
		"[secret=my Hunter2] debug":              "<redacted>",
		"[debug bindpw = Hunter2]":               "<redacted>",
		"use_first_pass try_again=no":            "use_first_pass try_again=no",
		"[authtok_type=New password] minlen=12":  "authtok_type=New password minlen=12",
		"authtok_type=password enforce_for_root": "authtok_type=password enforce_for_root",
		"service = password quiet":               "service = password quiet",
		"[deny=3] audit":                         "deny=3 audit",
	} {
		out, cut := redactArgs("pam_x.so", pamFields("auth required pam_x.so " + args)[3:])
		if got := strings.Join(out, " "); got != want || cut != (strings.HasSuffix(want, "<redacted>") && !strings.HasSuffix(want, "=<redacted>")) {
			t.Errorf("%q: %q, want %q", args, got, want)
		}
	}
	for _, line := range []string{
		"auth optional pam_exec.so quiet type=auth log=/var/log/x /bin/x Hunter2", "auth optional pam_exec.so\r /bin/x Hunter2", "auth optional pam_exec.so [quiet /bin/x Hunter2]",
		"auth optional pam_exec.so \r/bin/x Hunter2", "auth optional pam_exec.so quiet\v/bin/x Hunter2", "auth optional pam_exec.so bin/x Hunter2",
		"auth optional \r pam_exec.so /bin/x Hunter2", "auth [default=ignore]\r pam_exec.so /bin/x Hunter2", "auth optional\vpam_exec.so /bin/x Hunter2",
		"auth optional pam_exec.so\v/bin/x Hunter2", "auth optional pam_exec.so\v/bin/Hunter2", "auth pam_exec.so /bin/x Hunter2", "auth optional [pam_exec.so /bin/x Hunter2]",
		"auth\r required pam_x.so secret=Hunter2", "auth optional pam_x.so\vsecret=Hunter2", "auth optional [pam_x.so secret=Hunter2]", "auth secret=Hunter2 pam_x.so",
		"auth [pam_x.so secret=Hunter2] pam_y.so", "auth optional secret=Hunter2", "auth pam_x.so secret=Hunter2 debug",
		"auth default=die\fpam_exec.so /bin/x -p Hunter2", "auth default=die\rpam_exec /bin/x -p Hunter2", "auth default=die\v/lib/x /bin/x Hunter2",
		`auth [default=ignore\] pam_exec.so /bin/x -p Hunter2 [x] pam_y.so`, `auth [default=ignore\] x -p Hunter2 [x] pam_y.so`,
		"auth required pam_x.so debug\rauth optional pam_exec.so /bin/x Hunter2",
	} {
		f, err := collect(t, pamCollector{}, hostfs.NewMemFS().AddFile("/etc/pam.d/login", line+"\n", 0o644, 0, 0))
		if err != nil {
			t.Fatal(err)
		}
		if data, err := json.Marshal(f); err != nil || strings.Contains(string(data), "Hunter2") {
			t.Errorf("%q: a secret in the facts (%v): %s", line, err, data)
		}
	}
}

// A keyword in brackets is that keyword to libpam.
// The options after a credential that is not one word are not known, so neither is what the module does.
func TestPAMOptionsAfterCredential(t *testing.T) {
	t.Parallel()
	for file, lines := range map[string][]string{
		"su":     {"auth required pam_wheel.so use_uid % deny"},
		"login":  {"auth required pam_tally2.so deny=5 unlock_time=900 % deny=0", "auth required pam_tally2.so [deny=5 %]"},
		"passwd": {"password requisite pam_pwhistory.so remember=5 enforce_for_root % remember=0", "password requisite pam_pwquality.so minlen=12 % minlen=1"},
	} {
		for _, line := range lines {
			for arg, complete := range map[string]bool{"key=": false, "key = x": false, `secret="x`: false, "key=x": !strings.Contains(line, "["), "debug": true} {
				m := pwqualityHost(t, modernPwquality).AddFile("/etc/pam.d/"+file, strings.Replace(line, "%", arg, 1)+"\n", 0o644, 0, 0).
					AddFile("/usr/lib64/security/pam_pwhistory.so", "", 0o755, 0, 0)
				f, err := collect(t, pamCollector{}, m)
				if err != nil || f.Complete != complete {
					t.Errorf("%s, %q: complete %v (%v, %q), want %v", line, arg, f.Complete, err, f.Skipped, complete)
				}
			}
		}
	}
	// The options of a module that decides nothing do not matter.
	f, err := collect(t, pamCollector{}, hostfs.NewMemFS().AddFile("/etc/pam.d/login", "auth optional pam_x.so secret = x\n", 0o644, 0, 0))
	if err != nil || !f.Complete {
		t.Errorf("a module that decides nothing: complete %v (%v, %q)", f.Complete, err, f.Skipped)
	}
}

func TestPAMKeywordInBrackets(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/pam.d/su", "auth [Sufficient] pam_unix.so\nauth required pam_wheel.so use_uid\nauth [include] common\n", 0o644, 0, 0).
		AddFile("/etc/pam.d/common", "auth required pam_deny.so\n", 0o644, 0, 0)
	p := pamFacts(t, m)
	if got := modules(p.Stacks["su"], "auth"); got != "pam_unix.so pam_wheel.so pam_deny.so" {
		t.Errorf("stack: %s", got)
	}
	if s := p.Effective["su_wheel"]; !strings.HasPrefix(s.Value, "not restricted") {
		t.Errorf("su_wheel: %+v", s)
	}
}

// Whether pam_unix takes "rounds=100000" and a CR depends on its version (1.7 does not).
func TestPAMRoundsCR(t *testing.T) {
	t.Parallel()
	f, err := collect(t, pamCollector{}, hostfs.NewMemFS().AddFile("/etc/pam.d/passwd", "password required pam_unix.so sha512 rounds=100000\r\n", 0o644, 0, 0))
	if err != nil || !slices.Contains(f.Unknown, "effective.password_rounds") || slices.Contains(f.Unknown, "effective.password_hash") {
		t.Errorf("%v: unknown %v", err, f.Unknown)
	}
}

// After a line that is continued, a blank or comment line is passed over by some versions of libpam, which take the rule after
// it for arguments, and ends the rule for others.
func TestPAMContinuedBeforeBlank(t *testing.T) {
	t.Parallel()
	stacks := map[string]string{
		"login":           "auth required pam_faillock.so preauth\nauth sufficient pam_unix.so\nauth [default=die] pam_faillock.so authfail\nauth required pam_deny.so\naccount required pam_faillock.so\n",
		"su":              "auth sufficient pam_rootok.so\nauth required pam_wheel.so use_uid\nauth required pam_unix.so\n",
		"passwd":          "password requisite pam_pwquality.so\npassword required pam_unix.so use_authtok sha512\n",
		"common-password": "password required pam_unix.so sha512\n",
	}
	for name, tc := range map[string]struct {
		file, old, now string
		unknown        []string
	}{
		"as they are":     {"login", "", "", nil},
		"a comment":       {"login", "pam_unix.so\n", "pam_unix.so \\\n# try_first_pass\n", []string{"lockout.login", "stacks.login"}},
		"a blank line":    {"login", "pam_unix.so\n", "pam_unix.so \\\n \t\n", []string{"lockout.login", "stacks.login"}},
		"the second line": {"login", "pam_unix.so\n", "pam_unix.so \\\nnodelay \\  \n\n", []string{"lockout.login", "stacks.login"}},
		"the last line":   {"login", "account required pam_faillock.so\n", "account required pam_faillock.so \\\n\n", []string{"lockout.login", "stacks.login"}},
		"another type":    {"login", "pam_deny.so\n", "pam_deny.so\nsession optional pam_x.so \\\n#\nsession optional pam_y.so\n", []string{"stacks.login"}},
		"the next type":   {"login", "pam_deny.so\n", "pam_deny.so\nsession optional pam_x.so \\\n#\n", []string{"lockout.login", "stacks.login"}},
		"an include":      {"login", "pam_deny.so\n", "pam_deny.so\nsession optional pam_x.so \\\n#\n@include common-password\n", []string{"lockout.login", "stacks.login"}},
		"su":              {"su", "pam_rootok.so\n", "pam_rootok.so \\\n# only wheel may su\n", []string{"effective.su_wheel", "effective.su_wheel_line", "lockout.su", "stacks.su"}},
		"passwd":          {"passwd", "pam_pwquality.so\n", "pam_pwquality.so \\\n\n", []string{"effective.password_hash", "effective.password_rounds", "password_history", "password_quality", "stacks.passwd"}},
		"nothing before":  {"su", "auth sufficient pam_rootok.so\n", "\\\n\nauth sufficient pam_rootok.so\n", nil},
		"a continuation":  {"login", "pam_unix.so\n", "pam_unix.so \\\n  nodelay # not blank\n", nil},
	} {
		m := pwqualityHost(t, modernPwquality).AddFile("/usr/lib64/security/pam_faillock.so", "/etc/security/faillock.conf\n", 0o755, 0, 0).AddFile("/bin/su", "su", 0o755, 0, 0)
		for file, text := range stacks {
			if file == tc.file {
				if !strings.Contains(text, tc.old) {
					t.Fatalf("%s: no %q", name, tc.old)
				}
				text = strings.Replace(text, tc.old, tc.now, 1)
			}
			m.AddFile("/etc/pam.d/"+file, text, 0o644, 0, 0)
		}
		m.AddFile("/etc/pam.d/sshd", stacks["login"], 0o644, 0, 0)
		f, err := collect(t, pamCollector{}, m)
		if err != nil || !f.Complete || !slices.Equal(f.Unknown, tc.unknown) {
			t.Errorf("%s: unknown %q, want %q (%v, complete %v, %q)", name, f.Unknown, tc.unknown, err, f.Complete, f.Skipped)
		}
		if tc.unknown != nil && !strings.Contains(strings.Join(f.Skipped, "; "), "/etc/pam.d/"+tc.file+":") {
			t.Errorf("%s: no reason with the line: %q", name, f.Skipped)
		}
	}
}

// A comment ends a rule, also after a backslash.
func TestPAMBackslashBeforeComment(t *testing.T) {
	t.Parallel()
	const login = "auth required pam_x.so a \\ # note\nauth required pam_y.so \\\n b \\ # note\nauth required pam_z.so # note \\\nauth required pam_deny.so\n"
	var got []string
	for _, rule := range pamFacts(t, hostfs.NewMemFS().AddFile("/etc/pam.d/login", login, 0o644, 0, 0)).Stacks["login"] {
		got = append(got, strings.Join(append([]string{rule.Module}, rule.Args...), " ")+" "+rule.Source)
	}
	if want := []string{`pam_x.so a \ /etc/pam.d/login:1`, `pam_y.so b \ /etc/pam.d/login:2`, "pam_z.so /etc/pam.d/login:4", "pam_deny.so /etc/pam.d/login:5"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// The umask of the sessions is not known when it may be such a line that sets it, and only then.
func TestPAMContinuedUmask(t *testing.T) {
	t.Parallel()
	for login, known := range map[string]bool{
		"session optional pam_x.so \\\n\nsession optional pam_umask.so umask=000\n":           false,
		"auth required pam_x.so \\\n\nauth required pam_unix.so\nsession optional pam_x.so\n": true,
		"auth required pam_x.so \\\n\nsession optional pam_umask.so umask=000\n":              false,
	} {
		m := hostfs.NewMemFS().AddFile("/etc/pam.d/login", login, 0o644, 0, 0).AddFile("/etc/login.defs", "UMASK 027\n", 0o644, 0, 0)
		_, why, err := sessionUmask(t.Context(), &hostfs.Host{FS: m}, facts.Setting{Value: "027"})
		if err != nil || strings.Contains(why, "/etc/pam.d/login:1: a line that ends in a backslash") == known {
			t.Errorf("%q: %q (%v), want known %v", login, why, err, known)
		}
	}
}

// A file whose first line is only a backslash has a rule without words.
func TestPAMBackslashOnly(t *testing.T) {
	t.Parallel()
	const rest = "auth required pam_permit.so\nsession optional pam_umask.so umask=077\n"
	for _, before := range []string{"\\\n\n", "\\\n# old\n", "  \\\n\\\n   \n", "\\\n"} {
		m := hostfs.NewMemFS().AddFile("/etc/pam.d/login", before+rest, 0o644, 0, 0)
		if p := pamFacts(t, m); len(p.Stacks["login"]) != 2 {
			t.Errorf("%q: %+v", before, p.Stacks["login"])
		}
		m.AddFile("/etc/login.defs", "UMASK 022\n", 0o644, 0, 0)
		if _, err := collect(t, loginDefsCollector{}, m); err != nil {
			t.Errorf("%q: login.defs: %v", before, err)
		}
	}
}
