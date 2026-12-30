package collect

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// lockHost has a login stack, an SSH server's one that locks, and a pam_faillock that reads faillock.conf.
func lockHost(login, conf string) *hostfs.MemFS {
	m := hostfs.NewMemFS().
		AddFile("/etc/pam.d/login", login, 0o644, 0, 0).
		AddFile("/etc/pam.d/sshd", faillockStack("", ""), 0o644, 0, 0).
		AddFile("/usr/lib64/security/pam_faillock.so", "/etc/security/faillock.conf\n", 0o755, 0, 0).
		AddFile("/etc/passwd", "root:x:0:0::/root:/bin/sh\nsvc:x:990:990::/:/bin/sh\nbob:x:1000:1000::/:/bin/sh\nhi:x:60100:60100::/:/bin/sh\n", 0o644, 0, 0).
		AddFile("/etc/shadow", "root:*:1::::::\nsvc:$6$a$b:1::::::\nbob:$6$a$b:1::::::\nhi:$6$a$b:1::::::\n", 0o640, 0, 0).
		AddDir("/srv/faillock", 0o755, 0, 0).AddDir("/srv/d", 0o755, 0, 0).AddFile("/srv/d/x", "", 0o644, 0, 0).AddSymlink("/srv/gone", "/srv/d/y")
	if conf != "" {
		m.AddFile("/etc/security/faillock.conf", conf, 0o644, 0, 0)
	}
	return m
}

// faillockStack is the usual stack, with arguments for the two lines.
func faillockStack(preauth, authfail string) string {
	return "auth required pam_env.so\n" +
		strings.TrimSpace("auth required pam_faillock.so preauth silent "+preauth) + "\n" +
		"auth sufficient pam_unix.so try_first_pass nullok\n" +
		strings.TrimSpace("auth [default=die] pam_faillock.so authfail "+authfail) + "\n" +
		"auth required pam_deny.so\n"
}

// lockoutState is what the facts say of the login stack: "locks", the reason
// that it does not, or "unknown: " and the reason.
func lockoutState(t *testing.T, m *hostfs.MemFS, key string) (string, LockoutPolicy) {
	t.Helper()
	f, err := collect(t, pamCollector{}, m)
	if err != nil {
		t.Fatal(err)
	}
	p := f.Value.(*PAM).Lockout[key]
	for _, u := range f.Unknown {
		if u == "lockout."+key || u == "lockout" {
			return "unknown: " + strings.Join(f.Skipped, "; "), p
		}
	}
	if p.Enforced != (p.Module != "" && p.Why == "") {
		t.Errorf("enforced %v, but why is %q", p.Enforced, p.Why)
	}
	if p.Enforced {
		return "locks", p
	}
	return p.Why, p
}

// The options that take a lockout away, each tried with wrong passwords on
// the distributions whose pam_faillock and pam_tally2 have it.
func TestPAMLockoutOptions(t *testing.T) {
	t.Parallel()
	const tally = "auth required pam_tally2.so %\nauth sufficient pam_unix.so\nauth required pam_deny.so\n"
	tally2 := func(args string) string { return strings.Replace(tally, "%", args, 1) }
	for name, tc := range map[string]struct {
		login, conf string
		want        string // "locks", or a part of the reason
		settings    string // deny, fail_interval, unlock_time
	}{
		"defaults":           {faillockStack("", ""), "", "locks", "3 900 600"},
		"options of no harm": {faillockStack("", ""), "deny=5\naudit\nno_log_info\nlocal_users_only\nnodelay\nroot_unlock_time=1\n", "locks", "5 900 600"},

		"admin_group":                            {faillockStack("", ""), "deny = 5\nadmin_group = users\n", "members of the group users are never locked: admin_group without even_deny_root (admin_group at /etc/security/faillock.conf:2)", ""},
		"admin_group with even_deny_root":        {faillockStack("", ""), "admin_group = users\neven_deny_root\n", "locks", ""},
		"admin_group as an argument":             {faillockStack("admin_group=users", ""), "", "admin_group at /etc/pam.d/login:2", ""},
		"admin_group of the authfail line":       {faillockStack("", "admin_group=users"), "", "locks", ""}, // it only says who is locked, which preauth decides
		"admin_group, even_deny_root on another": {faillockStack("admin_group=users", "even_deny_root"), "", "never locked", ""},
		"an empty admin_group":                   {faillockStack("", ""), "admin_group =\n", "locks", ""},

		"admin_group, root_unlock_time":       {faillockStack("", ""), "admin_group = users\neven_deny_root\nroot_unlock_time = 1\n", "locks", "3 900 1"},
		"admin_group, root is never unlocked": {faillockStack("", ""), "admin_group = users\neven_deny_root\nroot_unlock_time = 0\n", "locks", "3 900 600"},
		"root_unlock_time only of the check":  {faillockStack("admin_group=users even_deny_root root_unlock_time=300", ""), "", "counts failures again (unlock_time at default", ""},

		"fail_interval":                 {faillockStack("", ""), "fail_interval = 1\n", "locks", "3 1 600"},
		"fail_interval as an argument":  {faillockStack("fail_interval=1", ""), "fail_interval = 900\n", "locks", "3 1 600"},
		"fail_interval of the authfail": {faillockStack("", "fail_interval=1"), "", "locks", "3 1 600"},
		"the last fail_interval":        {faillockStack("", ""), "fail_interval = 1\nfail_interval = 300\n", "locks", "3 300 600"},
		"a fail_interval over the most": {faillockStack("", ""), "fail_interval = 604801\n", "locks", "3 900 600"},
		"a fail_interval of no number":  {faillockStack("", ""), "fail_interval = 1\nfail_interval = x\n", "locks", "3 1 600"},
		"never is no fail_interval":     {faillockStack("", ""), "fail_interval = never\n", "locks", "3 900 600"},

		"unlock_time":                    {faillockStack("", ""), "unlock_time = 1\n", "locks", "3 900 1"},
		"unlock_time never":              {faillockStack("", ""), "unlock_time = never\n", "locks", "3 900 0"},
		"unlock_time of the authfail":    {faillockStack("", "unlock_time=1"), "", "locks", "3 900 1"},
		"unlock_time only of the check":  {faillockStack("unlock_time=300", ""), "", "an account unlocks before the authfail line, with another unlock_time, counts failures again (unlock_time at default", ""},
		"unlock_time 0 of the authfail":  {faillockStack("", "unlock_time=0"), "", "(unlock_time at /etc/pam.d/login:4)", ""},
		"unlock_time 0 only of preauth":  {faillockStack("unlock_time=0", ""), "", "locks", "3 900 600"},
		"deny only of the check, higher": {faillockStack("deny=5", ""), "", "the authfail line stops counting at 3 failures (default (faillock.conf(5))), before the 5 that lock an account", ""},
		"deny only of the check, lower":  {faillockStack("deny=5", ""), "deny = 10\n", "locks", "5 900 600"},
		"deny 0 of the authfail":         {faillockStack("deny=5", "deny=0"), "", "locks", "5 900 600"},
		"deny is 16 bits wide":           {faillockStack("", ""), "deny = 65536\n", "pam_faillock.so never locks: deny is 0 at /etc/security/faillock.conf:1", "0 900 600"},
		"deny over the largest number":   {faillockStack("", ""), "deny = 99999999999999999999999\n", "pam_faillock.so never locks: deny is 65535 at /etc/security/faillock.conf:1, more failures than it can count", "65535 900 600"},
		"deny below 0":                   {faillockStack("", ""), "deny = -1\n", "more failures than it can count", "65535 900 600"},

		"another dir":               {faillockStack("", "dir=/run/other"), "", "failures are counted in another directory than the one that is checked (dir at /etc/pam.d/login:4)", ""},
		"the same dir":              {faillockStack("dir=/run/faillock/", ""), "", "locks", ""},
		"a dir for both":            {faillockStack("", ""), "dir = /srv/faillock\n", "locks", ""},
		"a dir that cannot be made": {faillockStack("", ""), "dir = /nowhere/x\n", "pam_faillock.so never locks: it cannot count failures in its directory, by /etc/security/faillock.conf:1: the directory above it is not there", ""},
		"a dir that leads nowhere":  {faillockStack("", ""), "dir = /srv/gone\n", "it cannot count failures in its directory, by /etc/security/faillock.conf:1: it is a link that leads nowhere", ""},
		"a dir that is not a path":  {faillockStack("dir=other", ""), "", "locks", ""},
		"conf that is not there":    {faillockStack("conf=/etc/none.conf", ""), "", "names at /etc/pam.d/login:2 cannot be read, so the module fails", ""},

		"a check that denies nobody": {"auth optional pam_faillock.so preauth deny=3\nauth [success=1 default=ignore] pam_unix.so\nauth [default=die] pam_faillock.so authfail deny=1000\nauth required pam_faillock.so authsucc deny=1000\nauth required pam_permit.so\n", "", "locks", "1000 900 600"},

		"a mode after another": {faillockStack("authfail", ""), "", "a locked account still logs in", ""},

		"tally2":                                          {tally2("deny=5"), "", "locks", "5  0"},
		"tally2, magic_root":                              {tally2("deny=5 magic_root"), "", "with magic_root, pam_tally2 does not count or lock for a program that root runs, such as login and sshd (magic_root at /etc/pam.d/login:1)", ""},
		"tally2, unlock_time":                             {tally2("deny=5 unlock_time=1"), "", "locks", "5  1"},
		"tally2, even_deny_root":                          {tally2("deny=5 even_deny_root"), "", "locks", "5  0"},
		"tally2 without a pam_deny":                       {"auth required pam_tally2.so deny=5\nauth sufficient pam_unix.so\n", "", "a wrong password lets a user in", ""},
		"faillock with no pam_deny":                       {"auth required pam_faillock.so preauth\nauth sufficient pam_unix.so\nauth required pam_faillock.so authfail\n", "", "a wrong password lets a user in", ""},
		"a stack that denies anyone":                      {"auth required pam_selinux.so\n" + faillockStack("", ""), "", "the stack denies every login", ""},
		"passwords are refused":                           {"auth required pam_deny.so\n" + faillockStack("", ""), "", "locks", ""},
		"refused and not counted":                         {"auth requisite pam_deny.so\n" + faillockStack("", ""), "", "no pam_faillock.so line counts a failed login", ""},
		"refused for some, who another line denies first": {"auth [success=1 default=ignore] pam_succeed_if.so user ingroup x\nauth required pam_deny.so\nauth requisite pam_access.so\n" + faillockStack("", ""), "", "locks", ""},
		"a finger too, with no pam_deny":                  {"auth [success=ok default=die] pam_fprintd.so\nauth required pam_faillock.so preauth\nauth sufficient pam_unix.so\nauth required pam_faillock.so authfail\n", "", "a wrong password lets a user in", ""},
		"a card, with no module":                          {"auth sufficient pam_sss.so try_cert_auth\n" + faillockStack("", ""), "", "unknown: pam_sss.so: module not found, so whether it knows try_cert_auth is unknown", ""},
		"refused, which is reset":                         {"auth [default=ignore] pam_deny.so\nauth sufficient pam_unix.so\n" + faillockStack("", ""), "", "a locked account still logs in", ""},

		// Lines that skip the lock for some users.
		"for a group": {"auth [success=1 default=ignore] pam_succeed_if.so user ingroup users\n" + strings.TrimPrefix(faillockStack("", ""), "auth required pam_env.so\n"), "",
			"a locked account still logs in with the right password (pam_faillock needs preauth or authsucc, reached and able to fail the stack), when pam_succeed_if.so at /etc/pam.d/login:1 succeeds", ""},
		"for a list": {"auth [success=1 default=ignore] pam_listfile.so item=user sense=allow file=/etc/x\n" + strings.TrimPrefix(faillockStack("", ""), "auth required pam_env.so\n"), "",
			"when pam_listfile.so at /etc/pam.d/login:1 succeeds", ""},
		"for system accounts":        {"auth [success=1 default=ignore] pam_succeed_if.so uid < 1000 quiet\n" + strings.TrimPrefix(faillockStack("", ""), "auth required pam_env.so\n"), "", "reached and able to fail the stack), for accounts with a uid below 1000", ""},
		"for high uids":              {"auth [success=1 default=ignore] pam_succeed_if.so uid >= 60000 quiet\n" + strings.TrimPrefix(faillockStack("", ""), "auth required pam_env.so\n"), "", "for accounts with a uid of 60000 or more", ""},
		"system accounts are denied": {"auth requisite pam_succeed_if.so uid >= 1000 quiet\n" + faillockStack("", ""), "", "locks", ""},
		"for root":                   {"auth [success=1 default=ignore] pam_succeed_if.so user = root\n" + strings.TrimPrefix(faillockStack("", ""), "auth required pam_env.so\n"), "", "locks", ""},
		"by a module that is not known": {"auth [default=ignore auth_err=1] pam_exec.so /usr/bin/x\n" + strings.TrimPrefix(faillockStack("", ""), "auth required pam_env.so\n"), "",
			"unknown: /etc/pam.d/login: a locked account still logs in", ""},
		"another way to log in": {"auth sufficient pam_x.so\n" + faillockStack("", ""), "", "reached when the password check fails), when pam_x.so at /etc/pam.d/login:1 succeeds", ""},
		"a second factor":       {strings.Replace(faillockStack("", ""), "auth required pam_env.so\n", "auth requisite pam_google_authenticator.so\n", 1), "", "locks", ""},
		"too many modules":      {strings.Repeat("auth optional pam_x.so\n", 30) + faillockStack("", ""), "", "unknown: /etc/pam.d/login: too many modules that may or may not let a login pass", ""},
	} {
		got, p := lockoutState(t, lockHost(tc.login, tc.conf), "login")
		if tc.want == "locks" && got != "locks" || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
		if s := p.Settings["deny"].Value + " " + p.Settings["fail_interval"].Value + " " + p.Settings["unlock_time"].Value; tc.settings != "" && s != tc.settings {
			t.Errorf("%s: settings %q, want %q", name, s, tc.settings)
		}
	}
}

// A stack that does not lock system accounts matters when one has a password.
func TestPAMLockoutOfSystemAccounts(t *testing.T) {
	t.Parallel()
	const login = "auth required pam_faillock.so preauth\nauth sufficient pam_unix.so\nauth requisite pam_succeed_if.so uid >= 1000 quiet_success\nauth sufficient pam_sss.so forward_pass\n" +
		"auth [default=die] pam_faillock.so authfail\nauth required pam_deny.so\n" // authconfig with sssd
	const passwd, not = "svc:x:990:990::/:/bin/sh\n", ", for accounts with a uid below 1000"
	for name, tc := range map[string]struct{ passwd, shadow, want string }{
		"no such account":     {"bob:x:1000:1000::/:/bin/sh\n", "bob:$6$a$b:1::::::\n", "locks"},
		"locked":              {passwd, "svc:!!:1::::::\n", "locks"},
		"a password":          {passwd, "svc:$6$a$b:1::::::\n", not},
		"an empty password":   {passwd, "svc::1::::::\n", not},
		"a hash in passwd":    {"svc:$6$a$b:990:990::/:/bin/sh\n", "", not},
		"not in shadow":       {passwd, "", "locks"},
		"shadow is not read":  {passwd, "unreadable", "unknown: /etc/pam.d/login: no pam_faillock.so line counts a failed login"},
		"shadow is malformed": {passwd, "svc:PLANTED\n", "unknown: /etc/pam.d/login: no pam_faillock.so line counts a failed login"},
	} {
		m := lockHost(login, "").AddFile("/etc/passwd", tc.passwd, 0o644, 0, 0).AddFile("/etc/shadow", tc.shadow, 0o640, 0, 0)
		if tc.shadow == "unreadable" {
			m.SetError("/etc/shadow", fsErrPermission)
		}
		got, _ := lockoutState(t, m, "login")
		if tc.want == "locks" && got != "locks" || !strings.Contains(got, tc.want) || strings.Contains(got, "PLANTED") || strings.Contains(got, "$6$") {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// su runs pam_rootok for a caller who is not root.
func TestPAMLockoutOfSu(t *testing.T) {
	t.Parallel()
	m := lockHost(faillockStack("", ""), "").AddFile("/etc/pam.d/su", "auth sufficient pam_rootok.so\n"+faillockStack("", ""), 0o644, 0, 0)
	if got, _ := lockoutState(t, m, "su"); got != "locks" {
		t.Errorf("su: %q", got)
	}
	m = lockHost("auth sufficient pam_rootok.so\n"+faillockStack("", ""), "")
	if got, _ := lockoutState(t, m, "login"); got == "locks" {
		t.Error("root runs login, so pam_rootok lets anyone in")
	}
}

// The stacks that distributions write with their tools still lock.
func TestPAMLockoutOfTools(t *testing.T) {
	t.Parallel()
	const (
		// authselect select minimal with-faillock, and sssd (EL 9).
		minimal = "auth required pam_env.so\nauth required pam_faildelay.so delay=2000000\nauth required pam_faillock.so preauth silent\nauth sufficient pam_unix.so nullok\nauth required pam_faillock.so authfail\nauth required pam_deny.so\n"
		sssd    = "auth required pam_env.so\nauth required pam_faildelay.so delay=2000000\nauth required pam_faillock.so preauth silent\nauth [default=1 ignore=ignore success=ok] pam_usertype.so isregular\nauth [default=1 ignore=ignore success=ok] pam_localuser.so\n" +
			"auth sufficient pam_unix.so nullok\nauth [default=1 ignore=ignore success=ok] pam_usertype.so isregular\nauth sufficient pam_sss.so forward_pass\nauth required pam_faillock.so authfail\nauth required pam_deny.so\n"
		// authconfig --enablefaillock (EL 7).
		authconfig = "auth required pam_env.so\nauth required pam_faildelay.so delay=2000000\nauth required pam_faillock.so preauth silent deny=4 unlock_time=1200\nauth sufficient pam_unix.so nullok try_first_pass\n" +
			"auth [default=die] pam_faillock.so authfail deny=4 unlock_time=1200\nauth requisite pam_succeed_if.so uid >= 1000 quiet_success\nauth required pam_deny.so\n"
		// pam-auth-update of Debian, with the profiles of its libpam-modules.
		debian = "auth requisite pam_faillock.so preauth\nauth [success=2 default=ignore] pam_unix.so nullok\nauth [default=die] pam_faillock.so authfail\nauth requisite pam_deny.so\nauth required pam_permit.so\nauth optional pam_cap.so\n"
	)
	for name, stack := range map[string]string{"minimal": minimal, "sssd": sssd, "authconfig": authconfig, "debian": debian} {
		for _, substack := range []bool{false, true} {
			login := stack
			if substack {
				login = "auth substack system-auth\nauth include postlogin\n"
			}
			m := lockHost(login, "").AddFile("/etc/pam.d/system-auth", stack, 0o644, 0, 0).AddFile("/etc/pam.d/postlogin", "session optional pam_umask.so silent\n", 0o644, 0, 0)
			if got, _ := lockoutState(t, m, "login"); got != "locks" {
				t.Errorf("%s (substack %v): %q", name, substack, got)
			}
		}
	}
}

// The files that authselect writes on Rocky Linux 9 (sssd with-faillock and one more feature), as they are and with an edit. Each was
// tried with three wrong passwords and then the right one, without a card, a ticket or a finger.
func TestPAMLockoutOfAuthselect(t *testing.T) {
	t.Parallel()
	const (
		smartcard, required, gssapi, fingerprint = "with-smartcard", "with-smartcard-required", "with-gssapi", "with-fingerprint"

		notCounted = "no pam_faillock.so line counts a failed login"
		notLocked  = "a locked account still logs in"
	)
	for name, tc := range map[string]struct {
		feature   string
		at, first string // before the auth line with at goes this line, or, with "", that line is left out
		want      string // of both stacks
	}{
		"smart cards":          {smartcard, "", "", "locks"},
		"smart cards required": {required, "", "", "locks"}, // passwords are refused
		"tickets":              {gssapi, "", "", "locks"},
		"fingerprints":         {fingerprint, "", "", "locks"},

		"smart cards, failures are not counted":  {smartcard, "authfail", "", notCounted},
		"tickets, failures are not counted":      {gssapi, "authfail", "", notCounted},
		"fingerprints, failures are not counted": {fingerprint, "authfail", "", notCounted},
		"required, failures are not counted":     {required, "authfail", "", notCounted},
		"smart cards, the lock is not checked":   {smartcard, "preauth", "", notLocked},
		"tickets, the lock is not checked":       {gssapi, "preauth", "", notLocked},
		"fingerprints, the lock is not checked":  {fingerprint, "preauth", "", notLocked},
		"smart cards, no pam_deny":               {smartcard, "pam_deny.so", "", "a wrong password lets a user in"},
		"fingerprints, no pam_deny":              {fingerprint, "pam_deny.so", "", "a wrong password lets a user in"},

		"the password is checked before the lock":     {gssapi, "preauth", "auth sufficient pam_unix.so", notLocked},
		"the stack ends before the count":             {smartcard, "authfail", "auth requisite pam_deny.so", notCounted},
		"no card skips the lock":                      {smartcard, "preauth", "auth [success=done authinfo_unavail=1 default=ignore] pam_sss.so try_cert_auth", notLocked},
		"no ticket skips the lock":                    {gssapi, "preauth", "auth [success=done default=1] pam_sss_gss.so", notLocked},
		"no finger skips the lock":                    {fingerprint, "preauth", "auth [success=done default=1] pam_fprintd.so", notLocked},
		"no ticket ends the stack before the count":   {gssapi, "authfail", "auth [success=done auth_err=ignore ignore=ignore default=die] pam_sss_gss.so", notCounted},
		"no finger skips the lock, auth_err does not": {fingerprint, "preauth", "auth [success=done auth_err=ignore ignore=ignore default=1] pam_fprintd.so", notLocked},
		"a finger is needed too":                      {smartcard, "preauth", "auth required pam_fprintd.so", "locks"},
	} {
		m := fixtureFS(t, "authselect/"+tc.feature)
		for _, file := range []string{"login", "sshd", "postlogin"} {
			data, err := fixtureFS(t, "rocky-9").ReadFile("/etc/pam.d/" + file)
			if err != nil {
				t.Fatal(err)
			}
			m.AddFile("/etc/pam.d/"+file, string(data), 0o644, 0, 0)
		}
		for _, file := range []string{"/etc/pam.d/system-auth", "/etc/pam.d/password-auth"} {
			data, err := m.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			for line := range strings.Lines(string(data)) {
				if tc.at != "" && strings.HasPrefix(line, "auth") && strings.Contains(line, tc.at) {
					if tc.first == "" {
						continue
					}
					out.WriteString(tc.first + "\n")
				}
				out.WriteString(line)
			}
			m.AddFile(file, out.String(), 0o644, 0, 0)
		}
		m.AddFile("/usr/lib64/security/pam_faillock.so", "/etc/security/faillock.conf\n", 0o755, 0, 0).
			AddFile("/usr/lib64/security/pam_sss.so", "try_cert_auth\x00require_cert_auth\x00", 0o755, 0, 0)
		for _, service := range []string{"login", "sshd"} {
			if got, _ := lockoutState(t, m, service); !strings.HasPrefix(got, tc.want) {
				t.Errorf("%s, %s: %q, want %q", name, service, got, tc.want)
			}
		}
		// The pam_sss of CentOS 7 does not know the options, and asks for the password.
		m.AddFile("/usr/lib64/security/pam_sss.so", "use_first_pass\x00", 0o755, 0, 0)
		if got, _ := lockoutState(t, m, "login"); got == "locks" && (tc.feature == smartcard || tc.feature == required) {
			t.Errorf("%s: %q with an old pam_sss", name, got)
		}
	}
}

// A security key is another way in than a password, unless pam_u2f lets in users who have none. The options were tried with pam_u2f 1.4.0, which reads
// a file for them, on Ubuntu 26.04.
func TestPAMLockoutSecurityKey(t *testing.T) {
	t.Parallel()
	const usual, reads = "/etc/security/pam_u2f.conf", "conf=\x00/etc/security/pam_u2f.conf"
	const open = "no pam_faillock.so line counts a failed login (pam_faillock needs authfail, reached when the password check fails), when pam_u2f.so at /etc/pam.d/login:1 succeeds"
	for name, tc := range map[string]struct {
		line, module string // module is what the program has, "" when it is not found
		files        map[string]string
		want         string
	}{
		"as authselect writes it":       {"auth sufficient pam_u2f.so cue", reads, nil, "locks"},
		"the module is not found":       {"auth sufficient pam_u2f.so cue", "", nil, "locks"},
		"nouserok":                      {"auth sufficient pam_u2f.so cue nouserok", reads, nil, open},
		"alwaysok":                      {"auth sufficient pam_u2f.so alwaysok", reads, nil, open},
		"nouserok=1 is no option":       {"auth sufficient pam_u2f.so nouserok=1", reads, nil, "locks"},
		"in the file":                   {"auth sufficient pam_u2f.so", reads, map[string]string{usual: "cue\n nouserok # for now\n"}, open},
		"in the file, alwaysok":         {"auth sufficient pam_u2f.so", reads, map[string]string{usual: "alwaysok"}, open},
		"in the file, a comment":        {"auth sufficient pam_u2f.so", reads, map[string]string{usual: "#nouserok\ncue\n"}, "locks"},
		"in the file, not read":         {"auth sufficient pam_u2f.so", "nouserok", map[string]string{usual: "nouserok\n"}, "locks"},
		"in the file, no module":        {"auth sufficient pam_u2f.so", "", map[string]string{usual: "nouserok\n"}, open},
		"in a file of its own":          {"auth sufficient pam_u2f.so conf=/etc/u2f", reads, map[string]string{"/etc/u2f": "nouserok\n"}, open},
		"a file of its own without it":  {"auth sufficient pam_u2f.so conf=/etc/u2f", reads, map[string]string{"/etc/u2f": "cue\n", usual: "nouserok\n"}, "locks"},
		"a second factor":               {"auth required pam_u2f.so cue nouserok", reads, nil, "locks"},
		"no key skips the lock":         {"auth [success=done default=2] pam_u2f.so", reads, nil, "a locked account still logs in"},
		"no key skips it, by its value": {"auth [success=done authinfo_unavail=2 default=ignore] pam_u2f.so", reads, nil, "a locked account still logs in"},
	} {
		m := lockHost(tc.line+"\n"+faillockStack("", ""), "")
		if tc.module != "" {
			m.AddFile("/usr/lib64/security/pam_u2f.so", tc.module, 0o755, 0, 0)
		}
		for file, text := range tc.files {
			m.AddFile(file, text, 0o644, 0, 0)
		}
		if got, _ := lockoutState(t, m, "login"); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	for name, m := range map[string]*hostfs.MemFS{
		"a file that cannot be read": lockHost("auth sufficient pam_u2f.so\n"+faillockStack("", ""), "").AddFile(usual, "", 0o600, 0, 0).SetError(usual, fs.ErrPermission),
		"an option that is not kept": lockHost("auth sufficient pam_u2f.so cue [cue_prompt=Touch your key = now] nouserok\n"+faillockStack("", ""), ""),
	} {
		if f, err := collect(t, pamCollector{}, m); err != nil || f.Complete {
			t.Errorf("%s: complete, %v", name, err)
		}
	}
}

// The reason names no line that only a locked account runs.
func TestPAMLockoutReason(t *testing.T) {
	t.Parallel()
	m := lockHost(strings.Replace(faillockStack("", ""), "auth sufficient", "auth sufficient pam_u2f.so nouserok\nauth sufficient pam_sss_gss.so\nauth sufficient", 1), "")
	if got, _ := lockoutState(t, m, "login"); !strings.HasPrefix(got, "no pam_faillock.so line counts") || strings.Contains(got, "pam_sss_gss.so") {
		t.Errorf("%q", got)
	}
}

// Which PAM service sshd uses: PAMServiceName, of a Match block too, or what
// an older server is started as. The stack of that service counts.
func TestPAMServiceOfSSHD(t *testing.T) {
	t.Parallel()
	const weak = "auth required pam_unix.so\n"
	unit := func(line string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { enable(m, "ssh.service", "[Service]\n"+line+"\n") }
	}
	config := func(before, after string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) {
			data, _ := m.ReadFile("/etc/ssh/sshd_config")
			m.AddFile("/etc/ssh/sshd_config", before+string(data)+after, 0o600, 0, 0)
		}
	}
	const without = "the SSH server uses the PAM service weak: the stack has no pam_faillock or pam_tally2"
	for name, tc := range map[string]struct {
		distro  string // OpenSSH 10 of Ubuntu 26.04 has PAMServiceName, 8.9 of 22.04 does not
		service string // of sshd -T, when not sshd
		change  func(*hostfs.MemFS)
		want    string
	}{
		"stock":                         {"ubuntu-26.04", "", unit("ExecStart=/usr/sbin/sshd -D"), "locks"},
		"stock, older":                  {"ubuntu-22.04", "", unit("ExecStart=/usr/sbin/sshd -D"), "locks"},
		"PAMServiceName":                {"ubuntu-26.04", "weak", config("PAMServiceName weak\n", ""), without},
		"PAMServiceName, a path":        {"ubuntu-26.04", "/x/Weak", config("PAMServiceName /x/Weak\n", ""), without},
		"PAMServiceName, no such file":  {"ubuntu-26.04", "none", config("PAMServiceName none\n", ""), "the SSH server uses the PAM service none: the stack has no"},
		"PAMServiceName, a strong one":  {"ubuntu-26.04", "strong", config("PAMServiceName strong\n", ""), "locks"},
		"-o PAMServiceName":             {"ubuntu-26.04", "", unit("ExecStart=/usr/sbin/sshd -D -o PAMServiceName=weak"), without},
		"-o PAMServiceName, not known":  {"ubuntu-26.04", "", unit("ExecStart=/usr/sbin/sshd -D -oPAMServiceName=%c"), "unknown: "},
		"a Match block":                 {"ubuntu-26.04", "", config("", "\nMatch User bob\n  PAMServiceName weak\n"), without},
		"a Match block, a strong one":   {"ubuntu-26.04", "", config("", "\nMatch User bob\n  PAMServiceName strong\n"), "locks"},
		"a Match block, other settings": {"ubuntu-26.04", "", config("", "\nMatch User bob\n  PAMServiceName slow\n"), "unknown: "},
		"another name":                  {"ubuntu-26.04", "", unit("ExecStart=/opt/weak -D"), "locks"},
		"another name, older":           {"ubuntu-22.04", "", unit("ExecStart=/opt/weak -D"), without},
		"@ name, older":                 {"ubuntu-22.04", "", unit("ExecStart=@/usr/sbin/sshd /x/weak -D"), without},
		"@ name, not known, older":      {"ubuntu-22.04", "", unit("ExecStart=@/usr/sbin/sshd %c -D"), "unknown: "},
		"inetd, older": {"ubuntu-22.04", "", func(m *hostfs.MemFS) {
			m.AddSymlink(unitDir+"ssh.service", "/dev/null").AddFile(inetdConf, "ssh stream tcp nowait root /usr/sbin/sshd weak -i\n", 0o644, 0, 0)
		}, without},
		"a second server": {"ubuntu-26.04", "", func(m *hostfs.MemFS) {
			enable(m, "ssh.service", "[Service]\nExecStart=/usr/sbin/sshd -D\n")
			enable(m, "ssh2.service", secondUnit+"-oPAMServiceName=weak\n")
		}, without},
		"a file that cannot be read": {"ubuntu-26.04", "", func(m *hostfs.MemFS) {
			config("Include /etc/ssh/more.conf\n", "")(m)
			m.AddFile("/etc/ssh/more.conf", "", 0o600, 0, 0).SetError("/etc/ssh/more.conf", fsErrPermission)
		}, "unknown: which PAM service"},
		"started by a script": {"ubuntu-26.04", "", unit("ExecStartPre=/usr/sbin/sshd -t\nExecStart=/opt/start"), "unknown: "},
	} {
		h := sshdHost(t, tc.distro, func(m *hostfs.MemFS) {
			m.AddFile("/usr/sbin/sshd", "the server", 0o755, 0, 0).AddSymlink("/opt/weak", "/usr/sbin/sshd").AddFile("/opt/start", "#!/bin/sh\nexec sshd -oPAMServiceName=weak\n", 0o755, 0, 0).
				AddFile("/usr/lib64/security/pam_faillock.so", "/etc/security/faillock.conf\n", 0o755, 0, 0).
				AddFile("/etc/pam.d/weak", weak, 0o644, 0, 0).AddFile("/etc/pam.d/other", weak, 0o644, 0, 0).
				AddFile("/etc/pam.d/strong", faillockStack("", ""), 0o644, 0, 0).AddFile("/etc/pam.d/slow", faillockStack("unlock_time=1", "unlock_time=1"), 0o644, 0, 0).
				AddFile("/etc/pam.d/login", faillockStack("", ""), 0o644, 0, 0).AddFile("/etc/pam.d/sshd", faillockStack("", ""), 0o644, 0, 0)
			tc.change(m)
		})
		if tc.service != "" {
			h = hostfs.NewTestHost(h.FS, hostfs.RecordedRunner{"sshd -T": {Stdout: "usepam yes\npamservicename " + tc.service + "\n"}}, true)
		}
		f, err := pamCollector{}.Collect(t.Context(), h)
		if err != nil {
			t.Fatal(err)
		}
		p := f.Value.(*PAM).Lockout["sshd"]
		got := p.Why
		if p.Enforced {
			got = "locks"
		}
		for _, u := range f.Unknown {
			if u == "lockout.sshd" {
				got = "unknown: " + strings.Join(f.Skipped, "; ")
			}
		}
		if !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
		if login := f.Value.(*PAM).Lockout["login"]; !login.Enforced {
			t.Errorf("%s: login %+v", name, login)
		}
	}
}

// The reasons name modules, files and groups, and no argument that may hold a secret.
func TestPAMReasonSecrets(t *testing.T) {
	t.Parallel()
	m := lockHost("auth [success=1 default=ignore] pam_exec.so /usr/bin/x --token PLANTED1\nauth [success=1 default=ignore] pam_ldap.so bindpw=PLANTED2\n"+faillockStack("", ""), "").
		AddFile("/etc/pam.d/su", "auth sufficient pam_exec.so /x --token PLANTED3\nauth required pam_wheel.so\nauth required pam_unix.so\n", 0o644, 0, 0).
		AddFile("/etc/passwd", "bob:x:1000:1000:Bob PLANTED4,umask=0PLANTED5:/home/bob:/bin/sh\n", 0o644, 0, 0).
		AddFile("/etc/login.defs", "UMASK 022\n", 0o644, 0, 0)
	m.AddFile("/etc/pam.d/su-l", "session required pam_exec.so /x --token PLANTED6\nsession optional pam_umask.so umask=000\n", 0o644, 0, 0)
	for _, c := range []engine.Collector{pamCollector{}, loginDefsCollector{}} {
		f, err := collect(t, c, m)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		if i := strings.Index(string(data), "PLANTED"); i >= 0 {
			t.Errorf("%s: a planted secret is in the facts: %s", c.Name(), data[max(0, i-80):i+10])
		}
	}
}

// Of two lines with the same time, the evidence names the one that checks for
// the lock, like the other settings; otherwise the one with the shorter time.
func TestPAMLockoutUnlockTimeSource(t *testing.T) {
	t.Parallel()
	for authfail, want := range map[string]string{"unlock_time=900": "/etc/pam.d/login:2", "unlock_time=300": "/etc/pam.d/login:4"} {
		if state, p := lockoutState(t, lockHost(faillockStack("unlock_time=900", authfail), ""), "login"); state != "locks" || p.Settings["unlock_time"].Source != want {
			t.Errorf("%s: %s, unlock_time is from %q, want %q", authfail, state, p.Settings["unlock_time"].Source, want)
		}
	}
}
