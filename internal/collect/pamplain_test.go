package collect

import (
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Modules that let a login pass and give "ignore" for it. The lines were tried with su and login on CentOS 7, Rocky Linux 9,
// Debian 12 and Ubuntu 24.04: where they skip a rule, it does not run.
var ignoringLines = map[string]struct {
	line  string // may skip one rule
	skips string // "yes", "no", or "maybe" where it depends on the host
}{
	"env, a jump for others":       {"auth [success=ok default=1] pam_env.so", "yes"},
	"env, a jump for ignore":       {"auth [ignore=1 default=die] pam_env.so", "yes"},
	"env, a jump for success":      {"auth [success=1 default=ignore] pam_env.so", "no"},
	"env, sufficient":              {"auth sufficient pam_env.so", "no"},
	"env, always a jump":           {"auth [default=1] pam_env.so", "yes"},
	"mail":                         {"auth [success=ok default=1] pam_mail.so", "yes"},
	"group":                        {"auth [success=1 default=ignore] pam_group.so", "no"},
	"faildelay":                    {"auth [success=1 default=ignore] pam_faildelay.so delay=2000000", "no"},
	"issue":                        {"auth [success=1 default=ignore] pam_issue.so", "no"},
	"issue without its file":       {"auth [ignore=ignore default=1] pam_issue.so", "maybe"},
	"issue, both go on":            {"auth [success=ok ignore=ignore default=bad] pam_issue.so", "no"},
	"issue, required":              {"auth required pam_issue.so issue=/none", "no"},
	"nologin":                      {"auth [success=1 default=ignore] pam_nologin.so", "no"},
	"nologin successok":            {"auth [success=1 default=ignore] pam_nologin.so successok", "yes"},
	"permit":                       {"auth [success=1 default=ignore] pam_permit.so", "yes"},
	"localuser":                    {"auth [success=ok default=1] pam_localuser.so", "no"},
	"localuser with a file":        {"auth [success=ok default=1] pam_localuser.so file=/etc/some", "maybe"},
	"cap":                          {"auth [success=ok default=1] pam_cap.so", "maybe"},
	"cap, both go on":              {"auth [success=ok ignore=ignore default=bad] pam_cap.so", "no"},
	"cap, required":                {"auth required pam_cap.so", "no"},
	"a type that it does not have": {"auth [success=ok default=1] pam_umask.so", "yes"},
	"such a type, sufficient":      {"auth sufficient pam_umask.so", "no"},
	"such a type, named":           {"auth [module_unknown=ignore default=1] pam_limits.so", "no"},
	"debug":                        {"auth [success=ok default=1] pam_debug.so", "no"},
	"debug with a result":          {"auth [success=ok default=1] pam_debug.so auth=perm_denied", "maybe"},
	"echo":                         {"auth [success=ok default=1] pam_echo.so hello", "no"},
	"echo of a file":               {"auth [success=ok default=1] pam_echo.so file=/etc/motd", "maybe"},
	"selinux":                      {"auth [success=ok default=1] pam_selinux.so", "yes"},
}

func TestPAMIgnoringBeforeWheel(t *testing.T) {
	t.Parallel()
	for name, tc := range ignoringLines {
		m := hostfs.NewMemFS().AddFile("/etc/pam.d/su", "auth sufficient pam_rootok.so\n"+tc.line+"\nauth required pam_wheel.so use_uid\nauth required pam_unix.so\n", 0o644, 0, 0)
		f, err := collect(t, pamCollector{}, m)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{"restricted": "no", "not restricted: pam_wheel.so is not reached: a rule before it skips it": "yes"}[f.Value.(*PAM).Effective["su_wheel"].Value]
		if slices.Contains(f.Unknown, "effective.su_wheel") {
			got = "maybe"
		}
		if got != tc.skips {
			t.Errorf("%s: skips %q, want %q: %+v (%v)", name, got, tc.skips, f.Value.(*PAM).Effective["su_wheel"], f.Skipped)
		}
	}
}

const lockStack = "auth required pam_faillock.so preauth\nauth [success=1 default=ignore] pam_unix.so\nauth [default=die] pam_faillock.so authfail\nauth required pam_permit.so\n"

func TestPAMIgnoringBeforeFaillock(t *testing.T) {
	t.Parallel()
	for name, tc := range ignoringLines {
		for _, before := range []string{"preauth", "authfail"} {
			login := tc.line + "\n" + lockStack
			if before == "authfail" {
				login = "auth required pam_faillock.so preauth\nauth [success=3 default=ignore] pam_unix.so\n" + tc.line + "\nauth [default=die] pam_faillock.so authfail\nauth requisite pam_deny.so\nauth required pam_permit.so\n"
			}
			got, _ := lockoutState(t, lockHost(login, ""), "login")
			switch {
			case got == "locks":
				got = "no"
			case strings.HasPrefix(got, "unknown: "):
				got = "maybe"
			case strings.HasPrefix(got, "a locked account still logs in") && before == "preauth", strings.HasPrefix(got, "no pam_faillock.so line counts") && before == "authfail":
				got = "yes"
			}
			if got != tc.skips {
				t.Errorf("%s: skips %s: %q, want %q", name, before, got, tc.skips)
			}
		}
	}
}

// pam_securetty tests the terminal of root only, and pam_faillock gives "ignore" when it records a failure.
func TestPAMPlainForRoot(t *testing.T) {
	t.Parallel()
	const securetty = "auth [success=ok default=1] pam_securetty.so\n"
	if got, _ := lockoutState(t, lockHost(securetty+lockStack, ""), "login"); got != "locks" {
		t.Errorf("login: %q", got)
	}
	const wheel = "auth required pam_wheel.so use_uid\nauth required pam_unix.so\n"
	for line, want := range map[string]string{
		securetty:                                                "unknown",
		"auth required pam_securetty.so\n":                       "restricted",
		"auth required pam_faillock.so authfail\n":               "restricted",
		"auth [success=ok default=1] pam_faillock.so authfail\n": "not restricted: pam_wheel.so is not reached: a rule before it skips it",
		"auth [success=ok default=1] pam_faillock.so preauth\n":  "restricted",
	} {
		f, err := collect(t, pamCollector{}, hostfs.NewMemFS().AddFile("/etc/pam.d/su", line+wheel, 0o644, 0, 0))
		if err != nil {
			t.Fatal(err)
		}
		got := f.Value.(*PAM).Effective["su_wheel"].Value
		if slices.Contains(f.Unknown, "effective.su_wheel") {
			got = "unknown"
		}
		if got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
}

// While there is a file of pam_nologin, it refuses everyone but root.
func TestPAMNologinForUsers(t *testing.T) {
	t.Parallel()
	for line, want := range map[string][2]string{ // su to root, and a login
		"auth [ignore=ignore default=1] pam_nologin.so\n":                        {"restricted", "unknown"},
		"auth [ignore=ignore default=1] pam_nologin.so file=/etc/issue\n":        {"restricted", "unknown"},
		"auth [success=ok default=1] pam_nologin.so successok\n":                 {"restricted", "unknown"},
		"auth [success=ok default=1] pam_nologin.so\n":                           {"", "a locked account still logs in"},
		"auth [success=ok ignore=ignore default=bad] pam_nologin.so\n":           {"restricted", "locks"},
		"auth [success=ok ignore=ignore default=die] pam_nologin.so successok\n": {"restricted", "locks"},
		"auth required pam_nologin.so\n":                                         {"restricted", "locks"},
		"auth requisite pam_nologin.so successok\n":                              {"restricted", "locks"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/pam.d/su", line+"auth required pam_wheel.so use_uid\nauth required pam_unix.so\n", 0o644, 0, 0)
		if got := pamFacts(t, m).Effective["su_wheel"].Value; got != want[0] && (want[0] != "" || !strings.HasPrefix(got, "not restricted")) {
			t.Errorf("%s: su %q, want %q", line, got, want[0])
		}
		got, _ := lockoutState(t, lockHost(line+lockStack, ""), "login")
		if !strings.HasPrefix(got, want[1]) {
			t.Errorf("%s: login %q, want %q", line, got, want[1])
		}
	}
}

// What the modules give for a password: many have nothing for it.
func TestPAMPlainBeforeQuality(t *testing.T) {
	t.Parallel()
	const quality = "password requisite pam_pwquality.so\npassword required pam_unix.so use_authtok sha512\n"
	for line, want := range map[string]string{
		"": "pam_pwquality.so",
		"password [success=ok default=1] pam_warn.so\n":     "",
		"password [success=1 default=ignore] pam_warn.so\n": "pam_pwquality.so",
		"password [success=ok default=1] pam_env.so\n":      "",
		"password [success=ok default=1] pam_limits.so\n":   "",
		"password [success=1 default=ignore] pam_env.so\n":  "pam_pwquality.so",
		"password [success=1 default=ignore] pam_cap.so\n":  "pam_pwquality.so",
		"password [success=ok default=1] pam_echo.so hi\n":  "",
		"password optional pam_mail.so\n":                   "pam_pwquality.so",
		"password required pam_warn.so\n":                   "pam_pwquality.so",
		"password [success=ok default=1] pam_permit.so\n":   "pam_pwquality.so",
		"password [success=ok default=1] pam_shells.so\n":   "",
		"password [success=ok default=1] pam_wheel.so\n":    "",
		"password optional pam_shells.so\n":                 "pam_pwquality.so",
		"password [success=ok default=1] pam_rootok.so\n":   "pam_pwquality.so",
	} {
		m := hostfs.NewMemFS().AddFile("/etc/pam.d/passwd", line+quality, 0o644, 0, 0).AddFile("/usr/lib64/libpwquality.so.1", "minlen\x00enforcing\x00", 0o755, 0, 0)
		if p := pamFacts(t, m); p.PasswordQuality.Module != want || p.Effective["password_hash"].Value != "sha512" {
			t.Errorf("%s: %+v, hash %+v", line, p.PasswordQuality, p.Effective["password_hash"])
		}
	}
}

// Where the result of a module for a password depends on the host, each one is tried.
func TestPAMPlainUnsureForPassword(t *testing.T) {
	t.Parallel()
	const quality, unix = "password requisite pam_pwquality.so\n", "password required pam_unix.so use_authtok sha512\n"
	for stack, want := range map[string][2]string{ // the module that rejects a weak password, and the hash
		"password [success=ok default=1] pam_localuser.so file=/etc/some\n" + quality + unix:                                     {"pam_pwquality.so", "sha512"}, // without it nothing asks for the password that pam_unix takes
		"password [success=ok default=1] pam_localuser.so file=/etc/some\n" + quality + "password required pam_unix.so sha512\n": {"unknown", "sha512"},
		"password sufficient pam_gnome_keyring.so\n" + quality + unix:                                                            {"unknown", "unknown"},
		"password optional pam_gnome_keyring.so\n" + quality + unix:                                                              {"pam_pwquality.so", "sha512"},
		"password [success=ok default=die] pam_localuser.so file=/etc/some\n" + quality + unix:                                   {"pam_pwquality.so", "sha512"},
		"password [success=ok default=ignore] pam_localuser.so file=/etc/some\n" + quality + unix:                                {"pam_pwquality.so", "sha512"},
		"password [success=ok default=1] pam_localuser.so file=/etc/some\n" + quality + quality + unix:                           {"pam_pwquality.so", "sha512"},
		quality + "password [success=ok default=1] pam_localuser.so file=/etc/some\n" + unix:                                     {"pam_pwquality.so", "unknown"},
		quality + unix + "password optional pam_gnome_keyring.so use_authtok\n":                                                  {"pam_pwquality.so", "sha512"},
		quality + unix + "password [success=ok default=1] pam_localuser.so file=/etc/some\n" + unix:                              {"pam_pwquality.so", "sha512"},
		quality + unix + "password [success=ok default=1] pam_localuser.so file=/a\npassword required pam_unix.so md5\n":         {"pam_pwquality.so", "unknown"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/pam.d/passwd", stack, 0o644, 0, 0).AddFile("/usr/lib64/libpwquality.so.1", "minlen\x00enforcing\x00", 0o755, 0, 0)
		f, err := collect(t, pamCollector{}, m)
		if err != nil {
			t.Fatal(err)
		}
		p := f.Value.(*PAM)
		got := [2]string{p.PasswordQuality.Module, p.Effective["password_hash"].Value}
		if slices.Contains(f.Unknown, "password_quality") {
			got[0] = "unknown"
		}
		if slices.Contains(f.Unknown, "effective.password_hash") {
			got[1] = "unknown"
		}
		if got != want {
			t.Errorf("%s: %q, want %q (%v)", stack, got, want, p.PasswordQuality.Ignored)
		}
	}
}

// A module that is not installed gives "module_unknown", also behind a "-". Each stack was tried on Debian 12, which has no pam_unix2 and,
// without libpam-cap, no pam_cap.
func TestPAMModuleNotInstalled(t *testing.T) {
	t.Parallel()
	const dir = "/usr/lib/aarch64-linux-gnu/security/"
	const wheel, unix = "auth required pam_wheel.so use_uid\n", "auth required pam_unix.so\n"
	const between = "auth required pam_faillock.so preauth\nauth [success=2 default=ignore] pam_unix.so\nauth requisite pam_cap.so\nauth [default=die] pam_faillock.so authfail\nauth required pam_permit.so\n"
	const locks, counts = "locks", "no pam_faillock.so line counts a failed login"
	for name, tc := range map[string]struct {
		su, login string
		modules   string // that are there, "" when it is not known
		wheel     string
		lockout   string
	}{
		"not installed":            {"auth [success=ok default=1] pam_unix2.so\n" + wheel + unix, between, "permit unix wheel faillock", "not restricted: pam_wheel.so is not reached: a rule before it skips it", counts},
		"with a dash":              {"-auth [success=ok default=1] pam_unix2.so\n" + wheel + unix, between, "permit unix wheel faillock", "not restricted: pam_wheel.so is not reached: a rule before it skips it", counts},
		"installed":                {"auth [success=ok default=1] pam_unix2.so\n" + wheel + unix, between, "permit unix unix2 wheel faillock cap", "restricted", locks},
		"optional":                 {"auth optional pam_unix2.so\n" + wheel + unix, strings.Replace(between, "requisite", "optional", 1), "permit unix wheel faillock", "restricted", locks},
		"no directory of modules":  {"auth [success=ok default=1] pam_unix2.so\n" + wheel + unix, between, "", "restricted", locks},
		"only some of the modules": {"auth [success=ok default=1] pam_unix2.so\n" + wheel + unix, between, "faillock", "restricted", locks},
		"a path of its own":        {"auth [success=ok default=1] /opt/x/pam_unix2.so\n" + wheel + unix, between, "permit unix wheel faillock cap", "unknown", locks},
		"a path of the system":     {"auth [success=ok default=1] " + dir + "pam_unix2.so\n" + wheel + unix, between, "permit unix wheel faillock cap", "not restricted: pam_wheel.so is not reached: a rule before it skips it", locks},
	} {
		m := lockHost(tc.login, "").AddFile("/etc/pam.d/su", tc.su, 0o644, 0, 0)
		for _, module := range strings.Fields(tc.modules) {
			m.AddFile(dir+"pam_"+module+".so", "/etc/security/faillock.conf", 0o644, 0, 0)
		}
		if got := pamSaid(t, m)["su"]; got != tc.wheel {
			t.Errorf("%s: su %q, want %q", name, got, tc.wheel)
		}
		if got, _ := lockoutState(t, m, "login"); !strings.HasPrefix(got, tc.lockout) {
			t.Errorf("%s: login %q, want %q", name, got, tc.lockout)
		}
	}

	// libpam of Debian and Ubuntu looks in /lib/security too, and that of the others does not.
	for permit, want := range map[string]string{dir: "restricted", "/usr/lib64/security/": "not restricted: pam_wheel.so is not reached: a rule before it skips it"} {
		m := lockHost("", "").AddFile("/etc/pam.d/su", "auth [success=ok default=1] pam_unix2.so\n"+wheel+unix, 0o644, 0, 0).AddFile("/lib/security/pam_unix2.so", "", 0o644, 0, 0)
		for _, module := range []string{"permit", "unix", "wheel"} {
			m.AddFile(permit+"pam_"+module+".so", "", 0o644, 0, 0)
		}
		if got := pamFacts(t, m).Effective["su_wheel"].Value; got != want {
			t.Errorf("a module in /lib/security next to %s: su %q, want %q", permit, got, want)
		}
	}

	// A link to a file system that is not mounted, as a vendor's module in /opt can be, is installed. The same goes for pam_permit.so.
	for name, tc := range map[string]struct{ link, want string }{
		"pam_duo.so":    {"/opt/duo/pam_duo.so", "no pam_faillock.so line counts a failed login"},
		"pam_permit.so": {"/opt/pam/pam_permit.so", "locks"}, // the directory is known, and has no pam_duo.so
	} {
		const duo = "auth requisite pam_faillock.so preauth\nauth sufficient pam_duo.so\nauth [success=2 default=ignore] pam_unix.so\nauth [default=die] pam_faillock.so authfail\nauth requisite pam_deny.so\nauth required pam_permit.so\n"
		m := lockHost(duo, "")
		for _, module := range []string{"permit", "unix", "faillock", "deny"} {
			if module := "pam_" + module + ".so"; module != name {
				m.AddFile(dir+module, "/etc/security/faillock.conf", 0o644, 0, 0)
			}
		}
		m.AddSymlink(dir+name, tc.link)
		if got, _ := lockoutState(t, m, "login"); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s is a link that leads nowhere: %q, want %q", name, got, tc.want)
		}
	}

	// The reason says so for a rule for passwords.
	m := lockHost("", "").AddFile("/etc/pam.d/passwd", "password optional pam_pwquality.so\npassword required pam_unix.so\n", 0o644, 0, 0).AddFile(dir+"pam_permit.so", "", 0o644, 0, 0)
	if got := pamFacts(t, m).PasswordQuality.Ignored; len(got) != 1 || !strings.HasSuffix(got[0], "passwd:1: the module is not installed, or has nothing for passwords") {
		t.Errorf("pam_pwquality that is not installed: %q", got)
	}
}

// The directories that libpam reads are those whose names it has: that of CentOS 7 and Amazon Linux 2 has only /etc/pam.d, that of the
// other distributions /usr/lib/pam.d too, that of Enterprise Linux 9 and Amazon Linux 2023 also /usr/share/pam.d, and that of openSUSE
// Tumbleweed /usr/etc/pam.d. A file was put in each, on all of them.
func TestPAMDirectories(t *testing.T) {
	t.Parallel()
	const vendor = "/usr/lib/pam.d/"
	for name, tc := range map[string]struct {
		libpam string
		files  map[string]string
		want   string
	}{
		"read":                    {"/etc/pam.d/%s\x00/usr/lib/pam.d/%s\x00", map[string]string{vendor + "su": suWheelStack, "/etc/pam.d/other": suOpenStack}, "restricted"},
		"not read":                {"/etc/pam.d/%s\x00", map[string]string{vendor + "su": suWheelStack, "/etc/pam.d/other": suOpenStack}, ""},
		"not read, an include":    {"/etc/pam.d/%s\x00", map[string]string{"/etc/pam.d/su": "auth include x\n", vendor + "x": suWheelStack}, "incomplete"},
		"another one":             {"/etc/pam.d/%s\x00/usr/lib/pam.d/%s\x00", map[string]string{"/usr/etc/pam.d/su": suWheelStack, "/etc/pam.d/other": suOpenStack}, ""},
		"both":                    {"/etc/pam.d/%s\x00/usr/lib/pam.d/%s\x00/usr/etc/pam.d/%s\x00", map[string]string{"/usr/etc/pam.d/su": suWheelStack, "/etc/pam.d/other": suOpenStack}, "restricted"},
		"of EL 9":                 {"/etc/pam.d/%s\x00/usr/lib/pam.d/%s\x00/usr/share/pam.d/%s\x00", map[string]string{"/usr/share/pam.d/su": suWheelStack, "/etc/pam.d/other": suOpenStack}, "restricted"},
		"of EL 9, the order":      {"/etc/pam.d/%s\x00/usr/lib/pam.d/%s\x00/usr/share/pam.d/%s\x00", map[string]string{"/usr/share/pam.d/su": suWheelStack, vendor + "su": suOpenStack}, ""},
		"/etc/pam.d comes first":  {"/etc/pam.d/%s\x00/usr/lib/pam.d/%s\x00", map[string]string{vendor + "su": suOpenStack, "/etc/pam.d/su": suWheelStack}, "restricted"},
		"the library is not here": {"", map[string]string{vendor + "su": suWheelStack}, "incomplete"},
		"nor needed":              {"", map[string]string{"/etc/pam.d/su": suWheelStack}, "restricted"},
	} {
		m := hostfs.NewMemFS()
		for file, text := range tc.files {
			m.AddFile(file, text, 0o644, 0, 0)
		}
		if tc.libpam != "" {
			m.AddFile("/usr/lib64/libpam.so.0", tc.libpam, 0o755, 0, 0)
		}
		f, err := collect(t, pamCollector{}, m)
		if err != nil {
			t.Fatal(err)
		}
		got := f.Value.(*PAM).Effective["su_wheel"].Value
		if !f.Complete {
			got = "incomplete"
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q (%v)", name, got, tc.want, f.Skipped)
		}
	}
}
