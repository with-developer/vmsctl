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
	"env, a jump for others":        {"auth [success=ok default=1] pam_env.so", "yes"},
	"env, a jump for ignore":        {"auth [ignore=1 default=die] pam_env.so", "yes"},
	"env, a jump for success":       {"auth [success=1 default=ignore] pam_env.so", "no"},
	"env, sufficient":               {"auth sufficient pam_env.so", "no"},
	"env, always a jump":            {"auth [default=1] pam_env.so", "yes"},
	"mail":                          {"auth [success=ok default=1] pam_mail.so", "yes"},
	"group":                         {"auth [success=1 default=ignore] pam_group.so", "no"},
	"faildelay":                     {"auth [success=1 default=ignore] pam_faildelay.so delay=2000000", "no"},
	"issue":                         {"auth [success=1 default=ignore] pam_issue.so", "no"},
	"nologin":                       {"auth [success=1 default=ignore] pam_nologin.so", "no"},
	"nologin successok":             {"auth [success=1 default=ignore] pam_nologin.so successok", "yes"},
	"nologin successok, for others": {"auth [success=ok default=1] pam_nologin.so successok", "no"},
	"permit":                        {"auth [success=1 default=ignore] pam_permit.so", "yes"},
	"localuser":                     {"auth [success=ok default=1] pam_localuser.so", "no"},
	"cap":                           {"auth [success=ok default=1] pam_cap.so", "maybe"},
	"cap, both go on":               {"auth [success=ok ignore=ignore default=bad] pam_cap.so", "no"},
	"cap, required":                 {"auth required pam_cap.so", "no"},
	"a type that it does not have":  {"auth [success=ok default=1] pam_umask.so", "yes"},
	"such a type, sufficient":       {"auth sufficient pam_umask.so", "no"},
	"such a type, named":            {"auth [module_unknown=ignore default=1] pam_limits.so", "no"},
	"debug":                         {"auth [success=ok default=1] pam_debug.so", "no"},
	"debug with a result":           {"auth [success=ok default=1] pam_debug.so auth=perm_denied", "maybe"},
	"echo":                          {"auth [success=ok default=1] pam_echo.so hello", "no"},
	"echo of a file":                {"auth [success=ok default=1] pam_echo.so file=/etc/motd", "maybe"},
	"selinux":                       {"auth [success=ok default=1] pam_selinux.so", "yes"},
}

func TestPAMIgnoringBeforeWheel(t *testing.T) {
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

func TestPAMIgnoringBeforeFaillock(t *testing.T) {
	for name, tc := range ignoringLines {
		for _, before := range []string{"preauth", "authfail"} {
			login := tc.line + "\nauth required pam_faillock.so preauth\nauth [success=1 default=ignore] pam_unix.so\nauth [default=die] pam_faillock.so authfail\nauth required pam_permit.so\n"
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
	const securetty = "auth [success=ok default=1] pam_securetty.so\n"
	if got, _ := lockoutState(t, lockHost(securetty+faillockStack("", ""), ""), "login"); got != "locks" {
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

// What the modules give for a password: many have nothing for it.
func TestPAMPlainBeforeQuality(t *testing.T) {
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
	} {
		m := hostfs.NewMemFS().AddFile("/etc/pam.d/passwd", line+quality, 0o644, 0, 0).AddFile("/usr/lib64/libpwquality.so.1", "minlen\x00enforcing\x00", 0o755, 0, 0)
		if p := pamFacts(t, m); p.PasswordQuality.Module != want || p.Effective["password_hash"].Value != "sha512" {
			t.Errorf("%s: %+v, hash %+v", line, p.PasswordQuality, p.Effective["password_hash"])
		}
	}
}

// The directories that libpam reads are those whose names it has: that of CentOS 7 and Amazon Linux 2 has only /etc/pam.d, that of the
// other distributions /usr/lib/pam.d too, that of Enterprise Linux 9 and Amazon Linux 2023 also /usr/share/pam.d, and that of openSUSE
// Tumbleweed /usr/etc/pam.d. A file was put in each, on all of them.
func TestPAMDirectories(t *testing.T) {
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
