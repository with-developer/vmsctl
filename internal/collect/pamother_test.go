package collect

import (
	"cmp"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// pamSaid has what the facts say of the stacks login, su and passwd, "unknown" for what is not known, and why under "why".
func pamSaid(t *testing.T, m hostfs.FS) map[string]string {
	t.Helper()
	return pamSaidOf(t, hostfs.NewTestHost(m, nil, false))
}

func pamSaidOf(t *testing.T, h *hostfs.Host) map[string]string {
	t.Helper()
	f, err := pamCollector{}.Collect(t.Context(), h)
	if err != nil {
		t.Fatal(err)
	}
	p := f.Value.(*PAM)
	said := map[string]string{"lockout": "open", "su": p.Effective["su_wheel"].Value, "line": p.Effective["su_wheel_line"].Value, "hash": p.Effective["password_hash"].Value,
		"history": cmp.Or(p.PasswordHistory.Module, "none"), "quality": cmp.Or(p.PasswordQuality.Module, "none"), "why": strings.Join(f.Skipped, "; ")}
	if p.Lockout["login"].Enforced {
		said["lockout"] = "locks"
	}
	if p.PasswordQuality.Module != "" {
		said["quality"] = p.PasswordQuality.Settings["minlen"].Value + " " + p.PasswordQuality.Settings["enforcing"].Value
	}
	for key, field := range map[string]string{"lockout": "lockout.login", "su": "effective.su_wheel", "line": "effective.su_wheel_line", "hash": "effective.password_hash", "history": "password_history", "quality": "password_quality"} {
		if slices.Contains(f.Unknown, field) || !f.Complete {
			said[key] = "unknown"
		}
	}
	return said
}

const (
	otherLock    = "auth required pam_faillock.so preauth\nauth sufficient pam_unix.so\nauth [default=die] pam_faillock.so authfail\nauth required pam_deny.so\n"
	otherWheel   = "auth sufficient pam_rootok.so\nauth required pam_wheel.so use_uid\nauth required pam_unix.so\n"
	otherQuality = "password requisite pam_pwquality.so\n"
	otherHistory = "password requisite pam_pwhistory.so remember=5 use_authtok\n"
	otherUnix    = "password sufficient pam_unix.so sha512 use_authtok\n"
	otherPass    = otherQuality + otherHistory + otherUnix + "password required pam_deny.so\n"
)

// otherHost is a host with its modules in a directory, and others with the same names in /opt/x.
func otherHost(t *testing.T, dir string) *hostfs.MemFS {
	t.Helper()
	lib, err := os.ReadFile("testdata/" + modernPwquality)
	if err != nil {
		t.Fatal(err)
	}
	m := lockHost(otherLock, "").AddFile("/etc/pam.d/su", otherWheel, 0o644, 0, 0).AddFile("/etc/pam.d/passwd", otherPass, 0o644, 0, 0).
		AddFile("/etc/pam.d/none", "account required pam_permit.so\n", 0o644, 0, 0).AddFile(aboveModules(dir)+"/libpwquality.so.1", string(lib), 0o755, 0, 0)
	modules := strings.Fields("permit unix deny faillock wheel rootok warn localuser pwquality pwhistory succeed_if umask limits env site exec gnome_keyring")
	if dir == "/usr/lib64/security" {
		modules = append(modules, "unix_acct", "unix_auth", "unix_passwd", "unix_session")
	}
	for _, name := range modules {
		m.AddFile(dir+"/pam_"+name+".so", "/etc/security/faillock.conf /etc/security/pwhistory.conf mkdir", 0o755, 0, 0).AddFile("/opt/x/pam_"+name+".so", "", 0o755, 0, 0)
	}
	return m
}

func aboveModules(dir string) string { return strings.TrimSuffix(dir, "/security") }

// Each stack was tried with the modules themselves on Rocky Linux 9, and those without pam_pwquality on Debian 12 and Ubuntu 24.04 too.
func TestPAMRareStacks(t *testing.T) {
	t.Parallel()
	const skip = "[success=2 default=ignore] pam_localuser.so\n"
	for name, tc := range map[string]struct{ service, stack, key, want string }{
		"nothing odd, lock":    {"login", otherLock, "lockout", "locks"},
		"nothing odd, wheel":   {"su", otherWheel, "su", "restricted"},
		"nothing odd, quality": {"passwd", otherPass, "quality", "8 1"},
		"nothing odd, history": {"passwd", otherPass, "history", "pam_pwhistory.so"},
		"nothing odd, hash":    {"passwd", otherPass, "hash", "sha512"},

		// A substack without lines of the type is one line for a jump.
		"an empty substack, lock":     {"login", "auth " + skip + "auth substack none\nauth optional pam_warn.so\nauth sufficient pam_unix.so\n" + otherLock, "lockout", "open"},
		"an empty substack, wheel":    {"su", "auth " + skip + "auth substack none\nauth optional pam_warn.so\nauth sufficient pam_unix.so\n" + otherWheel, "su", "not restricted: pam_wheel.so is not reached: a rule before it ends the stack"},
		"an empty substack, hash":     {"passwd", "password " + skip + "password substack none\npassword optional pam_warn.so\npassword sufficient pam_unix.so md5\n" + otherPass, "hash", "md5"},
		"an empty substack, quality":  {"passwd", "password " + skip + "password substack none\npassword optional pam_warn.so\npassword sufficient pam_unix.so md5\n" + otherPass, "quality", "none"},
		"an empty substack, no jump":  {"login", "auth substack none\n" + otherLock, "lockout", "locks"},
		"an empty include is nothing": {"login", "auth " + skip + "auth include none\nauth optional pam_warn.so\nauth optional pam_warn.so\n" + otherLock, "lockout", "locks"},

		// pam_unix with use_authtok fails when nothing has asked for a password, and a later line stores it.
		"use_authtok first":               {"passwd", "password sufficient pam_unix.so sha512 use_authtok\npassword required pam_unix.so md5\n", "hash", "md5"},
		"use_first_pass first":            {"passwd", "password sufficient pam_unix.so sha512 use_first_pass\npassword required pam_unix.so md5\n", "hash", "md5"},
		"use_first_pass after quality":    {"passwd", "password required pam_pwquality.so\npassword required pam_unix.so sha512 use_first_pass\n", "quality", "8 1"},
		"use_authtok first, jumps":        {"passwd", "password [success=1 default=ignore] pam_unix.so sha512 use_authtok\npassword sufficient pam_unix.so md5\npassword required pam_permit.so\n", "hash", "md5"},
		"history with nothing to look at": {"passwd", "password [success=ok default=1] pam_pwhistory.so use_authtok\n" + otherQuality + "password required pam_unix.so sha512\n", "quality", "none"},

		// A line that asks again gives another result for a password that it rejects, and pam_pwhistory none when it is to remember none.
		"one try, dies":                   {"passwd", "password [success=ok authtok_err=die default=ignore] pam_pwquality.so\npassword required pam_unix.so sha512\n", "quality", "8 1"},
		"three tries, goes on":            {"passwd", "password [success=ok authtok_err=die default=ignore] pam_pwquality.so retry=3\npassword required pam_unix.so sha512\n", "quality", "none"},
		"three tries, dies":               {"passwd", "password [success=ok maxtries=die default=ignore] pam_pwquality.so RETRY=3\npassword required pam_unix.so sha512\n", "quality", "8 1"},
		"one try, goes on":                {"passwd", "password [success=ok maxtries=die default=ignore] pam_pwquality.so\npassword required pam_unix.so sha512\n", "quality", "none"},
		"three tries with use_authtok":    {"passwd", "password [success=ok maxtries=die default=ignore] pam_pwquality.so use_authtok retry=3\npassword required pam_unix.so sha512\n", "quality", "none"},
		"history, one try":                {"passwd", otherQuality + "password [success=ok authtok_err=die default=ignore] pam_pwhistory.so\npassword required pam_unix.so sha512\n", "history", "none"},
		"history, one try, dies":          {"passwd", otherQuality + "password [success=ok maxtries=die default=ignore] pam_pwhistory.so use_authtok\npassword required pam_unix.so sha512\n", "history", "pam_pwhistory.so"},
		"history, three tries":            {"passwd", otherQuality + "password [success=ok maxtries=die default=ignore] pam_pwhistory.so use_authtok retry=3\npassword required pam_unix.so sha512\n", "history", "none"},
		"history remembers none, no jump": {"passwd", "password [success=1 default=ignore] pam_pwhistory.so remember=0\npassword [success=done default=die] pam_unix.so md5\npassword required pam_unix.so sha512\n", "hash", "md5"},
		"history remembers one, may jump": {"passwd", "password [success=1 default=ignore] pam_pwhistory.so remember=1\npassword [success=done default=die] pam_unix.so md5\npassword required pam_unix.so sha512\n", "hash", "unknown"}, // it refuses an old one
		"history remembers none":          {"passwd", "password required pam_pwhistory.so remember=0\npassword sufficient pam_unix.so md5 use_authtok\npassword required pam_unix.so sha512\n", "hash", "sha512"},

		"history refuses what is stored":            {"passwd", otherQuality + "password [default=ignore] pam_unix.so md5 use_authtok\npassword required pam_pwhistory.so use_authtok\npassword [success=done default=bad] pam_unix.so md5\npassword required pam_unix.so sha512 use_authtok\n", "hash", "unknown"},
		"history refuses, and done does not end it": {"passwd", otherQuality + "password required pam_pwhistory.so use_authtok\npassword [success=done default=bad] pam_unix.so md5\npassword required pam_unix.so sha512 use_authtok\n", "hash", "unknown"},
		"history refuses, and dies":                 {"passwd", otherQuality + "password requisite pam_pwhistory.so use_authtok\npassword [success=done default=bad] pam_unix.so md5\npassword required pam_unix.so sha512 use_authtok\n", "hash", "md5"},

		// The links to pam_unix.so.
		"a link stores before quality":   {"passwd", "password optional pam_unix_passwd.so md5\n" + otherPass, "quality", "none"},
		"a link stores another hash":     {"passwd", otherQuality + "password required pam_unix.so sha512 use_authtok\npassword required pam_unix_passwd.so md5 use_authtok\n", "hash", "unknown"},
		"a link checks the password":     {"login", strings.Replace(otherLock, "pam_unix.so", "pam_unix_auth.so", 1), "lockout", "locks"},
		"a link lets in before it":       {"login", "auth sufficient pam_unix_auth.so\n" + otherLock, "lockout", "open"},
		"a link in the directory /opt/x": {"login", strings.Replace(otherLock, "pam_unix.so", "/opt/x/pam_unix_auth.so", 1), "lockout", "unknown"},

		// libpwquality takes a blank before a number.
		"[enforcing= 0]":  {"passwd", strings.Replace(otherPass, "pwquality.so", "pwquality.so [enforcing= 0]", 1), "quality", "8 0"},
		"[minlen= 6]":     {"passwd", strings.Replace(otherPass, "pwquality.so", "pwquality.so [minlen= 6]", 1), "quality", "6 1"},
		"[enforcing=0 ]":  {"passwd", strings.Replace(otherPass, "pwquality.so", "pwquality.so [enforcing=0 ]", 1), "quality", "8 1"},
		"[enforcing= ]":   {"passwd", strings.Replace(otherPass, "pwquality.so", "pwquality.so [enforcing= ]", 1), "quality", "8 1"},
		"[enforcing =0]":  {"passwd", strings.Replace(otherPass, "pwquality.so", "pwquality.so [enforcing =0]", 1), "quality", "8 1"},
		"[enforcing= -0]": {"passwd", strings.Replace(otherPass, "pwquality.so", "pwquality.so [enforcing= -0]", 1), "quality", "8 0"},

		// Rules that skip pam_pwquality for some, or ask for a password that it does not see.
		"a condition skips it for some":           {"passwd", "password [success=1 default=ignore] pam_succeed_if.so uid < 1000\n" + otherQuality + "password required pam_unix.so sha512\n", "quality", "none"},
		"a condition skips it for nobody":         {"passwd", "password [success=1 default=ignore] pam_succeed_if.so uid = 0\n" + otherQuality + "password required pam_unix.so sha512\n", "quality", "8 1"},
		"for users who are not root":              {"passwd", "password [success=ok default=1] pam_rootok.so\n" + otherQuality + "password required pam_unix.so sha512\n", "quality", "none"},
		"skipped, and nobody asks":                {"passwd", "password [success=ok default=1] pam_rootok.so\n" + otherQuality + otherUnix, "quality", "8 1"},
		"two lines, each for some":                {"passwd", "password [success=1 default=ignore] pam_succeed_if.so uid < 1000\npassword requisite pam_pwquality.so minlen=9\npassword [success=1 default=ignore] pam_succeed_if.so uid >= 1000\npassword requisite pam_pwquality.so minlen=15\npassword required pam_unix.so sha512\n", "quality", "unknown"},
		"a module skips it":                       {"passwd", "password [success=ok default=1] pam_site.so\n" + otherQuality + "password required pam_unix.so sha512\n", "quality", "unknown"},
		"a module ends the stack":                 {"passwd", "password sufficient pam_site.so\n" + otherPass, "quality", "unknown"},
		"a module always ends the stack":          {"passwd", "password [default=done] pam_site.so\n" + otherPass, "quality", "none"},
		"a module may ask after required":         {"passwd", "password required pam_pwquality.so\npassword optional pam_site.so\npassword required pam_unix.so use_authtok sha512\n", "quality", "unknown"},
		"a module may ask after requisite":        {"passwd", otherQuality + "password optional pam_site.so\npassword required pam_unix.so use_authtok sha512\n", "quality", "8 1"},
		"pam_exec does not ask":                   {"passwd", "password required pam_pwquality.so\npassword optional pam_exec.so /bin/true\npassword required pam_unix.so use_authtok sha512\n", "quality", "8 1"},
		"pam_exec of 1.6 asks":                    {"passwd", "password required pam_pwquality.so\npassword optional pam_exec.so expose_authtok /bin/true\npassword required pam_unix.so use_authtok sha512\n", "quality", "unknown"},
		"pam_exec of 1.6 asks, hash":              {"passwd", "password optional pam_exec.so expose_authtok /bin/true\npassword sufficient pam_unix.so md5 use_authtok\npassword required pam_unix.so sha512\n", "hash", "unknown"},
		"the keyring asks":                        {"passwd", "password required pam_pwquality.so\npassword optional pam_gnome_keyring.so\npassword required pam_unix.so use_authtok sha512\n", "quality", "unknown"},
		"the keyring takes it":                    {"passwd", "password required pam_pwquality.so\npassword optional pam_gnome_keyring.so use_authtok\npassword required pam_unix.so use_authtok sha512\n", "quality", "8 1"},
		"another hash for root":                   {"passwd", "password [success=1 default=ignore] pam_succeed_if.so uid = 0\npassword sufficient pam_unix.so sha512\npassword required pam_unix.so md5\n", "hash", "unknown"},
		"a condition does not ask":                {"passwd", "password required pam_pwquality.so\npassword optional pam_succeed_if.so uid >= 0\npassword required pam_unix.so use_authtok sha512\n", "quality", "8 1"},
		"stored, although the stack fails for it": {"passwd", "password required pam_unix.so md5\npassword requisite pam_succeed_if.so user ingroup x\n", "hash", "md5"},

		// A module of the same name in another directory.
		"another pam_faillock":                     {"login", strings.ReplaceAll(otherLock, "pam_faillock", "/opt/x/pam_faillock"), "lockout", "unknown"},
		"another pam_faillock next to the real":    {"login", "auth optional /opt/x/pam_faillock.so preauth\n" + otherLock, "lockout", "locks"},
		"another pam_faillock, open anyway":        {"login", "auth sufficient pam_unix.so\n" + strings.ReplaceAll(otherLock, "pam_faillock", "/opt/x/pam_faillock"), "lockout", "open"},
		"another pam_deny":                         {"login", strings.Replace(otherLock, "pam_deny", "/opt/x/pam_deny", 1), "lockout", "locks"}, // the authfail line ends the stack
		"another pam_env":                          {"login", "auth required /opt/x/pam_env.so\n" + otherLock, "lockout", "locks"},
		"a module of a vendor":                     {"login", "auth required /opt/x/pam_site.so\n" + otherLock, "lockout", "locks"},
		"another pam_wheel":                        {"su", strings.Replace(otherWheel, "pam_wheel", "/opt/x/pam_wheel", 1), "su", "unknown"},
		"another pam_wheel, the line":              {"su", strings.Replace(otherWheel, "pam_wheel", "/opt/x/pam_wheel", 1), "line", "unknown"},
		"another pam_wheel next to the real":       {"su", "auth optional /opt/x/pam_wheel.so\n" + otherWheel, "su", "restricted"},
		"another pam_wheel, open anyway":           {"su", "auth sufficient pam_unix.so\n" + strings.Replace(otherWheel, "pam_wheel", "/opt/x/pam_wheel", 1), "su", "not restricted: pam_wheel.so is not reached: a rule before it ends the stack"},
		"another pam_pwquality":                    {"passwd", strings.Replace(otherPass, "pam_pwquality", "/opt/x/pam_pwquality", 1), "quality", "unknown"},
		"another pam_pwquality, history":           {"passwd", strings.Replace(otherPass, "pam_pwquality", "/opt/x/pam_pwquality", 1), "history", "pam_pwhistory.so"}, // which fails when nothing has asked for a password
		"another pam_pwquality that never rejects": {"passwd", "password optional /opt/x/pam_pwquality.so\npassword required pam_unix.so sha512\n", "quality", "none"},
		"another pam_pwhistory":                    {"passwd", strings.Replace(otherPass, "pam_pwhistory", "/opt/x/pam_pwhistory", 1), "history", "unknown"},
		"another pam_unix":                         {"passwd", strings.Replace(otherPass, "pam_unix", "/opt/x/pam_unix", 1), "hash", "unknown"},
		"another pam_userdb, quality":              {"passwd", "password sufficient /opt/x/pam_userdb.so\n" + otherPass, "quality", "unknown"},
		"another pam_userdb, hash":                 {"passwd", "password sufficient /opt/x/pam_userdb.so\n" + otherPass, "hash", "unknown"},
		"another pam_tty_audit":                    {"login", "auth sufficient /opt/x/pam_tty_audit.so\n" + otherLock, "lockout", "unknown"},
		"another pam_setquota":                     {"su", "auth sufficient /opt/x/pam_setquota.so\n" + otherWheel, "su", "unknown"},
		"pam_userdb of the system":                 {"passwd", "password sufficient pam_userdb.so\n" + otherPass, "quality", "8 1"},
		"many lines of pam_pwquality":              {"passwd", strings.Repeat("password required pam_pwquality.so\n", 4900) + "password required pam_unix.so sha512\n", "hash", "sha512"},
		"many modules that are not known":          {"passwd", strings.Repeat("password optional pam_site.so\n", 14) + otherPass, "quality", "unknown"},
		"$ISA":                                     {"login", strings.ReplaceAll(otherLock, "pam_faillock", "/lib/security/$ISA/pam_faillock"), "lockout", "unknown"},
	} {
		m := otherHost(t, "/usr/lib64/security").AddFile("/etc/pam.d/"+tc.service, tc.stack, 0o644, 0, 0)
		if got := pamSaid(t, m); got[tc.key] != tc.want {
			t.Errorf("%s: %q, want %q (%s)", name, got[tc.key], tc.want, got["why"])
		}
	}
	for path, want := range map[string]string{
		"/opt/x/":              "/etc/pam.d/login:1: the path of pam_faillock.so is outside the directories that the system has for modules",
		"/opt/y/":              "/etc/pam.d/login:1: the path of pam_faillock.so is not there",
		"/lib/security/$ISA/":  "/etc/pam.d/login:1: the path of pam_faillock.so has $ISA in it, an old notation: libpam puts a directory of its own build there, which most systems do not have",
		"/opt/secret-x/pam_x/": "/etc/pam.d/login:1: the path of pam_faillock.so is not there",
	} {
		m := otherHost(t, "/usr/lib64/security").AddFile("/etc/pam.d/login", strings.ReplaceAll(otherLock, "pam_faillock", path+"pam_faillock"), 0o644, 0, 0)
		if why := pamSaid(t, m)["why"]; !strings.HasPrefix(why, want) || strings.Contains(why, "secret-x") {
			t.Errorf("%s: %q, want %q", path, why, want)
		}
	}
}

// Debian has no links to pam_unix.so, so a line with one fails and stores nothing.
func TestPAMUnixLinkOfDebian(t *testing.T) {
	t.Parallel()
	m := otherHost(t, "/usr/lib/aarch64-linux-gnu/security").AddFile("/etc/pam.d/passwd", "password required pam_unix.so sha512\npassword optional pam_unix_passwd.so md5 use_authtok\n", 0o644, 0, 0)
	if got := pamSaid(t, m); got["hash"] != "sha512" {
		t.Errorf("%q (%s)", got["hash"], got["why"])
	}
}

// The stacks are given as they are in the files.
func TestPAMStacksAsWritten(t *testing.T) {
	t.Parallel()
	m := otherHost(t, "/usr/lib64/security").AddFile("/etc/pam.d/login", "auth substack none\nauth required pam_unix_auth.so\nauth required /opt/x/pam_wheel.so\n", 0o644, 0, 0)
	if got := modules(pamFacts(t, m).Stacks["login"], "auth"); got != "pam_unix_auth.so pam_wheel.so" {
		t.Errorf("%q", got)
	}
}

// The directory of the modules by all its names, on a host, in a mounted root and in an image.
func TestPAMPathOfTheSystem(t *testing.T) {
	t.Parallel()
	const arm, amd = "/usr/lib/aarch64-linux-gnu/security", "/usr/lib/x86_64-linux-gnu/security"
	for name, tc := range map[string]struct {
		dir   string
		links map[string]string
		path  string
		known bool
	}{
		"EL, /usr/lib64":           {"/usr/lib64/security", map[string]string{"/lib64": "usr/lib64"}, "/usr/lib64/security/", true},
		"EL, /lib64":               {"/usr/lib64/security", map[string]string{"/lib64": "usr/lib64"}, "/lib64/security/", true},
		"EL, /lib, not there":      {"/usr/lib64/security", map[string]string{"/lib": "usr/lib"}, "/lib/security/", false},
		"arm64, /usr/lib":          {arm, map[string]string{"/lib": "usr/lib"}, arm + "/", true},
		"arm64, /lib":              {arm, map[string]string{"/lib": "usr/lib"}, "/lib/aarch64-linux-gnu/security/", true},
		"amd64, /usr/lib":          {amd, map[string]string{"/lib": "usr/lib"}, amd + "/", true},
		"amd64, /lib":              {amd, map[string]string{"/lib": "/usr/lib"}, "/lib/x86_64-linux-gnu/security/", true},
		"amd64, /usr not merged":   {"/lib/x86_64-linux-gnu/security", nil, "/lib/x86_64-linux-gnu/security/", true},
		"another architecture":     {arm, map[string]string{"/lib": "usr/lib"}, "/lib/x86_64-linux-gnu/security/", false},
		"a link to the directory":  {"/usr/lib64/security", map[string]string{"/opt/m": "/usr/lib64/security"}, "/opt/m/", true},
		"a link to the module":     {"/usr/lib64/security", map[string]string{"/opt/m/pam_faillock.so": "/usr/lib64/security/pam_faillock.so"}, "/opt/m/", true},
		"a link to another module": {"/usr/lib64/security", map[string]string{"/opt/m/pam_faillock.so": "/usr/lib64/security/pam_permit.so"}, "/opt/m/", false},
		"relative":                 {"/usr/lib64/security", nil, "../security/", true},
		"relative, to elsewhere":   {"/usr/lib64/security", nil, "../../../opt/x/", false},
		"a directory below":        {"/usr/lib64/security", nil, "/usr/lib64/security/old/", false},
	} {
		m := otherHost(t, tc.dir).AddFile("/etc/pam.d/login", strings.ReplaceAll(otherLock, "pam_faillock", tc.path+"pam_faillock"), 0o644, 0, 0)
		b := hostfs.NewImageBuilder()
		b.BeginLayer()
		for _, link := range slices.Sorted(maps.Keys(tc.links)) {
			m.AddSymlink(link, tc.links[link])
			if err := b.Add(hostfs.ImageEntry{Path: link, Type: hostfs.ImageSymlink, Target: tc.links[link]}); err != nil {
				t.Fatal(err)
			}
		}
		for _, file := range append(strings.Fields("/etc/pam.d/login /etc/pam.d/su /etc/pam.d/sshd /etc/pam.d/passwd /etc/passwd "+aboveModules(tc.dir)+"/libpwquality.so.1 /opt/x/pam_faillock.so"), tc.dir+"/pam_permit.so", tc.dir+"/pam_faillock.so", tc.dir+"/pam_unix.so", tc.dir+"/pam_deny.so", tc.dir+"/pam_wheel.so", tc.dir+"/pam_rootok.so", tc.dir+"/pam_pwquality.so", tc.dir+"/pam_pwhistory.so", tc.dir+"/pam_env.so") {
			data, err := m.ReadFile(file)
			if err != nil {
				t.Fatal(name, err)
			}
			if err := b.Add(hostfs.ImageEntry{Path: file, Type: hostfs.ImageFile, Perm: 0o644, Size: int64(len(data)), Data: data, Keep: true}); err != nil {
				t.Fatal(err)
			}
		}
		want := "unknown"
		if tc.known {
			want = "locks"
		}
		if got := pamSaid(t, m); got["lockout"] != want {
			t.Errorf("%s: %q, want %q (%s)", name, got["lockout"], want, got["why"])
		}
		if got := pamSaidOf(t, hostfs.NewImageHost(b.Finish(nil), "x")); got["lockout"] != want {
			t.Errorf("%s, in an image: %q, want %q (%s)", name, got["lockout"], want, got["why"])
		}
	}

	// Without the directory of the modules, as in a root with /usr on another file system, the names of the directories tell.
	for path, want := range map[string]string{"/lib64/security/": "locks", "/lib/x86_64-linux-gnu/security/": "locks", "/opt/x/": "unknown"} {
		m := lockHost(strings.ReplaceAll(otherLock, "pam_faillock", path+"pam_faillock"), "")
		if got := pamSaid(t, m); got["lockout"] != want {
			t.Errorf("without the modules, %s: %q, want %q (%s)", path, got["lockout"], want, got["why"])
		}
	}
}

// The other facts that are read from the sessions and from the service of vsftpd.
func TestPAMOtherReaders(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ session, umask, unknown, limits string }{
		"as usual":              {"session optional pam_umask.so umask=077\nsession required pam_limits.so\n", "027", "", "yes"},
		"an empty substack":     {"session [success=2 default=ignore] pam_localuser.so\nsession substack none\nsession optional pam_warn.so\nsession optional pam_umask.so umask=000\n", "000", "", "no"},
		"others":                {"session optional /opt/x/pam_umask.so umask=077\nsession required /opt/x/pam_limits.so\n", "027", "the path of pam_umask.so is outside", "unknown"},
		"others behind the own": {"session required pam_limits.so\nsession required /opt/x/pam_limits.so\n", "027", "", "yes"},
	} {
		h := hostfs.NewTestHost(otherHost(t, "/usr/lib64/security").AddFile("/etc/pam.d/login", tc.session, 0o644, 0, 0).AddFile("/etc/pam.d/sshd", tc.session, 0o644, 0, 0), nil, false)
		umask, unknown, err := sessionUmask(t.Context(), h, facts.Setting{Value: "027"})
		if err != nil || umask.Value != tc.umask || !strings.Contains(unknown, tc.unknown) || (unknown == "") != (tc.unknown == "") {
			t.Errorf("%s: umask %q, unknown %q, %v", name, umask.Value, unknown, err)
		}
		limits, unknown := limitedSessions(t.Context(), h)
		if got := cmp.Or(limits.Value, "unknown"); got != tc.limits {
			t.Errorf("%s: limits %q, want %q (%s)", name, got, tc.limits, unknown)
		}
	}
	m := hostfs.NewMemFS().AddFile("/usr/lib64/security/pam_permit.so", "", 0o755, 0, 0).AddFile("/etc/pam.d/login", "session required pam_limits.so\n", 0o644, 0, 0)
	if limits, unknown := limitedSessions(t.Context(), hostfs.NewTestHost(m, nil, false)); limits.Value != "no" {
		t.Errorf("pam_limits.so is not installed: limits %q (%s)", limits.Value, unknown)
	}
	const list = "auth required pam_listfile.so item=user sense=deny file=/etc/ftpusers onerr=succeed\n"
	for name, tc := range map[string]struct{ stack, by, unknown string }{
		"the list":             {list + "auth required pam_unix.so\n", "/etc/ftpusers", ""},
		"of another module":    {strings.Replace(list, "pam_", "/opt/x/pam_", 1) + "auth required pam_unix.so\n", "", "the path of pam_listfile.so is"},
		"after a substack":     {"auth [success=2 default=ignore] pam_localuser.so\nauth substack none\nauth optional pam_warn.so\nauth sufficient pam_unix.so\n" + list + "auth required pam_unix.so\n", "", ""},
		"others do not matter": {list + "auth required /opt/x/pam_unix.so\n", "/etc/ftpusers", ""},
	} {
		m := otherHost(t, "/usr/lib64/security").AddFile("/etc/pam.d/vsftpd", tc.stack, 0o644, 0, 0).AddFile("/etc/ftpusers", "root\n", 0o600, 0, 0).AddFile("/usr/lib64/security/pam_listfile.so", "", 0o755, 0, 0)
		by, unknown := ftpPAMDenies(t.Context(), m, "vsftpd")
		if got := strings.Join(unknown, "; "); by != tc.by || !strings.Contains(got, tc.unknown) || (got == "") != (tc.unknown == "") {
			t.Errorf("vsftpd, %s: %q, unknown %q", name, by, got)
		}
	}
}

// A line that does not run for root does not enforce anything for it, whatever enforce_for_root says.
func TestPAMEnforceForRoot(t *testing.T) {
	t.Parallel()
	quality, history := "password requisite pam_pwquality.so enforce_for_root\n", "password requisite pam_pwhistory.so enforce_for_root remember=5 use_authtok\n"
	unix := "password required pam_unix.so sha512\n"
	for name, tc := range map[string]struct {
		stack            string
		quality, history string
	}{
		"for everyone":                           {quality + history + unix, "yes", "yes"},
		"not for root":                           {"password [success=2 default=ignore] pam_succeed_if.so uid = 0\n" + quality + history + unix, "no", "no"},
		"by its name":                            {quality + "password [success=1 default=ignore] pam_succeed_if.so user = root\n" + history + unix, "yes", "no"},
		"skipped, and history finds no password": {"password [success=1 default=ignore] pam_succeed_if.so user ingroup nobody-knows\n" + quality + history + unix, "yes", "yes"},
		"no change":                              {"password [success=1 default=ignore] pam_succeed_if.so uid = 0\n" + quality + "password required pam_unix.so sha512 use_authtok\n", "yes", "none"},
	} {
		f, err := collect(t, pamCollector{}, otherHost(t, "/usr/lib64/security").AddFile("/etc/pam.d/passwd", tc.stack, 0o644, 0, 0))
		if err != nil {
			t.Fatal(err)
		}
		p := f.Value.(*PAM)
		for kind, want := range map[string]string{"quality": tc.quality, "history": tc.history} {
			policy := map[string]PasswordPolicy{"quality": p.PasswordQuality, "history": p.PasswordHistory}[kind]
			got := "none"
			if _, ok := policy.Settings["enforce_for_root"]; ok {
				got = "yes"
			} else if policy.Module != "" {
				got = "no"
			}
			if got != want || slices.Contains(f.Unknown, "password_"+kind) {
				t.Errorf("%s, %s: %s, want %s (%v, %v)", name, kind, got, want, policy.Ignored, f.Skipped)
			}
		}
	}
}

// The reason names a line that rejects the passwords of some accounts, not one that is ignored for something else.
func TestPAMLinesForSome(t *testing.T) {
	t.Parallel()
	m := otherHost(t, "/usr/lib64/security").AddFile("/etc/pam.d/passwd", "password optional pam_cracklib.so\n"+
		"password [success=ok default=1] pam_succeed_if.so uid < 1000\n"+otherQuality+"password [success=ok default=1] pam_succeed_if.so uid >= 1000\npassword requisite pam_pwquality.so minlen=9\n"+
		"password required pam_unix.so sha512\n", 0o644, 0, 0).AddFile("/etc/passwd", "sys:$6$x$y:500:500::/:/bin/sh\n", 0o644, 0, 0)
	if got := pamSaid(t, m); got["quality"] != "unknown" || !strings.Contains(got["why"], "all of them together: pam_pwquality.so at /etc/pam.d/passwd:3: ") {
		t.Errorf("%q (%s)", got["quality"], got["why"])
	}
}

// What stands for an empty substack counts as a rule for the limit.
func TestPAMManyEmptySubstacks(t *testing.T) {
	t.Parallel()
	m := otherHost(t, "/usr/lib64/security").AddFile("/etc/pam.d/login", strings.Repeat("auth substack /x\n", 4*maxPAMRules), 0o644, 0, 0)
	r := newPAMReader(t.Context(), hostfs.NewTestHost(m, nil, false))
	rules, err := r.stack("login", "auth")
	if err != nil || len(rules) > maxPAMRules+1 || !slices.ContainsFunc(r.skipped, func(why string) bool { return strings.Contains(why, "too many rules") }) {
		t.Errorf("%d rules, %v", len(rules), err)
	}
}

// Two lines of a file, tried with the module: a line of 1023 bytes ends the reading, whatever it has, and so does a null byte.
func TestPAMLongQualityLine(t *testing.T) {
	t.Parallel()
	const conf, dropIn = "/etc/security/pwquality.conf", "/etc/security/pwquality.conf.d/a.conf"
	long := func(start string, n int) string { return start + strings.Repeat("x", n-len(start)) + "\n" }
	for name, tc := range map[string]struct{ dropIn, conf, want string }{
		"a comment that fits":            {"", long("#", 1022) + "minlen = 20\n", "20"},
		"a comment":                      {"", long("#", 1023) + "minlen = 20\n", "8"},
		"words that fit":                 {"", long("badwords = ", 1022) + "minlen = 20\n", "20"},
		"words":                          {"", long("badwords = ", 1023) + "minlen = 20\n", "8"},
		"blanks":                         {"", strings.Repeat(" ", 1023) + "\nminlen = 20\n", "8"},
		"after the setting":              {"", "minlen = 20\n" + long("#", 1023), "20"},
		"in a file before":               {long("#", 5000), "minlen = 20\n", "8"},
		"at the end of a file before":    {strings.TrimSpace(long("#", 1023)), "minlen = 20\n", "8"},
		"that fits, of a file before":    {long("#", 1022), "minlen = 20\n", "20"},
		"a null byte":                    {"", "# a\x00b\nminlen = 20\n", "8"},
		"a null byte that starts a line": {"", "\x00\nminlen = 20\n", "20"},
		"before a setting":               {"", "\x00minlen = 5\nminlen = 20\n", "20"},
		"before a long line":             {"", "\x00" + long("", 1022) + "minlen = 20\n", "20"},
		"a null byte in the last line":   {"# a\x00b", "minlen = 20\n", "20"},
		"a null byte behind the setting": {"", "minlen = 20\x00", "20"},
	} {
		m := otherHost(t, "/usr/lib64/security").AddFile(conf, tc.conf, 0o644, 0, 0)
		if tc.dropIn != "" {
			m.AddFile(dropIn, tc.dropIn, 0o644, 0, 0)
		}
		if got := pamSaid(t, m)["quality"]; got != tc.want+" 1" {
			t.Errorf("%s: %q, want %s 1", name, got, tc.want)
		}
	}
}

// Settings that cannot be read leave open only what depends on them.
func TestPAMUnreadableSettings(t *testing.T) {
	t.Parallel()
	const quality, unix = "password [success=ok authtok_err=die default=ignore] pam_pwquality.so\n", "password required pam_unix.so sha512\n"
	const libpwquality = "/usr/lib64/libpwquality.so.1"
	for name, tc := range map[string]struct {
		stack   string
		change  func(m *hostfs.MemFS)
		key     string
		quality string
	}{
		"no library":            {quality + unix, func(m *hostfs.MemFS) { m.SetError(libpwquality, fs.ErrNotExist) }, "password_quality", "unknown"},
		"no library, requisite": {otherQuality + unix, func(m *hostfs.MemFS) { m.SetError(libpwquality, fs.ErrNotExist) }, "password_quality", "unknown"},
		"history without its module": {"password required pam_pwquality.so\npassword required pam_pwhistory.so use_authtok\npassword required pam_unix.so sha512 use_authtok\n", func(m *hostfs.MemFS) {
			m.AddFile("/usr/lib64/security/pam_pwhistory.so", "", 0o755, 0, 0).AddFile("/etc/security/pwhistory.conf", "remember = 0\n", 0o644, 0, 0)
		}, "password_quality", "8 1"},
	} {
		m := otherHost(t, "/usr/lib64/security").AddFile("/etc/pam.d/passwd", tc.stack, 0o644, 0, 0)
		tc.change(m)
		f, err := collect(t, pamCollector{}, m)
		if err != nil {
			t.Fatal(err)
		}
		p := f.Value.(*PAM).PasswordQuality
		got := p.Settings["minlen"].Value + " " + p.Settings["enforcing"].Value
		if slices.Contains(f.Unknown, tc.key) {
			got = "unknown"
		}
		if got != tc.quality {
			t.Errorf("%s: %q, want %q (%v, %v)", name, got, tc.quality, p.Ignored, f.Skipped)
		}
	}
	m := pamFilesHost(t, strings.Replace(fileGood, "password sufficient pam_unix.so", "password requisite pam_pwhistory.so use_authtok\npassword sufficient pam_unix.so", 1)).SetError("/etc/security/pwhistory.conf", fs.ErrPermission).AddFile("/usr/lib64/security/pam_pwhistory.so", "/etc/security/pwhistory.conf", 0o755, 0, 0)
	p, f := collectOf[PAMFiles](t, pamFilesCollector{}, m, false)
	if got := said(f, "pwquality", "system-auth", p.Pwquality); !strings.HasPrefix(got, "yes | ") || strings.Contains(strings.Join(f.Skipped, " "), "pwhistory.conf") {
		t.Errorf("pwhistory.conf cannot be read: %q (%q)", got, f.Skipped)
	}
}
