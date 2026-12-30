package collect

import (
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// The umask of sessions, as pam_umask of Linux-PAM 1.3.1 to 1.7.0 sets it;
// the values were read in sessions of su on the distributions.
func TestSessionUmask(t *testing.T) {
	t.Parallel()
	const session = "session required pam_unix.so\n"
	passwd := func(gecos string) string {
		return "root:x:0:0:root:/root:/bin/bash\nbob:x:1000:1000:" + gecos + ":/home/bob:/bin/bash\n"
	}
	for name, tc := range map[string]struct {
		defs  string // login.defs
		files map[string]string
		want  string // the value, with "?" when there may be another, and its place
	}{
		"no pam_umask":                          {"UMASK 022\n", map[string]string{"login": session}, "022 /etc/login.defs:1"},
		"no pam_umask, open":                    {"UMASK 000\n", map[string]string{"login": session}, "000 /etc/login.defs:1"},
		"pam_umask reads login.defs":            {"UMASK 027\n", map[string]string{"login": session + "session optional pam_umask.so\n"}, "027 /etc/login.defs:1"},
		"umask=":                                {"UMASK 022\n", map[string]string{"login": session + "session optional pam_umask.so umask=0000\n"}, "000 /etc/pam.d/login:2"},
		"umask= of su only":                     {"UMASK 022\n", map[string]string{"login": session, "su": session + "session optional pam_umask.so umask=002\n"}, "002 /etc/pam.d/su:2"},
		"umask= of su-l only":                   {"UMASK 022\n", map[string]string{"su-l": session + "session optional pam_umask.so umask=002\n"}, "002 /etc/pam.d/su-l:2"},
		"umask= of sshd only":                   {"UMASK 022\n", map[string]string{"sshd": session + "session optional pam_umask.so UMASK=002\n"}, "002 /etc/pam.d/sshd:2"},
		"umask= of cron does not count":         {"UMASK 022\n", map[string]string{"cron": session + "session optional pam_umask.so umask=000\n"}, "022 /etc/login.defs:1"},
		"a umask= below 0":                      {"UMASK 022\n", map[string]string{"login": "session optional pam_umask.so\n", "/etc/passwd": passwd("Bob,umask=-1")}, "022 /etc/login.defs:1"},
		"a stricter umask=":                     {"UMASK 022\n", map[string]string{"login": session + "session optional pam_umask.so umask=077\n"}, "022 /etc/login.defs:1"},
		"included":                              {"UMASK 022\n", map[string]string{"login": "@include common-session\n", "common-session": session + "session optional pam_umask.so umask=000\n"}, "000 /etc/pam.d/common-session:2"},
		"the last pam_umask":                    {"UMASK 022\n", map[string]string{"login": "session optional pam_umask.so umask=000\nsession optional pam_umask.so\n"}, "022 /etc/login.defs:1"},
		"the last pam_umask, no value":          {"", map[string]string{"login": "session optional pam_umask.so umask=000\nsession optional pam_umask.so\n"}, "000 /etc/pam.d/login:1"},
		"the last umask=":                       {"UMASK 022\n", map[string]string{"login": "session optional pam_umask.so umask=000 umask=027\n"}, "022 /etc/login.defs:1"},
		"not a number":                          {"UMASK 022\n", map[string]string{"login": "session optional pam_umask.so umask=rwx\n"}, "022 /etc/login.defs:1"},
		"digits that are not octal":             {"UMASK 022\n", map[string]string{"login": "session optional pam_umask.so umask=0089\n"}, "000 /etc/pam.d/login:1"},
		"two UMASK lines":                       {"UMASK 000\nUMASK 022\n", map[string]string{"login": "session optional pam_umask.so\n"}, "000 /etc/login.defs:1"},
		"two UMASK lines, no pam_umask":         {"UMASK 000\nUMASK 022\n", map[string]string{"login": session}, "022 /etc/login.defs:2"},
		"/etc/default/login":                    {"", map[string]string{"login": "session optional pam_umask.so\n", "/etc/default/login": "UMASK=000\n"}, "000 /etc/default/login:1"},
		"login.defs before default/login":       {"UMASK 022\n", map[string]string{"login": "session optional pam_umask.so\n", "/etc/default/login": "UMASK=000\n"}, "022 /etc/login.defs:1"},
		"GECOS":                                 {"UMASK 022\n", map[string]string{"login": "session optional pam_umask.so\n", "/etc/passwd": passwd("Bob,,,umask=0")}, "000 /etc/passwd:2 (the GECOS field of bob)"},
		"GECOS without pam_umask":               {"UMASK 022\n", map[string]string{"login": session, "/etc/passwd": passwd("Bob,,,umask=0")}, "022 /etc/login.defs:1"},
		"GECOS, stricter":                       {"UMASK 022\n", map[string]string{"login": "session optional pam_umask.so\n", "/etc/passwd": passwd("Bob,umask=077")}, "022 /etc/login.defs:1"},
		"usergroups":                            {"UMASK 022\nUSERGROUPS_ENAB yes\n", map[string]string{"login": "session optional pam_umask.so usergroups\n"}, "022 /etc/login.defs:1"},
		"not reached":                           {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_succeed_if.so uid >= 0\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "022 /etc/login.defs:1"},
		"for root and system accounts":          {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_succeed_if.so uid >= 1000\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "000 /etc/pam.d/login:2"},
		"but for system accounts":               {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_usertype.so issystem\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "000 /etc/pam.d/login:2"},
		"but for a list":                        {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_listfile.so item=user sense=allow file=/x\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "000 /etc/pam.d/login:2"},
		"by a module that is not known":         {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_exec.so /x\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "022? /etc/login.defs:1"},
		"but for a module that is ignored":      {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_motd.so\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "000 /etc/pam.d/login:2"},
		"by a module that is ignored":           {"UMASK 022\n", map[string]string{"login": "session [success=ok default=1] pam_motd.so\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "022 /etc/login.defs:1"},
		"but for a type that it does not have":  {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_nologin.so\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "000 /etc/pam.d/login:2"},
		"by a module that depends on the host":  {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_xauth.so\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "022? /etc/login.defs:1"},
		"by a module that succeeds":             {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_lastlog.so\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "022 /etc/login.defs:1"},
		"pam_env without its file":              {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_env.so conffile=/none\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "022? /etc/login.defs:1"},
		"pam_limits without its file":           {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_limits.so conf=/none\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "022? /etc/login.defs:1"},
		"pam_limits, sufficient":                {"UMASK 022\n", map[string]string{"login": "session sufficient pam_limits.so conf=/none\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "022? /etc/login.defs:1"},
		"pam_limits, required":                  {"UMASK 022\n", map[string]string{"login": "session required pam_limits.so conf=/none\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "000 /etc/pam.d/login:2"},
		"pam_limits that skips it if it fails":  {"UMASK 022\n", map[string]string{"login": "session [success=ok default=1] pam_limits.so conf=/none\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "000 /etc/pam.d/login:2"},
		"pam_loginuid without auditd":           {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_loginuid.so require_auditd\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "022? /etc/login.defs:1"},
		"pam_loginuid":                          {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_loginuid.so\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "022 /etc/login.defs:1"},
		"pam_namespace without SELinux":         {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_namespace.so require_selinux\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "022? /etc/login.defs:1"},
		"pam_rootok has no session":             {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_rootok.so\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "000 /etc/pam.d/login:2"},
		"for cron":                              {"UMASK 022\n", map[string]string{"login": "session [success=ignore default=1] pam_succeed_if.so service in crond quiet use_uid\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "022 /etc/login.defs:1"},
		"another type's file that is not there": {"UMASK 022\n", map[string]string{"login": "password include gone\nauth include gone\nsession optional pam_umask.so umask=000\n"}, "000 /etc/pam.d/login:3"},
		"an @include that is not there":         {"UMASK 022\n", map[string]string{"login": "@include gone\nsession optional pam_umask.so umask=000\n"}, "022? /etc/login.defs:1"},
		"for some users":                        {"UMASK 022\n", map[string]string{"login": "session [success=1 default=ignore] pam_succeed_if.so user ingroup staff\nsession optional pam_umask.so umask=000\nsession required pam_unix.so\n"}, "000 /etc/pam.d/login:2"},
		"the default of login.defs":             {"", map[string]string{"login": session}, "022 default (login.defs(5))"},
		"a file that is not there":              {"UMASK 022\n", map[string]string{"login": "session include gone\nsession optional pam_umask.so umask=000\n"}, "022 /etc/login.defs:1"},
		"a file that cannot be read":            {"UMASK 022\n", map[string]string{"login": "session include secret\n"}, "022? /etc/login.defs:1"},
		"one that cannot be read, one weak":     {"UMASK 022\n", map[string]string{"login": "session include secret\n", "su": "session optional pam_umask.so umask=000\n"}, "000? /etc/pam.d/su:1"},
		"too many modules":                      {"UMASK 022\n", map[string]string{"login": strings.Repeat("session [success=1 default=ignore] pam_succeed_if.so user ingroup x\n", 60) + "session optional pam_umask.so\n"}, "022? /etc/login.defs:1"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/login.defs", tc.defs, 0o644, 0, 0).AddFile("/etc/pam.d/secret", "", 0o600, 0, 0).SetError("/etc/pam.d/secret", os.ErrPermission)
		for file, text := range tc.files {
			if !strings.HasPrefix(file, "/") {
				file = "/etc/pam.d/" + file
			}
			m.AddFile(file, text, 0o644, 0, 0)
		}
		f, err := collect(t, loginDefsCollector{}, m)
		if err != nil {
			t.Fatal(err)
		}
		s, partly := f.Value.(*LoginDefs).Effective["umask"], ""
		if slices.Contains(f.Partial, "effective.umask") {
			partly = "?"
		}
		if got := s.Value + partly + " " + s.Source; got != tc.want {
			t.Errorf("%s: %q, want %q (%v)", name, got, tc.want, f.Skipped)
		}
	}
}

// When the PAM service of the SSH server is not known, the umask is known all
// the same if no service gives a more permissive one.
func TestSessionUmaskUnknownSSHD(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"none is weaker":     {map[string]string{"other-ssh": "session optional pam_umask.so umask=027\n"}, "022"},
		"one is weaker":      {map[string]string{"other-ssh": "session optional pam_umask.so umask=000\n"}, "022?"},
		"one cannot be read": {map[string]string{"other-ssh": "session include secret\n"}, "022?"},
		"login is weaker":    {map[string]string{"login": "session optional pam_umask.so umask=000\n"}, "000"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/login.defs", "UMASK 022\n", 0o644, 0, 0).AddDir("/etc/pam.d", 0o755, 0, 0).
			AddFile("/etc/ssh/sshd_config", "", 0o600, 0, 0).SetError("/etc/ssh/sshd_config", os.ErrPermission).
			AddFile("/etc/secret", "", 0o600, 0, 0).SetError("/etc/secret", os.ErrPermission)
		for file, text := range tc.files {
			m.AddFile("/etc/pam.d/"+file, strings.Replace(text, "secret", "/etc/secret", 1), 0o644, 0, 0)
		}
		f, err := collect(t, loginDefsCollector{}, m)
		if err != nil {
			t.Fatal(err)
		}
		got := f.Value.(*LoginDefs).Effective["umask"].Value
		if len(f.Partial) > 0 {
			got += "?"
		}
		if got != tc.want {
			t.Errorf("%s: %s, want %s (%v)", name, got, tc.want, f.Skipped)
		}
	}
}

func TestOctalMask(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]string{"022": "22", "0": "0", "+7": "7", "1777": "777", "8": "", "": "", "-1": "777", "-": "", "u=rwx": "", "77777777777777777777777777": ""} {
		got := ""
		if n, ok := octalMask(value); ok {
			got = strconv.FormatUint(n, 8)
		}
		if got != want {
			t.Errorf("%q = %q, want %q", value, got, want)
		}
	}
}
