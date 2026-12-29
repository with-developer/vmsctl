package collect

import (
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// The files of authselect and of the package pam on Rocky Linux 9.
const (
	fileAuth    = "auth required pam_env.so\nauth required pam_faillock.so preauth silent\nauth sufficient pam_unix.so\nauth required pam_faillock.so authfail\nauth required pam_deny.so\n"
	fileAccount = "account required pam_faillock.so\naccount required pam_unix.so\n"
	filePass    = "password requisite pam_pwquality.so local_users_only\npassword sufficient pam_unix.so sha512 shadow use_authtok rounds=100000\npassword required pam_deny.so\n"
	fileGood    = fileAuth + fileAccount + filePass
)

// pamFilesHost is Rocky Linux 9 as installed, with a file as system-auth and password-auth.
func pamFilesHost(t testing.TB, text string) *hostfs.MemFS {
	m := hostfs.NewMemFS()
	for name, data := range loadTree(t, "rocky-9") {
		if strings.HasPrefix(name, "/etc/pam.d/") || strings.HasPrefix(name, "/etc/security/") || strings.HasPrefix(name, "/usr/") {
			m.AddFile(name, data, 0o644, 0, 0)
		}
	}
	for _, name := range pamIncluded {
		if text != "" {
			m.AddFile("/etc/pam.d/"+name, text, 0o644, 0, 0)
		}
	}
	return m
}

func (p *PAMFiles) part(name string) map[string]facts.Setting {
	return map[string]map[string]facts.Setting{"faillock": p.Faillock, "pwquality": p.Pwquality, "retry": p.Retry, "hash": p.Hash, "rounds": p.Rounds, "settings": p.Settings}[name]
}

// allSaid has the values of a file: faillock, pwquality, retry, hash, rounds and, of both, nullok.
func (p *PAMFiles) allSaid(f engine.Facts, file string) string {
	var out []string
	for _, field := range []string{"faillock", "pwquality", "retry", "hash", "rounds"} {
		value, _, _ := strings.Cut(said(f, field, file, p.part(field)), " ")
		out = append(out, value)
	}
	value, _, _ := strings.Cut(said(f, "settings", "nullok", p.Settings), " ")
	return strings.Join(append(out, value), " ")
}

// What authselect writes, and the files of the package, each compared with the modules themselves (pam 1.5.1).
func TestPAMFilesOfAuthselect(t *testing.T) {
	for name, want := range map[string]string{
		"":                 "no yes 3 sha512  yes",
		"el9-sssd":         "no yes 1 sha512  yes",
		"el9-sssd-stig":    "yes yes 1 sha512  no",
		"el9-sssd-all":     "yes yes 1 sha512  no",
		"el9-minimal-stig": "yes yes 1 sha512  no",
		"el9-winbind-stig": "yes yes 1 sha512  no",
	} {
		m := pamFilesHost(t, "").AddFile("/usr/lib64/security/pam_sss.so", "try_cert_auth\x00require_cert_auth\x00", 0o755, 0, 0)
		if name != "" {
			for _, file := range pamIncluded {
				tree := loadTree(t, "authselect/"+name)
				m.AddFile("/etc/authselect/"+file, tree["/etc/authselect/"+file], 0o644, 0, 0).AddSymlink("/etc/pam.d/"+file, "/etc/authselect/"+file)
			}
		}
		p, f := collectOf[PAMFiles](t, pamFilesCollector{}, m, false)
		for _, file := range pamIncluded {
			if got := p.allSaid(f, file); got != want || len(f.Skipped) > 0 {
				t.Errorf("%s: %s: %q, want %q (%q)", name, file, got, want, f.Skipped)
			}
		}
	}
}

// One change at a time of a file that has all that is asked. Each was compared with the modules of Rocky Linux 9.
func TestPAMFilesChanges(t *testing.T) {
	const pre, unix, fail = "auth required pam_faillock.so preauth silent\n", "auth sufficient pam_unix.so\n", "auth required pam_faillock.so authfail\n"
	const quality, hash = "password requisite pam_pwquality.so local_users_only\n", "password sufficient pam_unix.so sha512 shadow use_authtok rounds=100000\n"
	const account = "account required pam_faillock.so\n"
	for name, tt := range map[string]struct{ field, old, new, want string }{
		"all there":                           {"faillock", "", "", "yes | FILE:2"},
		"no preauth":                          {"faillock", pre, "", "no | FILE has no preauth line"},
		"a comment":                           {"faillock", pre, "#" + pre, "no | FILE has no preauth line"},
		"preauth after the password":          {"faillock", pre + unix, unix + pre, "no | the preauth line at FILE:3 comes after"},
		"no authfail":                         {"faillock", fail, "", "no | FILE has no authfail line"},
		"authfail before the password":        {"faillock", unix + fail, fail + unix, "yes | "}, // it counts every login, and the account line clears that
		"no account line":                     {"faillock", account, "", "no | FILE has no account line"},
		"an account line of another type":     {"faillock", account, "session required pam_faillock.so\n", "no | FILE has no account line"},
		"an account line after the end":       {"faillock", fileAccount, "account sufficient pam_unix.so\n" + account, "no | the account line of pam_faillock.so at FILE:7 is not reached"},
		"an account line for some":            {"faillock", fileAccount, "account sufficient pam_localuser.so\n" + account, "no | the account line of pam_faillock.so at FILE:7 is not reached, when pam_localuser.so at FILE:6 succeeds"},
		"an optional account line":            {"faillock", account, "account optional pam_faillock.so\n", "yes | "},
		"an optional preauth":                 {"faillock", pre, strings.Replace(pre, "required", "optional", 1), "no | a locked account still logs in"},
		"[default=die] authfail":              {"faillock", fail, "auth [default=die] pam_faillock.so authfail\n", "yes | "},
		"a jump over preauth":                 {"faillock", pre, "auth [success=1 default=ignore] pam_permit.so\n" + pre, "no | "},
		"a jump for one service":              {"faillock", pre, "auth [success=1 default=ignore] pam_succeed_if.so service in sshd quiet\n" + pre, "no | "},
		"a jump for all but one service":      {"faillock", pre, "auth [success=1 default=ignore] pam_succeed_if.so service notin system-auth:password-auth quiet\n" + pre, "no | "},
		"a jump for who runs su":              {"faillock", pre, "auth [success=1 default=ignore] pam_succeed_if.so use_uid user ingroup wheel quiet\n" + pre, "no | "},
		"a jump for a uid that runs su":       {"faillock", pre, "auth [success=1 default=ignore] pam_succeed_if.so use_uid uid >= 1000\n" + pre, "no | "},
		"a jump for all but root's su":        {"faillock", pre, "auth [success=ignore default=1] pam_rootok.so\n" + pre, "no | "},
		"an account line after pam_permit":    {"faillock", fileAccount, "account sufficient pam_permit.so\n" + account, "no | the account line of pam_faillock.so at FILE:7 is not reached"},
		"an account line for other uids":      {"faillock", account, "account [success=1 default=ignore] pam_succeed_if.so uid >= 1000 quiet\n" + account, "no | "},
		"an account line but for a module":    {"faillock", account, "account sufficient pam_site.so\n" + account, "no | "},
		"an account line if a module fails":   {"faillock", account, "account [success=1 default=ignore] pam_site.so\naccount [default=1] pam_permit.so\n" + account, "? "},
		"an account line unless one fails":    {"faillock", account, "account [success=ok default=1] pam_site.so\n" + account, "? "},
		"an account line that all get to":     {"faillock", account, "account required pam_nologin.so\naccount required pam_access.so\n" + account, "yes | "},
		"a sufficient module before":          {"faillock", pre, "auth sufficient pam_succeed_if.so uid >= 1000\n" + pre, "no | "},
		"an unknown module before":            {"faillock", pre, "auth sufficient pam_site.so\n" + pre, "no | "},
		"a security key besides it":           {"faillock", unix, "auth required pam_u2f.so cue nouserok\n" + unix, "yes | "},
		"in capitals":                         {"faillock", pre, "AUTH REQUIRED pam_faillock.so preauth\n", "yes | "},
		"PREAUTH":                             {"faillock", fail, "auth required pam_faillock.so AUTHFAIL\n", "no | FILE has no authfail line"},
		"an absolute path":                    {"faillock", pre, "auth required /usr/lib64/security/pam_faillock.so preauth\n", "yes | "},
		"an absolute path to nothing":         {"faillock", pre, "auth [module_unknown=ignore default=bad] /opt/pam_faillock.so preauth\n", "? FILE:2: the path of pam_faillock.so is not there"},
		"deny=0":                              {"faillock", fail, "auth required pam_faillock.so authfail\nauth required pam_faillock.so preauth deny=0\n", "yes | "},
		"deny=0 where the lock is checked":    {"faillock", pre, "auth required pam_faillock.so preauth deny=0\n", "no | pam_faillock.so never locks: deny is 0 at FILE:2"},
		"a continued line":                    {"faillock", pre, "auth required \\\n  pam_faillock.so preauth\n", "yes | FILE:2"},
		"a continued line before a blank":     {"faillock", "auth required pam_env.so\n", "auth required pam_env.so \\\n\n", "? FILE:1: a line that ends in a backslash"},
		"the same of another type":            {"faillock", quality, "password requisite pam_pwquality.so \\\n\n", "yes | "},
		"a malformed line":                    {"faillock", quality, "password requisite\n", "? FILE:8: malformed rule"},
		"pam_tally2":                          {"faillock", fileAuth, "auth required pam_tally2.so deny=3\nauth required pam_unix.so\n", "no | FILE has no preauth line"},
		"other directories":                   {"faillock", fail, "auth required pam_faillock.so authfail dir=/srv/x\n", "no | failures are counted in another directory"},
		"a file that is not there":            {"faillock", pre, "auth include local\n" + pre, "? "},
		"pwquality":                           {"pwquality", "", "", "yes | FILE:8"},
		"no pwquality":                        {"pwquality", quality, "", "no | FILE has no password line of pam_pwquality.so"},
		"another type":                        {"pwquality", quality, "auth requisite pam_pwquality.so\n", "no | FILE has no password line"},
		"required":                            {"pwquality", quality, "password required pam_pwquality.so\n", "yes | "},
		"optional":                            {"pwquality", quality, "password optional pam_pwquality.so\n", "no | pam_pwquality.so at FILE:8: "},
		"after pam_unix":                      {"pwquality", quality + hash, hash + quality, "no | pam_pwquality.so at FILE:9: "},
		"pam_unix asks again":                 {"pwquality", hash, "password sufficient pam_unix.so sha512\n", "yes | "},
		"required, and pam_unix asks again":   {"pwquality", quality + hash, "password required pam_pwquality.so\npassword sufficient pam_unix.so sha512\n", "no | "},
		"a jump over it for some":             {"pwquality", quality, "password [success=ignore default=1] pam_succeed_if.so uid >= 1000\n" + quality, "? "},
		"a jump over it by a module":          {"pwquality", quality, "password [success=1 default=ignore] pam_site.so\n" + quality, "? "},
		"an optional module before":           {"pwquality", quality, "password optional pam_site.so\n" + quality, "yes | "},
		"a jump over it by pam_sss":           {"pwquality", quality, "password [success=1 default=ignore] pam_sss.so\n" + quality, "no | "},
		"another name of pam_unix before":     {"pwquality", quality, "password required pam_unix_passwd.so md5\n" + quality, "no | "},
		"a relative path to nothing":          {"pwquality", quality, "password [success=ok module_unknown=ignore default=die] sub/pam_pwquality.so\n", "? FILE:8: the path of pam_pwquality.so is not there"},
		"warnings only":                       {"pwquality", quality, "password requisite pam_pwquality.so enforcing=0\n", "no | pam_pwquality.so only warns: enforcing is 0 at FILE:8"},
		"retry":                               {"retry", "", "", "1 | default"},
		"retry on the line":                   {"retry", quality, "password requisite pam_pwquality.so retry=5\n", "5 | FILE:8"},
		"the retry of the second line":        {"retry", quality, "password requisite pam_pwquality.so retry=2\npassword requisite pam_pwquality.so use_authtok retry=9\n", "9 | FILE:9"},
		"a retry of 0 beside another":         {"retry", quality, "password requisite pam_pwquality.so retry=0\npassword requisite pam_pwquality.so use_authtok retry=2\n", "0 | FILE:8"},
		"the retry of a line that only warns": {"retry", quality, "password requisite pam_pwquality.so enforcing=0 retry=2\n", "2 | FILE:8"},
		"the retry of an optional line":       {"retry", quality, "password optional pam_pwquality.so retry=2\n", "2 | FILE:8"},
		"warnings first":                      {"pwquality", quality, "password requisite pam_pwquality.so enforcing=0\npassword requisite pam_pwquality.so use_authtok\n", "yes | FILE:9"},
		"optional first":                      {"pwquality", quality, "password optional pam_pwquality.so minlen=20\npassword requisite pam_pwquality.so retry=2\n", "yes | FILE:9"},
		"pam_cracklib first":                  {"pwquality", quality, "password requisite pam_cracklib.so\npassword requisite pam_pwquality.so use_authtok\n", "yes | FILE:9"},
		"retry without the module":            {"retry", quality, "", " | FILE has no password line"},
		"sha512":                              {"hash", "", "", "sha512 | FILE:9"},
		"yescrypt after it":                   {"hash", hash, "password sufficient pam_unix.so sha512 yescrypt\n", "yescrypt | FILE:9"},
		"yescrypt before it":                  {"hash", hash, "password sufficient pam_unix.so yescrypt sha512\n", "sha512 | FILE:9"},
		"no hash option":                      {"hash", hash, "password sufficient pam_unix.so shadow\n", " | "},
		"no pam_unix":                         {"hash", hash, "password sufficient pam_sss.so\n", " | FILE has no password line of pam_unix.so"},
		"pam_unix not reached":                {"hash", quality, "password sufficient pam_sss.so\n", "? FILE: the password lines do not certainly reach"},
		"two with other options":              {"hash", hash, "password required pam_unix.so sha512\npassword required pam_unix.so md5\n", "? FILE: more than one"},
		"two names of pam_unix":               {"hash", hash, "password required pam_unix.so sha512\npassword required pam_unix_passwd.so md5\n", "? FILE: more than one"},
		"another name of pam_unix":            {"hash", hash, "password sufficient pam_unix_passwd.so sha512\n", "sha512 | FILE:9"},
		"a relative path to nothing, sha512":  {"hash", hash, "password sufficient sub/pam_unix.so sha512 use_authtok\npassword sufficient pam_unix.so md5 use_authtok\n", "? FILE:9: the path of pam_unix.so is not there"},
		"a jump over sha512 by pam_sss":       {"hash", hash, "password [success=ok default=1] pam_sss.so\n" + hash + "password sufficient pam_unix.so md5 use_authtok\n", "? FILE: more than one"},
		"rounds":                              {"rounds", "", "", "100000 | FILE:9"},
		"no rounds":                           {"rounds", " rounds=100000", "", " | FILE:9"},
		"the last rounds":                     {"rounds", "rounds=100000", "rounds=100000 rounds=5000", "5000 | FILE:9"},
		"rounds that are no number":           {"rounds", "rounds=100000", "rounds=PLANTED", "other | FILE:9"},
		"empty rounds":                        {"rounds", "rounds=100000", "rounds=", "other | FILE:9"},
		"rounds in capitals":                  {"rounds", "rounds=100000", "ROUNDS=100000", " | FILE:9"},
		"rounds on the auth line":             {"rounds", fileGood, fileAuth + "auth optional pam_unix.so rounds=100000\n" + strings.ReplaceAll(filePass, " rounds=100000", ""), " | FILE:8"},
	} {
		if !strings.Contains(fileGood, tt.old) {
			t.Fatalf("%s: %q is not there", name, tt.old)
		}
		m := pamFilesHost(t, strings.Replace(fileGood, tt.old, tt.new, 1))
		p, f := collectOf[PAMFiles](t, pamFilesCollector{}, m, false)
		for _, file := range pamIncluded {
			want := strings.ReplaceAll(tt.want, "FILE", "/etc/pam.d/"+file)
			got := said(f, tt.field, file, p.part(tt.field))
			if reason, unknown := strings.CutPrefix(want, "? "); unknown && strings.HasPrefix(got, "? ") && strings.Contains(got, reason) {
				continue // the reasons are those of both files
			}
			if !strings.HasPrefix(got, want) || strings.Contains(got, "PLANTED") {
				t.Errorf("%s: %q, want %q", name, got, want)
			}
		}
	}
}

// One of the files is what it is whatever the other one has, and what a file includes counts.
func TestPAMFilesEachOnItsOwn(t *testing.T) {
	collected := func(m *hostfs.MemFS) string {
		p, f := collectOf[PAMFiles](t, pamFilesCollector{}, m, false)
		return p.allSaid(f, "system-auth") + ", " + p.allSaid(f, "password-auth")
	}
	const good, none = "yes yes 1 sha512 100000 no", "no no    no"
	for name, tt := range map[string]struct {
		m    *hostfs.MemFS
		want string
	}{
		"both":                       {pamFilesHost(t, fileGood), good + ", " + good},
		"one without it":             {pamFilesHost(t, fileGood).AddFile("/etc/pam.d/password-auth", "auth required pam_deny.so\n", 0o644, 0, 0), good + ", " + none},
		"one that includes the rest": {pamFilesHost(t, fileGood).AddFile("/etc/pam.d/password-auth", "auth substack system-auth\naccount include system-auth\npassword substack system-auth\n", 0o644, 0, 0), good + ", " + good},
		"a link that leads nowhere":  {pamFilesHost(t, fileGood).AddSymlink("/etc/pam.d/password-auth", "/etc/authselect/gone"), good[:len(good)-2] + "?, no no    ?"},
		"one that cannot be read":    {pamFilesHost(t, fileGood).SetError("/etc/pam.d/password-auth", fs.ErrPermission), good[:len(good)-2] + "?, ? ? ? ? ? ?"},
		"no files at all":            {hostfs.NewMemFS(), "no no    ?, no no    ?"},
	} {
		if got := collected(tt.m); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
	m := pamFilesHost(t, fileGood).AddFile("/etc/pam.d/password-auth", "auth include local\naccount include local\npassword include local\n", 0o644, 0, 0).AddFile("/etc/pam.d/local", fileGood, 0o644, 0, 0)
	if p, _ := collectOf[PAMFiles](t, pamFilesCollector{}, m, false); p.Rounds["password-auth"].Source != "/etc/pam.d/local:9" {
		t.Errorf("rounds of an included file: %+v", p.Rounds)
	}
}

// Which options let in with an empty password was tried with pam_unix of Rocky Linux 9: those that start with nullok, and nullresetok when the
// password has expired. NULLOK is not one, and a search for the word that ignores the case finds it.
func TestPAMFilesNullok(t *testing.T) {
	for line, want := range map[string]string{
		"auth sufficient pam_unix.so nullok\n":                "yes | /etc/pam.d/system-auth:11",
		"auth sufficient pam_unix.so try_first_pass nullok\n": "yes | ",
		"auth sufficient pam_unix.so nullok_secure\n":         "yes | ",
		"auth sufficient pam_unix.so nullok=0\n":              "yes | ",
		"auth sufficient pam_unix.so [nullok]\n":              "yes | ",
		"auth sufficient pam_unix.so NULLOK\n":                "yes | ",
		"auth sufficient pam_unix.so nullresetok\n":           "yes | ",
		"auth sufficient pam_unix_auth.so nullok\n":           "yes | ",
		"auth sufficient pam_unix_auth.so secret= x nullok\n": "? /etc/pam.d/system-auth:11: an argument with the name of a credential",
		"auth sufficient pam_unix.so \\\n  nullok\n":          "yes | ",
		"password sufficient pam_unix.so nullok\n":            "yes | ",
		"# auth sufficient pam_unix.so nullok\n":              "no | ",
		"auth sufficient pam_unix.so # nullok\n":              "no | ",
		"auth sufficient pam_unix.so user=nullok\n":           "no | ",
		"auth sufficient pam_unix.so\nnullok\n":               "? /etc/pam.d/system-auth:12: malformed rule",
	} {
		m := pamFilesHost(t, fileGood).AddFile("/etc/pam.d/system-auth", fileGood+line, 0o644, 0, 0)
		p, f := collectOf[PAMFiles](t, pamFilesCollector{}, m, false)
		if got := said(f, "settings", "nullok", p.Settings); !strings.HasPrefix(got, want) {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
	m := pamFilesHost(t, fileGood).AddFile("/etc/pam.d/sshd", "auth required pam_unix.so nullok\n", 0o644, 0, 0)
	if p, _ := collectOf[PAMFiles](t, pamFilesCollector{}, m, false); p.Settings["nullok"].Source != "/etc/pam.d/sshd:1" {
		t.Errorf("the line of a service: %+v", p.Settings["nullok"])
	}
}

// The setting of the files for libpwquality, whatever a PAM line has.
func TestPAMFilesRetry(t *testing.T) {
	const conf, dropIn = "/etc/security/pwquality.conf", "/etc/security/pwquality.conf.d/stig.conf"
	line := strings.Replace(fileGood, "local_users_only", "retry=2", 1)
	for name, tt := range map[string]struct {
		file, conf, dropIn, setting, retry string
	}{
		"not set":                    {fileGood, "# retry = 3\n", "", " | no line of", "1 | default"},
		"in the file":                {fileGood, "retry = 3\n", "", "3 | " + conf + ":1", "3 | " + conf + ":1"},
		"the last line":              {fileGood, "retry = 3\nretry=4\n", "", "4 | " + conf + ":2", "4 | "},
		"in a drop-in":               {fileGood, "", "retry = 3\n", "3 | " + dropIn + ":1", "3 | "},
		"the file is read after it":  {fileGood, "retry = 5\n", "retry = 3\n", "5 | " + conf + ":1", "5 | "},
		"the PAM line counts more":   {line, "retry = 3\n", "", "3 | " + conf + ":1", "2 | /etc/pam.d/system-auth:8"},
		"behind a line that is none": {fileGood, "PLANTED = x\nretry = 3\n", "", " | no line of", "1 | default"},
		"not a number":               {fileGood, "retry = three\n", "", " | no line of", "1 | default"},
	} {
		m := pamFilesHost(t, tt.file).AddFile(conf, tt.conf, 0o644, 0, 0)
		if tt.dropIn != "" {
			m.AddFile(dropIn, tt.dropIn, 0o644, 0, 0)
		}
		p, f := collectOf[PAMFiles](t, pamFilesCollector{}, m, false)
		if got, retry := said(f, "settings", "retry", p.Settings), said(f, "retry", "system-auth", p.Retry); !strings.HasPrefix(got, tt.setting) || !strings.HasPrefix(retry, tt.retry) {
			t.Errorf("%s: %q and %q, want %q and %q", name, got, retry, tt.setting, tt.retry)
		}
		if strings.Contains(strings.ToUpper(strings.Join(f.Skipped, " ")), "PLANTED") {
			t.Errorf("%s: the text of a line is in %q", name, f.Skipped)
		}
	}
	p, f := collectOf[PAMFiles](t, pamFilesCollector{}, pamFilesHost(t, fileGood).AddFile("/usr/lib64/libpwquality.so.1", "", 0o755, 0, 0).SetError("/usr/lib64/libpwquality.so.1", fs.ErrNotExist), false)
	if !slices.Contains(f.Unknown, "settings.retry") || !slices.Contains(f.Unknown, "retry.system-auth") {
		t.Errorf("without libpwquality: %+v, unknown %q", p.Settings["retry"], f.Unknown)
	}
}

func FuzzPAMFilesSystemAuth(f *testing.F) {
	addPAMSeeds(f)
	f.Add([]byte(fileGood))
	fuzzCollector(f, pamFilesCollector{}, "/etc/pam.d/system-auth", "rocky-9")
}

// The files of pam_files are for any service; the same file as the service of sshd (PAMServiceName) is for sshd alone, and the pam facts say so.
func TestPAMFilesAsAService(t *testing.T) {
	text := strings.Replace(fileGood, "auth required pam_faillock.so preauth", "auth [success=1 default=ignore] pam_succeed_if.so service != password-auth\nauth required pam_faillock.so preauth", 1)
	m := pamFilesHost(t, text)
	rules, err := (&pamReader{ctx: t.Context(), fsys: m, unknown: map[string]bool{}}).stack("password-auth", "")
	if err != nil {
		t.Fatal(err)
	}
	service, file := &pamReader{ctx: t.Context(), fsys: m, unknown: map[string]bool{}}, newPAMReader(t.Context(), m)
	if p := service.lockout("sshd", "password-auth", rules); !p.Enforced || len(service.unknown) > 0 {
		t.Errorf("as a service: %+v, unknown %v", p, service.unknown)
	}
	if p := file.lockout("password-auth", "password-auth", rules); p.Enforced {
		t.Errorf("as a file that services include: %+v", p)
	}
}
