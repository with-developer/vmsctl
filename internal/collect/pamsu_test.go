package collect

import (
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

const (
	suWheelStack = "auth sufficient pam_rootok.so\nauth required pam_wheel.so use_uid\nauth required pam_unix.so\n"
	suOpenStack  = "auth sufficient pam_rootok.so\nauth required pam_unix.so\n"
)

// "su -" is the PAM service su-l in the su of util-linux, and su in that of
// shadow-utils. Every case was tried with both commands on the distributions.
func TestPAMSuLogin(t *testing.T) {
	const (
		utilLinux = "su\x00su-l\x00"
		shadow    = "su\x00"
	)
	for name, tc := range map[string]struct {
		program string
		files   map[string]string
		want    string
	}{
		"su-l includes su":            {utilLinux, map[string]string{"su": suWheelStack, "su-l": "auth include su\n"}, "restricted at /etc/pam.d/su:2"},
		"su-l of its own":             {utilLinux, map[string]string{"su": suWheelStack, "su-l": suOpenStack}, "not restricted: su - (the PAM service su-l): there is no pam_wheel.so at /etc/pam.d/su-l"},
		"su-l only":                   {utilLinux, map[string]string{"su": suOpenStack, "su-l": suWheelStack}, "not restricted: su: there is no pam_wheel.so at /etc/pam.d/su"},
		"su-l of its own, restricted": {utilLinux, map[string]string{"su": suWheelStack, "su-l": suWheelStack}, "restricted at /etc/pam.d/su:2"},
		"no su-l, other lets in":      {utilLinux, map[string]string{"su": suWheelStack, "other": suOpenStack}, "not restricted: su - (the PAM service su-l): there is no pam_wheel.so at /etc/pam.d/su-l"},
		"no su-l, other denies":       {utilLinux, map[string]string{"su": suWheelStack, "other": "auth required pam_deny.so\n"}, "restricted at /etc/pam.d/su:2"},
		"no wheel at all":             {utilLinux, map[string]string{"su": suOpenStack, "su-l": suOpenStack}, " at "},
		"su of shadow":                {shadow, map[string]string{"su": suWheelStack, "su-l": suOpenStack}, "restricted at /etc/pam.d/su:2"},
		"no program, a file":          {"", map[string]string{"su": suWheelStack, "su-l": suOpenStack}, "not restricted: su - (the PAM service su-l): there is no pam_wheel.so at /etc/pam.d/su-l"},
		"no program, no file":         {"", map[string]string{"su": suWheelStack, "other": suOpenStack}, "restricted at /etc/pam.d/su:2"},
		"the vendor's su-l":           {utilLinux, map[string]string{"su": suWheelStack, "/usr/lib/pam.d/su-l": suOpenStack}, "not restricted: su - (the PAM service su-l): there is no pam_wheel.so at /usr/lib/pam.d/su-l"},
	} {
		m := hostfs.NewMemFS()
		for file, text := range tc.files {
			if !strings.HasPrefix(file, "/") {
				file = "/etc/pam.d/" + file
			}
			m.AddFile(file, text, 0o644, 0, 0)
		}
		if tc.program != "" {
			m.AddFile("/usr/bin/su", tc.program, 0o4755, 0, 0)
		}
		if s := pamFacts(t, m).Effective["su_wheel"]; s.Value+" at "+s.Source != tc.want {
			t.Errorf("%s: %q at %q, want %q", name, s.Value, s.Source, tc.want)
		}
	}
}

// Modules before pam_wheel that skip it for some callers, or that may.
func TestPAMSuSkippedWheel(t *testing.T) {
	const skipped = "not restricted: pam_wheel.so is not reached: a rule before it skips it, when "
	const module = " at /etc/pam.d/su:2 "
	for name, tc := range map[string]struct{ line, want string }{
		"members of a group":          {"auth [success=1 default=ignore] pam_succeed_if.so use_uid user ingroup users", skipped + "pam_succeed_if.so" + module + "succeeds"},
		"those who are not":           {"auth [success=ignore default=1] pam_succeed_if.so use_uid user ingroup users", skipped + "pam_succeed_if.so" + module + "fails"},
		"a caller":                    {"auth [success=1 default=ignore] pam_succeed_if.so ruser = backup", skipped + "pam_succeed_if.so" + module + "succeeds"},
		"a list":                      {"auth [success=1 default=ignore] pam_listfile.so item=ruser sense=allow file=/x", skipped + "pam_listfile.so" + module + "succeeds"},
		"at some times":               {"auth [success=1 default=ignore] pam_time.so", skipped + "pam_time.so" + module + "succeeds"},
		"other targets than root":     {"auth [success=1 default=ignore] pam_succeed_if.so uid != 0", "restricted"},
		"root as the target":          {"auth [success=1 default=ignore] pam_succeed_if.so uid = 0", "not restricted: pam_wheel.so is not reached: a rule before it skips it"},
		"a caller who is root":        {"auth [success=1 default=ignore] pam_succeed_if.so use_uid uid = 0", "restricted"},
		"a caller of a system uid":    {"auth [success=1 default=ignore] pam_succeed_if.so use_uid uid < 1000", "not restricted: pam_wheel.so is not reached: a rule before it skips it, run by accounts with a uid below 1000"},
		"a caller of a high uid":      {"auth [success=1 default=ignore] pam_succeed_if.so use_uid uid >= 60000", "not restricted: pam_wheel.so is not reached: a rule before it skips it, run by accounts with a uid of 60000 or more"},
		"a system account":            {"auth [success=1 default=ignore] pam_usertype.so use_uid issystem", "not restricted: pam_wheel.so is not reached: a rule before it skips it, run by accounts with a uid below 1000"},
		"wheel by another module":     {"auth [success=1 default=ignore] pam_succeed_if.so use_uid user ingroup wheel", "restricted"},
		"a program that may fail":     {"auth [success=ignore default=1] pam_exec.so /usr/bin/x", "unknown: /etc/pam.d/su: pam_wheel.so is not reached: a rule before it skips it, when pam_exec.so" + module + "fails"},
		"a program's result unused":   {"auth optional pam_exec.so /usr/bin/x", "restricted"},
		"a program that must succeed": {"auth required pam_exec.so /usr/bin/x", "restricted"},
		"a way in before it":          {"auth sufficient pam_succeed_if.so use_uid user ingroup admins", "not restricted: pam_wheel.so is not reached: a rule before it ends the stack, when pam_succeed_if.so" + module + "succeeds"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/pam.d/su", "auth sufficient pam_rootok.so\n"+tc.line+"\nauth required pam_wheel.so use_uid\nauth required pam_unix.so\n", 0o644, 0, 0).
			AddFile("/etc/group", "root:x:0:\nwheel:x:10:\n", 0o644, 0, 0)
		f, err := collect(t, pamCollector{}, m)
		if err != nil {
			t.Fatal(err)
		}
		got := f.Value.(*PAM).Effective["su_wheel"].Value
		if slices.Contains(f.Unknown, "effective.su_wheel") {
			got = "unknown: " + strings.Join(f.Skipped, "; ")
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
