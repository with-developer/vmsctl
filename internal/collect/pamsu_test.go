package collect

import (
	"fmt"
	"io/fs"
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
	t.Parallel()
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
		m := hostfs.NewMemFS().AddFile("/usr/lib64/libpam.so.0", "/usr/lib/pam.d/%s", 0o755, 0, 0)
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
	t.Parallel()
	const skipped = "not restricted: pam_wheel.so is not reached: a rule before it skips it, when "
	const module = " at /etc/pam.d/su:2 "
	for name, tc := range map[string]struct{ line, want string }{
		"members of a group":          {"auth [success=1 default=ignore] pam_succeed_if.so use_uid user ingroup users", skipped + "pam_succeed_if.so" + module + "succeeds"},
		"those who are not":           {"auth [success=ignore default=1] pam_succeed_if.so use_uid user ingroup users", skipped + "pam_succeed_if.so" + module + "fails"},
		"a caller":                    {"auth [success=1 default=ignore] pam_succeed_if.so ruser = backup", skipped + "pam_succeed_if.so" + module + "succeeds"},
		"a list":                      {"auth [success=1 default=ignore] pam_listfile.so item=ruser sense=allow file=/x", skipped + "pam_listfile.so" + module + "succeeds"},
		"at some times":               {"auth [success=1 default=ignore] pam_access.so", skipped + "pam_access.so" + module + "succeeds"},
		"a card":                      {"auth [success=ok default=1] pam_sss.so try_cert_auth", "unknown: /etc/pam.d/su: pam_wheel.so is not reached: a rule before it skips it, when pam_sss.so" + module + "fails"},
		"no card, by its value":       {"auth [success=ok authinfo_unavail=1 default=die] pam_sss.so try_cert_auth", "unknown: /etc/pam.d/su: pam_wheel.so is not reached: a rule before it skips it, when pam_sss.so" + module + "fails"},
		"a card, as authselect does":  {"auth [success=done authinfo_unavail=ignore ignore=ignore default=die] pam_sss.so try_cert_auth", "not restricted: pam_wheel.so is not reached: a rule before it ends the stack, when pam_sss.so" + module + "succeeds"},
		"a ticket":                    {"auth [success=ok default=1] pam_sss_gss.so", "unknown: /etc/pam.d/su: pam_wheel.so is not reached: a rule before it skips it, when pam_sss_gss.so" + module + "fails"},
		"a finger":                    {"auth [success=ok default=1] pam_fprintd.so", "unknown: /etc/pam.d/su: pam_wheel.so is not reached: a rule before it skips it, when pam_fprintd.so" + module + "fails"},
		"a directory without root":    {"auth [success=ok default=1] pam_sss.so", "unknown: /etc/pam.d/su: pam_wheel.so is not reached: a rule before it skips it, when pam_sss.so" + module + "fails"},
		"a directory, required":       {"auth required pam_sss.so", "restricted"},
		"a directory after a wheel":   {"auth required pam_wheel.so use_uid\nauth sufficient pam_unix.so\nauth sufficient pam_sss.so", "restricted"},
		"a module for accounts only":  {"auth [success=1 default=ignore] pam_time.so", "restricted"},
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

// A group that every user is in restricts nobody. The groups and options were tried with su on Debian 12.
func TestPAMSuWheelGroup(t *testing.T) {
	t.Parallel()
	const passwd = "root:x:0:0::/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/sh\nnobody:x:65534:65534::/:/usr/sbin/nologin\n"
	const everyone = "not restricted: every account that people log in with is in the group users"
	const maybe = "unknown: /etc/pam.d/su: the group users is the one that new accounts are put in on many systems, so it may be the group of all users rather than of administrators"
	const every = "unknown: /etc/pam.d/su: every account that people log in with is in the group staff, so it may be the group of all users rather than of administrators"
	const primary = "unknown: /etc/pam.d/su: the group staff is the primary group of 2 accounts, so it may be the group of all users rather than of administrators"
	const staff = "auth required pam_wheel.so use_uid group=staff"
	for name, tc := range map[string]struct{ line, passwd, group, want string }{
		"users":                        {"auth required pam_wheel.so use_uid group=users", passwd, "users:x:100:alice,bob\n", everyone},
		"users without some":           {"auth required pam_wheel.so use_uid group=users", passwd, "users:x:100:alice\n", maybe},
		"users with nobody":            {"auth required pam_wheel.so use_uid group=users", passwd, "users:x:100:\n", maybe},
		"users, as pam_wheel reads it": {"auth required pam_wheel.so group=wheel group=users", passwd, "users:x:100:alice,bob\n", everyone},
		"the last group counts":        {"auth required pam_wheel.so group=users group=wheel", passwd, "users:x:100:\n", "restricted"},
		"an empty group is wheel":      {"auth required pam_wheel.so group=", passwd, "", "restricted"},
		"users are denied":             {"auth required pam_wheel.so deny group=users", passwd, "users:x:100:alice\n", "not restricted: pam_wheel.so does not deny users outside the group"},
		"trust for users":              {"auth sufficient pam_wheel.so trust group=users", passwd, "users:x:100:alice,bob\n", everyone},
		"wheel with every account":     {"auth required pam_wheel.so", passwd, "wheel:x:10:alice,bob\n", "restricted"},
		"a group of administrators":    {staff, passwd, "staff:x:50:alice\n", "restricted"},
		"a group of nobody":            {staff, passwd, "staff:x:50:\n", "restricted"},
		"a group that is not there":    {staff, passwd, "", "restricted"},
		"a group of all accounts":      {staff, passwd, "staff:x:50:alice,bob\n", every},
		"the only account":             {staff, strings.Replace(passwd, "bob:x:1001", "bob:x:999", 1), "staff:x:50:alice\n", "restricted"},
		"the primary group of all":     {staff, strings.ReplaceAll(strings.ReplaceAll(passwd, ":1000::", ":50::"), ":1001::", ":50::"), "staff:x:50:\n", every},
		"the primary group of most":    {staff, strings.ReplaceAll(strings.ReplaceAll(passwd, ":1000::", ":50::"), ":1001::", ":50::") + "deploy:x:1002:1002::/srv:/bin/sh\n", "staff:x:50:\n", primary},
		"accounts are denied":          {"auth required pam_wheel.so deny group=staff", passwd, "staff:x:50:alice,bob\n", "not restricted: pam_wheel.so does not deny users outside the group"},
		"an entry that is broken":      {staff, passwd + "PLANTED:x:PLANTED:1::/:/bin/sh\n", "staff:x:50:alice\n", "unknown: /etc/pam.d/su: who is in the group staff is not known: /etc/passwd:6: malformed entry"},
		"no accounts to be read":       {staff, "", "staff:x:50:alice\n", "unknown: /etc/pam.d/su: who is in the group staff is not known: read /etc/passwd: permission denied"},
		"a group of a directory":       {"auth required pam_wheel.so group=domain_users", passwd, "", "unknown: /etc/pam.d/su: who is in the group domain_users is not known: it is not in /etc/group, and /etc/nsswitch.conf names sss for groups too"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/pam.d/su", "auth sufficient pam_rootok.so\n"+tc.line+"\nauth required pam_unix.so\n", 0o644, 0, 0).
			AddFile("/etc/passwd", tc.passwd, 0o644, 0, 0).AddFile("/etc/group", "root:x:0:\n"+tc.group, 0o644, 0, 0)
		if name == "a group of a directory" {
			m.AddFile("/etc/nsswitch.conf", "passwd: files sss # x\ngroup:\tfiles [SUCCESS=merge] sss systemd\n", 0o644, 0, 0)
		} else {
			m.AddFile("/etc/nsswitch.conf", "passwd: files sss\ngroup: files systemd # sss\n", 0o644, 0, 0)
		}
		if tc.passwd == "" {
			m.SetError("/etc/passwd", fs.ErrPermission)
		}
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

// A group that is not in /etc/group may come from any other service of nsswitch.conf. Those that a distribution names as installed have none.
func TestPAMSuWheelGroupElsewhere(t *testing.T) {
	t.Parallel()
	const unknown = "unknown: /etc/pam.d/su: who is in the group corp is not known: it is not in /etc/group, and /etc/nsswitch.conf names %s for groups too"
	for _, tt := range []struct{ name, nsswitch, group, want string }{
		{"Debian", "group: files systemd", "", ""},
		{"Ubuntu", "group: files [SUCCESS=merge] systemd", "", ""},
		{"openSUSE", "group: compat [SUCCESS=merge] systemd", "", ""},
		{"no line", "passwd: files oslogin", "", ""},
		{"a comment and an action", "group: files [oslogin=return] # authd", "", ""},
		{"Google's OS Login", "group: files cache_oslogin oslogin systemd", "", "cache_oslogin"},
		{"authd", "group: files systemd authd", "", "authd"},
		{"a service that no one knows", "group: files corpdir", "", "corpdir"},
		{"LDAP", "group: files ldap", "", "ldap"},
		{"systemd with a group of its own", "group: files systemd", "userdb", "systemd"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/pam.d/su", "auth sufficient pam_rootok.so\nauth required pam_wheel.so use_uid group=corp\nauth required pam_unix.so\n", 0o644, 0, 0).
			AddFile("/etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/sh\n", 0o644, 0, 0).
			AddFile("/etc/nsswitch.conf", tt.nsswitch+"\n", 0o644, 0, 0)
		if tt.group == "userdb" {
			m.AddFile("/etc/userdb/corp.group", "{}", 0o644, 0, 0)
			tt.group = ""
		}
		m.AddFile("/etc/group", "root:x:0:\n"+tt.group, 0o644, 0, 0)
		f, err := collect(t, pamCollector{}, m)
		if err != nil {
			t.Fatal(err)
		}
		got, want := f.Value.(*PAM).Effective["su_wheel"].Value, "restricted"
		if slices.Contains(f.Unknown, "effective.su_wheel") {
			got = "unknown: " + strings.Join(f.Skipped, "; ")
		}
		if tt.want != "" {
			want = fmt.Sprintf(unknown, tt.want)
		}
		if got != want {
			t.Errorf("%s: %q, want %q", tt.name, got, want)
		}
	}
}

// pam_wheel asks for all groups of a login (getgrouplist), so another service can add members to a group that /etc/group has too. Without a
// line for initgroups, glibc asks every service of group, also after a success. pam_wheel of CentOS 7 takes the members of the group itself
// (getgrnam) instead. An account whose primary group it is counts as well. The lines were tried with su and a service that adds bob, on CentOS 7, AlmaLinux 9, Debian 12 and 13.
func TestPAMSuWheelGroupMembersElsewhere(t *testing.T) {
	t.Parallel()
	const sssd = "/etc/sssd/sssd.conf"
	for _, tt := range []struct{ name, nsswitch, line, file, want string }{
		{"files", "group: files", "group=ops", "", ""},
		{"a merge", "group: files [SUCCESS=merge] sss [SUCCESS=merge] systemd", "group=ops", sssd, "sss"},
		{"no merge", "group: files sss", "group=ops", sssd, "sss"},
		{"SSSD first", "group: sss files systemd", "group=ops", sssd, "sss"},
		{"SSSD that is not set up", "group: files [SUCCESS=merge] sss [SUCCESS=merge] systemd\ninitgroups: files sss", "group=ops", "", ""},
		{"groups of a login", "group: files\ninitgroups: files sss", "group=ops", sssd, "sss"},
		{"a merge that only getgrnam sees", "group: files [SUCCESS=merge] ldap\ninitgroups: files", "group=ops", "", "ldap"},
		{"LDAP", "group: files ldap", "group=ops", "", "ldap"},
		{"systemd", "group: files [SUCCESS=merge] systemd", "group=ops", "", ""},
		{"systemd with a membership", "group: files [SUCCESS=merge] systemd", "group=ops", "/etc/userdb/bob:ops.membership", "systemd"},
		{"accounts, whose primary group it can be", "passwd: files sss\ngroup: files", "group=ops", sssd, "sss"},
		{"wheel", "group: files [SUCCESS=merge] sss", "", sssd, ""},
		{"sudo", "group: files [SUCCESS=merge] sss", "group=sudo", sssd, ""},
		{"a group that is not there, and groups of a login", "group: files\ninitgroups: files sss", "group=gone", sssd, ""},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/pam.d/su", "auth sufficient pam_rootok.so\nauth required pam_wheel.so use_uid "+tt.line+"\nauth required pam_unix.so\n", 0o644, 0, 0).
			AddFile("/etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/sh\n", 0o644, 0, 0).
			AddFile("/etc/group", "root:x:0:\nwheel:x:10:alice\nsudo:x:27:alice\nops:x:50:alice\n", 0o644, 0, 0).
			AddFile("/etc/nsswitch.conf", tt.nsswitch+"\n", 0o644, 0, 0)
		if tt.file != "" {
			m.AddFile(tt.file, "", 0o600, 0, 0)
		}
		f, err := collect(t, pamCollector{}, m)
		if err != nil {
			t.Fatal(err)
		}
		got, want := f.Value.(*PAM).Effective["su_wheel"].Value, "restricted"
		if slices.Contains(f.Unknown, "effective.su_wheel") {
			got = "unknown: " + strings.Join(f.Skipped, "; ")
		}
		if tt.want != "" {
			want = "unknown: /etc/pam.d/su: who is in the group ops besides those in /etc/group is not known: /etc/nsswitch.conf names " + tt.want + " for accounts too"
		}
		if got != want {
			t.Errorf("%s: %q, want %q", tt.name, got, want)
		}
	}
}
