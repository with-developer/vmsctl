package collect

import (
	"context"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

func apparmorOf(t *testing.T, m *hostfs.MemFS, live bool) (enforcing, unknown bool) {
	t.Helper()
	got, err := macCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, live))
	if err != nil {
		t.Fatal(err)
	}
	unknown = slices.Contains(got.Unknown, "apparmor.enforcing")
	if unknown != (len(got.Skipped) > 0) {
		t.Errorf("unknown %v, skipped %v", unknown, got.Skipped)
	}
	return got.Value.(*MAC).Apparmor.Enforcing, unknown
}

// What the distributions have, by the kernel's list for root (taken from virtual machines) and by the files. With only the profiles that are
// unconfined or in complain mode, nothing is enforced.
func TestApparmorOfRealDistributions(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"ubuntu-22.04", "ubuntu-24.04", "debian-13"} {
		tree := loadTree(t, "apparmor/"+name)
		host := func(list string, without ...string) *hostfs.MemFS {
			m := hostfs.NewMemFS().AddFile("/proc/filesystems", "nodev\tsysfs\n", 0o444, 0, 0).AddFile("/sys/module/apparmor/parameters/enabled", "Y\n", 0o444, 0, 0)
			for file, text := range tree {
				if strings.HasPrefix(file, apparmorDir) && !slices.Contains(without, file) {
					m.AddFile(file, text, 0o644, 0, 0)
				}
			}
			m.AddFile(apparmorProfiles, list, 0o444, 0, 0)
			return m
		}
		list := tree[apparmorProfiles]
		weak := strings.NewReplacer("(enforce)", "(complain)").Replace(list)
		for _, live := range []bool{true, false} {
			if enforcing, unknown := apparmorOf(t, host(list), live); !enforcing || unknown {
				t.Errorf("%s (live %v): enforcing %v, unknown %v", name, live, enforcing, unknown)
			}
			// The kernel's list decides on a running host, the files on a mounted root.
			if enforcing, unknown := apparmorOf(t, host(weak), live); enforcing == live || unknown {
				t.Errorf("%s, only complain in the kernel (live %v): enforcing %v, unknown %v", name, live, enforcing, unknown)
			}
			if enforcing, unknown := apparmorOf(t, host(list, apparmorDir+"/lsb_release", apparmorDir+"/unix-chkpwd"), live); enforcing != live || unknown {
				t.Errorf("%s, only complain and unconfined in the files (live %v): enforcing %v, unknown %v", name, live, enforcing, unknown)
			}
		}
		// Only root may read the list; a container does not have it, or has that of its host.
		if enforcing, unknown := apparmorOf(t, host(weak).SetError(apparmorProfiles, fs.ErrPermission), true); !enforcing || unknown {
			t.Errorf("%s, not root: enforcing %v, unknown %v", name, enforcing, unknown)
		}
		if enforcing, unknown := apparmorOf(t, host(list, apparmorDir+"/lsb_release", apparmorDir+"/unix-chkpwd").SetError(apparmorProfiles, fs.ErrPermission), true); enforcing || !unknown {
			t.Errorf("%s, not root and no profile in the files: enforcing %v, unknown %v", name, enforcing, unknown)
		}
		if enforcing, unknown := apparmorOf(t, host(weak).AddFile("/.dockerenv", "", 0o644, 0, 0), true); !enforcing || unknown {
			t.Errorf("%s, a container: enforcing %v, unknown %v", name, enforcing, unknown)
		}
	}
}

// A file of many braces takes no longer than its size.
func TestApparmorLongFile(t *testing.T) {
	// Not parallel: it measures time.
	for _, text := range []string{"@{x} = " + strings.Repeat("{ ", 1<<20), strings.Repeat("@{x} = {a}\n", 1<<18), strings.Repeat("a flags=(complain) { }\n", 1<<17), strings.Repeat("(", 1<<21)} {
		start := time.Now()
		if enforces, _ := textEnforces(text); enforces || time.Since(start) > 10*time.Second {
			t.Errorf("%.20q: %v after %v", text, enforces, time.Since(start))
		}
	}
}

func TestApparmorKernelList(t *testing.T) {
	t.Parallel()
	for list, want := range map[string]bool{
		"":                                       false,
		"/usr/bin/man (enforce)\nx (complain)\n": true,
		"x (kill)\n":                             true,
		"x (user)\n":                             true, // flags=(prompt)
		"x (complain)\ny (unconfined)\nz (mixed)\n":        false,
		"x (complain)\nx//child (enforce)\n":               false,
		":lxd-c1_<var-lib-lxd>:/usr/bin/man (enforce)\n":   false,
		"/opt/a program (enforce)\n":                       true,
		"/opt/a program (enforce) (complain)\n(enforce)\n": false,
	} {
		if got := kernelEnforces(list); got != want {
			t.Errorf("%q: %v, want %v", list, got, want)
		}
	}
}

// Tried with apparmor_parser 3.0 (Ubuntu 22.04), 4.0 (Ubuntu 24.04) and 4.1 (Debian 13): the mode that the kernel then had the profile in.
func TestApparmorProfileModes(t *testing.T) {
	t.Parallel()
	const yes, no, unsure = "yes", "no", "unsure"
	for text, want := range map[string]string{
		"profile a /usr/bin/a {\n}\n": yes,
		"/usr/bin/a {\n}\n":           yes,
		"profile a /x\n  flags=(attach_disconnected\n  complain)\n{\n}\n":                                   no,
		"profile a /usr/bin/{a,b} (complain) {\n}\n":                                                        no,
		"profile a flags=(complain){\n}\n":                                                                  no,
		"profile a flags=(complain) { /bin/true r, } profile b flags=(kill) { }\n":                          yes,
		"profile a flags=(complain) {/{,usr/}bin/true r,}\nprofile b flags=(unconfined) {}\n":               no,
		"profile a flags=(complain) {/{,usr/}bin/true r,}\nprofile b {}\n":                                  yes,
		"profile a flags=(default_allow) { }\n":                                                             no,
		"profile a flags=(prompt) { }\n":                                                                    yes,
		"profile a flags=(enforce) { }\n":                                                                   yes,
		"profile a /x xattrs=(user.a=\"complain\") { }\n":                                                   yes,
		"profile a /x xattrs=(user.a=\"b\") flags=(complain) { }\n":                                         no,
		"profile a flags=(complain) {\n  profile c {\n  }\n  ^h {\n  }\n}\n":                                no,
		"@{x} = {,u-}a{,-b}\n@{x} += {c,d}\nprofile a /usr/@{x}/{a,b} flags=(unconfined) {\n  userns,\n}\n": no,
		"# profile b {\nprofile a flags=(complain) { # }\n  \"/a b{\" r,\n  /c\\{ r,\n}\n# profile c {\n":   no,
		"abi <abi/4.0>,\n#include <tunables/global>\ninclude if exists \"/etc/apparmor.d/tunables/x\"\n":    no,
		"include <abstractions/x>\n":                                                                        unsure,
		"#include <local/x>\nprofile a flags=(complain) { }\n":                                              unsure,
		"include <local/x>\nprofile a { }\n":                                                                yes,
		"profile a flags=(complain) {\n  include <abstractions/base>\n}\n":                                  no,
		"#include<local/x>\nprofile a flags=(complain) { }\n":                                               unsure,
		"include if exists<local/x>\nprofile a flags=(complain) { }\n":                                      unsure,
		"#include<tunables/global>\nprofile a { }\n":                                                        yes,
		"#includes are not followed\nprofile a flags=(complain) { }\n":                                      no,
		"profile a//b { }\n":  unsure, // without a
		"/usr/bin/a//b { }\n": unsure,
		"profile \"a//b\" { }\nprofile a flags=(complain) { }\n":                   unsure,
		"profile a//b { }\nprofile a { }\n":                                        yes,
		"profile a//b flags=(complain) { }\n":                                      no,
		"profile a flags=(complain) {\n  /b px -> a//c,\n}\n":                      no,
		"@{x}=/run//x\nalias /a// -> /b/,\nprofile a { }\n":                        yes,
		"profile \"a b//c\" { }\n":                                                 unsure,
		"@{x}/a {\n}\n":                                                            yes,
		"profile a /usr//bin/x { }\n":                                              yes,
		"profile \"a :b:c\" xattrs=(user.x=\":a:b\") { }\n":                        yes,
		"abi <abi/4.0>, profile a//b { }\n":                                        unsure,
		"abi <abi/4.0>, profile a { }\n":                                           yes,
		"abi <abi/4.0>, include <tunables/global> profile a { }\n":                 yes,
		"#include<tunables/global> include if exists \"x//y\" profile \"a\" { }\n": yes,
		"include <tunables/global> profile a//b { }\n":                             unsure,
		"include <tunables/global> profile :ns:a { }\n":                            no,
		"profile b flags=(complain) { } include <tunables/x> profile a { }\n":      yes,
		"include <tunables/../local/x>\nprofile a flags=(complain) { }\n":          unsure,
		"# https://example.net/\nprofile a { }\n":                                  yes,
		"profile :ns:a /x { }\n":                                                   no, // of another namespace, as in Ubuntu 26.04
		"\":ns://a\" { }\n":                                                        no,
		"profile a flags=(complain) { \"\n":                                        unsure,
		"}}} { {{{":                                                                unsure,
		"":                                                                         no,
	} {
		enforces, known := textEnforces(text)
		got := map[bool]string{true: yes, false: no}[enforces]
		if !known {
			got = unsure
		}
		if got != want {
			t.Errorf("%q: %s, want %s", text, got, want)
		}
	}
}

// Which files of /etc/apparmor.d count, and what parser.conf changes, as apparmor_parser 3.0 (Debian 12) and 4.1 (Debian 13) did.
func TestApparmorFiles(t *testing.T) {
	t.Parallel()
	const profile, a = "profile a { }\n", apparmorDir + "/a"
	for name, tc := range map[string]struct {
		change             func(m *hostfs.MemFS)
		enforcing, unknown bool
	}{
		"as installed":                     {func(*hostfs.MemFS) {}, true, false},
		"disabled":                         {func(m *hostfs.MemFS) { m.AddSymlink(apparmorDir+"/disable/a", a) }, false, false},
		"disabled, a relative link":        {func(m *hostfs.MemFS) { m.AddSymlink(apparmorDir+"/disable/a", "../a") }, false, false},
		"a link that leads nowhere":        {func(m *hostfs.MemFS) { m.AddSymlink(apparmorDir+"/disable/a", "/nowhere") }, true, false},
		"force-complain":                   {func(m *hostfs.MemFS) { m.AddSymlink(apparmorDir+"/force-complain/a", a) }, false, false},
		"another one is disabled":          {func(m *hostfs.MemFS) { m.AddSymlink(apparmorDir+"/disable/b", a) }, true, false},
		"all in complain mode":             {func(m *hostfs.MemFS) { m.AddFile(apparmorConf, "write-cache\nComplain # for now\n", 0o644, 0, 0) }, false, false},
		"complain in parser.conf, a value": {func(m *hostfs.MemFS) { m.AddFile(apparmorConf, "complain=yes\n", 0o644, 0, 0) }, false, false},
		"complain in parser.conf, a value that does not count":  {func(m *hostfs.MemFS) { m.AddFile(apparmorConf, "write-cache\n complain = no\n", 0o644, 0, 0) }, false, false},
		"complain in parser.conf, a value after a blank":        {func(m *hostfs.MemFS) { m.AddFile(apparmorConf, "Complain yes\n", 0o644, 0, 0) }, false, false},
		"complain in parser.conf, the end of a line of Windows": {func(m *hostfs.MemFS) { m.AddFile(apparmorConf, "complain\r\n", 0o644, 0, 0) }, false, false},
		"complain in parser.conf, in capitals":                  {func(m *hostfs.MemFS) { m.AddFile(apparmorConf, "COMPLAIN\n", 0o644, 0, 0) }, true, false},
		"complain in parser.conf, a longer word":                {func(m *hostfs.MemFS) { m.AddFile(apparmorConf, "complain-x\ncomplain# x\n", 0o644, 0, 0) }, true, false},
		"disabled, a link to /dev/null":                         {func(m *hostfs.MemFS) { m.AddSymlink(apparmorDir+"/disable/a", "/dev/null") }, false, false},
		"disabled, by a link to a link to /dev/null": {func(m *hostfs.MemFS) {
			m.AddSymlink(apparmorDir+"/disable/a", "b").AddSymlink(apparmorDir+"/disable/b", "/dev/null")
		}, false, false},
		"a link that only reads like one to /dev/null": {func(m *hostfs.MemFS) {
			m.AddSymlink(apparmorDir+"/disable/a", "d/../../../../dev/null").AddSymlink(apparmorDir+"/disable/d", "/srv/a/b/c/d").AddDir("/srv/a/b/c/d", 0o755, 0, 0)
		}, true, false},
		"force-complain by /dev/null": {func(m *hostfs.MemFS) { m.AddSymlink(apparmorDir+"/force-complain/a", "../../../dev/null") }, false, false},
		"a profile in tunables": {func(m *hostfs.MemFS) {
			m.AddFile(a, "#include <tunables/global>\nprofile a flags=(complain) { }\n", 0o644, 0, 0).AddFile(apparmorDir+"/tunables/global", "#include <tunables/home>\n", 0o644, 0, 0).
				AddFile(apparmorDir+"/tunables/home.d/y/x", "@{HOME}=/home/{a,b}/\nprofile b { }\n", 0o644, 0, 0)
		}, false, true},
		"no profile in tunables": {func(m *hostfs.MemFS) {
			m.AddFile(a, "#include <tunables/global>\nprofile a flags=(complain) { }\n", 0o644, 0, 0).AddFile(apparmorDir+"/tunables/global", "#include <tunables/home>\n", 0o644, 0, 0).
				AddFile(apparmorDir+"/tunables/home.d/x", "@{HOME}=/home/{a,b}/\nalias /home/ -> /mnt/users/,\n", 0o644, 0, 0)
		}, false, false},
		"tunables that cannot be read": {func(m *hostfs.MemFS) {
			m.AddFile(a, "#include <tunables/global>\nprofile a flags=(complain) { }\n", 0o644, 0, 0).AddFile(apparmorDir+"/tunables/global", "", 0o644, 0, 0).SetError(apparmorDir+"/tunables/global", fs.ErrPermission)
		}, false, true},
		"a link to a directory in tunables": {func(m *hostfs.MemFS) {
			m.AddFile(a, "#include <tunables/global>\nprofile a flags=(complain) { }\n", 0o644, 0, 0).AddDir("/opt/tunables", 0o755, 0, 0).
				AddFile(apparmorDir+"/tunables/global", "", 0o644, 0, 0).AddSymlink(apparmorDir+"/tunables/site.d", "/opt/tunables")
		}, false, false},
		"a profile in tunables that nothing includes": {func(m *hostfs.MemFS) {
			m.AddSymlink(apparmorDir+"/disable/a", a).AddFile(apparmorDir+"/tunables/x", profile, 0o644, 0, 0)
		}, false, false},
		"a comment": {func(m *hostfs.MemFS) { m.AddFile(apparmorConf, "## Turn complain on\n#Complain\n", 0o644, 0, 0) }, true, false},
		"snapd loads others": {func(m *hostfs.MemFS) {
			m.AddSymlink(apparmorDir+"/disable/a", a).AddDir("/var/lib/snapd/apparmor/profiles", 0o755, 0, 0)
		}, false, true},
		"Docker loads others": {func(m *hostfs.MemFS) {
			m.AddSymlink(apparmorDir+"/disable/a", a).AddFile("/usr/bin/dockerd", "", 0o755, 0, 0)
		}, false, true},
		"Docker, and one is enforced":  {func(m *hostfs.MemFS) { m.AddFile("/usr/bin/dockerd", "", 0o755, 0, 0) }, true, false},
		"a file that cannot be read":   {func(m *hostfs.MemFS) { m.SetError(a, fs.ErrPermission) }, false, true},
		"such a file, and another one": {func(m *hostfs.MemFS) { m.SetError(a, fs.ErrPermission).AddFile(apparmorDir+"/b", profile, 0o644, 0, 0) }, true, false},
		"links that cannot be read": {func(m *hostfs.MemFS) {
			m.SetError(apparmorDir+"/disable", fs.ErrPermission)
		}, false, true},
		"containerd outside a package": {func(m *hostfs.MemFS) {
			m.AddSymlink(apparmorDir+"/disable/a", a).AddFile("/usr/local/bin/containerd", "", 0o755, 0, 0)
		}, false, true},
		"left by dpkg": {func(m *hostfs.MemFS) {
			m.AddSymlink(apparmorDir+"/disable/a", a).AddFile(a+".dpkg-old", profile, 0o644, 0, 0).AddFile(a+"~", profile, 0o644, 0, 0).AddFile(apparmorDir+"/.b", profile, 0o644, 0, 0)
		}, false, false},
		"in a directory": {func(m *hostfs.MemFS) {
			m.AddSymlink(apparmorDir+"/disable/a", a).AddFile(apparmorDir+"/libvirt/x", profile, 0o644, 0, 0).AddFile(apparmorDir+"/abstractions/y", profile, 0o644, 0, 0)
		}, false, false},
	} {
		m := hostfs.NewMemFS().AddFile(a, profile, 0o644, 0, 0)
		tc.change(m)
		if enforcing, unknown := apparmorOf(t, m, false); enforcing != tc.enforcing || unknown != tc.unknown {
			t.Errorf("%s: enforcing %v, unknown %v", name, enforcing, unknown)
		}
	}
	// Without AppArmor there is nothing to say, whatever engine is there.
	if enforcing, unknown := apparmorOf(t, hostfs.NewMemFS().AddFile("/usr/bin/podman", "", 0o755, 0, 0), false); enforcing || unknown {
		t.Errorf("no AppArmor: enforcing %v, unknown %v", enforcing, unknown)
	}
}

// The first file that is read, so that no other decides before it.
func FuzzApparmorProfile(f *testing.F) {
	fuzzCollector(f, macCollector{}, apparmorDir+"/1password", "apparmor/ubuntu-24.04")
}
