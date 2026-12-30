package collect

import (
	"context"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

const (
	ubuntuRelease = "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n"
	debianRelease = "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n"
	uuClear       = "#clear Unattended-Upgrade::Allowed-Origins;\n#clear Unattended-Upgrade::Origins-Pattern;\n"
)

// What unattended-upgrades does with these was compared with `unattended-upgrade --dry-run --debug` on Ubuntu 22.04, 24.04 and
// 26.04 and Debian 12 and 13: a problem where it installs nothing, unknown where it may.
func TestUnattendedProblem(t *testing.T) {
	t.Parallel()
	const unknown = "?"
	const ub, deb = "updates/ubuntu-24.04", "updates/debian-12"
	for _, tt := range []struct{ name, fixture, conf, want string }{
		{"the configuration of the package", ub, "", ""},
		{"the configuration of the package, Debian", deb, "", ""},

		{"no origins", ub, uuClear, "has no origin"},
		{"everything cleared", ub, "#clear Unattended-Upgrade;\n", "has no origin"},
		{"the release pocket only", ub, uuClear + `Unattended-Upgrade::Allowed-Origins {"${distro_id}:${distro_codename}";};`, "no origin of unattended-upgrades is the archive with the security updates of Ubuntu noble"},
		{"the updates pocket, where security updates are copied to", ub, uuClear + `Unattended-Upgrade::Allowed-Origins {"${distro_id}:${distro_codename}-updates";};`, ""},
		{"another release", ub, uuClear + `Unattended-Upgrade::Allowed-Origins {"Ubuntu:jammy-security";};`, "no origin"},
		{"a third party only", ub, uuClear + `Unattended-Upgrade::Origins-Pattern {"origin=Docker";};`, "no origin"},
		{"two words", ub, uuClear + `Unattended-Upgrade::Allowed-Origins {"Ubuntu noble-security";};`, ""},
		{"three parts", ub, `Unattended-Upgrade::Allowed-Origins {"Ubuntu:a:b";};`, "stops with an error at the origin of /etc/apt/apt.conf.d/99x:1"},
		{"a variable that is unknown", ub, `Unattended-Upgrade::Origins-Pattern {"origin=${nope}";};`, "stops with an error"},
		{"a matcher that is unknown", ub, `Unattended-Upgrade::Origins-Pattern {"foo=bar";};`, unknown},
		{"every origin", ub, uuClear + `Unattended-Upgrade::Origins-Pattern {"origin=*";};`, ""},
		{"a pattern of the suite", ub, uuClear + `Unattended-Upgrade::Origins-Pattern {"o=Ubuntu,a=*-security,c=main";};`, ""},
		{"an empty pattern", ub, uuClear + `Unattended-Upgrade::Origins-Pattern {"";};`, "no origin"},

		{"Debian main only", deb, uuClear + `Unattended-Upgrade::Origins-Pattern {"origin=Debian,codename=${distro_codename},label=Debian";};`, "no origin"},
		{"the security archive by a suite that changes", deb, uuClear + `Unattended-Upgrade::Origins-Pattern {"origin=Debian,archive=stable-security,label=Debian-Security";};`, unknown},
		{"the security archive by any suite", deb, uuClear + `Unattended-Upgrade::Origins-Pattern {"origin=Debian,archive=*-security";};`, ""},
		{"a mirror", deb, uuClear + `Unattended-Upgrade::Origins-Pattern {"site=security.debian.org";};`, unknown},
		{"a mirror that is not of Debian's origin", deb, uuClear + `Unattended-Upgrade::Origins-Pattern {"site=x,origin=Docker";};`, "no origin"},

		{"every package is excluded", ub, `Unattended-Upgrade::Package-Blacklist {".*";};`, "every installed package is excluded from unattended-upgrades or on hold (Package-Blacklist, /etc/apt/apt.conf.d/99x:1)"},
		{"an empty pattern excludes every package", ub, `Unattended-Upgrade::Package-Blacklist {"";};`, "every installed package"},
		{"excluded one by one", ub, `Unattended-Upgrade::Package-Blacklist {"libc6$"; "ba";};`, "every installed package"},
		{"a list with a name", ub, `Unattended-Upgrade::Package-Blacklist::all ".";`, "every installed package"},
		{"some packages are excluded", ub, `Unattended-Upgrade::Package-Blacklist {"linux-"; "libc6$";};`, ""},
		{"a pattern matches from the start", ub, `Unattended-Upgrade::Package-Blacklist {"ibc6"; "ash";};`, ""},
		{"a pattern of the shell", ub, `Unattended-Upgrade::Package-Blacklist {"*";};`, "stops with an error at the pattern of /etc/apt/apt.conf.d/99x:1"},
		{"a pattern that only Python has", ub, `Unattended-Upgrade::Package-Blacklist {"(?!linux)";};`, unknown},
		{"a pattern that only Go has", ub, `Unattended-Upgrade::Package-Blacklist {"\Qlinux-\E";};`, unknown},
		{"a list that is not strict", ub, `Unattended-Upgrade::Package-Whitelist {"nosuch";};`, ""},
		{"a strict list of nothing", ub, `Unattended-Upgrade::Package-Whitelist {"nosuch";}; Unattended-Upgrade::Package-Whitelist-Strict "true";`, "(Package-Whitelist, "},
		{"a strict list with a package", ub, `Unattended-Upgrade::Package-Whitelist {"bash";}; Unattended-Upgrade::Package-Whitelist-Strict "true";`, ""},

		{"no day of the week", ub, `Unattended-Upgrade::Update-Days {"Nonday"; "7";};`, "never runs"},
		{"a day in another language and one in English", ub, `Unattended-Upgrade::Update-Days {"Montag"; "Tue";};`, ""},
		{"a day as a number", ub, `Unattended-Upgrade::Update-Days {"0";};`, ""},

		// A problem that is certain counts more than another that is not known.
		{"an unknown origin and no package", deb, uuClear + `Unattended-Upgrade::Origins-Pattern {"site=x";}; Unattended-Upgrade::Package-Blacklist {".";};`, "every installed package"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			release := ubuntuRelease
			if tt.fixture == deb {
				release = debianRelease
			}
			m := fixtureFS(t, tt.fixture).AddFile("/etc/os-release", release, 0o644, 0, 0).
				AddFile("/etc/apt/apt.conf.d/99x", tt.conf, 0o644, 0, 0).
				AddFile(dpkgStatus, dpkgStatusOf("install ok installed", "libc6", "bash")+dpkgStatusOf("deinstall ok config-files", "old"), 0o644, 0, 0)
			checkProblem(t, m, "apt.problem", tt.want, func(u *Updates) string { return u.Apt.Problem })
		})
	}
}

func dpkgStatusOf(status string, names ...string) string {
	var b strings.Builder
	for _, n := range names {
		b.WriteString("Package: " + n + "\nStatus: " + status + "\nArchitecture: amd64\nVersion: 1\n\n")
	}
	return b.String()
}

// checkProblem compares a problem: "" for none, "?" for unknown, else a part of it.
func checkProblem(t *testing.T, m *hostfs.MemFS, field, want string, of func(*Updates) string) {
	t.Helper()
	f, err := updatesCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	if !f.Complete {
		t.Errorf("incomplete: %v", f.Skipped)
	}
	unknown := false
	for _, u := range f.Unknown {
		unknown = unknown || u == field
	}
	got := of(f.Value.(*Updates))
	if unknown != (want == "?") || unknown && len(f.Skipped) == 0 {
		t.Errorf("unknown %v (%v), want %q", f.Unknown, f.Skipped, want)
	}
	if want != "?" && (got == "" != (want == "") || !strings.Contains(got, want)) {
		t.Errorf("problem %q, want %q", got, want)
	}
}

func TestUnattendedHold(t *testing.T) {
	t.Parallel()
	for status, want := range map[string]string{
		dpkgStatusOf("hold ok installed", "libc6", "bash"):                                                "every installed package is on hold",
		dpkgStatusOf("hold ok installed", "libc6") + dpkgStatusOf("install ok installed", "bash"):         "",
		dpkgStatusOf("hold ok installed", "libc6") + dpkgStatusOf("deinstall ok config-files", "removed"): "every installed package is on hold",
		"": "",
	} {
		m := fixtureFS(t, "updates/ubuntu-24.04").AddFile("/etc/os-release", ubuntuRelease, 0o644, 0, 0).AddFile(dpkgStatus, status, 0o644, 0, 0)
		checkProblem(t, m, "apt.problem", want, func(u *Updates) string { return u.Apt.Problem })
	}
}

// Another distribution with apt has archives that are not known here: the origins cannot be judged, what else is certain can.
func TestUnattendedOtherDistribution(t *testing.T) {
	t.Parallel()
	problem := func(u *Updates) string { return u.Apt.Problem }
	for _, release := range []string{"ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_CODENAME=wilma\n", "ID=ubuntu\n"} {
		m := fixtureFS(t, "updates/ubuntu-24.04").AddFile("/etc/os-release", release, 0o644, 0, 0)
		checkProblem(t, m, "apt.problem", "?", problem)
		m.AddFile("/etc/apt/apt.conf.d/99x", uuClear, 0o644, 0, 0)
		checkProblem(t, m, "apt.problem", "has no origin", problem)
	}
}

func TestUnattendedOnShutdown(t *testing.T) {
	t.Parallel()
	m := fixtureFS(t, "updates/ubuntu-24.04").AddFile("/etc/apt/apt.conf.d/99x", `Unattended-Upgrade { InstallOnShutdown "true"; };`, 0o644, 0, 0)
	if u, _, _ := updatesOf(t, m); !u.Apt.OnShutdown {
		t.Error("InstallOnShutdown is not read")
	}
}

// Debian before bullseye named the archive after the release: buster/updates.
func TestSecurityArchivesBeforeBullseye(t *testing.T) {
	t.Parallel()
	_, archives := securityArchives(hostfs.OS{ID: "debian", Codename: "buster", VersionMajor: 10, VersionKnown: true})
	if len(archives) != 1 || archives[0].matches([]aptToken{{"n", "buster"}, {"l", "Debian-Security"}}) != yes {
		t.Errorf("%+v", archives)
	}
}

// A whitelist that is not strict was ignored from 1.16 until 2.14 (the NEWS of unattended-upgrades 2.14).
func TestUnattendedWhitelistVersions(t *testing.T) {
	t.Parallel()
	for version, counts := range map[string]bool{"1.11.2": true, "1.16": false, "2.8ubuntu1": false, "2.9.1+nmu4ubuntu1": false, "2.12": false, "2.14": true, "1:2.15~rc1": true, "3.0": true, "x": false} {
		for list, want := range map[string]string{"nosuch": "(Package-Whitelist, ", "unattended": ""} {
			if !counts {
				want = ""
			}
			m := fixtureFS(t, "updates/ubuntu-24.04").AddFile("/etc/os-release", ubuntuRelease, 0o644, 0, 0).
				AddFile("/etc/apt/apt.conf.d/99x", `Unattended-Upgrade::Package-Whitelist {"`+list+`";};`, 0o644, 0, 0).
				AddFile(dpkgStatus, "Package: unattended-upgrades\nStatus: install ok installed\nArchitecture: all\nVersion: "+version+"\n\n", 0o644, 0, 0)
			checkProblem(t, m, "apt.problem", want, func(u *Updates) string { return u.Apt.Problem })
		}
	}
}
