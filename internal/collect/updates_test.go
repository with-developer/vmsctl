package collect

import (
	"context"
	"encoding/json"
	"io/fs"
	"maps"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

func updatesOf(t *testing.T, m *hostfs.MemFS) (*Updates, bool, []string) {
	t.Helper()
	got, err := updatesCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	return got.Value.(*Updates), got.Complete, got.Skipped
}

func firewallOf(t *testing.T, m *hostfs.MemFS) (*Firewall, bool) {
	t.Helper()
	got, err := firewallCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	return got.Value.(*Firewall), got.Complete
}

// The files of a real Ubuntu 24.04 with ufw and unattended-upgrades installed (in a container image, which is why
// docker-disable-periodic-update turns the periodic runs off): the ufw unit is enabled by the package, and the firewall is off.
func TestUbuntuUpdatesAndUfw(t *testing.T) {
	m := fixtureFS(t, "updates/ubuntu-24.04")
	fw, complete := firewallOf(t, m)
	if !complete || !fw.Ufw.Present || fw.Ufw.Settings["enabled"].Value != "no" || !fw.Ufw.Settings["enabled"].Explicit || fw.Ufw.Settings["enabled"].Source != "/etc/ufw/ufw.conf:6" {
		t.Errorf("ufw: %+v (complete %v)", fw.Ufw, complete)
	}
	m.AddFile("/etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n", 0o644, 0, 0)
	u, complete, skipped := updatesOf(t, m)
	if !complete || len(skipped) != 0 {
		t.Fatalf("incomplete: %v", skipped)
	}
	a := u.Apt
	if a.Problem != "" || a.OnShutdown {
		t.Errorf("the configuration of the package: %+v", a)
	}
	for _, name := range []string{"apt-daily", "apt-daily-upgrade"} {
		if got, want := u.Units[name+".timer"], (UpdateUnit{Service: name + ".service"}); got != want {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if len(u.Units) != 2 {
		t.Errorf("units: %+v", u.Units)
	}
	if !a.Present || a.Settings["update_package_lists"].Value != "1" || a.Settings["unattended_upgrade"].Value != "1" {
		t.Errorf("apt: %+v", a)
	}
	// 20auto-upgrades comes before docker-disable-periodic-update: the later file turns the whole of it off.
	if a.Settings["enable"].Value != "0" || a.Settings["enable"].Source != "/etc/apt/apt.conf.d/docker-disable-periodic-update:1" {
		t.Errorf("apt Enable: %+v", a.Settings["enable"])
	}
	if u.Dnf.Present || u.Yum.Present {
		t.Errorf("dnf or yum-cron on an Ubuntu: %+v %+v", u.Dnf, u.Yum)
	}
}

// The file of a real Rocky Linux 9 with dnf-automatic: it reports, and applies nothing, unless configured.
func TestRockyDnfAutomatic(t *testing.T) {
	u, complete, skipped := updatesOf(t, fixtureFS(t, "updates/rocky-9"))
	if !complete {
		t.Fatalf("incomplete: %v", skipped)
	}
	d := u.Dnf
	if !d.Present || d.Settings["apply_updates"].Value != "no" || d.Settings["upgrade_type"].Value != "default" || d.Settings["apply_updates"].Source != "/etc/dnf/automatic.conf:22" {
		t.Errorf("dnf-automatic: %+v", d)
	}
	if u.Apt.Present {
		t.Errorf("apt on a Rocky: %+v", u.Apt)
	}
}

// The units of a real AlmaLinux 9: both timers run, and only one of them installs whatever apply_updates is.
func TestAlmaDnfAutomaticUnits(t *testing.T) {
	u, complete, skipped := updatesOf(t, rpmHost(t, "ID=almalinux\nVERSION_ID=9\n"))
	if !complete || len(skipped) != 0 || u.Dnf.Problem != "" {
		t.Fatalf("complete %v, %v: %+v", complete, skipped, u.Dnf)
	}
	want := map[string]UpdateUnit{
		"dnf-automatic.timer":         {Service: "dnf-automatic.service"},
		"dnf-automatic-install.timer": {Service: "dnf-automatic-install.service", Installs: true},
	}
	if !maps.Equal(u.Units, want) {
		t.Errorf("units: %+v", u.Units)
	}
}

// The configuration of a real Debian 12 names its security archive in Origins-Pattern.
func TestDebianUnattended(t *testing.T) {
	m := fixtureFS(t, "updates/debian-12").AddFile("/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n", 0o644, 0, 0)
	u, complete, skipped := updatesOf(t, m)
	if !complete || len(skipped) != 0 || u.Apt.Problem != "" || u.Apt.Settings["unattended_upgrade"].Value != "1" {
		t.Errorf("complete %v, %v: %+v", complete, skipped, u.Apt)
	}
}

func TestNothingConfigured(t *testing.T) {
	u, complete, _ := updatesOf(t, hostfs.NewMemFS())
	if !complete || len(u.Units) != 0 || u.Apt.Problem != "" || u.Apt.Present || u.Dnf.Present || u.Yum.Present || u.Apt.Settings["unattended_upgrade"].Explicit {
		t.Errorf("an empty host: %+v (complete %v)", u, complete)
	}
	fw, complete := firewallOf(t, hostfs.NewMemFS())
	if !complete || fw.Ufw.Present {
		t.Errorf("an empty host: %+v", fw)
	}
}

func TestAptPeriodic(t *testing.T) {
	read := func(files map[string]string) (AptPeriodic, []string) {
		m := hostfs.NewMemFS().AddDir("/etc/apt/apt.conf.d", 0o755, 0, 0)
		for name, body := range files {
			m.AddFile(name, body, 0o644, 0, 0)
		}
		got, err := updatesCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
		if err != nil {
			t.Fatal(err)
		}
		if got.Complete {
			return got.Value.(*Updates).Apt, nil
		}
		return got.Value.(*Updates).Apt, got.Skipped
	}
	// the last statement wins, across files in the order of their names, and apt.conf after them
	a, _ := read(map[string]string{
		"/etc/apt/apt.conf.d/10periodic":      "APT::Periodic::Unattended-Upgrade \"0\";\nAPT::Periodic::Update-Package-Lists \"7\";\n",
		"/etc/apt/apt.conf.d/20auto-upgrades": "APT::Periodic::Unattended-Upgrade \"1\";\n",
		"/etc/apt/apt.conf.d/99local.conf":    "// APT::Periodic::Unattended-Upgrade \"0\";\n# APT::Periodic::Unattended-Upgrade \"0\";\n",
		"/etc/apt/apt.conf.d/20auto.dpkg-old": "APT::Periodic::Unattended-Upgrade \"0\";\n", // a name apt does not read
		"/etc/apt/apt.conf.d/70backup~":       "APT::Periodic::Unattended-Upgrade \"0\";\n",
		"/etc/apt/apt.conf":                   "apt::periodic::update-package-lists \"3\";\n", // the keys do not care about case
	})
	if a.Settings["unattended_upgrade"].Value != "1" || a.Settings["update_package_lists"].Value != "3" || a.Settings["enable"].Explicit {
		t.Errorf("last wins: %+v", a)
	}
	// a value is an interval, in whatever unit apt takes: "1d" is 1, "12h" 12, "always" 1 (every time), "0" off
	a, skipped := read(map[string]string{"/etc/apt/apt.conf.d/20x": "APT::Periodic::Unattended-Upgrade \"always\";\nAPT::Periodic::Update-Package-Lists \"12h\";\nAPT::Periodic::Enable \"0\";\nAPT::Periodic::Download-Upgradeable-Packages \"1\";\n"})
	if a.Settings["unattended_upgrade"].Value != "1" || a.Settings["update_package_lists"].Value != "12" || a.Settings["enable"].Value != "0" || len(skipped) != 0 {
		t.Errorf("intervals: %+v %v", a, skipped)
	}
	// what is not an interval ("true", a negative number) is kept as 0 and says so: apt reads 0, the author may have meant more
	_, skipped = read(map[string]string{"/etc/apt/apt.conf.d/20y": "APT::Periodic::Unattended-Upgrade \"true\";\n"})
	if len(skipped) != 1 || !strings.Contains(skipped[0], "not an interval") {
		t.Errorf("a value that is not an interval: %v", skipped)
	}
	// every way to write it is read, with the line of the value that is in effect
	for _, tt := range []struct{ name, body, value, source string }{
		{"block form", "APT::Periodic {\n  Unattended-Upgrade \"1\";\n};\n", "1", "/etc/apt/apt.conf.d/20z:2"},
		{"nested on a line", "APT { Periodic { Unattended-Upgrade \"1\"; }; };\n", "1", "/etc/apt/apt.conf.d/20z:1"},
		{"two statements", "APT::Periodic::Enable \"0\"; APT::Periodic::Unattended-Upgrade \"1\";\n", "1", "/etc/apt/apt.conf.d/20z:1"},
		{"a block comment", "/* APT::Periodic::Unattended-Upgrade \"0\";\n*/\nAPT::Periodic::Unattended-Upgrade \"1\";\n", "1", "/etc/apt/apt.conf.d/20z:3"},
		{"a #clear before it", "#clear APT::Periodic;\nAPT::Periodic::Unattended-Upgrade \"1\";\n", "1", "/etc/apt/apt.conf.d/20z:2"},
		{"a #clear after it", "APT::Periodic::Unattended-Upgrade \"1\";\n#clear APT::Periodic;\n", "", ""},
		{"a statement continued", "APT::Periodic::Unattended-Upgrade\n  \"1\";\n", "1", "/etc/apt/apt.conf.d/20z:2"},
	} {
		a, skipped := read(map[string]string{"/etc/apt/apt.conf.d/20z": tt.body})
		if got := a.Settings["unattended_upgrade"]; got.Value != tt.value || got.Source != tt.source || len(skipped) != 0 {
			t.Errorf("%s: %+v %v", tt.name, got, skipped)
		}
	}
	// apt refuses the whole configuration at an error in any of its files, so nothing is certain
	_, skipped = read(map[string]string{"/etc/apt/apt.conf.d/20z": "APT::Periodic::Unattended-Upgrade \"1\";\n", "/etc/apt/apt.conf.d/50z": "Foo::Bar \"hunter2\"\n"})
	if len(skipped) == 0 || !strings.HasPrefix(skipped[0], "/etc/apt/apt.conf.d/50z:1: ") || strings.Contains(skipped[0], "hunter2") {
		t.Errorf("a file that apt refuses: %v", skipped)
	}
}

// The file of a real CentOS 7 with yum-cron: it only downloads, and applies nothing, unless configured.
func TestCentosYumCron(t *testing.T) {
	m := fixtureFS(t, "updates/centos-7").AddFile(yumCronJob, "#!/bin/bash\n", 0o755, 0, 0).AddFile("/etc/os-release", "ID=centos\nVERSION_ID=7\n", 0o644, 0, 0)
	u, complete, skipped := updatesOf(t, m)
	if !complete || len(skipped) != 0 || u.Yum.Problem != "" || u.Units["yum-cron.service"].Problem != "" || u.Units["crond.service"].Problem != "" || len(u.Units) != 2 {
		t.Fatalf("complete %v, %v: %+v", complete, skipped, u)
	}
	y := u.Yum
	if !y.Present || y.Settings["apply_updates"].Value != "no" || y.Settings["upgrade_type"].Value != "default" || y.Settings["apply_updates"].Source != "/etc/yum/yum-cron.conf:20" {
		t.Errorf("yum-cron: %+v", y)
	}
}

func TestUfwEnabled(t *testing.T) {
	for in, want := range map[string]string{
		"ENABLED=yes # on\n":          "yes", // sourced by a shell: the comment is not part of the value
		"ENABLED=yes\t# on\n":         "yes",
		"ENABLED=yes\n":               "yes",
		"ENABLED=\"YES\"\n":           "yes",
		"# ENABLED=yes\nENABLED=no\n": "no",
		"ENABLED=no\nENABLED=yes\n":   "yes", // sourced by a shell: the last wins
		"ENABLED=maybe\n":             "maybe",
	} {
		got, ok := ufwEnabled([]byte(in))
		if !ok || got.Value != want {
			t.Errorf("%q = %+v, want %q", in, got, want)
		}
	}
	if _, ok := ufwEnabled([]byte("LOGLEVEL=low\n# ENABLED=yes\n")); ok {
		t.Error("ENABLED in a comment is not set")
	}
}

// No input makes the parsers fail; the files come from the host that is scanned.
func FuzzUpdates(f *testing.F) {
	f.Add([]byte("Unattended-Upgrade::Origins-Pattern {\"origin=Debian,label=${x}\";};\nUnattended-Upgrade::Package-Blacklist {\"*\"; \"lib.*\";};\n#clear a::b;\n"), []byte("[base]\nexclude = a*\n b\n[commands]\napply_updates : on ; x\n"), []byte("[Timer]\nUnit=\nOnCalendar=daily\n[Service]\nExecStart=-/usr/bin/dnf-automatic \\\n --timer\n"))
	f.Add([]byte("APT::Periodic::Unattended-Upgrade \"1\";\nAPT::Periodic { Enable \"0\"; };\n"), []byte("[commands]\napply_updates = yes\n"), []byte("ENABLED=yes\n"))
	f.Fuzz(func(t *testing.T, apt, auto, ufw []byte) {
		m := hostfs.NewMemFS().
			AddFile("/etc/apt/apt.conf.d/20x", string(apt), 0o644, 0, 0).
			AddFile("/etc/os-release", "ID=debian\nVERSION_CODENAME=bookworm\n", 0o644, 0, 0).
			AddFile(dpkgStatus, "Package: libc6\nStatus: install ok installed\nVersion: 1\nArchitecture: arm64\n\n", 0o644, 0, 0).
			AddFile("/etc/dnf/automatic.conf", string(auto), 0o644, 0, 0).
			AddFile("/etc/yum/yum-cron.conf", string(auto), 0o644, 0, 0).
			AddFile("/etc/systemd/system/dnf-automatic.timer", string(ufw), 0o644, 0, 0).
			AddFile("/etc/systemd/system/dnf-automatic.service", string(ufw), 0o644, 0, 0).
			AddFile("/etc/ufw/ufw.conf", string(ufw), 0o644, 0, 0)
		h := hostfs.NewTestHost(m, nil, false)
		if _, err := (updatesCollector{}).Collect(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		if _, err := (firewallCollector{}).Collect(context.Background(), h); err != nil {
			t.Fatal(err)
		}
	})
}

// The facts hold the settings a check reads and the place they were read at, nothing else of the files: a password or a proxy
// with credentials in the same files (an e-mail section, an apt proxy) is never in them (invariant 3).
func TestNoSecretReachesTheFacts(t *testing.T) {
	m := hostfs.NewMemFS().
		AddFile("/etc/apt/apt.conf.d/20auto-upgrades", "Acquire::http::Proxy \"http://alice:hunter2@proxy.example:3128\";\nAPT::Periodic::Unattended-Upgrade \"1\";\nUnattended-Upgrade::Mail \"root\"; // token=hunter2\n", 0o644, 0, 0).
		AddFile("/etc/apt/apt.conf.d/50x", "Unattended-Upgrade::Allowed-Origins {\"hunter2:hunter2:hunter2\";};\nUnattended-Upgrade::Package-Blacklist {\"(hunter2\";};\nUnattended-Upgrade::Update-Days {\"hunter2\"; \"Mon\";};\n", 0o644, 0, 0).
		AddFile("/etc/os-release", "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n", 0o644, 0, 0).
		AddFile("/etc/dnf/dnf.conf", "[main]\nproxy_password = hunter2\nexclude = hunter2*\n", 0o644, 0, 0).
		AddFile("/etc/yum.conf", "[main]\nproxy_password = hunter2\n  hunter2\n", 0o644, 0, 0).
		AddFile("/etc/systemd/system/apt-daily.timer", "[Timer]\nOnCalendar=daily\nUnit=apt-daily.service \\\nEnvironment=TOKEN=hunter2\n", 0o644, 0, 0).
		AddFile("/etc/systemd/system/apt-daily.service", "[Service]\nEnvironment=TOKEN=hunter2\nExecStart=/usr/local/bin/update --password hunter2\n", 0o644, 0, 0).
		AddFile("/etc/systemd/system/dnf-automatic.timer", "[Unit]\nConditionHost=hunter2\n[Timer]\nOnCalendar=daily\n", 0o644, 0, 0).
		AddFile("/etc/systemd/system/apt-daily-upgrade.timer", "[Timer]\nOnCalendar=hunter2\nOnBootSec=1\nUnit=hunter2\n[Unit]\nConditionPathExists=/hunter2/hunter2\n", 0o644, 0, 0).
		SetError("/hunter2", fs.ErrPermission).
		AddFile("/etc/dnf/automatic.conf", "[email]\nemail_host = smtp.example\nemail_password = hunter2\n[commands]\napply_updates = yes\n[command_email]\nemail_to = hunter2@example\n", 0o644, 0, 0).
		AddFile("/etc/yum/yum-cron.conf", "[commands]\napply_updates = yes\ndownload_updates = yes # password hunter2\nupdate_cmd = hunter2/x\n[email]\nsmtp_password = hunter2\n", 0o644, 0, 0).
		AddFile("/etc/ufw/ufw.conf", "# the password is hunter2\nENABLED=yes\nLOGLEVEL=low\n", 0o644, 0, 0)
	h := hostfs.NewTestHost(m, nil, false)
	for _, c := range []interface {
		Collect(context.Context, *hostfs.Host) (engine.Facts, error)
	}{updatesCollector{}, firewallCollector{}} {
		got, err := c.Collect(context.Background(), h)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "hunter2") {
			t.Errorf("a secret reached the facts: %s", b)
		}
	}
	// and what was meant to be read still is
	u, _, _ := updatesOf(t, m)
	if u.Apt.Settings["unattended_upgrade"].Value != "1" || u.Dnf.Settings["apply_updates"].Value != "yes" || u.Yum.Settings["apply_updates"].Value != "yes" {
		t.Errorf("settings: %+v", u)
	}
}
