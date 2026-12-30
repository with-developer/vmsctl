package collect

import (
	"context"
	"io/fs"
	"maps"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// A timer that is enabled installs nothing when what it starts does not run. What systemd does with these was seen on
// Ubuntu 24.04, Debian 12 and AlmaLinux 9.
func TestUpdateUnits(t *testing.T) {
	t.Parallel()
	const etc, lib = "/etc/systemd/system/", "/usr/lib/systemd/system/"
	const upgrade, install = "apt-daily-upgrade.timer", "dnf-automatic-install.timer"
	const link = "\x00" // the content is the target of a link
	const mask = link + "/dev/null"
	for _, tt := range []struct {
		name, unit string
		files      map[string]string
		want       string // a part of the problem, "" for none, "?" for unknown
	}{
		{"as installed", upgrade, nil, ""},
		{"the timer is masked", upgrade, map[string]string{etc + upgrade: mask}, upgrade + " is masked"},
		{"the service is masked", upgrade, map[string]string{etc + "apt-daily-upgrade.service": mask}, "apt-daily-upgrade.service is masked; " + upgrade + " starts it"},
		{"the service is masked until the next boot", upgrade, map[string]string{"/run/systemd/system/apt-daily-upgrade.service": mask}, "apt-daily-upgrade.service is masked"},
		{"the service is an empty file", upgrade, map[string]string{etc + "apt-daily-upgrade.service": ""}, "is masked"},
		{"another service that is masked", upgrade, map[string]string{etc + "apt-daily.service": mask}, ""},
		{"a service that does not exist", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Timer]\nUnit=nope.service\n"}, "nope.service does not exist; " + upgrade + " starts it"},
		{"another service that is masked, by Unit=", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Timer]\nUnit=x.service\n", etc + "x.service": mask}, "x.service is masked"},
		{"another service that does the work", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Timer]\nUnit=x.service\n", etc + "x.service": "[Service]\nExecStart=/usr/lib/apt/apt.systemd.daily install\n"}, ""},
		{"unattended-upgrade itself", upgrade, map[string]string{etc + "apt-daily-upgrade.service": "[Service]\nExecStart=/bin/sh -c 'sleep 5; /usr/bin/unattended-upgrade -v'\n"}, ""},
		{"a dry run", upgrade, map[string]string{etc + "apt-daily-upgrade.service": "[Service]\nExecStart=/usr/bin/unattended-upgrade --dry-run\n"}, "?"},
		{"the first Unit= counts", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Timer]\nUnit=nope.service\nUnit=apt-daily-upgrade.service\n"}, "nope.service does not exist"},
		{"an alias of a service that is masked", upgrade, map[string]string{etc + "apt-daily-upgrade.service": link + lib + "x.service", etc + "x.service": mask}, "x.service is masked"},
		{"a unit in /etc instead of the one of the package", upgrade, map[string]string{etc + "apt-daily-upgrade.service": "[Service]\nExecStart=/usr/lib/apt/apt.systemd.daily install\n"}, ""},
		{"it runs something else", upgrade, map[string]string{etc + "apt-daily-upgrade.service": "[Service]\nExecStart=/bin/true\n"}, "?"},
		{"it runs the other part", upgrade, map[string]string{etc + "apt-daily-upgrade.service": "[Service]\nExecStart=/usr/lib/apt/apt.systemd.daily update\n"}, "?"},
		{"the program is an argument of another one", upgrade, map[string]string{etc + "apt-daily-upgrade.service": "[Service]\nExecStart=/bin/true /usr/lib/apt/apt.systemd.daily install\n"}, "?"},
		{"an ExecCondition=", upgrade, map[string]string{etc + "apt-daily-upgrade.service.d/o.conf": "[Service]\nExecCondition=/bin/false\n"}, "?"},
		{"a link to what is no unit", upgrade, map[string]string{etc + "apt-daily-upgrade.service": link + "/srv/hunter2"}, "?"},
		{"a Unit= that is no name is ignored", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Timer]\nUnit=hunter2\nUnit=nope.service\n"}, "nope.service does not exist"},
		{"a Unit= with a specifier", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Timer]\nUnit=%p.service\n"}, "?"},
		{"it runs nothing", upgrade, map[string]string{etc + "apt-daily-upgrade.service.d/o.conf": "[Service]\nExecStart=\n"}, "runs nothing"},
		{"a drop-in that is masked", upgrade, map[string]string{etc + "apt-daily-upgrade.service.d/o.conf": mask, lib + "apt-daily-upgrade.service.d/o.conf": "[Service]\nExecStart=\n"}, ""},
		{"a drop-in for units of a prefix", upgrade, map[string]string{etc + "apt-.service.d/o.conf": "[Service]\nExecStart=\n"}, "runs nothing"},
		{"a drop-in for every service", upgrade, map[string]string{etc + "service.d/o.conf": "[Service]\nExecStart=\n"}, "runs nothing"},
		{"no schedule", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Timer]\nOnCalendar=\n"}, "has no schedule"},
		{"another schedule", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Timer]\nOnCalendar=\nOnBootSec=5min\n"}, ""},
		{"only a time after the last run", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Timer]\nOnCalendar=\nOnUnitActiveSec=1d\n"}, "?"},
		{"a time after the last run and one after the start", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Timer]\nOnCalendar=\nOnBootSec=1h 30min\nOnUnitActiveSec=1d\n"}, ""},
		{"what is no time", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Timer]\nOnCalendar=\nOnBootSec=5 minuts\n"}, "?"},
		{"a target", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Timer]\nUnit=x.target\n", etc + "x.target": "[Unit]\nWants=apt-daily-upgrade.service\n"}, "?"},
		{"a condition and asserts that were removed", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Unit]\nConditionPathExists=/nope\nAssertPathExists=\n"}, "a condition is not met"},
		{"a schedule that is over", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Timer]\nOnCalendar=\nOnCalendar=2010-01-01\n"}, "?"},
		{"a condition that is not met", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Unit]\nConditionPathExists=/nope\n"}, "a condition is not met (" + etc + upgrade + ".d/o.conf:2)"},
		{"a condition that is met", upgrade, map[string]string{etc + "apt-daily-upgrade.service.d/o.conf": "[Unit]\nConditionPathExists=/etc/apt/apt.conf.d\n"}, ""},
		{"conditions that were removed", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Unit]\nConditionPathExists=/nope\nConditionPathExists=\n"}, ""},
		{"a condition that is not judged", upgrade, map[string]string{etc + upgrade + ".d/o.conf": "[Unit]\nConditionHost=x\n"}, "?"},

		{"as installed, dnf", install, nil, ""},
		{"the service is masked, dnf", install, map[string]string{etc + "dnf-automatic-install.service": mask}, "dnf-automatic-install.service is masked"},
		{"an ostree system", install, map[string]string{"/run/ostree-booted": ""}, "a condition is not met"},
		{"it installs nothing", install, map[string]string{etc + "dnf-automatic-install.service.d/o.conf": "[Service]\nExecStart=\nExecStart=/usr/bin/dnf-automatic --timer --no-installupdates\n"}, "--no-installupdates, which installs nothing"},
		{"another configuration", install, map[string]string{etc + "dnf-automatic-install.service.d/o.conf": "[Service]\nExecStart=\nExecStart=/usr/bin/dnf-automatic /etc/x.conf --installupdates\n"}, "?"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := fixtureFS(t, "updates/ubuntu-24.04").AddFile("/etc/os-release", ubuntuRelease, 0o644, 0, 0)
			if tt.unit == install {
				m = fixtureFS(t, "updates/alma-9")
			}
			m.AddFile("/dev/null", "", 0o666, 0, 0)
			for name, body := range tt.files {
				if len(body) > 0 && body[:1] == link {
					m.AddSymlink(name, body[1:])
				} else {
					m.AddFile(name, body, 0o644, 0, 0)
				}
			}
			checkProblem(t, m, "units."+tt.unit, tt.want, func(u *Updates) string { return u.Units[tt.unit].Problem })
		})
	}
}

// A unit whose file cannot be read is there, and what it does is not known.
func TestUpdateUnitUnreadable(t *testing.T) {
	t.Parallel()
	m := rpmHost(t, "ID=almalinux\nVERSION_ID=9\n").SetError("/usr/lib/systemd/system/dnf-automatic.service", fs.ErrPermission)
	f, err := updatesCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	if u := f.Value.(*Updates); len(f.Unknown) != 1 || f.Unknown[0] != "units.dnf-automatic.timer" || len(u.Units) != 2 {
		t.Errorf("unknown %v, units %+v", f.Unknown, u.Units)
	}
}

// Whether dnf-automatic installs updates can be in its arguments, wherever apply_updates says something else.
func TestUpdateUnitInstalls(t *testing.T) {
	t.Parallel()
	u, _, _ := updatesOf(t, fixtureFS(t, "updates/alma-9").AddFile("/etc/systemd/system/dnf-automatic.timer.d/o.conf", "[Timer]\nUnit=dnf-automatic-install.service\n", 0o644, 0, 0))
	want := map[string]UpdateUnit{
		"dnf-automatic.timer":         {Service: "dnf-automatic-install.service", Installs: true},
		"dnf-automatic-install.timer": {Service: "dnf-automatic-install.service", Installs: true},
	}
	if !maps.Equal(u.Units, want) {
		t.Errorf("%+v", u.Units)
	}
}

// The forms are those of systemd.time(7) and `systemd-analyze calendar`.
func TestCalendar(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{
		"daily": true, "Weekly": true, "*-*-* 6:00": true, "*-*-* 6,18:00": true, "06:00": true, "*:0/15": true,
		"Mon": true, "Sat,Sun 10:00": true, "Mon..Fri *-*-* 03:00:00 Europe/Berlin": true, "Sun *-*-1..7 4:00:00": true,
		"*-02~03": true, "12-25": true, "2026/1-01-01": true, "hourly UTC": true, "Monday,Friday 2:30": true,
		"2010-01-01": false, "2010-01-01 00:00:00": false, "2010-*-*": false, "Mon 2010-01-04": false, "nonsense": false, "month": false, "Monday, Friday 2:30": false,
		"@1395716396": false, "daily 6:00": false, "every day": false, "2012..2015-*-*": false,
	} {
		_, err := schedule("x.timer", []updateUnitLine{{"Timer.OnCalendar", value, "x"}})
		if (err == nil) != want {
			t.Errorf("%q: %v", value, err)
		}
	}
}

// A unit file of a scanned image is not multiplied: a long name of a section with many settings, or a setting that goes on
// and on.
func TestParseUpdateUnitSize(t *testing.T) {
	t.Parallel()
	data := "[" + strings.Repeat("a", 1<<19) + "]\n" + strings.Repeat("=\n", 1<<18) + "[Timer]\n" + strings.Repeat("\\\n", 1<<18)
	if out := parseUpdateUnit("x", data); len(out) != 0 {
		t.Errorf("%d settings", len(out))
	}
}
