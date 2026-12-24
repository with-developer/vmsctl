package collect

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Updates are the `updates` facts: whether the tools that install updates by themselves can do so. Whether their units
// (timers, services) are enabled is in the `services` facts, and whether a package is installed in `packages`.
type Updates struct {
	// Apt is what apt's configuration says about periodic runs and unattended-upgrades.
	Apt AptPeriodic `json:"apt"`
	// Dnf is /etc/dnf/automatic.conf (dnf-automatic) and Yum is /etc/yum/yum-cron.conf (yum-cron).
	Dnf Automatic `json:"dnf_automatic"`
	Yum Automatic `json:"yum_cron"`
	// Units has what apt-daily.timer, apt-daily-upgrade.timer, dnf-automatic.timer, dnf-automatic-install.timer,
	// yum-cron.service and crond.service run, for those of them that exist.
	Units map[string]UpdateUnit `json:"units"`
}

// AptPeriodic is the configuration in /etc/apt/apt.conf.d/* and /etc/apt/apt.conf, read as apt reads it (the last statement
// wins, #clear removes what came before).
type AptPeriodic struct {
	// Present is true when a file of the apt configuration directory or /etc/apt/apt.conf exists.
	Present bool `json:"present"`
	// Settings has "enable", "update_package_lists" and "unattended_upgrade" (APT::Periodic::Enable and so on). A setting
	// no file makes is absent: Enable is 1 and the others are 0 then. A value is the number of days, as text ("1", "7");
	// "0" is off.
	Settings map[string]facts.Setting `json:"settings"`
	// Problem says why unattended-upgrades installs no security updates with this configuration: no origin has them, every
	// installed package is excluded or on hold, it stops with an error, or Update-Days has no day. It is "" when nothing
	// prevents it, and unknown when that cannot be told.
	Problem string `json:"problem"`
	// OnShutdown is true when unattended-upgrades installs only while the system shuts down (InstallOnShutdown), which
	// unattended-upgrades.service does.
	OnShutdown bool `json:"on_shutdown"`
}

// Automatic is the configuration of dnf-automatic or yum-cron: the [commands] section.
type Automatic struct {
	Present bool `json:"present"`
	// Settings has "apply_updates" and "download_updates", "yes" or "no" as the program reads them ("not a boolean" for what
	// it refuses), and "upgrade_type", what is installed: "security" or "default" (everything); for yum-cron it is
	// update_cmd, which has the same usual values.
	Settings map[string]facts.Setting `json:"settings"`
	// Problem says why nothing is installed whatever the settings are: the file cannot be parsed, every installed package is
	// excluded, the repositories of the distribution have nothing to offer it, or the cron job of yum-cron is gone. It is ""
	// when nothing prevents it, and unknown when that cannot be told.
	Problem string `json:"problem"`
}

type updatesCollector struct{}

func (updatesCollector) Name() string          { return "updates" }
func (updatesCollector) Version() int          { return 2 }
func (updatesCollector) Access() engine.Access { return engine.AccessFilesystem }
func (updatesCollector) Type() reflect.Type    { return reflect.TypeFor[Updates]() }

const (
	dnfAutomatic = "/etc/dnf/automatic.conf"
	dnfConf      = "/etc/dnf/dnf.conf"
	yumCron      = "/etc/yum/yum-cron.conf"
	yumConf      = "/etc/yum.conf"
	yumCronJob   = "/etc/cron.daily/0yum-daily.cron"
)

func (updatesCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	u := &Updates{Units: map[string]UpdateUnit{}}
	f := engine.Facts{Value: u}
	unknown := func(field string, err error) {
		f.Unknown, f.Skipped = append(f.Unknown, field), append(f.Skipped, err.Error())
	}

	conf := readAptConf(ctx, h.FS)
	incomplete := conf.skipped
	u.Apt = AptPeriodic{Present: conf.present, Settings: map[string]facts.Setting{}, OnShutdown: conf.root.bool(uuShutdown, false)}
	incomplete = append(incomplete, aptPeriodic(conf.root, u.Apt.Settings)...)
	var err error
	if u.Apt.Present {
		if u.Apt.Problem, err = unattendedProblem(ctx, h, conf.root); err != nil {
			unknown("apt.problem", err)
		}
	}

	for _, c := range []struct {
		field string
		tool  automaticTool
		into  *Automatic
	}{{"dnf_automatic", dnfTool, &u.Dnf}, {"yum_cron", yumTool, &u.Yum}} {
		if *c.into, err = c.tool.read(ctx, h); err != nil {
			unknown(c.field+".problem", err)
		}
	}

	units := updateUnitReader{h.FS}
	for _, name := range slices.Sorted(maps.Keys(updateUnits)) {
		unit, exists, err := units.unit(name)
		if exists {
			u.Units[name] = unit
		}
		if err != nil {
			unknown("units."+name, err)
		}
	}
	f.Complete, f.Skipped = len(incomplete) == 0, append(incomplete, f.Skipped...)
	return f, nil
}

// aptPeriodic reads the APT::Periodic settings that a check uses. A value that is not an interval is a problem: apt reads it
// as something, but not what the author meant.
func aptPeriodic(conf *aptItem, into map[string]facts.Setting) (problems []string) {
	for _, s := range []struct{ key, name string }{
		{"Enable", "enable"}, {"Update-Package-Lists", "update_package_lists"}, {"Unattended-Upgrade", "unattended_upgrade"},
	} {
		value, source, ok := conf.setting("APT::Periodic::" + s.key)
		if !ok {
			continue
		}
		days, ok := aptDays(value)
		if !ok {
			problems = append(problems, fmt.Sprintf("%s: the value of APT::Periodic::%s is not an interval", source, s.key))
		}
		into[s.name] = facts.Setting{Value: days, Explicit: true, Source: source}
	}
	return problems
}

var aptInterval = regexp.MustCompile(`^([0-9]+)([smhdw]?)$`)

// aptDays is a Periodic value as a number in text, whatever the unit: "1" and "1d" are 1, "12h" is 12, "always" is 1 (it
// runs every time) and "0" is off. ok is false for what is none of these: apt would read it as 0, but it is not certain
// that it is what the author meant, so the facts are incomplete.
func aptDays(v string) (days string, ok bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "always" {
		return "1", true
	}
	m := aptInterval.FindStringSubmatch(v)
	if m == nil {
		return "0", false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return "0", false
	}
	return strconv.Itoa(n), true
}

// undecided says why a fact is not known although everything was read.
type undecided string

func (e undecided) Error() string { return string(e) }
