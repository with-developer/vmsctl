package collect

import (
	"context"
	"math"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// SystemdConf are the `systemd_conf` facts: settings of systemd's own configuration files, not of units.
type SystemdConf struct {
	// Settings are lines of a file and its drop-ins, by the name of the file and of the setting: system.CtrlAltDelBurstAction,
	// coredump.ProcessSizeMax, coredump.Storage and logind.StopIdleSessionSec. Of several lines the last one that systemd reads counts. A setting without a line has an empty value and explicit false.
	// logind.StopIdleSessionSec is in seconds ("600" for 10min), and "infinity" for 0, which means the same. systemd passes over a line with a time that it cannot read.
	// It reads nothing after a broken line, such as a section header without its "]", in the file or in the files after it.
	Settings map[string]facts.Setting `json:"settings"`
}

// systemdConfs are the files and what is read from them.
var systemdConfs = []struct {
	name, section string
	keys          []string
}{
	{"system", "Manager", []string{"CtrlAltDelBurstAction"}},
	{"coredump", "Coredump", []string{"ProcessSizeMax", "Storage"}},
	{"logind", "Login", []string{idleSession}},
}

// idleSession is a time.
const idleSession = "StopIdleSessionSec"

var systemdValueRe = regexp.MustCompile(`^[A-Za-z0-9.-]{0,32}$`)

type systemdConfCollector struct{}

func (systemdConfCollector) Name() string          { return "systemd_conf" }
func (systemdConfCollector) Version() int          { return 2 }
func (systemdConfCollector) Access() engine.Access { return engine.AccessFilesystem }
func (systemdConfCollector) Type() reflect.Type    { return reflect.TypeFor[SystemdConf]() }

func (systemdConfCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	c := &SystemdConf{Settings: map[string]facts.Setting{}}
	f := engine.Facts{Value: c, Complete: true}
	u := newUnitFiles(ctx, h.FS, h.Live)
	for _, conf := range systemdConfs {
		s := &unitSettings{}
		found := map[string]facts.Setting{}
		for _, key := range conf.keys {
			found[key] = facts.Setting{Source: "no line of /etc/systemd/" + conf.name + ".conf or its drop-ins sets " + key}
		}
		// systemd stops at a broken line, keeps what it has read, and reads no further file.
		for files, broken := u.systemdConf(s, conf.name+".conf"), 0; len(files) > 0 && broken == 0; files = files[1:] {
			file := files[0]
			data, ok := u.read(s, file)
			if !ok {
				continue
			}
			var lines []unitLine
			var good int
			lines, good, broken = unitLines(data)
			for _, l := range lines[:good] {
				if _, known := found[l.key]; !known || l.section != conf.section {
					continue
				}
				if l.key == idleSession {
					span, ok := timeSpanUsec(l.value)
					if !ok {
						continue
					}
					l.value = "infinity"
					if span != 0 && span != math.MaxUint64 {
						l.value = strconv.FormatFloat(float64(span)/1e6, 'f', -1, 64)
					}
				}
				if !systemdValueRe.MatchString(l.value) {
					l.value = facts.Invalid("a value that is not shown")
				}
				found[l.key] = facts.Setting{Value: l.value, Explicit: true, Source: file + ":" + strconv.Itoa(l.line)}
			}
			for key, setting := range found {
				if broken > 0 && !setting.Explicit {
					found[key] = facts.Setting{Source: "no line sets " + key + " before " + brokenFile(file, broken)}
				}
			}
		}
		f.Skipped = append(f.Skipped, s.problems...)
		for _, key := range conf.keys {
			if name := conf.name + "." + key; len(s.problems) > 0 {
				f.Unknown = append(f.Unknown, "settings."+name)
			} else {
				c.Settings[name] = found[key]
			}
		}
	}
	return f, nil
}

// spanUnits are the units of a time for systemd, in the order in which it tries them.
var spanUnits = []struct {
	name string
	usec uint64
}{
	{"seconds", 1e6}, {"second", 1e6}, {"sec", 1e6}, {"s", 1e6},
	{"minutes", 60e6}, {"minute", 60e6}, {"min", 60e6}, {"months", 2629800e6}, {"month", 2629800e6}, {"M", 2629800e6},
	{"msec", 1e3}, {"ms", 1e3}, {"m", 60e6},
	{"hours", 3600e6}, {"hour", 3600e6}, {"hr", 3600e6}, {"h", 3600e6},
	{"days", 86400e6}, {"day", 86400e6}, {"d", 86400e6}, {"weeks", 604800e6}, {"week", 604800e6}, {"w", 604800e6},
	{"years", 31557600e6}, {"year", 31557600e6}, {"y", 31557600e6},
	{"usec", 1}, {"us", 1}, {"\u03bcs", 1}, {"\u00b5s", 1},
}

// timeSpanUsec reads a time as parse_sec of systemd 252 does: numbers with a unit each, seconds for one without. The largest number is infinity.
func timeSpanUsec(text string) (total uint64, ok bool) {
	const blanks = " \t\n\r"
	digits := func(s string) int { return len(s) - len(strings.TrimLeft(s, "0123456789")) }
	text = strings.Trim(text, blanks)
	if text == "infinity" {
		return math.MaxUint64, true
	}
	for rest := text; rest != ""; {
		number, signed := strings.CutPrefix(rest, "+")
		n := digits(number)
		whole, err := uint64(0), error(nil)
		if n > 0 {
			whole, err = strconv.ParseUint(number[:n], 10, 63)
		}
		fraction := ""
		rest = number[n:]
		if strings.HasPrefix(rest, ".") {
			k := digits(rest[1:])
			fraction, rest = rest[1:1+k], rest[1+k:]
			if fraction == "" || signed && n == 0 {
				return 0, false
			}
		} else if n == 0 {
			return 0, false
		}
		unit := uint64(1e6)
		after := strings.TrimLeft(rest, blanks)
		for _, u := range spanUnits {
			if cut, found := strings.CutPrefix(after, u.name); found {
				unit, after = u.usec, cut
				break
			}
		}
		if after == rest && rest != "" || err != nil || whole >= math.MaxUint64/unit {
			return 0, false
		}
		part := whole * unit
		for _, c := range []byte(fraction) {
			unit /= 10
			part += uint64(c-'0') * unit
		}
		if part >= math.MaxUint64-total {
			return 0, false
		}
		total += part
		rest = strings.TrimLeft(after, blanks)
	}
	return total, text != ""
}
