package collect

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file finds what the units that install updates run: a timer that is enabled installs nothing when the service it
// starts is masked, is not there or runs something else.

// UpdateUnit is what a unit that installs updates does when it starts.
type UpdateUnit struct {
	// Service is the service that runs: the one a timer starts (its Unit=, else the one of the same name), or the unit itself.
	Service string `json:"service"`
	// Problem says why nothing runs although the unit may be enabled: it or its service is masked or missing, a timer has no
	// schedule, a condition is not met. It is "" when nothing prevents it. The whole entry is unknown when the service runs a
	// command that is not known to install updates.
	Problem string `json:"problem"`
	// Installs is true when the command line of dnf-automatic says so (--installupdates), whatever apply_updates is.
	Installs bool `json:"installs"`
}

// updateUnits are the units whose entries Updates.Units has, with what their service has to run.
var updateUnits = map[string]func(words []string) (installs bool, problem string, known bool){
	"apt-daily.timer":             func(w []string) (bool, string, bool) { return aptDailyRuns(w, "update") },
	"apt-daily-upgrade.timer":     func(w []string) (bool, string, bool) { return aptDailyRuns(w, "install") },
	"dnf-automatic.timer":         dnfAutomaticRuns,
	"dnf-automatic-install.timer": dnfAutomaticRuns,
	"yum-cron.service": func(w []string) (bool, string, bool) {
		return false, "", indexProgram(w, "touch") >= 0 && slices.Contains(w, "/var/lock/subsys/yum-cron") // what the cron job looks for
	},
	"crond.service": func(w []string) (bool, string, bool) { return false, "", indexProgram(w, "crond") >= 0 },
}

// aptDailyRuns reports whether a command line runs the part of apt.systemd.daily that is asked for: without an argument the
// script does both.
func aptDailyRuns(words []string, part string) (installs bool, problem string, known bool) {
	if i := indexProgram(words, "apt.systemd.daily"); i >= 0 {
		return false, "", i+1 == len(words) || words[i+1] == part
	}
	if part == "install" {
		i := max(indexProgram(words, "unattended-upgrade"), indexProgram(words, "unattended-upgrades"))
		return false, "", i >= 0 && !slices.Contains(words, "--dry-run") && !slices.Contains(words, "--download-only")
	}
	return false, "", false
}

func dnfAutomaticRuns(words []string) (installs bool, problem string, known bool) {
	i := indexProgram(words, "dnf-automatic")
	if i < 0 {
		return false, "", false
	}
	for _, w := range words[i+1:] {
		switch {
		case w == "--installupdates":
			installs, problem = true, ""
		case w == "--no-installupdates":
			installs, problem = false, "runs dnf-automatic with --no-installupdates, which installs nothing"
		case !strings.HasPrefix(w, "-") && w != dnfAutomatic:
			return false, "", false // another configuration file
		}
	}
	return installs, problem, true
}

// programStarters run the program that comes later on their command line.
var programStarters = []string{"sh", "bash", "dash", "env", "nice", "ionice", "timeout", "flock", "systemd-inhibit", "systemd-cat", "python", "python2", "python3", "platform-python"}

// indexProgram finds the program in a command line: its first word, or a later one when the first runs another program.
func indexProgram(words []string, name string) int {
	i := slices.IndexFunc(words, func(w string) bool { return path.Base(w) == name })
	if i > 0 && !slices.Contains(programStarters, path.Base(words[0])) {
		return -1
	}
	return i
}

// updateUnitReader reads unit files with their drop-ins (systemd.unit(5)), only what decides whether a unit does its work.
type updateUnitReader struct{ fsys hostfs.FS }

// unit describes one of updateUnits. The error says why it is not known what the unit does.
func (r updateUnitReader) unit(name string) (u UpdateUnit, exists bool, err error) {
	u.Service = name
	unit, err := r.find(name)
	if err != nil {
		return u, true, err
	}
	if !unit.masked && unit.file == "" {
		return u, false, nil
	}
	if u.Problem = unit.problem(); u.Problem == "" {
		err = r.describe(&u, unit)
	}
	return u, true, err
}

// describe fills in what a unit that systemd can start does.
func (r updateUnitReader) describe(u *UpdateUnit, unit updateUnitFile) error {
	name := u.Service
	settings, err := r.settings(unit)
	if err != nil {
		return err
	}
	if u.Problem, err = r.condition(name, settings); u.Problem != "" || err != nil {
		return err
	}
	if strings.HasSuffix(name, ".timer") {
		if u.Problem, err = schedule(name, settings); u.Problem != "" || err != nil {
			return err
		}
		u.Service = strings.TrimSuffix(name, ".timer") + ".service"
		// The first Unit= counts, unlike other settings: systemd ignores the ones after it, and one that is no name of a unit.
		for _, s := range settings {
			if s.key != "Timer.Unit" {
				continue
			}
			if strings.Contains(s.value, "%") {
				return undecided(s.source + ": a unit with a specifier in its name is not read")
			}
			if unitName.MatchString(s.value) && !strings.HasSuffix(s.value, ".timer") {
				u.Service = s.value
				break
			}
		}
		service, err := r.find(u.Service)
		if err != nil {
			return err
		}
		if p := service.problem(); p != "" {
			u.Problem = p + "; " + name + " starts it"
			return nil
		}
		if settings, err = r.settings(service); err != nil {
			return err
		}
		if u.Problem, err = r.condition(u.Service, settings); u.Problem != "" || err != nil {
			return err
		}
	}
	if !strings.HasSuffix(u.Service, ".service") {
		return undecided(name + " starts a unit that is not a service, and what that one starts is not read")
	}
	var exec []updateUnitLine
	for _, s := range settings {
		switch {
		case s.key == "Service.ExecCondition" && s.value != "":
			return undecided(s.source + ": whether the ExecCondition= of " + u.Service + " lets it run is not known")
		case s.key != "Service.ExecStart":
		case s.value == "":
			exec = nil
		default:
			exec = append(exec, s)
		}
	}
	if len(exec) == 0 {
		u.Problem = u.Service + " runs nothing (no ExecStart=)"
		return nil
	}
	for _, e := range exec {
		// The words of the line, also inside a command for a shell.
		words := strings.FieldsFunc(strings.TrimLeft(e.value, "-@+!:|"), func(c rune) bool { return strings.ContainsRune(" \t\"';&|", c) })
		installs, problem, known := updateUnits[name](words)
		if known {
			u.Installs = installs
			if problem != "" {
				u.Problem = u.Service + " " + problem + " (" + e.source + ")"
			}
			return nil
		}
	}
	return undecided(fmt.Sprintf("%s: the command that %s runs is not one that is known to install updates", exec[0].source, u.Service))
}

// unitName is the name of a unit; what a scanned file has instead of one is not shown.
var unitName = regexp.MustCompile(`^[A-Za-z0-9:_.\\@-]{1,240}\.(service|socket|target|timer|path|mount|automount|swap|slice|scope|device)$`)

// updateUnitFile is where systemd finds a unit.
type updateUnitFile struct {
	name   string   // without aliases
	names  []string // with the aliases it was found by
	file   string   // "" when there is none
	masked bool
}

func (f updateUnitFile) problem() string {
	switch {
	case f.masked:
		return f.name + " is masked"
	case f.file == "":
		return f.name + " does not exist"
	}
	return ""
}

// find looks for a unit in the unit directories and follows aliases.
func (r updateUnitReader) find(name string) (updateUnitFile, error) {
	f := updateUnitFile{name: name}
	for range 8 {
		f.names = append(f.names, f.name)
		fi, err := r.lookup(f.name)
		switch {
		case err != nil:
			return f, err
		case fi == nil:
			return f, nil // f.file is set after a link to a file outside of the unit directories
		case fi.IsRegular():
			f.file, f.masked = fi.Path, fi.Size == 0
			return f, nil
		case !fi.IsSymlink():
			return f, undecided(fi.Path + " is not a file")
		}
		target, err := r.fsys.ReadLink(fi.Path)
		if err != nil {
			return f, err
		}
		if target != "/dev/null" && !unitName.MatchString(path.Base(target)) {
			return f, undecided(fi.Path + " is a link to something that has no name of a unit")
		}
		if target == "/dev/null" {
			f.masked = true
			return f, nil
		}
		f.file = fi.Path
		if path.Base(target) == f.name {
			switch st, err := r.fsys.Stat(fi.Path); {
			case hostfs.IsMissing(err):
				f.file = ""
			case err != nil:
				return f, err
			default:
				f.masked = st.Size == 0
			}
			return f, nil
		}
		f.name = path.Base(target)
	}
	return f, undecided(name + ": too many aliases")
}

// maxFileName is the length of the longest file name in bytes: nothing has a longer one, and Linux answers a lookup with an error.
const maxFileName = 255

// lookup finds the file (or link) of a unit in the directory of the highest precedence that has one; nil when none has.
func (r updateUnitReader) lookup(name string) (*hostfs.FileInfo, error) {
	if strings.ContainsAny(name, "/%@") {
		return nil, undecided("a unit with a template or a specifier in its name is not read")
	}
	if len(name) > maxFileName {
		return nil, nil
	}
	for _, dir := range unitDirs {
		fi, err := r.fsys.Lstat(path.Join(dir, name))
		switch {
		case hostfs.IsMissing(err):
		case err != nil:
			return nil, err
		default:
			return &fi, nil
		}
	}
	return nil, nil
}

// updateUnitLine is one setting of a unit: "Timer.OnCalendar", its value and where it is.
type updateUnitLine struct{ key, value, source string }

// settings reads a unit's file, then its drop-ins in the order of their names.
func (r updateUnitReader) settings(f updateUnitFile) ([]updateUnitLine, error) {
	var dirs []string
	for _, name := range f.names {
		dirs = append(dirs, dropInDirs(name)...)
	}
	dropins := map[string]string{} // by name: the first directory with a name has the one that counts
	var order []string
	for _, d := range dirs {
		if len(d) > maxFileName {
			continue
		}
		for _, dir := range unitDirs {
			entries, err := r.fsys.ReadDir(path.Join(dir, d))
			if err != nil && !hostfs.IsMissing(err) {
				return nil, err
			}
			for _, e := range entries {
				if _, seen := dropins[e.Name()]; !seen && strings.HasSuffix(e.Name(), ".conf") {
					dropins[e.Name()] = e.Path
					order = append(order, e.Name())
				}
			}
		}
	}
	slices.Sort(order)
	var files []string
	if f.file != "" { // a unit that systemd makes itself has drop-ins, too
		files = append(files, f.file)
	}
	for _, name := range order {
		files = append(files, dropins[name])
	}
	var out []updateUnitLine
	for _, file := range files {
		data, err := r.fsys.ReadFile(file)
		if err != nil {
			if target, lerr := r.fsys.ReadLink(file); lerr == nil && target == "/dev/null" || errors.Is(err, fs.ErrNotExist) {
				continue // a drop-in that is masked
			}
			return nil, err
		}
		out = append(out, parseUpdateUnit(file, string(data))...)
	}
	return out, nil
}

// dropInDirs are the names of the drop-in directories of a unit, the most specific first: foo-bar.timer.d, foo-.timer.d and
// timer.d.
func dropInDirs(name string) []string {
	base, suffix := strings.TrimSuffix(name, path.Ext(name)), path.Ext(name)
	dirs := []string{name + ".d"}
	for {
		i := strings.LastIndex(strings.TrimSuffix(base, "-"), "-")
		if i <= 0 {
			return append(dirs, strings.TrimPrefix(suffix, ".")+".d")
		}
		base = base[:i+1]
		dirs = append(dirs, base+suffix+".d")
	}
}

// parseUpdateUnit returns the settings that this file uses, as systemd reads them.
func parseUpdateUnit(file, data string) (out []updateUnitLine) {
	section, start, line := "", 0, 0
	var pending []string // the lines of a setting that goes on
	for text := range strings.Lines(data) {
		line++
		text = strings.TrimSpace(text)
		if text != "" && (text[0] == '#' || text[0] == ';') {
			continue // also between the lines of one setting
		}
		if len(pending) == 0 {
			start = line
		}
		if strings.HasSuffix(text, `\`) {
			pending = append(pending, strings.TrimSuffix(text, `\`))
			continue
		}
		text, pending = strings.TrimSpace(strings.Join(append(pending, text), " ")), nil
		if strings.HasPrefix(text, "[") {
			section = strings.Trim(text, "[]")
			continue
		}
		key, value, ok := strings.Cut(text, "=")
		if key = strings.TrimSpace(key); !ok || !usedUnitSetting(section, key) {
			continue
		}
		out = append(out, updateUnitLine{section + "." + key, strings.TrimSpace(value), fmt.Sprintf("%s:%d", file, start)})
	}
	return out
}

func usedUnitSetting(section, key string) bool {
	switch section {
	case "Unit":
		return strings.HasPrefix(key, "Condition") || strings.HasPrefix(key, "Assert")
	case "Timer":
		return key == "Unit" || slices.Contains(timerTriggers, key)
	case "Service":
		return key == "ExecStart" || key == "ExecCondition"
	case "Mount":
		return key == "What" || key == "Type" || key == "Options"
	}
	return false
}

var timerTriggers = []string{"OnCalendar", "OnActiveSec", "OnBootSec", "OnStartupSec", "OnUnitActiveSec", "OnUnitInactiveSec"}

// calendar is a time that comes back (systemd.time(7)): a word, or a day of the week, a date and a time, of which the date
// has no year or one that is open ("*", "2026/1").
var calendar = regexp.MustCompile(`(?i)^(minutely|hourly|daily|monthly|weekly|yearly|annually|quarterly|semiannually|` +
	`(` + weekDay + `((,|\.\.|-)` + weekDay + `)*,?)?( ?((\*|\d{4})(/\d+)?-)?[\d*,./~]+[-~][\d*,./~]+)?( ?[\d*,./]+:[\d*,./:]+)?)( UTC| [a-z]+/[a-z/_-]+)?$`)

const weekDay = `(mon(day)?|tue(sday)?|wed(nesday)?|thu(rsday)?|fri(day)?|sat(urday)?|sun(day)?)`

// timeSpan is a time as "5min", "1h 30min" or a number of seconds.
var timeSpan = regexp.MustCompile(`^(\d+(\.\d+)? ?(usec|us|µs|msec|ms|seconds?|sec|s|minutes?|min|m|hours?|hr|h|days?|d|weeks?|w|months?|M|years?|y)? ?)+$`)

var oneYear = regexp.MustCompile(`(^| )\d{4}-[^ ]*[-~]`)

// schedule reports a timer that never elapses. An empty setting removes all of them, of every kind.
func schedule(name string, settings []updateUnitLine) (problem string, err error) {
	some := false
	for _, s := range settings {
		switch key, _ := strings.CutPrefix(s.key, "Timer."); {
		case !slices.Contains(timerTriggers, key):
		case s.value == "":
			some, err = false, nil
		case strings.HasPrefix(key, "OnUnit"):
			err = undecided(s.source + ": " + key + "= counts from the last run, and nothing else makes the timer run once")
		case key != "OnCalendar" && !timeSpan.MatchString(s.value):
			err = undecided(s.source + ": this " + key + "= is not a time")
		case key == "OnCalendar" && (!calendar.MatchString(s.value) || oneYear.MatchString(s.value)):
			err = undecided(s.source + ": whether this OnCalendar= comes back is not known")
		default:
			some = true
		}
	}
	switch {
	case some:
		return "", nil // whatever another one is
	case err != nil:
		return "", err
	}
	return name + " has no schedule (OnCalendar=)", nil
}

// condition reports a condition of a unit that is not met, and an error for one that cannot be judged. The units of the
// distributions have two: a machine on battery waits (ConditionACPower=true, which says nothing of a server), and
// dnf-automatic does not run on an ostree system (ConditionPathExists=!/run/ostree-booted).
func (r updateUnitReader) condition(name string, settings []updateUnitLine) (problem string, err error) {
	kind := func(s updateUnitLine) bool { return strings.HasPrefix(s.key, "Unit.Condition") }
	var conditions []updateUnitLine
	for _, s := range settings {
		if !strings.HasPrefix(s.key, "Unit.Condition") && !strings.HasPrefix(s.key, "Unit.Assert") {
			continue
		}
		if conditions = append(conditions, s); s.value == "" {
			// An empty one removes those before it: the conditions, or the asserts.
			conditions = slices.DeleteFunc(conditions, func(c updateUnitLine) bool { return kind(c) == kind(s) })
		}
	}
	for _, c := range conditions {
		what, value := strings.TrimPrefix(strings.TrimPrefix(c.key, "Unit.Condition"), "Unit.Assert"), c.value
		if what == "ACPower" && slices.Contains([]string{"1", "yes", "y", "true", "t", "on"}, strings.ToLower(value)) {
			continue
		}
		file, not := strings.CutPrefix(value, "!")
		if file = strings.TrimSpace(file); what != "PathExists" || !path.IsAbs(file) || strings.Contains(file, "%") {
			err = undecided(fmt.Sprintf("%s: a condition of %s is not one that is judged", c.source, name))
			continue
		}
		_, serr := r.fsys.Stat(path.Clean(file))
		if serr != nil && !hostfs.IsMissing(serr) {
			err = undecided(c.source + ": the path of a condition cannot be looked at")
			continue
		}
		if (serr == nil) == not {
			return fmt.Sprintf("%s does not run: a condition is not met (%s)", name, c.source), nil
		}
	}
	return "", err
}
