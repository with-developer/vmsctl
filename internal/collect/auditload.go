package collect

import (
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file finds out how the audit rules get into the kernel at boot: whether anything loads them, and what augenrules makes of the
// files of /etc/audit/rules.d. The order and the placement of lines are what the augenrules of the supported distributions do
// (audit 2.8 to 4.x), seen by running them.

const (
	auditdUnit = "auditd.service"
	// audit 4 (Debian 13, Ubuntu 26.04, Enterprise Linux 10) loads the rules in a unit of its own, which auditd.service pulls in.
	auditRulesUnit = "audit-rules.service"
)

// auditLoad is how the rules are loaded.
type auditLoad struct {
	// problem says why nothing is loaded or recorded, whatever the rules are.
	problem string
	// direct is true when auditctl reads audit.rules as it is; else augenrules makes it from rules.d first.
	direct bool
	// mustLoad is true when auditd does not start if loading the rules fails, as augenrules does without rules.d although it loads
	// audit.rules.
	mustLoad bool
	// links is true when auditd reads an auditd.conf that is a symbolic link (-l).
	links bool
	// auditdLater is true when auditd may start after the rules are loaded (Debian 13). It turns auditing on, so a -e 0 does not last.
	auditdLater bool
}

// readAuditLoad reads the units of auditd. The error says why it cannot be told whether and how they load the rules.
func readAuditLoad(ctx context.Context, h *hostfs.Host) (auditLoad, error) {
	var cmdline []string // of the kernel; nothing but audit= is shown, as it can hold a password
	if h.Live {
		data, err := h.FS.ReadFile("/proc/cmdline")
		if err != nil && !hostfs.IsMissing(err) {
			return auditLoad{}, err
		}
		cmdline = strings.Fields(string(data))
		value := "" // the kernel takes the last one
		for _, w := range cmdline {
			if v, ok := strings.CutPrefix(w, "audit="); ok {
				value = v
			}
		}
		if value == "0" || strings.EqualFold(value, "off") {
			return auditLoad{problem: "the kernel runs with audit=0 (/proc/cmdline)"}, nil
		}
	}

	r := newServiceReader(ctx, h)
	units, scripts := r.units(), r.sysv()
	if len(r.skipped) > 0 {
		return auditLoad{}, undecided("whether auditd starts is not known: " + r.skipped[0])
	}
	var load auditLoad
	var err error
	if r.bySystemd && r.systemd {
		if load, err = r.auditdOfSystemd(units, scripts, cmdline); err == nil && load.problem == "" {
			load.problem, err = r.auditdStopped(ctx, h)
		}
	} else {
		load, err = r.auditdOfInit(scripts)
	}
	if err == nil && load.problem == "" {
		hides := ""
		if r.bySystemd && r.systemd {
			hides = r.unitFiles.load(r.unitFiles.canonical(auditdUnit)).hides
		}
		err = auditdRecords(h, load.links, hides)
	}
	return load, err
}

// auditdStopped says that auditd does not run although it starts at boot: it was stopped, or it failed. The rules may still be in the
// kernel then, but what they record does not get to its log.
func (r *serviceReader) auditdStopped(ctx context.Context, h *hostfs.Host) (problem string, err error) {
	states, err := systemdUnitStates(ctx, h)
	if err != nil {
		return "", undecided("whether auditd runs is not known: " + err.Error())
	}
	if states == nil { // a mounted root
		return "", r.auditRights(r.unitFiles.canonical(auditdUnit))
	}
	if state := states.stopped(r.unitFiles.canonical(auditdUnit)); state != "" {
		return auditdUnit + " starts at boot, but does not run now (" + state + ")", nil
	}
	return "", nil
}

// auditRights returns an error when a unit runs without the rights that auditd and auditctl want: they stop at once then.
func (r *serviceReader) auditRights(name string) error {
	s := r.unitFiles.load(name)
	for _, key := range slices.Sorted(maps.Keys(s.noAudit)) {
		return undecided(s.noAudit[key] + ": " + name + " may not have the rights to control the audit system (" + key + "=)")
	}
	return nil
}

// auditdOfSystemd reads the units of auditd.
func (r *serviceReader) auditdOfSystemd(units map[string]Unit, scripts map[string]SysVScript, cmdline []string) (auditLoad, error) {
	auditd, rules := r.unitFiles.canonical(auditdUnit), r.unitFiles.canonical(auditRulesUnit)
	unit, settings := units[auditd], r.unitFiles.load(auditd)
	enabled := unit.Enabled || units[auditdUnit].Enabled
	// Without a unit file systemd makes the unit from the init script; on a running system that unit is there to read.
	ofScript := unit.File == "" && !unit.Masked || r.scriptUnit(auditd) == "auditd"
	_, hasScript := scripts["auditd"]
	problem := ""
	switch {
	case unit.Masked:
		problem = auditdUnit + " is masked"
	case ofScript && (r.unsureUnits[auditdUnit] != "" || r.madeUnits[auditdUnit] && r.wantedScripts["auditd"] == ""):
		return auditLoad{}, undecided("which init script " + auditdUnit + " is made from is not known")
	case ofScript && !hasScript:
		problem = auditdUnit + " does not exist"
	case !enabled && (!ofScript || !scripts["auditd"].Enabled):
		problem = auditdUnit + " is not enabled"
	case ofScript:
		if len(settings.problems)+len(settings.ownTree)+len(settings.conditions) > 0 || settings.runsMore() || unit.File == "" && len(settings.exec) > 0 {
			return auditLoad{}, undecided("what the drop-ins of " + auditdUnit + ", which is made from an init script, change is not known")
		}
		load, err := r.auditdScript(initScript(r.fsys, "auditd"))
		if err != nil {
			return auditLoad{}, err
		}
		return r.withoutOthers(units, scripts, []string{auditd}, load)
	case len(settings.exec) == 0 && len(settings.problems) == 0:
		if !r.hasUnitFile(auditd) {
			return auditLoad{}, undecided(unit.Source + ": " + unit.File + ", which it leads to, is not there: it may be on a file system that is not mounted")
		}
		problem = auditdUnit + " starts nothing"
	case units[rules].Masked && slices.Contains(settings.requires, auditRulesUnit):
		problem = auditRulesUnit + " is masked"
	}
	if problem != "" {
		return r.withoutOthers(units, scripts, []string{auditd}, auditLoad{problem: problem})
	}
	loaders := []string{auditd}
	if !units[rules].Masked && (units[rules].Enabled || slices.Contains(settings.requires, auditRulesUnit) || slices.Contains(settings.wants, auditRulesUnit)) {
		loaders = append(loaders, rules)
	}
	load, err := r.auditLoader(loaders, units[rules].Masked, cmdline)
	if err != nil {
		return auditLoad{}, err
	}
	return r.withoutOthers(units, scripts, loaders, load)
}

// withoutOthers returns load, unless another unit than those named, or an init script, runs auditctl or augenrules: it may load the rules
// when auditd does not, and delete them or turn auditing off when auditd does.
func (r *serviceReader) withoutOthers(units map[string]Unit, scripts map[string]SysVScript, names []string, load auditLoad) (auditLoad, error) {
	files := map[string]bool{} // the init scripts that systemd starts
	for name, script := range scripts {
		if unit := name + ".service"; script.Enabled && !units[unit].Masked && !r.hasUnitFile(unit) {
			files[initScript(r.fsys, name)] = true
		}
	}
	for name := range r.wantedScripts {
		files[initScript(r.fsys, name)] = true
	}
	for _, name := range slices.Sorted(maps.Keys(units)) {
		if u := units[name]; !u.Enabled || u.Masked || !strings.HasSuffix(name, ".service") || slices.Contains(names, r.unitFiles.canonical(name)) {
			continue
		}
		if script := r.scriptUnit(name); script != "" {
			files[initScript(r.fsys, script)] = true
		}
		for _, c := range r.unitFiles.commands(name) {
			if runsAuditTool(c) {
				return auditLoad{}, undecided(cmp.Or(load.problem, auditdUnit+" loads the rules") + ", but " + name + " may change them (" + c.source + "): what is recorded is not known")
			}
		}
	}
	if file := r.scriptWithRules(files); file != "" {
		return auditLoad{}, undecided(cmp.Or(load.problem, auditdUnit+" loads the rules") + ", but " + file + " may change them: what is recorded is not known")
	}
	return load, nil
}

// auditLoader reads what the units that start auditd and load the rules run: auditd.service, and audit-rules.service if it starts.
// masked is true when that one is masked, and auditd starts without it.
func (r *serviceReader) auditLoader(names []string, masked bool, cmdline []string) (load auditLoad, err error) {
	auditd := r.unitFiles.load(names[0])
	starts, merges, loads := false, false, false
	for _, name := range names {
		s := r.unitFiles.load(name)
		if len(s.problems) > 0 {
			return load, undecided(s.problems[0])
		}
		for _, key := range slices.Sorted(maps.Keys(s.ownTree)) {
			return load, undecided(s.ownTree[key] + ": " + name + " may have another /etc")
		}
		if name != names[0] { // a running system tells whether auditd itself runs
			if err := r.auditRights(name); err != nil {
				return load, err
			}
		}
		if problem, err := auditConditions(r.fsys, name, s.conditions, cmdline); problem != "" || err != nil {
			return auditLoad{problem: problem}, err
		}
		for _, c := range r.unitFiles.commands(name) {
			args, known := knownArgs(c)
			switch program := path.Base(c.program); {
			case program == "auditd":
				links, records := auditdOptions(args)
				if !known || !records {
					return load, undecided(c.source + ": whether auditd turns auditing on and writes its log with these arguments is not known")
				}
				starts, load.links = true, links
				continue
			case program == "augenrules" && known && slices.Equal(args, []string{"--load"}):
				merges = true
			case program == "auditctl" && known && slices.Equal(args, []string{"-R", auditRulesFile}):
				loads = true
			case runsAuditTool(c):
				return load, undecided(c.source + ": what this command of " + name + " does with the audit rules is not known")
			default:
				continue
			}
			load.mustLoad = !c.mayFail && (name == names[0] || slices.Contains(auditd.requires, auditRulesUnit))
			load.auditdLater = name != names[0] && !slices.Contains(auditd.before, auditRulesUnit) && !slices.Contains(s.after, auditdUnit)
		}
	}
	switch {
	case !starts:
		return load, undecided(auditdUnit + " does not run auditd itself")
	case !merges && !loads && masked:
		return auditLoad{problem: auditRulesUnit + " is masked"}, nil
	case merges == loads:
		return load, undecided("how " + auditdUnit + " loads the audit rules is not known: not by one augenrules --load or auditctl -R " + auditRulesFile)
	}
	load.direct = loads
	return load, nil
}

// auditConditions judges the conditions of a unit. The units of auditd ask that the kernel does not run with audit=0 or audit=off, in
// any place of its command line. That is taken for granted on a mounted root, which does not tell.
func auditConditions(fsys hostfs.FS, name string, conditions []updateUnitLine, cmdline []string) (problem string, err error) {
	var others []updateUnitLine
	for _, c := range conditions {
		switch word, not := strings.CutPrefix(c.value, "!"); {
		case c.key == "Unit.ConditionKernelCommandLine" && not && (word == "audit=0" || word == "audit=off"):
			if slices.Contains(cmdline, word) {
				problem = name + " does not start with " + word + " on the kernel's command line (/proc/cmdline)"
			}
		case c.key == "Service.ExecCondition" && c.value != "":
			return "", undecided(c.source + ": whether the ExecCondition= of " + name + " lets it run is not known")
		default:
			if others = append(others, c); c.value == "" && strings.HasPrefix(c.key, "Unit.Condition") {
				problem = "" // takes back all conditions before it
			}
		}
	}
	if problem != "" {
		return problem, nil
	}
	return updateUnitReader{fsys}.condition(name, others)
}

// knownArgs are the arguments of a command; false when they are not all known.
func knownArgs(c startCommand) ([]string, bool) {
	args := make([]string, 0, len(c.args))
	for _, a := range c.args {
		if a.open >= 0 {
			return nil, false
		}
		args = append(args, a.text)
	}
	return args, c.problem == ""
}

// auditdOptions reads the arguments of auditd: links is true when it follows a symbolic link to its configuration (-l), and records
// when it turns auditing on, as it does unless -s says something else, and writes the log that auditd.conf asks for. -c names another
// configuration, and with -f the events go to the terminal.
func auditdOptions(args []string) (links, records bool) {
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-l":
			links = true
		case args[i] == "-n", args[i] == "-senable":
		case args[i] == "-s" && i+1 < len(args) && args[i+1] == "enable":
			i++
		default:
			return links, false
		}
	}
	return links, true
}

// runsAuditTool reports whether a command line names a program that changes the audit rules.
func runsAuditTool(c startCommand) bool {
	return namesAuditTool(c.program) || slices.ContainsFunc(c.args, func(a commandArg) bool { return namesAuditTool(a.text) })
}

func namesAuditTool(s string) bool {
	return strings.Contains(s, "auditctl") || strings.Contains(s, "augenrules")
}

// auditFile is a rules file as it was read.
type auditFile struct {
	name string
	data string
}

// auditLine is one line of the rules as auditctl gets them.
type auditLine struct{ text, source string }

// joinAuditFiles puts files one after another as cat does: the last line of one that does not end it goes on in the next file. No more
// than auditMaxLines are read, and all is false when there are more.
func joinAuditFiles(files []auditFile) (out []auditLine, all bool) {
	open := false
	for _, f := range files {
		n := 0
		for text := range strings.Lines(f.data) {
			n++
			line, ended := strings.CutSuffix(text, "\n")
			switch {
			case open:
				out[len(out)-1].text += line
			case len(out) >= auditMaxLines:
				return out, false
			default:
				out = append(out, auditLine{line, fmt.Sprintf("%s:%d", f.name, n)})
			}
			open = !ended
		}
	}
	return out, true
}

// augenrules is what differs between the versions of the script and of the awk that it runs.
type augenrules struct {
	// blanks is true when awk knows \s (gawk). For mawk, the awk of Debian and Ubuntu, "\s*" matches nothing here, so a -D, -b, -f or
	// -e with a blank before it, or a -D with one after it, stays where it is.
	blanks bool
	// stripsCR is true when a carriage return at the end of a line is taken out.
	stripsCR bool
}

// augenrulesOf tells the versions of the target's augenrules apart. More than one is returned when its awk is not known.
func augenrulesOf(fsys hostfs.FS) []augenrules {
	var a augenrules
	for _, name := range []string{"/usr/sbin/augenrules", "/sbin/augenrules"} {
		if data, err := fsys.ReadFile(name); err == nil {
			a.stripsCR = strings.Contains(string(data), `sub(/\r$/`)
			break
		}
	}
	awk := "/usr/bin/awk"
	for range 4 {
		target, err := fsys.ReadLink(awk)
		if err != nil {
			break
		}
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(awk), target)
		}
		awk = target
	}
	switch path.Base(awk) {
	case "gawk":
		a.blanks = true
		return []augenrules{a}
	case "mawk":
		return []augenrules{a}
	}
	b := a
	b.blanks = true
	return []augenrules{a, b}
}

// auditMerge is what augenrules makes of the files of rules.d.
type auditMerge struct {
	first [3]*auditLine // the last -D, -b and -f
	rest  []auditLine
	last  *auditLine // the last -e
}

// merge sorts the lines of rules.d: comments and empty lines are left out.
func (a augenrules) merge(lines []auditLine) (m auditMerge) {
	blanks := ""
	if a.blanks {
		blanks = " \t\r\v\f"
	}
	for _, l := range lines {
		if a.stripsCR {
			l.text = strings.TrimSuffix(l.text, "\r")
		}
		text := strings.TrimLeft(l.text, blanks)
		switch {
		case l.text == "" || strings.HasPrefix(text, "#"):
		case strings.HasPrefix(text, "-e"):
			m.last = &l
		case strings.TrimRight(text, blanks) == "-D":
			m.first[0] = &l
		case strings.HasPrefix(text, "-b"):
			m.first[1] = &l
		case strings.HasPrefix(text, "-f"):
			m.first[2] = &l
		default:
			m.rest = append(m.rest, l)
		}
	}
	return m
}

// lines are the lines of audit.rules in their order.
func (m auditMerge) lines() (out []auditLine) {
	for _, l := range m.first {
		if l != nil {
			out = append(out, *l)
		}
	}
	out = append(out, m.rest...)
	if m.last != nil {
		out = append(out, *m.last)
	}
	return out
}

// file is audit.rules as the script writes it.
func (m auditMerge) file() string {
	var b strings.Builder
	b.WriteString("## This file is automatically generated from " + auditRulesDir + "\n")
	write := func(l *auditLine) {
		if l != nil {
			b.WriteString(l.text)
		}
		b.WriteByte('\n')
	}
	for _, l := range m.first {
		write(l)
	}
	for i := range m.rest {
		write(&m.rest[i])
	}
	write(m.last)
	return b.String()
}

// auditFiles are the names of the rules files in the order they are loaded, as l loads them: rules.d/*.rules in the order of ls -v (a
// symbolic link is followed, a name that starts with a dot is not listed), or audit.rules. A missing directory is not an error. problem
// says why there are none although there is an audit.rules, and skipped what is left out.
func auditFiles(h *hostfs.Host, l *auditLoad) (files []string, problem string, skipped []string, err error) {
	hasFile := false
	switch _, err := h.FS.Stat(auditRulesFile); {
	case err == nil:
		hasFile = true
	case !hostfs.IsMissing(err):
		return nil, "", nil, err
	}
	if !l.direct {
		entries, err := h.FS.ReadDir(auditRulesDir)
		if err != nil && !hostfs.IsMissing(err) {
			return nil, "", nil, err
		}
		missing := err != nil
		for _, e := range entries {
			name := path.Base(e.Path)
			if (!e.Mode.IsRegular() && e.Mode&fs.ModeSymlink == 0) || !strings.HasSuffix(name, ".rules") || strings.HasPrefix(name, ".") {
				continue
			}
			if strings.ContainsAny(name, " \t\n*?[") {
				// most versions of the script split such a name or take it as a pattern
				skipped = append(skipped, fmt.Sprintf("%s: whether augenrules reads a file with a blank or a wildcard in its name (%q) is not known", auditRulesDir, name))
				continue
			}
			files = append(files, name)
		}
		slices.SortFunc(files, versionOrder)
		if len(files) > auditMaxFiles {
			files = files[:auditMaxFiles]
			skipped = append(skipped, fmt.Sprintf("%s: more than %d rules files", auditRulesDir, auditMaxFiles))
		}
		for i := range files {
			files[i] = path.Join(auditRulesDir, files[i])
		}
		if len(files) > 0 || len(skipped) > 0 {
			return files, "", skipped, nil
		}
		if missing && l.mustLoad {
			return nil, "", nil, undecided("augenrules fails without it, and " + auditdUnit + " does not start then")
		}
		if !missing {
			if hasFile {
				problem = auditRulesDir + " has no .rules file, so augenrules empties " + auditRulesFile + " at boot"
			}
			return nil, problem, nil, nil
		}
	}
	l.direct = true
	if hasFile {
		files = []string{auditRulesFile}
	}
	return files, "", nil, nil
}

// versionOrder compares two names of files as ls -v and sort -V do (gnulib's filevercmp): numbers count as numbers, and the suffixes
// (".rules", ".old.rules") count only when the rest is the same. The versions of coreutils differ in odd names only, such as "01.rules"
// beside "1.old.rules" and those with two dots in a row.
func versionOrder(a, b string) int {
	x, y := strings.TrimSuffix(a, versionSuffix(a)), strings.TrimSuffix(b, versionSuffix(b))
	if x == y {
		x, y = a, b
	}
	if n := compareVersions(x, y); n != 0 {
		return n
	}
	return strings.Compare(a, b)
}

// versionSuffix is the longest end of s of the form (\.[A-Za-z~][A-Za-z0-9~]*)*.
func versionSuffix(s string) string {
	start, n := len(s), len(s)
	for n > 0 {
		n--
		switch c := s[n]; {
		case c == '.':
			if n+1 == start || isDigit(s[n+1]) {
				return s[start:]
			}
			start = n
		case !isDigit(c) && !isLetter(c) && c != '~':
			return s[start:]
		}
	}
	return s[start:]
}

func isDigit(c byte) bool  { return '0' <= c && c <= '9' }
func isLetter(c byte) bool { return 'a' <= c|0x20 && c|0x20 <= 'z' }

func compareVersions(a, b string) int {
	weight := func(s string) int { // of the first character: ~, the end or a digit, letters, anything else
		switch {
		case s == "" || isDigit(s[0]):
			return 0
		case s[0] == '~':
			return -1
		case isLetter(s[0]):
			return int(s[0])
		}
		return int(s[0]) + 256
	}
	number := func(s string) (digits, rest string) {
		s = strings.TrimLeft(s, "0")
		n := 0
		for n < len(s) && isDigit(s[n]) {
			n++
		}
		return s[:n], s[n:]
	}
	for a != "" || b != "" {
		for a != "" && !isDigit(a[0]) || b != "" && !isDigit(b[0]) {
			if d := weight(a) - weight(b); d != 0 {
				return d
			}
			a, b = a[min(1, len(a)):], b[min(1, len(b)):]
		}
		var x, y string
		x, a = number(a)
		y, b = number(b)
		if d := len(x) - len(y); d != 0 {
			return d
		}
		if d := strings.Compare(x, y); d != 0 {
			return d
		}
	}
	return 0
}
