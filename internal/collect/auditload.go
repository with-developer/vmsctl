package collect

import (
	"cmp"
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
	// unmanaged is true when systemd does not start auditd: what loads the rules is not looked for.
	unmanaged bool
	// needsDir is true when auditd does not start if augenrules fails, which it does without rules.d although it loads audit.rules.
	needsDir bool
	// auditdLater is true when auditd may start after the rules are loaded (Debian 13). It turns auditing on, so a -e 0 does not last.
	auditdLater bool
}

// readAuditLoad reads the units of auditd. The error says why it cannot be told whether and how they load the rules.
func readAuditLoad(h *hostfs.Host) (auditLoad, error) {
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

	r := &serviceReader{fsys: h.FS, unitFiles: newUnitFiles(h.FS, h.Live)}
	units := r.units()
	if len(r.skipped) > 0 {
		return auditLoad{}, undecided("whether auditd starts is not known: " + r.skipped[0])
	}
	if !r.systemd {
		return auditLoad{unmanaged: true}, nil
	}
	auditd, rules := r.unitFiles.canonical(auditdUnit), r.unitFiles.canonical(auditRulesUnit)
	unit, settings := units[auditd], r.unitFiles.load(auditd)
	problem := ""
	switch {
	case unit.Masked:
		problem = auditdUnit + " is masked"
	case unit.File == "" && r.sysv()["auditd"].Enabled:
		return auditLoad{unmanaged: true}, nil // systemd runs the init script
	case unit.File == "":
		problem = auditdUnit + " does not exist"
	case !unit.Enabled && !units[auditdUnit].Enabled:
		problem = auditdUnit + " is not enabled"
	case len(settings.exec) == 0 && len(settings.problems) == 0:
		problem = auditdUnit + " starts nothing"
	case units[rules].Masked && slices.Contains(settings.requires, auditRulesUnit):
		problem = auditRulesUnit + " is masked"
	}
	if problem != "" {
		return r.withoutOthers(units, []string{auditd}, auditLoad{problem: problem})
	}
	loaders := []string{auditd}
	if !units[rules].Masked && (units[rules].Enabled || slices.Contains(settings.requires, auditRulesUnit) || slices.Contains(settings.wants, auditRulesUnit)) {
		loaders = append(loaders, rules)
	}
	load, err := r.auditLoader(loaders, units[rules].Masked, cmdline)
	if err != nil {
		return auditLoad{}, err
	}
	return r.withoutOthers(units, loaders, load)
}

// withoutOthers returns load, unless another unit than those named is enabled and runs auditctl or augenrules: it may load the rules
// when auditd does not, and delete them or turn auditing off when auditd does.
func (r *serviceReader) withoutOthers(units map[string]Unit, names []string, load auditLoad) (auditLoad, error) {
	for _, name := range slices.Sorted(maps.Keys(units)) {
		if u := units[name]; !u.Enabled || u.Masked || !strings.HasSuffix(name, ".service") || slices.Contains(names, r.unitFiles.canonical(name)) {
			continue
		}
		for _, c := range r.unitFiles.commands(name) {
			if runsAuditTool(c) {
				return auditLoad{}, undecided(cmp.Or(load.problem, auditdUnit+" loads the rules") + ", but " + name + " may change them (" + c.source + "): what is recorded is not known")
			}
		}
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
		if problem, err := auditConditions(r.fsys, name, s.conditions, cmdline); problem != "" || err != nil {
			return auditLoad{problem: problem}, err
		}
		for _, c := range r.unitFiles.commands(name) {
			args, known := knownArgs(c)
			switch program := path.Base(c.program); {
			case program == "auditd":
				if !known || !auditdEnables(args) {
					return load, undecided(c.source + ": whether auditd turns auditing on with these arguments is not known")
				}
				starts = true
				continue
			case program == "augenrules" && known && slices.Equal(args, []string{"--load"}):
				merges = true
				load.needsDir = !c.mayFail && (name == names[0] || slices.Contains(auditd.requires, auditRulesUnit))
			case program == "auditctl" && known && slices.Equal(args, []string{"-R", auditRulesFile}):
				loads = true
			case runsAuditTool(c):
				return load, undecided(c.source + ": what this command of " + name + " does with the audit rules is not known")
			default:
				continue
			}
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

// auditdEnables reports whether auditd turns auditing on when it starts, which it does unless -s says something else.
func auditdEnables(args []string) bool {
	for i, a := range args {
		if state, ok := strings.CutPrefix(a, "-s"); ok {
			if state == "" && i+1 < len(args) {
				state = args[i+1]
			}
			return state == "enable"
		}
	}
	return true
}

// runsAuditTool reports whether a command line names a program that changes the audit rules.
func runsAuditTool(c startCommand) bool {
	names := func(s string) bool { return strings.Contains(s, "auditctl") || strings.Contains(s, "augenrules") }
	return names(c.program) || slices.ContainsFunc(c.args, func(a commandArg) bool { return names(a.text) })
}

// auditFile is a rules file as it was read.
type auditFile struct {
	name string
	data string
}

// auditLine is one line of the rules as auditctl gets them.
type auditLine struct{ text, source string }

// joinAuditFiles puts files one after another as cat does: the last line of one that does not end it goes on in the next file.
func joinAuditFiles(files []auditFile) []auditLine {
	var out []auditLine
	open := false
	for _, f := range files {
		n := 0
		for text := range strings.Lines(f.data) {
			n++
			line, ended := strings.CutSuffix(text, "\n")
			if open {
				out[len(out)-1].text += line
			} else {
				out = append(out, auditLine{line, fmt.Sprintf("%s:%d", f.name, n)})
			}
			open = !ended
		}
	}
	return out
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

// merge makes the lines of audit.rules from the files of rules.d: comments and empty lines are left out, the last -D comes first, then
// the last -b and the last -f, and the last -e comes last.
func (a augenrules) merge(files []auditFile) []auditLine {
	blanks := ""
	if a.blanks {
		blanks = " \t\r\v\f"
	}
	var first [3]*auditLine // -D, -b, -f
	var last *auditLine     // -e
	var rest []auditLine
	for _, l := range joinAuditFiles(files) {
		if a.stripsCR {
			l.text = strings.TrimSuffix(l.text, "\r")
		}
		text := strings.TrimLeft(l.text, blanks)
		switch {
		case l.text == "" || strings.HasPrefix(text, "#"):
		case strings.HasPrefix(text, "-e"):
			last = &l
		case strings.TrimRight(text, blanks) == "-D":
			first[0] = &l
		case strings.HasPrefix(text, "-b"):
			first[1] = &l
		case strings.HasPrefix(text, "-f"):
			first[2] = &l
		default:
			rest = append(rest, l)
		}
	}
	var out []auditLine
	for _, l := range first {
		if l != nil {
			out = append(out, *l)
		}
	}
	out = append(out, rest...)
	if last != nil {
		out = append(out, *last)
	}
	return out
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
		if missing && l.needsDir {
			return nil, "", nil, undecided("augenrules fails without it, and " + auditdUnit + " does not start then")
		}
		if !missing && !l.unmanaged {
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
