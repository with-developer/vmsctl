package collect

import (
	"cmp"
	"context"
	"fmt"
	"path"
	"reflect"
	"slices"
	"strings"
	"unicode"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Audit are the `audit` facts: what the audit rules that the host loads at boot audit, read from the files, not from the running
// kernel (a rule added with auditctl since boot, or a file that augenrules has not merged yet, makes no difference). auditd.service
// (with audit-rules.service, where there is one) loads them: with augenrules --load, which makes /etc/audit/audit.rules from
// /etc/audit/rules.d/*.rules first (a -D of any file comes first, and the last -e last; a rule that is only in audit.rules is
// lost), or with auditctl -R, which reads audit.rules as it is. Without /etc/audit/rules.d, audit.rules is read as it is too; without
// systemd, also when rules.d has no file, and whether anything loads the rules at all is not looked at. A rule counts only when it audits every event for its path: a rule narrowed by another
// filter (a user, an exit code, success) is left out, one for 64-bit programs (arch=b64) needs one for 32-bit programs (arch=b32)
// beside it, and a "never" rule for a path removes the path. A line that cannot be read makes the facts incomplete, and so does a
// unit that loads the rules in a way that is not known.
type Audit struct {
	// Present is true when a rules file exists that the host loads.
	Present bool `json:"present"`
	// Problem says why nothing is recorded, whatever the rules are: auditd.service is not enabled, masked or missing, the kernel runs
	// with audit=0, or a rules file has "-e 0" or "-a task,never". It is "" when nothing prevents it. When it is about the units or
	// the kernel, the rules are not read.
	Problem string `json:"problem"`
	// Paths holds, for every path that a watch (-w) or an always,exit rule with path= or dir= and perm= audits, the permissions it
	// audits (the union over the rules, in the order r, w, a, x: "wa", "x"), whoever the user is. A directory has no trailing "/".
	// A rule on a directory is stored under the directory, not under the files in it.
	Paths map[string]AuditPath `json:"paths"`
	// UserPaths is the same for the rules written for logged-in users: always,exit rules with path=, perm=, auid>=1000 and
	// auid!=unset (also written -1 or 4294967295), the form that the STIG asks for the commands it names.
	UserPaths map[string]AuditPath `json:"user_paths"`
}

// AuditPath is what is audited about one path.
type AuditPath struct {
	Perms string `json:"perms"`
	// Source is the file and line of the first rule that audits it.
	Source string `json:"source"`
}

const (
	auditRulesDir     = "/etc/audit/rules.d"
	auditRulesFile    = "/etc/audit/audit.rules"
	auditMaxFiles     = 100
	auditMaxRules     = 5000
	auditMaxLine      = 4096
	auditMaxFileBytes = 1 << 20
)

type auditCollector struct{}

func (auditCollector) Name() string          { return "audit" }
func (auditCollector) Version() int          { return 2 }
func (auditCollector) Access() engine.Access { return engine.AccessFilesystem }
func (auditCollector) Type() reflect.Type    { return reflect.TypeFor[Audit]() }

// auditState is what the rules read so far amount to.
type auditState struct {
	paths, userPaths map[string]auditCover
	rules            int
	// never are the paths that a never rule names: the kernel takes the first rule that matches an event, so a never rule before
	// or after an always rule for the path keeps the event out of the audit log. A directory (true) stands for all below it.
	never map[string]bool
	// off is where the last -e is, when that is -e 0, and noTasks where -a task,never is.
	off, noTasks string
	skipped      []string
}

// auditCover are the permissions that the rules for one path audit, by what kind of program does it.
type auditCover struct {
	b64, b32 string
	source   string
}

func (auditCollector) Collect(_ context.Context, h *hostfs.Host) (engine.Facts, error) {
	a := &Audit{Paths: map[string]AuditPath{}, UserPaths: map[string]AuditPath{}}
	incomplete := func(skipped ...string) (engine.Facts, error) {
		return engine.Facts{Value: a, Complete: false, Skipped: skipped}, nil
	}
	load, err := readAuditLoad(h)
	if err != nil {
		return incomplete(err.Error())
	}
	names, problem, skipped, err := auditFiles(h, &load)
	if err != nil {
		return incomplete(fmt.Sprintf("%s: %v", auditRulesDir, err))
	}
	a.Present = len(names) > 0
	if a.Problem = cmp.Or(load.problem, problem); a.Problem != "" {
		return engine.Facts{Value: a, Complete: true}, nil
	}
	var files []auditFile
	for _, name := range names {
		if fi, err := h.FS.Stat(name); err == nil && !fi.IsRegular() {
			continue // cat reads no directory that a link leads to
		} else if err == nil && fi.Size > auditMaxFileBytes {
			skipped = append(skipped, name+": too large")
			continue
		}
		data, err := h.FS.ReadFile(name)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		files = append(files, auditFile{name, string(data)})
	}

	var st *auditState
	if load.direct {
		st = readAuditRules(joinAuditFiles(files))
	} else {
		var merged []auditLine
		for i, version := range augenrulesOf(h.FS) {
			lines := version.merge(files)
			if i == 0 {
				merged, st = lines, readAuditRules(lines)
			} else if !slices.Equal(lines, merged) && !reflect.DeepEqual(readAuditRules(lines), st) {
				skipped = append(skipped, auditRulesDir+": what augenrules does with a blank before or after -D, -b, -f, -e or before # depends on the awk of the host, which is not known")
			}
		}
	}
	st.result(a)
	if st.off != "" && load.auditdLater {
		a.Problem = ""
		skipped = append(skipped, st.off+": -e 0 turns auditing off, and auditd, which may start after the rules are loaded, turns it on again: what is recorded is not known")
	}
	if skipped = append(skipped, st.skipped...); len(skipped) > 0 {
		return incomplete(skipped...)
	}
	return engine.Facts{Value: a, Complete: true}, nil
}

// result writes what the rules amount to into a.
func (st *auditState) result(a *Audit) {
	switch {
	case st.off != "":
		a.Problem = st.off + ": -e 0 turns auditing off"
	case st.noTasks != "":
		a.Problem = st.noTasks + ": -a task,never keeps every system call out of the audit log"
	}
	st.covered(st.paths, a.Paths)
	st.covered(st.userPaths, a.UserPaths)
}

// covered writes into to what the rules audit of 64-bit and of 32-bit programs alike.
func (st *auditState) covered(from map[string]auditCover, to map[string]AuditPath) {
	for p, c := range from {
		perms := strings.Map(func(r rune) rune {
			if strings.ContainsRune(c.b32, r) {
				return r
			}
			return -1
		}, c.b64)
		if perms != "" && !st.spared(p) {
			to[p] = AuditPath{Perms: perms, Source: c.source}
		}
	}
}

// spared reports whether a never rule keeps the events of a path out.
func (st *auditState) spared(p string) bool {
	if _, ok := st.never[p]; ok {
		return true
	}
	for dir := p; dir != "/" && dir != "."; {
		dir = path.Dir(dir)
		if st.never[dir] {
			return true
		}
	}
	return false
}

// auditOptions are lines that set how the audit system runs and add no rule: the word, and at most one value.
var auditOptions = map[string]bool{"-b": true, "-f": true, "-r": true, "-c": true, "-i": true, "--backlog_wait_time": true, "--loginuid-immutable": true, "--reset-lost": true}

// readAuditRules reads the rules as auditctl -R does, line by line. A line that it does not understand may be the rule that a check
// looks for, or a "-d" that removes one, and auditctl stops at one that it refuses, so the facts are incomplete and a check cannot
// pass on them.
func readAuditRules(lines []auditLine) *auditState {
	st := &auditState{}
	st.reset()
	skip := func(l auditLine, why string) { st.skipped = append(st.skipped, l.source+": "+why) }
	for _, l := range lines {
		line := strings.Trim(l.text, " ")
		if line == "" || line[0] == '#' {
			continue
		}
		switch {
		case len(line) > auditMaxLine:
			skip(l, "line too long")
			continue
		case strings.ContainsFunc(line, unicode.IsControl):
			skip(l, "auditctl takes a tab or a carriage return as a part of the word")
			continue
		}
		words := strings.FieldsFunc(line, func(c rune) bool { return c == ' ' })
		switch {
		case words[0] == "-D" && len(words) == 1:
			st.reset() // what comes before it is deleted
			continue
		case words[0] == "-e" && len(words) == 2 && slices.Contains([]string{"0", "1", "2"}, words[1]):
			st.off = ""
			if words[1] == "0" {
				st.off = l.source
			}
			if words[1] == "2" {
				return st // the kernel takes no more changes
			}
			continue
		case (auditOptions[words[0]] && len(words) <= 2) || (strings.HasPrefix(words[0], "--") && strings.Contains(words[0], "=") && len(words) == 1):
			continue
		case words[0] != "-w" && words[0] != "-a" && words[0] != "-A":
			skip(l, words[0]+" is not read")
			continue
		}
		if st.rules >= auditMaxRules {
			skip(l, "more rules than are read")
			return st
		}
		r, ok := parseAuditRule(words, l.source)
		if !ok {
			skip(l, "the rule is not read")
			continue
		}
		st.rules++
		if why := st.add(r); why != "" {
			skip(l, why)
		}
	}
	return st
}

// reset forgets the rules, as -D does.
func (st *auditState) reset() {
	st.paths, st.userPaths, st.never, st.rules, st.noTasks = map[string]auditCover{}, map[string]auditCover{}, map[string]bool{}, 0, ""
}

// auditRule is one rule of the files that audits (or, with never, spares) something.
type auditRule struct {
	// kind is "watch" (-w) or "syscall" (-a).
	kind string
	// action and list are those of an -a rule ("always", "exit"); empty for a watch.
	action, list string
	// path is the path of a watch, or the path= or dir= (then dir is true) of an -a rule, without a trailing "/".
	path string
	dir  bool
	// arch is the value of arch= ("b64"), "" without one.
	arch string
	// perms are the audited permissions in the order r, w, a, x; of a watch without -p, all of them.
	perms string
	// fields are the other filters ("auid>=1000"), and "S" when the rule names system calls.
	fields []string
	source string
}

func parseAuditRule(words []string, source string) (auditRule, bool) {
	r := auditRule{source: source}
	perm, hasPerm, hasCalls := "", false, false
	for i := 0; i < len(words); i++ {
		w := words[i]
		next := func() (string, bool) {
			if i+1 >= len(words) {
				return "", false
			}
			i++
			return words[i], true
		}
		switch w {
		case "-w":
			p, ok := next()
			if !ok || r.kind != "" {
				return r, false
			}
			r.kind, r.path = "watch", cleanAuditPath(p)
		case "-a", "-A":
			v, ok := next()
			if !ok || r.kind != "" {
				return r, false
			}
			r.kind = "syscall"
			for _, part := range strings.Split(v, ",") {
				switch part {
				case "always", "never":
					r.action = part
				case "exit", "entry", "task", "user", "exclude", "filesystem":
					r.list = part
				default:
					return r, false
				}
			}
		case "-p":
			p, ok := next()
			if !ok {
				return r, false
			}
			perm, hasPerm = p, true
		case "-k":
			if _, ok := next(); !ok {
				return r, false
			}
		case "-S":
			v, ok := next()
			if !ok {
				return r, false
			}
			if hasCalls = true; v != "all" {
				r.fields = append(r.fields, "S") // a rule for some system calls only: not a rule for a path
			}
		case "-F", "-C":
			v, ok := next()
			if !ok {
				return r, false
			}
			v = strings.ReplaceAll(v, " ", "")
			if w == "-C" {
				r.fields = append(r.fields, "C:"+v)
				continue
			}
			switch {
			case strings.HasPrefix(v, "path="), strings.HasPrefix(v, "dir="):
				r.path, r.dir = cleanAuditPath(v[strings.Index(v, "=")+1:]), v[0] == 'd'
			case strings.HasPrefix(v, "key="):
				// the same as -k: a name for the events, not a filter
			case strings.HasPrefix(v, "arch="):
				if hasCalls || r.kind == "watch" || r.arch != "" {
					return r, false // auditctl wants it before the system calls, and none for a watch
				}
				r.arch = strings.ToLower(v[len("arch="):])
			case strings.HasPrefix(v, "perm="):
				perm, hasPerm = v[len("perm="):], true
			default:
				r.fields = append(r.fields, v)
			}
		default:
			return r, false // -R, -d, -l or something this does not know: not read
		}
	}
	if r.kind == "" {
		return r, false
	}
	if hasPerm {
		// auditctl refuses anything but r, w, x and a, each once: such a line loads nothing
		for i, c := range []byte(perm) {
			if !strings.ContainsRune("rwxa", rune(c)) || strings.IndexByte(perm[:i], c) >= 0 {
				return r, false
			}
		}
	} else if r.kind == "watch" {
		perm = "rwax" // a watch without -p audits every kind of access
	}
	r.perms = canonicalAuditPerms(perm)
	return r, true
}

// harmlessAuditField is a filter that does not narrow what a rule for a path audits for logged-in users: the two auid filters of the
// STIG (the user ID that logged in is at least 1000, and is not the unset value 4294967295).
func harmlessAuditField(f string) bool { return f == "auid>=1000" || unsetAuditField(f) }

func unsetAuditField(f string) bool {
	return f == "auid!=unset" || f == "auid!=-1" || f == "auid!=4294967295"
}

// add records what r audits, and returns why it could not tell (for a rule that may keep events out of the log).
func (st *auditState) add(r auditRule) string {
	switch {
	case r.kind == "syscall" && r.list == "exclude" && !harmlessExclude(r.fields):
		return "an exclude rule for more than one kind of message, or for one that the events of a rule need, is not judged"
	case r.kind == "syscall" && r.action == "never" && r.list == "filesystem" && !slices.Equal(r.fields, []string{"fstype=tracefs"}) && !slices.Equal(r.fields, []string{"fstype=debugfs"}):
		return "a never rule for a filesystem is not judged"
	case r.kind == "syscall" && r.action == "never" && r.list == "task":
		if len(r.fields) > 0 || r.path != "" || r.arch != "" {
			return "a never rule for some tasks is not judged"
		}
		st.noTasks = cmp.Or(st.noTasks, r.source)
		return ""
	case r.kind == "syscall" && r.action == "never" && r.list == "exit":
		if r.path == "" {
			// a never rule that is about no path can keep any event out
			return "a never rule that names no path is not judged"
		}
		st.never[r.path] = st.never[r.path] || r.dir
		return ""
	case r.path == "" || r.perms == "":
		return ""
	case r.kind == "syscall" && (r.action != "always" || r.list != "exit"):
		return ""
	}
	for _, f := range r.fields {
		if !harmlessAuditField(f) {
			return "" // narrowed by another filter: it does not audit every event of the path
		}
	}
	var b64, b32 string
	switch r.arch {
	case "":
		b64, b32 = r.perms, r.perms
	case "b64":
		b64 = r.perms
	case "b32":
		b32 = r.perms
	default:
		return "whether the machine that arch= names is the host's is not known (b64 and b32 are)"
	}
	merge := func(m map[string]auditCover) {
		cur := m[r.path]
		m[r.path] = auditCover{canonicalAuditPerms(cur.b64 + b64), canonicalAuditPerms(cur.b32 + b32), cmp.Or(cur.source, r.source)}
	}
	merge(st.paths)
	if r.kind == "syscall" && slices.Contains(r.fields, "auid>=1000") && slices.ContainsFunc(r.fields, unsetAuditField) {
		merge(st.userPaths)
	}
	return ""
}

// harmlessExclude reports whether a rule of the exclude list leaves out one kind of message only, and none that says who did what to
// which file: such rules are common to make the log smaller.
func harmlessExclude(fields []string) bool {
	if len(fields) != 1 {
		return false
	}
	kind, ok := strings.CutPrefix(fields[0], "msgtype=")
	return ok && kind != "" && isLetter(kind[0]) && !slices.Contains([]string{"SYSCALL", "PATH", "EXECVE"}, strings.ToUpper(kind))
}

// cleanAuditPath drops the trailing "/" of a directory, so a watch of /etc/sudoers.d/ and of /etc/sudoers.d are the same.
func cleanAuditPath(p string) string {
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
		if p == "" {
			p = "/"
		}
	}
	return p
}

// canonicalAuditPerms keeps the letters r, w, a and x of s, once each, in that order.
func canonicalAuditPerms(s string) string {
	var out []byte
	for _, c := range []byte("rwax") {
		if strings.IndexByte(s, c) >= 0 {
			out = append(out, c)
		}
	}
	return string(out)
}
