package collect

import (
	"cmp"
	"context"
	"fmt"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Audit are the `audit` facts: what the audit rules that the host loads at boot audit, read from the files, not from the running
// kernel (a rule added with auditctl since boot, or a file that augenrules has not merged yet, makes no difference). auditd.service
// (with audit-rules.service, where there is one) loads them: with augenrules --load, which makes /etc/audit/audit.rules from
// /etc/audit/rules.d/*.rules first (a -D of any file comes first, and the last -e last; a rule that is only in audit.rules is
// lost), or with auditctl -R, which reads audit.rules as it is. Without /etc/audit/rules.d, audit.rules is read as it is too. Without
// systemd, or when auditd has no unit file, its init script loads them: that of Debian and Ubuntu as augenrules does, that of Alpine
// from audit.rules only, and what another one does is not known. auditctl stops at a rule that the kernel refuses, so the rules after it
// do not count, unless there is a -i or -c before it: a rule for a path in a directory that does not exist, and one that is there
// already. A rule counts only when it audits every event for its path: a rule narrowed by another
// filter (a user, an exit code, success) is left out, one for 64-bit programs (arch=b64) needs one for 32-bit programs (arch=b32)
// beside it, and a "never" rule for a path removes the path, by any name of the file, and the directories with a rule that it is in. A
// rule for a directory by a symbolic link audits the link only, so it does not count. A line that cannot be read makes the facts
// incomplete, also one with a system call, a user or another value that auditctl may not know and stop at, and so do a limit on the
// events of a second (-r), above which they are lost, a unit or an init script that loads the rules in a way that is not known, and an
// auditd.conf that auditd does not start with or that keeps the events out of its log (local_events = no, write_logs = no): they can
// still get to the journal.
type Audit struct {
	// Present is true when a rules file exists that the host loads.
	Present bool `json:"present"`
	// Problem says why nothing is recorded, whatever the rules are: auditd.service is not enabled, masked or missing, no init script
	// starts auditd, the kernel runs with audit=0, auditctl refuses audit.rules (it is not owned by root, or everyone can write to it, with
	// audit 3.0 and older), loading the rules fails where auditd does not start then (audit 4), or a rules file has "-e 0" or
	// "-a task,never". It is "" when nothing prevents it. When it is about the units or the kernel, the rules are not read.
	Problem string `json:"problem"`
	// Stopped is the rule at which auditctl stops, and why: the rules after it are not loaded. It is "" when it stops at none: after -i or -c it passes over
	// those that it cannot load.
	Stopped string `json:"stopped"`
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
	auditMaxRead      = 6143
	auditMaxWait      = 60000 // of --backlog_wait_time
	auditMaxLines     = 50000
	auditMaxSkipped   = 50 // lines that are not understood
	auditMaxFileBytes = 1 << 20
	auditMaxBytes     = 16 << 20 // of all files
)

type auditCollector struct{}

func (auditCollector) Name() string          { return "audit" }
func (auditCollector) Version() int          { return 3 }
func (auditCollector) Access() engine.Access { return engine.AccessFilesystem }
func (auditCollector) Type() reflect.Type    { return reflect.TypeFor[Audit]() }

// auditState is what the rules read so far amount to.
type auditState struct {
	paths, userPaths map[string]auditCover
	rules            int // also those that a -D deletes
	seen             auditSeen
	// never are the places that a never rule names: the kernel takes the first rule that matches an event, but it has several lists of
	// rules, so a never rule after an always rule for the path can keep the event out of the audit log too. A directory (true) stands
	// for all below it.
	never       map[string]bool
	neverInodes map[[2]uint64]bool
	neverIn     map[string]bool // the directories above those places
	// off is where the last -e is, when that is -e 0, and noTasks where -a task,never is.
	off, noTasks string
	// rate is where the last -r is, when it sets a limit.
	rate string
	// goesOn is true after -i or -c: auditctl goes on after a rule that it cannot load. After -c it still says that it failed.
	goesOn, tells bool
	// failed is the first rule that makes auditctl say that it failed, and why, and stopped the rule that it stops at.
	failed, stopped string
	skipped         []string
}

// auditCover are the permissions that the rules for one path audit, by what kind of program does it.
type auditCover struct {
	b64, b32 string
	source   string
	place    auditPlace
	dir      bool // a rule covers all in the directory
}

func (auditCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	a := &Audit{Paths: map[string]AuditPath{}, UserPaths: map[string]AuditPath{}}
	incomplete := func(skipped ...string) (engine.Facts, error) {
		return engine.Facts{Value: a, Complete: false, Skipped: skipped}, nil
	}
	load, err := readAuditLoad(ctx, h)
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
	size := int64(0)
	for _, name := range names {
		fi, err := h.FS.Stat(name)
		if err == nil && !fi.IsRegular() {
			continue // cat reads no directory that a link leads to
		}
		if size += fi.Size; err == nil && (fi.Size > auditMaxFileBytes || size > auditMaxBytes) {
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

	lines, all := joinAuditFiles(files)
	if !all {
		skipped = append(skipped, fmt.Sprintf("more than %d lines of audit rules", auditMaxLines))
	}
	tree := &auditTree{fsys: h.FS, live: h.Live, host: newAuditHost(h.FS), dirs: map[string]auditDir{}, filled: map[string]bool{}, files: map[string]auditEntry{}}
	var st *auditState
	var made []string // what augenrules may write to audit.rules
	if load.direct {
		st = tree.readRules(ctx, lines)
	} else {
		var merged []auditLine
		for i, version := range augenrulesOf(h.FS) {
			m := version.merge(lines)
			made = append(made, m.file())
			if i == 0 {
				merged = m.lines()
				st = tree.readRules(ctx, merged)
			} else if lines := m.lines(); !slices.Equal(lines, merged) && !reflect.DeepEqual(tree.readRules(ctx, lines), st) {
				skipped = append(skipped, auditRulesDir+": what augenrules does with a blank before or after -D, -b, -f, -e or before # depends on the awk of the host, which is not known")
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return incomplete(auditRulesFile + ": " + err.Error())
	}
	if len(names) > 0 {
		refused, err := auditRulesRefused(h.FS, made)
		if err != nil {
			return incomplete(append(skipped, err.Error())...)
		}
		if refused != "" {
			a.Problem = auditRulesFile + ": " + refused + ", so auditctl loads no rules"
			return engine.Facts{Value: a, Complete: true}, nil
		}
	}
	st.result(a, load.mustLoad)
	if st.off != "" && load.auditdLater && st.stopped == "" && (!load.mustLoad || st.failed == "") {
		a.Problem = ""
		skipped = append(skipped, st.off+": -e 0 turns auditing off, and auditd, which may start after the rules are loaded, turns it on again: what is recorded is not known")
	}
	if a.Problem == "" && st.rate != "" {
		skipped = append(skipped, st.rate+": -r drops the events above a number in a second: what is recorded is not known")
	}
	if skipped = append(skipped, st.skipped...); len(skipped) > 0 {
		return incomplete(skipped...)
	}
	return engine.Facts{Value: a, Complete: true}, nil
}

// result writes what the rules amount to into a. mustLoad is true when auditd does not start if auditctl says that it failed.
func (st *auditState) result(a *Audit, mustLoad bool) {
	a.Stopped = st.stopped
	switch {
	case mustLoad && st.failed != "":
		a.Problem = st.failed + ": loading the rules fails, and " + auditdUnit + " does not start then"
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
		if perms != "" && !st.spared(c.place) && (!c.dir || !st.neverIn[c.place.path]) {
			to[p] = AuditPath{Perms: perms, Source: c.source}
		}
	}
}

// spared reports whether a never rule keeps the events of a place out, for a file of a directory see neverIn.
func (st *auditState) spared(p auditPlace) bool {
	if _, ok := st.never[p.path]; ok || p.inode != [2]uint64{} && st.neverInodes[p.inode] {
		return true
	}
	for dir := p.path; dir != "/" && dir != "."; {
		dir = path.Dir(dir)
		if st.never[dir] {
			return true
		}
	}
	return false
}

// auditOption reports whether a line sets how the audit system runs and adds no rule, in a form that auditctl takes.
func auditOption(words []string) bool {
	name, value, ok := strings.Cut(words[0], "=")
	switch {
	case ok && name == "--backlog_wait_time" && len(words) == 1:
	case len(words) == 1:
		return slices.Contains([]string{"-i", "-c", "--loginuid-immutable", "--reset-lost"}, words[0])
	case len(words) == 2:
		name, value = words[0], words[1]
	default:
		return false
	}
	switch name {
	case "-f":
		return value == "0" || value == "1" || value == "2"
	case "-r":
		return value == "0"
	case "-b":
		return value != "" && isDigit(value[0])
	case "--backlog_wait_time": // the kernel takes ten minutes, counted in ticks: 100 to 1000 in a second
		n, err := strconv.ParseUint(value, 10, 32)
		return err == nil && n <= auditMaxWait
	}
	return false
}

// auditRate reports whether the value of -r is a limit.
func auditRate(value string) bool {
	n, err := strconv.ParseUint(value, 10, 32)
	return err == nil && n > 0
}

// readRules reads the rules as auditctl -R does, line by line, up to the one that it stops at. A line that this does not understand may
// be the rule that a check looks for, or a "-d" that removes one, and auditctl stops at one that it refuses, so the facts are incomplete
// and a check cannot pass on them.
func (t *auditTree) readRules(ctx context.Context, lines []auditLine) *auditState {
	st := &auditState{}
	st.reset()
	skip := func(l auditLine, why string) { st.skipped = append(st.skipped, l.source+": "+why) }
	locked := ""
	refuse := func(l auditLine, why string) (stops bool) {
		why = l.source + ": auditctl cannot load the rule (" + why + ")"
		if !st.goesOn || st.tells {
			st.failed = cmp.Or(st.failed, why)
		}
		if !st.goesOn {
			st.stopped = why
		}
		return !st.goesOn
	}
	for _, l := range lines {
		if len(st.skipped) >= auditMaxSkipped {
			skip(l, "nothing is read from here on, as too many lines before are not understood")
			return st
		}
		if ctx.Err() != nil {
			return st // the caller reports it
		}
		if len(l.text) >= auditMaxRead { // auditctl reads the rest as another line, of a comment too
			skip(l, "line too long")
			continue
		}
		line := strings.Trim(l.text, " ")
		if line == "" || line[0] == '#' {
			continue
		}
		if locked != "" { // the kernel takes no more changes
			refuse(l, "-e 2 at "+locked+" locks the rules")
			return st
		}
		switch {
		case len(line) > auditMaxLine:
			skip(l, "line too long")
			continue
		case strings.Contains(line, "\\"):
			skip(l, "a line with a backslash, which can stand for a blank, is not read")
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
				locked = l.source
			}
			continue
		case words[0] == "-r" && len(words) == 2 && auditRate(words[1]):
			st.rate = l.source
			continue
		case auditOption(words):
			if words[0] == "-r" {
				st.rate = ""
			}
			st.goesOn = st.goesOn || words[0] == "-i" || words[0] == "-c"
			st.tells = st.tells || words[0] == "-c"
			continue
		case words[0] != "-w" && words[0] != "-a" && words[0] != "-A":
			skip(l, "not a line that is understood")
			continue
		}
		if st.rules >= auditMaxRules {
			skip(l, "more rules than are read")
			return st
		}
		r, why := parseAuditRule(words, l.source)
		if why == "" {
			why = t.host.takes(&r)
		}
		if why != "" {
			skip(l, "the rule is not read: "+why)
			continue
		}
		st.rules++
		place, refused, unknown := t.place(&r)
		if unknown != "" {
			skip(l, unknown)
		}
		if refused == "" {
			first, unsure := st.seen.add(r)
			if first != "" {
				refused = "it is the same as " + first
			} else if unsure && (!st.goesOn || st.tells) {
				skip(l, "whether auditctl stops here is not known: the kernel may take the rule for the same as one before it")
			}
		}
		if refused != "" {
			if refuse(l, refused) {
				return st
			}
			continue
		}
		if why := st.add(r, place); why != "" {
			skip(l, why)
		}
	}
	return st
}

// reset forgets the rules, as -D does.
func (st *auditState) reset() {
	st.paths, st.userPaths, st.never, st.noTasks = map[string]auditCover{}, map[string]auditCover{}, map[string]bool{}, ""
	st.neverIn = map[string]bool{}
	st.neverInodes, st.seen = map[[2]uint64]bool{}, auditSeen{same: map[auditSum]string{}, like: map[auditSum]auditForms{}}
}

// auditRule is one rule of the files that audits (or, with never, spares) something.
type auditRule struct {
	// kind is "watch" (-w) or "syscall" (-a).
	kind string
	// action and list are those of an -a rule ("always", "exit"), and of a watch what it stands for.
	action, list string
	// first is true for -A: the rule goes before the others.
	first bool
	// path is the path of a watch, or the path= or dir= (then dir is true) of an -a rule, without a trailing "/".
	path string
	dir  bool
	// arch is the value of arch= ("b64"), "" without one.
	arch string
	// perms are the audited permissions in the order r, w, a, x; of a watch without -p, all of them.
	perms string
	// fields are the other filters ("auid>=1000"), and "S" when the rule names system calls.
	fields []string
	// sent are all filters as auditctl hands them to the kernel, and calls the system calls that the rule names.
	sent   []auditField
	calls  []string
	source string
}

// auditField is one filter of a rule.
type auditField struct{ name, op, value string }

// auditFields are the names that auditctl knows for -F. The value of a true one is text; of another one it can be a number or a name.
var auditFields = map[string]bool{
	"path": true, "dir": true, "exe": true, "perm": true, "arch": true, "key": true, "field_compare": true,
	"subj_user": true, "subj_role": true, "subj_type": true, "subj_sen": true, "subj_clr": true,
	"obj_user": true, "obj_role": true, "obj_type": true, "obj_lev_low": true, "obj_lev_high": true,
	"pid": false, "ppid": false, "uid": false, "euid": false, "suid": false, "fsuid": false, "gid": false, "egid": false, "sgid": false, "fsgid": false,
	"auid": false, "loginuid": false, "obj_uid": false, "obj_gid": false, "sessionid": false, "pers": false, "msgtype": false,
	"devmajor": false, "devminor": false, "inode": false, "exit": false, "success": false, "filetype": false, "fstype": false,
	"a0": false, "a1": false, "a2": false, "a3": false, "saddr_fam": false,
}

// auditKeyLength is how long the keys of a rule may be, with one character between them.
const auditKeyLength = 256

// parseAuditField splits a filter at its operator; false for one that auditctl refuses.
func parseAuditField(v string) (f auditField, ok bool) {
	for _, op := range []string{"!=", ">=", "<=", "&=", "=", ">", "<", "&"} {
		if name, value, found := strings.Cut(v, op); found {
			text, known := auditFields[name]
			return auditField{name, op, value}, known && value != "" && (!text || op == "=" || op == "!=" && name != "path" && name != "dir" && name != "perm" && name != "key")
		}
	}
	return f, false
}

const (
	auditKeyPlace = "its key comes before what it is a key for"
	auditOnePath  = "it can have one of path=, dir= and inode= only, a path= without a / at its end, and for the exit list"
)

// parseAuditRule reads one rule. why says what is wrong with one that auditctl refuses, as far as that shows in the words, and with one
// that this does not know; it never holds a word of the rule. It is "" for a rule that is read.
func parseAuditRule(words []string, source string) (r auditRule, why string) {
	r.source = source
	var keys []string
	hasPerm, hasExe, hasInode := false, false, false
	if len(words)%2 != 0 {
		return r, "an option has no value"
	}
	for i := 0; i+1 < len(words); i += 2 {
		w, v := words[i], words[i+1]
		if (w == "-w" || w == "-a" || w == "-A") != (r.kind == "") {
			return r, "a rule has to start with one -w, -a or -A"
		}
		switch w {
		case "-w":
			r.kind, r.action, r.list, r.path = "watch", "always", "exit", cleanAuditPath(v)
			r.sent = []auditField{{"path", "=", r.path}, {"perm", "=", "rwax"}} // a watch without -p audits every kind of access
			hasPerm = true
		case "-a", "-A":
			r.kind, r.first = "syscall", w == "-A"
			for _, part := range strings.Split(v, ",") {
				switch {
				case (part == "always" || part == "never") && r.action == "":
					r.action = part
				case slices.Contains([]string{"exit", "task", "user", "exclude", "filesystem"}, part) && r.list == "":
					r.list = part
				default:
					return r, "its list or action is not known"
				}
			}
			if r.action == "" || r.list == "" {
				return r, "its list or action is not known"
			}
		case "-p":
			if len(r.sent) == 0 || !auditPerms(v) {
				return r, "its -p is not one that auditctl takes"
			}
			perm := auditField{"perm", "=", canonicalAuditPerms(v)}
			if i := slices.IndexFunc(r.sent, func(f auditField) bool { return f.name == "perm" }); i >= 0 {
				r.sent[i] = perm
			} else {
				r.sent = append(r.sent, perm)
			}
			hasPerm = true
		case "-k":
			if !r.takesKey() {
				return r, auditKeyPlace
			}
			keys = append(keys, v)
		case "-S":
			if r.list != "exit" {
				return r, "system calls are for the exit list only"
			}
			r.calls = append(r.calls, strings.Split(v, ",")...)
		case "-C":
			r.fields = append(r.fields, "C:"+v)
			op := "="
			if strings.Contains(v, "!=") {
				op = "!="
			}
			a, b, found := strings.Cut(v, op)
			if !found || a == "" || b == "" {
				return r, "its -C is not a comparison of two fields"
			}
			r.sent = append(r.sent, auditField{"compare", op, min(a, b) + " " + max(a, b)}) // the same both ways round
		case "-F":
			f, ok := parseAuditField(v)
			if !ok {
				return r, "a filter has a field, an operator or a value that is not known"
			}
			switch f.name {
			case "exe":
				if hasExe {
					return r, "it has more than one exe="
				}
				hasExe = true
				r.fields = append(r.fields, v)
			case "inode":
				if hasInode {
					return r, auditOnePath
				}
				hasInode = true
				r.fields = append(r.fields, v)
			case "key":
				keys = append(keys, f.value) // the same as -k: a name for the events, not a filter
				continue
			case "path", "dir":
				if r.path != "" || r.list != "exit" || f.name == "path" && strings.HasSuffix(f.value, "/") {
					return r, auditOnePath
				}
				r.path, r.dir = cleanAuditPath(f.value), f.name == "dir"
			case "arch":
				if len(r.calls) > 0 || r.kind == "watch" || r.arch != "" {
					return r, "its arch= is not the only one, or not before the system calls"
				}
				f.value = strings.ToLower(f.value)
				if f.op != "=" {
					r.fields = append(r.fields, v)
				}
				r.arch = f.value
			case "perm":
				if hasPerm || !auditPerms(f.value) {
					return r, "its perm= is not the only one, or not one that auditctl takes"
				}
				f.value, hasPerm = canonicalAuditPerms(f.value), true
			default:
				r.fields = append(r.fields, v)
			}
			r.sent = append(r.sent, f)
		default:
			return r, "it has an option that is not known" // such as -R, -d or -l
		}
	}
	if len(r.calls) > 0 {
		if !slices.Contains(r.calls, "all") {
			r.fields = append(r.fields, "S") // a rule for some system calls only: not a rule for a path
		}
	}
	if len(keys) > 0 {
		key := strings.Join(keys, "\x01")
		if !r.takesKey() {
			return r, auditKeyPlace
		}
		if len(key) > auditKeyLength {
			return r, "its key is too long"
		}
		r.sent = append(r.sent, auditField{"key", "=", key})
	}
	if i := slices.IndexFunc(r.sent, func(f auditField) bool { return f.name == "perm" }); i >= 0 {
		r.perms = r.sent[i].value
	}
	if hasInode && r.path != "" {
		return r, auditOnePath
	}
	return r, ""
}

// takesKey reports whether a rule has what auditctl asks for before a key.
func (r auditRule) takesKey() bool {
	return len(r.calls) > 0 || r.list == "filesystem" || slices.ContainsFunc(r.sent, func(f auditField) bool {
		return f.name == "path" || f.name == "dir" || f.name == "perm" || f.name == "exe"
	})
}

// auditPerms reports whether auditctl takes the permissions: r, w, x and a, each once.
func auditPerms(perm string) bool {
	for i, c := range []byte(perm) {
		if !strings.ContainsRune("rwxa", rune(c)) || strings.IndexByte(perm[:i], c) >= 0 {
			return false
		}
	}
	return perm != ""
}

// harmlessAuditField is a filter that does not narrow what a rule for a path audits for logged-in users: the two auid filters of the
// STIG (the user ID that logged in is at least 1000, and is not the unset value 4294967295).
func harmlessAuditField(f string) bool { return f == "auid>=1000" || unsetAuditField(f) }

func unsetAuditField(f string) bool {
	return f == "auid!=unset" || f == "auid!=-1" || f == "auid!=4294967295"
}

// add records what r audits, and returns why it could not tell (for a rule that may keep events out of the log).
func (st *auditState) add(r auditRule, place auditPlace) string {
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
		if st.never[place.path] = st.never[place.path] || r.dir; place.inode != [2]uint64{} {
			st.neverInodes[place.inode] = true
		}
		for dir := path.Dir(place.path); !st.neverIn[dir]; dir = path.Dir(dir) {
			st.neverIn[dir] = true
		}
		return ""
	case r.path == "" || r.perms == "", r.dir && place.link: // a rule for a directory by a link to it is about the link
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
		m[r.path] = auditCover{canonicalAuditPerms(cur.b64 + b64), canonicalAuditPerms(cur.b32 + b32), cmp.Or(cur.source, r.source), place, cur.dir || r.dir}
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
