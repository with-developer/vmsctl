package collect

import (
	"cmp"
	"context"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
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
// beside it. A "never" rule keeps out only the rules after it (the kernel takes the first rule that matches an event), so a rule before
// it counts. A rule after a "never" rule for the same path is left out. A rule after a "never" rule for a file (path=) or for a
// directory, or one that names no path, leaves its path unknown when the events that the never rule may keep out of the log include the
// events of the rule: one event can name two files, so the file of any name may be spared. A
// rule for a directory by a symbolic link audits the link only, so it does not count. A line that cannot be read makes the facts
// incomplete, also one with a system call, a user or another value that auditctl may not know and stop at, and so do a limit on the
// events of a second (-r), above which they are lost, a unit or an init script that loads the rules in a way that is not known, on a
// mounted root a unit that may not have the rights for it (User=, DynamicUser=, PrivateUsers=, CapabilityBoundingSet=), and an
// auditd.conf that auditd does not start with or that keeps the events out of its log (local_events = no, write_logs = no): they can
// still get to the journal.
type Audit struct {
	// Present is true when a rules file exists that the host loads.
	Present bool `json:"present"`
	// Problem says why nothing is recorded, whatever the rules are: auditd.service is not enabled, masked or missing, it does not run now
	// on a live target with systemd, no init script starts auditd, the kernel runs with audit=0, auditctl refuses audit.rules (it is not owned by root, or everyone can write to it, with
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
	// Calls says for groups of system calls whether the rules record every use of all of them that a control asks for, of 64-bit and of
	// 32-bit programs: "yes" or "no", with the rules or the reason as the source. By users who logged in (auid>=1000 and not unset):
	// "chmod" (chmod, fchmod, fchmodat), "chown" (chown, fchown, fchownat, lchown), "delete" (rename, unlink, rmdir, renameat, unlinkat),
	// "module-remove" (delete_module), "module-load" (init_module, finit_module), "umount" and "umount2"; and also with auid=0 "xattr"
	// (setxattr, fsetxattr, lsetxattr, removexattr, fremovexattr, lremovexattr). By users who logged in, when it fails with EPERM or
	// EACCES: "denied-access" (truncate, ftruncate, creat, open, openat, open_by_handle_at). Of execve: "elevated" (programs that get the
	// user ID or the group ID of root) and "cron" (what cron runs as root or for a user). A call that the machine does not have for the
	// programs of an architecture needs no rule there.
	Calls map[string]facts.Setting `json:"calls"`
	// Settings are lines that set how the audit system runs: "failure", the value of -f (what the kernel does when it cannot record: 0
	// silent, 1 a message, 2 a panic), and "immutable" (the last line is -e 2, so that the rules stay until a reboot) and
	// "loginuid_immutable" (--loginuid-immutable), each "yes" or "no".
	Settings map[string]facts.Setting `json:"settings"`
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
func (auditCollector) Version() int          { return 7 }
func (auditCollector) Access() engine.Access { return engine.AccessFilesystem }
func (auditCollector) Type() reflect.Type    { return reflect.TypeFor[Audit]() }

// auditState is what the rules read so far amount to.
type auditState struct {
	paths, userPaths map[string]auditCover
	rules            int // also those that a -D deletes
	seen             auditSeen
	// gone are the kinds of events that the never rules for a file (path=) read so far keep out of the log, by the path they name, and
	// goneInodes by the file they name: a rule for that file after them audits none of those events.
	gone       map[string]auditEvents
	goneInodes map[[2]uint64]auditEvents
	// spares are the rules without a path that may keep events of the rules after them out, and sparesAll those that may do so for all rules.
	spares, sparesAll auditSparing
	// off is where the last -e is, when that is -e 0, and noTasks where -a task,never is.
	off, noTasks string
	// rate is where the last -r is, when it sets a limit.
	rate string
	// goesOn is true after -i or -c: auditctl goes on after a rule that it cannot load. After -c it still says that it failed.
	goesOn, tells bool
	// failed is the first rule that makes auditctl say that it failed, and why, and stopped the rule that it stops at.
	failed, stopped string
	skipped         []string
	// exits are the rules of the exit list that count for system calls, in the order of the kernel, and excluded those of the exclude list.
	exits    []auditRule
	excluded auditSparing
	// settings are the lines that set how the audit system runs, by their key in Audit.Settings.
	settings map[string]auditLine
}

// auditCover are the permissions that the rules for one path audit, by what kind of program does it.
type auditCover struct {
	b64, b32 string
	// may64 and may32 are the same with the rules that a never rule before them may spare, and why says which one.
	may64, may32 string
	why          string
	events       auditEvents // of all rules for the path
	source       string
}

// perms returns the permissions that are audited of 64-bit and of 32-bit programs alike, or why they are not known.
func (st *auditState) perms(c auditCover) (perms, why string) {
	both := func(b64, b32 string) string {
		return strings.Map(func(r rune) rune {
			if strings.ContainsRune(b32, r) {
				return r
			}
			return -1
		}, b64)
	}
	perms, may := both(c.b64, c.b32), both(c.may64, c.may32)
	if why = st.sparesAll.of(c.events); why != "" {
		perms = ""
	}
	if perms == may {
		return perms, ""
	}
	return "", cmp.Or(why, c.why)
}

func (auditCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	a := &Audit{Paths: map[string]AuditPath{}, UserPaths: map[string]AuditPath{}, Calls: map[string]facts.Setting{}, Settings: map[string]facts.Setting{}}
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
		a.nothing(a.Problem)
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
	tree := &auditTree{fsys: h.FS, live: h.Live, host: newAuditHost(h.FS), dirs: map[string]auditDir{}, filled: map[string]bool{}, files: map[string]auditEntry{}, hasPolicy: sync.OnceValue(func() bool { return hasSelinuxPolicy(h.FS) }), noSelinux: sync.OnceValue(func() bool { return kernelWithoutSelinux(ctx, h) }), takesLabels: sync.OnceValue(func() bool { return takesLabels(ctx, h) })}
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
			a.nothing(a.Problem)
			return engine.Facts{Value: a, Complete: true}, nil
		}
	}
	unknown, why := st.result(a, load.mustLoad)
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
	if slices.ContainsFunc(unknown, func(f string) bool { return strings.HasSuffix(f, ".perms") || strings.HasSuffix(f, ".source") }) {
		return incomplete(why...) // the name of such a file cannot be told from a field of AuditPath
	}
	if a.Problem != "" {
		a.nothing(a.Problem)
	} else {
		calls, reasons := st.describe(a, tree)
		unknown, why = append(unknown, calls...), append(why, reasons...)
		slices.Sort(unknown)
		slices.Sort(why)
		why = slices.Compact(why)
	}
	return engine.Facts{Value: a, Complete: true, Unknown: unknown, Skipped: why}, nil
}

// result writes what the rules amount to into a, and returns the fields for the paths of which that is not known, and why. mustLoad is
// true when auditd does not start if auditctl says that it failed.
func (st *auditState) result(a *Audit, mustLoad bool) (unknown, why []string) {
	a.Stopped = st.stopped
	switch {
	case mustLoad && st.failed != "":
		a.Problem = st.failed + ": loading the rules fails, and " + auditdUnit + " does not start then"
	case st.off != "":
		a.Problem = st.off + ": -e 0 turns auditing off"
	case st.noTasks != "":
		a.Problem = st.noTasks + ": -a task,never keeps every system call out of the audit log"
	}
	covered := func(field string, from map[string]auditCover, to map[string]AuditPath) {
		for p, c := range from {
			if perms, reason := st.perms(c); reason != "" {
				unknown, why = append(unknown, field+"."+p), append(why, reason)
			} else if perms != "" {
				to[p] = AuditPath{Perms: perms, Source: c.source}
			}
		}
	}
	covered("paths", st.paths, a.Paths)
	covered("user_paths", st.userPaths, a.UserPaths)
	slices.Sort(unknown)
	slices.Sort(why)
	return unknown, slices.Compact(why)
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
	st := &auditState{settings: map[string]auditLine{}}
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
			delete(st.settings, auditLocked)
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
				st.settings[auditLocked] = auditLine{"yes", l.source}
			}
			continue
		case words[0] == "-r" && len(words) == 2 && auditRate(words[1]):
			st.rate = l.source
			continue
		case auditOption(words):
			switch words[0] {
			case "-r":
				st.rate = ""
			case "-f":
				st.settings[auditFailure] = auditLine{words[1], l.source}
			case "--loginuid-immutable":
				st.settings[auditLoginUID] = auditLine{"yes", l.source}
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
		// Where auditctl goes on after a rule that it refuses, whether it refuses one that counts for no path makes no difference. One that
		// may keep events out is taken for a rule that is loaded.
		passes := st.goesOn && !st.tells
		either := passes && r.list != "exclude" && (r.path == "" || r.action == "always" && !r.counts())
		if why == "" {
			if why = t.host.takes(&r); either {
				r.unsure, why = why, ""
			}
		}
		if why != "" {
			skip(l, "the rule is not read: "+why)
			continue
		}
		if !passes && r.byLabel() && !t.takesLabels() {
			skip(l, "whether auditctl stops here is not known: a kernel with SELinux and no policy refuses a filter by its labels")
			continue
		}
		st.rules++
		place, refused, unknown := t.place(&r)
		if unknown != "" && !either && (!passes || r.action != "never" || !r.dir || place.err != nil || place.path == "") {
			skip(l, unknown)
		} else {
			r.unsure = cmp.Or(r.unsure, unknown)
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
		if r.list == "exclude" && !passes && slices.ContainsFunc(r.fields, func(f string) bool { return !strings.HasPrefix(f, "msgtype") }) {
			skip(l, "an exclude rule for more than a kind of message is not judged: auditctl stops at it with an older kernel")
			continue
		}
		if r.list == "exit" && r.path == "" && r.action == "always" {
			if passes && r.byLabel() && !t.takesLabels() {
				r.unsure = cmp.Or(r.unsure, "a kernel with SELinux and no policy refuses a filter by its labels")
			}
			st.exit(r)
		} else if r.list == "exit" && r.action == "never" && (!r.dir || !place.link) && t.hides(r, passes) != 0 {
			st.exit(r)
		}
		if r.list == "exclude" || r.list == "exit" && r.action == "never" && (r.path == "" || !place.link || r.first) {
			if st.spare(r, t.hides(r, passes), place); r.path == "" {
				continue
			}
		} else if r.list == "exit" && r.action == "never" {
			st.goneBy(r, t.hides(r, passes), place) // a never rule for a link at the end keeps out the rules for the same file only
		}
		if why := st.add(r, place); why != "" {
			skip(l, why)
		}
	}
	return st
}

// reset forgets the rules, as -D does.
func (st *auditState) reset() {
	st.paths, st.userPaths, st.noTasks = map[string]auditCover{}, map[string]auditCover{}, ""
	st.gone, st.goneInodes = map[string]auditEvents{}, map[[2]uint64]auditEvents{}
	st.spares, st.sparesAll, st.exits, st.excluded = nil, nil, nil, nil
	st.seen = auditSeen{same: map[auditSum]string{}, like: map[auditSum]auditForms{}}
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
	// unsure is why it is not known that auditctl loads the rule, where it goes on after one that it cannot load.
	unsure string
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

// counts reports whether a rule audits every event of a path of the kinds that it names. One that is narrowed by another filter does not.
func (r auditRule) counts() bool {
	return r.path != "" && r.perms != "" && r.action == "always" && r.list == "exit" &&
		!slices.ContainsFunc(r.fields, func(f string) bool { return !harmlessAuditField(f) })
}

// goneBy notes what a never rule for a file keeps out of the log: the rules after it for the same file (by the place it names, which is
// the file's own path, or its inode for a hard link) audit none of those events.
func (st *auditState) goneBy(r auditRule, events auditEvents, place auditPlace) {
	if r.list != "exit" || r.dir || r.path == "" {
		return
	}
	st.gone[place.path] |= events
	if place.inode != ([2]uint64{}) {
		st.goneInodes[place.inode] |= events
	}
}

// spare notes a rule that may keep out events of the kinds that hides found, also for a path that it does not name.
func (st *auditState) spare(r auditRule, events auditEvents, place auditPlace) {
	st.goneBy(r, events, place)
	switch {
	case r.list == "exclude":
		if !slices.ContainsFunc(r.fields, harmlessKind) {
			st.sparesAll.add(events, r.source+": an exclude rule may keep records of what the rules for a path audit out of the log")
			if slices.ContainsFunc(r.fields, func(f string) bool { return strings.EqualFold(f, "msgtype=EXECVE") }) {
				events &= auditOnRun // the arguments of a program: no other system call has that record
			}
			st.excluded.add(events, r.source+": an exclude rule may keep records of what the rules for system calls audit out of the log")
		}
	case r.first, slices.ContainsFunc(r.sent, func(f auditField) bool { return f.name == "inode" }):
		// Of an event with two files, such as a rename, the kernel looks at the rules for the second only when none for the first matched.
		st.sparesAll.add(events, r.source+": a never rule for an inode, or with -A, may keep events of the rules for a path out of the log")
	default:
		st.spares.add(events, r.source+": a never rule before the rule for a path may keep events of it out of the log")
	}
}

// add records what r audits, and returns why it could not tell (for a rule that may keep events out of the log).
func (st *auditState) add(r auditRule, place auditPlace) string {
	switch {
	case r.kind == "syscall" && r.action == "never" && r.list == "filesystem" && !slices.Equal(r.fields, []string{"fstype=tracefs"}) && !slices.Equal(r.fields, []string{"fstype=debugfs"}):
		return "a never rule for a filesystem is not judged"
	case r.kind == "syscall" && r.action == "never" && r.list == "task":
		if len(r.fields) > 0 || r.path != "" || r.arch != "" {
			return "a never rule for some tasks is not judged"
		}
		st.noTasks = cmp.Or(st.noTasks, r.source)
		return ""
	case r.kind == "syscall" && r.action == "never" && r.list == "exit":
		return "" // what it keeps out is in spare, for the rules after it only
	case !r.counts(), r.dir && place.link: // a rule for a directory by a link to it is about the link
		return ""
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
	events, why := r.events(), ""
	if g := st.gone[place.path] | st.goneInodes[place.inode]; g != 0 && !r.dir && events&^g == 0 {
		return "" // a never rule for the same file came before it, and it keeps all of the events of this rule out of the log
	}
	if !r.first {
		why = st.spares.of(events)
	}
	merge := func(m map[string]auditCover) {
		c := m[r.path]
		c.may64, c.may32 = canonicalAuditPerms(c.may64+b64), canonicalAuditPerms(c.may32+b32)
		if why == "" {
			c.b64, c.b32 = canonicalAuditPerms(c.b64+b64), canonicalAuditPerms(c.b32+b32)
		}
		c.why, c.events, c.source = cmp.Or(c.why, why), c.events|events, cmp.Or(c.source, r.source)
		m[r.path] = c
	}
	merge(st.paths)
	if r.kind == "syscall" && slices.Contains(r.fields, "auid>=1000") && slices.ContainsFunc(r.fields, unsetAuditField) {
		merge(st.userPaths)
	}
	return ""
}

// harmlessKind reports whether a filter of an exclude rule is for one kind of message, and not one that says who did what to which file:
// such rules are common to make the log smaller. Whatever else the rule asks for, it leaves out no other kind.
func harmlessKind(filter string) bool {
	kind, ok := strings.CutPrefix(filter, "msgtype=")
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
