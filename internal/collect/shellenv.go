package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// ShellEnv are the `shell_env` facts: what root's bash login shell sets,
// following the files it reads in order: /etc/environment (pam_env), then
// /etc/profile and the first of ~/.bash_profile, ~/.bash_login and
// ~/.profile, and the files they source (/etc/profile.d/*.sh, sh.local,
// bashrc files). Shell scripts cannot be evaluated statically, so every
// occurrence is listed in reading order, marked conditional when it may not
// run (inside if, case, loops or functions, or after && or ||); rules decide
// what to accept. TMOUT and umask commands that run in a child of the shell
// (a subshell, a pipeline, or the background) change nothing and are left out,
// but not those of a file that is sourced in one.
type ShellEnv struct {
	TMOUT []ShellValue `json:"tmout"` // TMOUT assignments and unsets; partial when a command changes it another way (eval, printf -v, a file sourced under a name in a variable)
	Umask []ShellValue `json:"umask"` // umask commands; partial when one may be run another way (eval)
	Path  []ShellValue `json:"path"`  // PATH assignments, as written
	// PathCurrentDir are the entries of PATH that search the current directory,
	// in the value that the files leave: what the assignments amount to in a
	// login shell of any user after the system-wide files, in one of root after
	// its own, and in a shell that root starts from it, and what
	// /etc/environment and the ENV_PATH and ENV_SUPATH of login.defs (which su
	// and login start with) hold by themselves. Partial when an entry cannot be
	// told: the output of a command, a variable that code vmsctl does not run
	// may set, or what a file does whose name is not known. Partial too when a
	// line has the current directory before another entry as it is written, and
	// no such entry is found: vmsctl does not take it that the line has no effect.
	PathCurrentDir []ShellPathEntry `json:"path_current_dir"`
	// Effective maps a variable to what its unconditional assignments and
	// unsets leave, in reading order (once it is read-only, later changes
	// fail). A variable is absent when no value survives. The map is unknown
	// when that depends on code vmsctl does not evaluate: a conditional
	// readonly, a command that sets the variable in a way it does not read
	// (printf -v, read, +=, eval), a file with a syntax error, a value after a
	// return that some sessions may take, a function or file that may change it later, or an exec of
	// another program. Only TMOUT is tracked.
	Effective map[string]facts.Setting `json:"effective"`
	// SystemEffective is the same for the system-wide files only
	// (/etc/environment, /etc/profile and what it sources): what every
	// user's login shell gets, before their own startup files (also those that
	// a system-wide file sources). A file that not every user can read sets
	// nothing here; the map is unknown when that depends on the groups of one.
	SystemEffective map[string]facts.Setting `json:"system_effective"`
}

// ShellValue is one occurrence in a startup file.
type ShellValue struct {
	Value       string `json:"value"`
	Readonly    bool   `json:"readonly"`    // readonly or declare -r on the same command
	Conditional bool   `json:"conditional"` // may not run; see ShellEnv
	Unset       bool   `json:"unset"`       // an unset command (TMOUT only); Value is ""
	Source      string `json:"source"`
	// Of a umask command, for the umask_files facts: maskOf its arguments, and whether it is one that sessions may not run for another reason
	// than a condition: it is in a function, after a return or an exec that some of them may take, or behind a redirection that can fail.
	mask string
	idle bool
}

// ShellPathEntry is an entry of PATH that is the current directory, or is
// looked up in it.
type ShellPathEntry struct {
	Entry       string `json:"entry"`       // "" for an empty one, "." or "relative" for another relative directory
	Last        bool   `json:"last"`        // no other entry follows it
	Conditional bool   `json:"conditional"` // some sessions may not have it
	Value       string `json:"value"`       // the assignment that adds it, as written
	Source      string `json:"source"`      // where that assignment is, or the function call that runs it
	FollowedBy  string `json:"followed_by"` // where a later assignment adds the entries after it, "" when none does
}

var (
	pathRe   = regexp.MustCompile(`(?:^|[;&|\s(])(?:export\s+)?PATH=("[^"]*"|'[^']*'|[^\s;&|)]*)`)
	sourceRe = regexp.MustCompile(`(?:^|[;&|{(]\s*|\b(?:then|do|else)\s+)(?:\.|source)\s+((?:"[^"]*"|'[^']*'|[^\s;&|)"'])+)`)
	// A line of /etc/environment that sets TMOUT, as pam_env reads it.
	environmentTMOUTRe = regexp.MustCompile(`^(?:export )?TMOUT(?:=([^#]*)|(?:#|$))`)
	// A name with a blank after it, which pam_env ignores.
	environmentBlankRe = regexp.MustCompile(`^\s*(?:export )?\w+\s+(?:#.*)?$`)
	// What a carriage return at the end of a line changes: the shell waits in vain for a reserved word, or finds
	// another word after a block; a name is another, and an operator, a return or a backslash has a command, or an argument.
	returnWordRe     = regexp.MustCompile(`(?:^|[;&|)]|\b(?:then|do|else)\s)\s*(?:then|do|elif|else|fi|done|esac|\{|\})$|^\s*(?:for|select|case)\s.*\sin$|(?:^|[;&|]|\(\))\s*\((?:[^()]|\([^()]*\))*\)$|^\s*\)$|\w\s*\(\)$|\]\]$|;;$`)
	returnNameRe     = regexp.MustCompile(`((?:^|[;&|]|\b(?:then|do|else)\s)\s*(?:(?:export|readonly|unset|declare|typeset|read)\s(?:[^;&|<>]*\s)?|(?:\.|source)\s+))["']?[^\s=;&|<>]+$`)
	returnOperatorRe = regexp.MustCompile(`(&&|\|)\s*$`)
	returnReturnRe   = regexp.MustCompile(`((?:^|[;&|{]|\b(?:then|do|else)\s)\s*)(?:return|exit)$`)
	returnEndRe      = regexp.MustCompile(`(?:^|[;&|)]|\b(?:then|do|else)\s)\s*(?:fi|done|esac|\})\s+$`) // no word may follow
	forRe            = regexp.MustCompile(`^\s*for\s`)
	// A for keyword anywhere a command can start: loops that do not begin
	// the line are not followed.
	forAnywhereRe = regexp.MustCompile(`(?:^|[;&|{(]\s*|\b(?:then|do|else)\s+)for\s`)
	// What may follow a loop list: the "do", then maybe more commands.
	loopRestRe = regexp.MustCompile(`^\s*;?\s*(?:do\b(.*))?$`)
	// The profile.d loop of /etc/profile on Debian 13 and Ubuntu 26.04:
	// for i in $(run-parts --list --regex '<names>' /etc/profile.d); do
	runPartsLoopRe = regexp.MustCompile(`^\s*for\s+\w+\s+in\s+\$\(\s*run-parts\s+--list(?:\s+--regex(?:\s+|=)(?:'([^']*)'|"([^"]*)"))?\s+/etc/profile\.d/?\s*\)`)
	// The names run-parts accepts when no --regex is given.
	runPartsNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
)

// Bash reads these, in order, for root's login shell.
const envFile = "/etc/environment"

var loginFiles = []string{"/root/.bash_profile", "/root/.bash_login", "/root/.profile"}

// standardSources are files the stock startup files source behind guards
// that hold in an interactive login shell (the file exists, $PS1 is set,
// the shell is bash), so what they set counts as unconditional.
var standardSources = []string{"/etc/bash.bashrc", "/etc/bashrc", "/root/.bashrc", "/etc/profile.d/sh.local"}

const (
	maxShellFiles = 100
	maxShellDepth = 8
	maxShellLines = 200_000 // of all files together
	maxShellNodes = 300_000 // commands, blocks and words of all files, kept to follow PATH
	maxLoopLines  = 20_000  // of the bodies of loops over /etc/profile.d
	maxExpansions = 1000    // of one line: they may be inside each other
)

type shellEnvCollector struct{}

func (shellEnvCollector) Name() string { return "shell_env" }

// Version 2 reads the files command by command, and leaves unknown what depends on code it does not evaluate (#584).
// Version 3 follows the value of PATH through them (#633).
// Version 4 leaves out what a child of the shell runs, and follows TMOUT as well (#657).
// Version 5 leaves out what a user cannot read, and leaves unknown what a file with a syntax error sets (#661, #664).
// Version 6 knows that a function with the name of an alias is a syntax error (#675).
// Version 7 reads the files that SDKMAN lists with find (#652).
func (shellEnvCollector) Version() int          { return 7 }
func (shellEnvCollector) Access() engine.Access { return engine.AccessFilesystem }
func (shellEnvCollector) Type() reflect.Type    { return reflect.TypeFor[ShellEnv]() }

func (shellEnvCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	return newShellScanner(ctx, h.FS).collect()
}

func newShellScanner(ctx context.Context, fsys hostfs.FS) *shellScanner {
	return &shellScanner{ctx: ctx, fsys: fsys, env: &ShellEnv{TMOUT: []ShellValue{}, Umask: []ShellValue{}, Path: []ShellValue{}, PathCurrentDir: []ShellPathEntry{}}, trees: map[string]*shellNode{}, loops: map[string][]string{}, read: map[string]bool{}, functions: map[string]bool{}, execs: map[string]bool{}, failing: map[string]bool{}, integers: map[string]bool{},
		readOnly: map[string]bool{"BASHOPTS": true, "BASH_VERSINFO": true, "EUID": true, "PPID": true, "SHELLOPTS": true, "UID": true}, labels: map[string]string{}, shown: map[string]bool{}, globs: map[string][]string{}, timeouts: map[string]shellTexts{}, readers: map[string]truth{}, finders: map[string]truth{}, nodes: maxShellNodes}
}

func (s *shellScanner) collect() (engine.Facts, error) {
	s.file(envFile, false, "", 0)
	s.file("/etc/profile", false, "", 0)
	s.system = len(s.events)
	login := ""
	// bash reads the first of these that exists; one that cannot be looked
	// at leaves unknown which it reads.
	for _, f := range loginFiles {
		_, err := s.fsys.Stat(f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			s.skip(err.Error())
		} else {
			s.file(f, false, "", 0)
			login = f
		}
		break
	}
	s.followPath(login)
	if err := s.ctx.Err(); err != nil {
		return engine.Facts{}, err
	}
	f := engine.Facts{Value: s.env, Complete: len(s.skipped) == 0, Skipped: slices.Concat(s.skipped, s.notes), Partial: s.partial}
	s.env.Effective, s.env.SystemEffective = map[string]facts.Setting{}, map[string]facts.Setting{}
	for _, part := range []struct {
		field  string
		events []shellEvent
		into   map[string]facts.Setting
	}{
		{"effective", s.events, s.env.Effective},
		{"system_effective", ofEveryUser(s.events[:s.system]), s.env.SystemEffective},
	} {
		effective, unknown := effectiveTMOUT(part.events)
		if unknown == "" && positiveTMOUT.MatchString(effective.Value) {
			effective, unknown = s.leftWith(effective, s.timeouts[part.field])
		}
		switch {
		case unknown != "":
			f.Unknown = append(f.Unknown, part.field)
			if !slices.Contains(f.Skipped, unknown) {
				f.Skipped = append(f.Skipped, unknown)
			}
		case effective.Explicit:
			part.into["TMOUT"] = effective
		}
	}
	return f, nil
}

// ofEveryUser returns the changes that are not in a file of root: a system-wide file that
// sources ~/.x reads the one of the user, which others may not have.
func ofEveryUser(events []shellEvent) []shellEvent {
	return slices.DeleteFunc(slices.Clone(events), func(e shellEvent) bool { return strings.HasPrefix(e.source, "/root/") })
}

// leftWith compares a timeout that the commands seem to leave, one by one, with those that a
// login shell has at the end of the files, as followPath finds them: a function may run after it, or a
// file a second time. It returns the longest, none when no session has one, or why it cannot be told.
func (s *shellScanner) leftWith(effective facts.Setting, texts shellTexts) (facts.Setting, string) {
	unknown := cmp.Or(s.aliased, effective.Source+": vmsctl cannot tell that every login shell keeps the TMOUT that is set here")
	longest, none := "", 0
	for _, text := range texts {
		one, ok := known(text)
		switch value := decimal(trimASCII(one)); {
		case text == "/"+sessionText: // no file sets it
			none++
		case !ok:
			return facts.Setting{}, unknown
		case !positiveTMOUT.MatchString(value):
			none++
		case longest == "" || longerThan(value, facts.Setting{Value: longest, Explicit: true}):
			longest = value
		}
	}
	switch {
	case none > 0 && longest == "":
		return facts.Setting{}, ""
	case none > 0 || longest == "":
		return facts.Setting{}, unknown
	case longest == effective.Value:
		return effective, ""
	}
	for _, v := range slices.Backward(s.env.TMOUT) {
		if v.Value == longest {
			return facts.Setting{Value: v.Value, Explicit: true, Source: v.Source}, ""
		}
	}
	return facts.Setting{}, unknown
}

// shellEvent is one change to TMOUT, in reading order.
type shellEvent struct {
	kind     string // set, unset, readonly, unread (a change vmsctl does not read) or exec (of another program)
	value    string
	readonly bool // a set that also makes TMOUT read-only
	cond     bool
	end      string // a return before it that some sessions may take: they do not get here
	source   string
	node     *shellNode // the command, nil for what is noted of one
}

type shellScanner struct {
	ctx     context.Context
	noLogin bool // the files are read for a shell that is no login shell
	left    bool // some sessions may have gone on in another program: there was an exec
	umasks  bool // for the umask_files facts, which also want to know of another name for the command umask
	fsys    hostfs.FS
	env     *ShellEnv
	events  []shellEvent
	read    map[string]bool
	trees   map[string]*shellNode // the commands of each file read
	loops   map[string][]string   // the files a loop over /etc/profile.d lists, by its line
	files   int
	skipped []string
	partial []string // the lists that miss a change vmsctl does not read
	notes   []string // where those changes are, up to maxShellNotes
	// functions are the names of the functions the files define: what they are
	// called with may be run.
	functions map[string]bool
	execs     map[string]bool // those of them that exec another program
	failing   map[string]bool // those of them that may end by an error, with the rest of the line that calls them
	readOnly  map[string]bool // the variables that an assignment fails for, which also ends the line
	integers  map[string]bool // the variables that an assignment of anything but a number may fail for
	traps     bool            // there may be a trap that a command of a file sets off (ERR, DEBUG, CHLD)
	lastPipe  bool            // the last command of a pipeline may run in the shell itself (shopt -s lastpipe)
	broken    string          // where a break out of the profile.d loop may skip every file after it
	system    int             // how many of the events are of the system-wide files
	lines     int             // read so far
	loopLines int             // read to find the bodies of loops
	nodes     int             // that may still be kept
	work      int             // of following the files, see maxShellWork
	// What followPath finds: files that are sourced under a name in a variable.
	loading bool                // such a file is being read: what it sources is found the same way
	labels  map[string]string   // what they are called in facts, as their name may hold the value of a variable
	shown   map[string]bool     // names that are written in a file as they are, or that a pattern matched
	globs   map[string][]string // the files that patterns match
	// The TMOUT that a login shell may have after the system-wide files (system_effective) and after those of
	// root too (effective); an unknown one when that was not followed.
	timeouts map[string]shellTexts
	readers  map[string]truth // whether every user can read a file
	finders  map[string]truth // whether every user can enter the directories it is in
	extglob  bool             // a file turns it on, or off
	aliased  string           // where a function may have the name of an alias, "" for nowhere
	dots     []string         // the lines that put the current directory first in PATH, or in the middle, as they are written
}

// label is what a file is called in facts and notes.
func (s *shellScanner) label(name string) string { return cmp.Or(s.labels[name], name) }

// load reads a file that only following the startup files finds, through the
// same reads as any other, and returns what it does to TMOUT and the umask; nil
// when it was read before.
func (s *shellScanner) load(name string) *shellScanner {
	if s.trees[name] != nil {
		return nil
	}
	before := *s
	s.env, s.events, s.skipped, s.partial, s.notes, s.loading = &ShellEnv{}, nil, nil, nil, nil, true
	s.file(name, false, "", 0)
	found := *s
	*s = before
	s.files, s.lines, s.nodes, s.dots, s.extglob = found.files, found.lines, found.nodes, found.dots, found.extglob
	if len(found.skipped) > 0 || slices.Contains(found.partial, "path_current_dir") {
		s.unread("PATH", s.label(name))
	}
	if s.umasks && len(found.skipped) > 0 {
		s.unread("umask", s.label(name))
	}
	if s.trees[name] == nil { // it cannot be read
		s.trees[name] = &shellNode{parts: []shellPart{{}}}
	}
	return &found
}

// readByAll reports whether every user can read a file: its mode and those of the directories above
// it, also of what symbolic links on the way lead to. It is unsure when only a group other than that of root
// can, or only that group cannot, or when /etc/profile.d can be entered but not listed.
func (s *shellScanner) readByAll(name string) truth {
	out, done := s.readers[name]
	if !done {
		out = s.modesAllow(name, true, 0)
		s.readers[name] = out
	}
	return out
}

// foundByAll is the same for a test that the file is there.
func (s *shellScanner) foundByAll(name string) truth {
	out, done := s.finders[name]
	if !done {
		out = s.modesAllow(name, false, 0)
		s.finders[name] = out
	}
	return out
}

// modesAllow does not look at the root itself: with --root, it may be a private directory of whoever extracted it.
func (s *shellScanner) modesAllow(name string, read bool, links int) truth {
	out := holds
	parts := strings.Split(name, "/")
	for k := 1; k < len(parts); k++ {
		at := "/" + strings.Join(parts[1:k+1], "/")
		fi, err := s.fsys.Lstat(at)
		if err != nil || links > maxShellDepth {
			return unsure
		}
		if fi.Mode&fs.ModeSymlink != 0 {
			target, err := s.fsys.ReadLink(at)
			if err != nil {
				return unsure
			}
			to, ok := hostfs.LinkTarget(path.Dir(at), target)
			if !ok {
				return unsure
			}
			rest := s.modesAllow(path.Join(to, strings.Join(parts[k+1:], "/")), read, links+1)
			if rest == holds {
				return out
			}
			return rest
		}
		need := fs.FileMode(0o4)
		if fi.IsDir() {
			need = 0o1
		} else if !read {
			continue
		}
		perm := fi.Mode.Perm()
		group := perm&(need<<3) != 0
		switch others := perm&need != 0; {
		case !others && (fi.GID == 0 || !group):
			return fails
		case others != group && fi.GID != 0, at == "/etc/profile.d" && links == 0 && perm&0o4 == 0:
			out = unsure
		}
	}
	return out
}

// loadSourced loads a file that a startup file sources under a name that only
// following its variables tells; label is what to call it when the name may hold
// the value of one. Where it stands among the other changes to TMOUT is not
// known, so one in it is not read; the umask commands are only listed.
func (s *shellScanner) loadSourced(name, label string, system bool) {
	if !s.shown[name] && s.trees[name] == nil {
		s.labels[name] = label
	}
	found := s.load(name)
	if found == nil {
		return
	}
	for _, v := range found.env.Umask {
		v.Conditional = true
		s.env.Umask = append(s.env.Umask, v)
	}
	if slices.Contains(found.partial, "umask") {
		s.unread("umask", s.label(name))
	}
	if len(found.events) > 0 || slices.Contains(found.partial, "tmout") {
		s.unread("TMOUT", s.label(name))
		if system {
			last := len(s.events) - 1
			s.events = slices.Insert(s.events[:last], s.system, s.events[last])
			s.system++
		}
	}
}

// glob returns the files that a pattern matches, or the pattern when there are
// none, as the shell does. It reports false when they cannot be told.
func (s *shellScanner) glob(pattern string) ([]string, bool) {
	if !path.IsAbs(pattern) || strings.ContainsAny(pattern, `\`) || strings.Contains(pattern, "[[:") || strings.Contains(pattern, "[[.") || strings.Contains(pattern, "[[=") {
		return nil, false // not what hostfs.Glob reads as the shell does
	}
	names, done := s.globs[pattern]
	if !done && len(s.globs) < maxShellFiles {
		matches, problems, err := hostfs.Glob(s.fsys, strings.ReplaceAll(pattern, "[!", "[^"))
		if err == nil && len(problems) == 0 && len(matches) <= maxLoopRuns {
			if names = matches; len(names) == 0 {
				names = []string{pattern}
			}
		}
		s.globs[pattern] = names
	}
	return names, len(names) > 0
}

// file scans one file; cond is true when the line that sourced it may not
// run, and end is the return before that line that some sessions may take ("" for none).
func (s *shellScanner) file(name string, cond bool, end string, depth int) {
	switch {
	case s.ctx.Err() != nil:
		return
	case depth > maxShellDepth || s.files >= maxShellFiles:
		s.skip(name + ": sourced files nest too deeply")
		return
	case s.read[name]:
		return // read already (the stock bashrc files guard against a second time)
	}
	data, err := s.fsys.ReadFile(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.trees[name] = &shellNode{parts: []shellPart{{}}}
		return
	case err != nil:
		s.skip(err.Error())
		return
	}
	s.files++
	s.read[name] = true
	first := len(s.events)
	label := s.label(name)

	depthBlocks := 0
	var openers []opener // the blocks still open
	lines, understood := s.logicalLines(name, label, data)
	c := &shellFile{scanner: s, outer: cond, end: end, sourced: depth > 0}
	run := c.command
	if name == envFile { // pam_env runs no commands
		run = func(shellCommand) {}
	}
	c.reader = newShellReader(run, func(fn string) {
		s.functions[fn] = true
		if fn == "umask" {
			s.unread("umask", c.src)
		}
	}, &s.nodes)
	c.reader.noLogin = s.noLogin
	tree := c.reader.blocks[0].node
	if name == envFile {
		tree = &shellNode{kind: "file"}
	}
	s.trees[name] = tree
	for idx, l := range lines {
		if s.ctx.Err() != nil {
			return
		}
		code := l.code
		opens, closes := blockWords(code)
		c.src = fmt.Sprintf("%s:%d", label, l.start)
		// A command may not run inside a block, on a line that opens one,
		// after && or ||, or in a subshell.
		c.cond = cond || depthBlocks > 0 || opens > 0 || hasControlOperator(code) || c.reader.open()
		// The files a loop over /etc/profile.d sources run under the guards around the
		// loop: the stock ones hold in an interactive login shell, any other (or the
		// else branch of one) makes them conditional.
		loopCond := cond || hasControlOperator(code) || !stockGuards(openers)
		c.sourceEnd = c.mayEnd()
		c.reader.src, c.reader.returned = c.src, l.ret
		if c.reader.between() {
			c.failed, c.reader.extglob = nil, s.extglob
		}
		s.extglob = s.extglob || strings.Contains(l.raw, "extglob")
		events, listed := len(s.events), len(s.env.TMOUT)
		if s.umasks && namesUmaskRe.MatchString(code) {
			s.unread("umask", c.src)
		}
		c.reader.line(l.raw)
		c.goesOn(events, listed)
		if name == envFile { // no shell reads it: each line stands alone
			tree.parts = append(tree.parts, c.reader.blocks[0].node.parts...)
			c.reader = newShellReader(run, func(string) {}, &s.nodes)
			if m := environmentTMOUTRe.FindStringSubmatch(l.raw); m != nil && strings.Contains(m[0], "=") {
				c.event(shellEvent{kind: "set", value: decimal(strings.Trim(m[1], `"' `+"\t"))})
			} else if m != nil { // a name alone takes the variable away
				c.event(shellEvent{kind: "unset"})
			}
		}
		for _, m := range pathRe.FindAllStringSubmatch(code, -1) {
			s.env.Path = append(s.env.Path, ShellValue{Value: withoutCommands(strings.Trim(m[1], `"'`)), Conditional: c.cond, Source: c.src})
		}
		if dotAsWritten(code) {
			s.dots = append(s.dots, c.src)
		}
		if !s.loading && name != envFile {
			s.follow(code, c.src, c.cond, loopCond, c.sourceEnd, depth, func() string { return s.loopBody(lines, idx) })
		}
		depthBlocks = max(depthBlocks+opens-closes, 0)
		openers = updateOpeners(openers, code, opens)
	}
	if name != envFile && (!understood || c.reader.confused || c.reader.op != "" || c.reader.header != "" || c.reader.subject != nil || len(c.reader.blocks) > 1) {
		tree.kind = "unclear"
		s.notUnderstood(label, lines, first)
	} else {
		changes := len(s.events) > first
		if s.nodes >= 0 { // else a | or & may have marked a command that it is not about
			c.leaveOut(first)
		}
		if c.reader.invalid && changes {
			s.unreadFrom(label, first)
		}
		if c.reader.invalid {
			tree.kind = "unclear"
			if s.umasks { // bash reads no further than an error
				s.unread("umask", label)
			}
			if setsPathIn(tree) {
				s.unread("PATH", label)
			}
		}
	}
	if c.reader.deep || s.nodes < 0 {
		s.unread("PATH", label)
	}
	if s.nodes < 0 { // there is no following what is not all there
		clear(s.trees)
	}
}

// notUnderstood notes a file whose blocks or quotes do not match up, when it
// has anything to do with TMOUT, PATH or the umask. The shell may have read none of
// it, so the note comes before the changes from the first on, which are of this file.
func (s *shellScanner) notUnderstood(name string, lines []shellLine, first int) {
	mentions := func(what string) bool {
		return slices.ContainsFunc(lines, func(l shellLine) bool { return strings.Contains(l.raw, what) })
	}
	if mentions("umask") {
		s.unread("umask", name)
	}
	if slices.ContainsFunc(lines, func(l shellLine) bool { return setsPathRe.MatchString(l.raw) }) {
		s.unread("PATH", name)
	}
	if mentions("TMOUT") || len(s.events) > first {
		s.unreadFrom(name, first)
	}
}

// unreadFrom notes that the changes to TMOUT from the first on, which are of a file, may not be made.
func (s *shellScanner) unreadFrom(name string, first int) {
	s.unread("TMOUT", name)
	last := len(s.events) - 1
	s.events = slices.Insert(s.events[:last], first, s.events[last])
}

// shellLine is one command line of a file: continued lines joined, comments
// cut, printed text blanked; start is the line number it starts on.
type shellLine struct {
	code  string
	raw   string // code with the printed text
	start int
	ret   bool // it has a carriage return at its end
}

// logicalLines reads the command lines of a startup file. It reports false
// when a quote or a $( ) is not closed: what follows it is read line by line. Nor does it
// understand a file with \r\n at the ends of lines where that breaks an if, a loop or the like.
func (s *shellScanner) logicalLines(name, label string, data []byte) (out []shellLine, understood bool) {
	understood = true
	broken := false
	var text []string
	returns := map[int]bool{} // the lines with a carriage return at the end
	for rest := string(data); rest != ""; {
		line, after, _ := strings.Cut(rest, "\n")
		rest = after
		s.lines++
		if s.lines > maxShellLines {
			s.skip(label + ": the startup files have more lines than vmsctl reads")
			break
		}
		if len(line) >= maxShellLine {
			s.skip(label + ": a line is longer than vmsctl reads")
			break
		}
		if tooManyExpansions(line) {
			s.skip(label + ": a line has more expansions than vmsctl reads")
			line = ""
		}
		if name == envFile && environmentBlankRe.MatchString(line) {
			line = ""
		}
		if before, ok := strings.CutSuffix(line, "\r"); ok && name != envFile {
			line = withoutReturn(before)
			returns[len(text)] = true
		}
		text = append(text, strings.TrimSuffix(line, "\r"))
	}
	for next := 0; next < len(text); {
		start := next + 1
		src := fmt.Sprintf("%s:%d", label, start)
		code, end, ok := joinLines(text, next, understood && name != envFile)
		if !ok {
			understood = false
			code, end, _ = joinLines(text, next, false)
		}
		if len(code) > maxJoinedLine && end < len(text) && continues(code) {
			s.skip(src + ": a continued line is longer than vmsctl reads")
		}
		first := next
		next = end
		if tooManyExpansions(code) {
			s.skip(src + ": a line has more expansions than vmsctl reads")
			continue
		}
		if continues(code) && mentionsProfileD(code) {
			s.unknownLoop(src) // the file ends inside the list
		}
		ret := false
		for k := first; k < end && !ret && len(returns) > 0; k++ { // the line it ends on, unless that has a comment
			last := trimASCII(text[k])
			ret = returns[k] && last != "" && strings.HasSuffix(code, last)
		}
		broken = broken || ret && brokenByReturn(code, 0)
		raw := code
		if code = maskPrinted(code); strings.TrimSpace(raw) == "" {
			continue
		}
		out = append(out, shellLine{code, raw, start, ret})
	}
	return out, understood && !broken
}

// withoutReturn returns a line that had a carriage return at its end as one that does the same without it.
func withoutReturn(line string) string {
	if continues(line) { // it does not go on: the return is a word
		return line[:len(line)-1] + "__cr"
	}
	line = returnReturnRe.ReplaceAllString(line, "${1}false")
	line = returnOperatorRe.ReplaceAllString(line, "${1} false")
	if trimASCII(line) != "" && (strings.HasSuffix(line, " ") || strings.HasSuffix(line, "\t")) { // the return is a word of its own
		return line + "__cr"
	}
	return returnNameRe.ReplaceAllString(line, "${1}/__cr")
}

// brokenByReturn reports whether a command line with a carriage return at the end of each of its lines is one that
// the shell cannot read, or that takes the rest of the file for a here-document. In a quote or an array, a return
// changes nothing, but bash 5.2 reads what is in a $( ) with the file.
func brokenByReturn(code string, depth int) bool {
	_, _, heredocs, _ := shellText(code)
	if before, ok := strings.CutSuffix(code, "__cr"); ok && depth > 0 && returnEndRe.MatchString(before) {
		return true
	}
	if depth > maxShellDepth || returnWordRe.MatchString(code) || slices.ContainsFunc(heredocs, func(word string) bool {
		return !strings.HasSuffix(strings.TrimRight(code, `"'`), strings.TrimPrefix(word, "\t"))
	}) {
		return true
	}
	quoted := false
	for i := 0; i < len(code); {
		rest := code[i:]
		switch {
		case rest[0] == '"':
			quoted = !quoted
			i++
		case rest[0] == '\\' || !quoted && skipQuoted(rest) > 0 && skipExpansion(rest) == 0:
			i += skipQuoted(rest)
		case strings.HasPrefix(rest, "$(") && !strings.HasPrefix(rest, "$((") || !quoted && (strings.HasPrefix(rest, "<(") || strings.HasPrefix(rest, ">(")):
			n := skipExpansion(rest)
			lines := strings.Split(rest[2:n], "\n")
			for next := 0; next < len(lines); {
				inner, end, _ := joinLines(lines, next, true)
				if next = end; next < len(lines) && brokenByReturn(inner, depth+1) { // the last one has the ")" after it
					return true
				}
			}
			i += n
		default:
			i += max(skipExpansion(rest), 1)
		}
	}
	return false
}

// maxShellLine bounds one line of a file.
const maxShellLine = 1 << 20

// tooManyExpansions reports whether a line may have more expansions inside each
// other than it is safe to read: what skips one calls itself for those in it.
func tooManyExpansions(code string) bool {
	return len(code) > 2*maxExpansions && strings.Count(code, "$(")+strings.Count(code, "${")+strings.Count(code, "<(")+strings.Count(code, ">(") > maxExpansions
}

// joinLines returns the command line that starts at text[next] and the index
// of the line after it. A line ending in an odd number of backslashes
// continues on the next one (a backslash in a comment does not: the comment is
// cut off first), and with nested so does one that ends inside a quote, a
// $( ), an array or a [[ ]]. The text is joined before comments are cut again,
// so a quote that spans the join is tracked; a runaway join is cut off. The
// bodies of here-documents are left out: they are text, unless a shell reads
// them. It reports false when what is open never closes.
func joinLines(text []string, next int, nested bool) (code string, end int, ok bool) {
	code, end = trimLine(stripShellComment(text[next])), next+1
	bodies := 0
	for {
		before, sep, open := code, "\n", false
		if continues(code) {
			before, sep = strings.TrimSuffix(code, `\`), ""
		} else {
			var heredocs []string
			var at int
			_, open, heredocs, at = shellText(code)
			if len(heredocs) > bodies && !shellReaderRe.MatchString(code[:at]) {
				for _, word := range heredocs[bodies:] {
					for end < len(text) {
						end++
						if line := text[end-1]; line == word || strings.HasPrefix(word, "\t") && strings.TrimLeft(line, "\t") == word[1:] {
							break
						}
					}
				}
				bodies = len(heredocs)
			}
			if !nested || !open {
				return code, end, true
			}
		}
		if end == len(text) || len(code) > maxJoinedLine || tooManyExpansions(code) || open && end-next > maxNestedLines {
			return code, end, !open
		}
		if code = before + sep + text[end]; !tooManyExpansions(code) {
			code = trimLine(stripShellComment(code))
		}
		end++
	}
}

// trimLine trims the blanks around a line, but not one that a backslash escapes.
func trimLine(code string) string {
	trimmed := trimASCII(code)
	if left := strings.TrimLeft(code, asciiSpace); continues(trimmed) && len(left) > len(trimmed) {
		return left[:len(trimmed)+1]
	}
	return trimmed
}

var (
	// The shell runs the body of these (. /dev/stdin <<END, eval "$(cat <<END)"): its lines are commands.
	shellReaderRe = regexp.MustCompile(`(?:^|[;&|\s(])(?:source|\.|eval)\s`)
	loopVarRe     = regexp.MustCompile(`^\s*for\s+(\w+)\s+in\b`)
	loopOpenRe    = regexp.MustCompile(`(?:^|[;&|{(]\s*|\b(?:then|do|else)\s+)(?:for|while|until|select)\s`)
	loopCloseRe   = regexp.MustCompile(`(?:^|[;&|(){}]\s*|\b(?:then|do|else)\s+)done\b`)
	loopDoRe      = regexp.MustCompile(`(?:^|[;\s])do(?:[\s;]|$)`)
)

// loopBody returns the text of the loop that starts on lines[idx]: after its
// first "do" up to the matching "done" ("" when it cannot be found). Loops inside each
// other read the same lines again: past maxLoopLines, the files are not read completely.
func (s *shellScanner) loopBody(lines []shellLine, idx int) string {
	first := lines[idx].code
	do := len(first)
	if loc := loopDoRe.FindStringIndex(first); loc != nil {
		do = loc[0]
	}
	var b strings.Builder
	b.WriteString(first[do:])
	depth := 1
	for k := idx; k < len(lines) && k < idx+2000; k++ {
		if s.loopLines++; s.loopLines > maxLoopLines {
			s.skip("the loops of the startup files have more lines than vmsctl reads")
			return ""
		}
		text := lines[k].code
		if k == idx {
			text = first[do:]
		} else {
			b.WriteString("\n" + text)
		}
		depth += len(loopOpenRe.FindAllString(text, -1))
		depth -= len(loopCloseRe.FindAllString(text, -1))
		if depth <= 0 {
			return b.String()
		}
	}
	return ""
}

// loopSourcesItems reports whether the loop on code may source its variable:
// its body names the variable as a word. A loop that never uses it (": ;") sources
// nothing, however it lists files.
func loopSourcesItems(code string, body func() string) bool {
	m := loopVarRe.FindStringSubmatch(code)
	if m == nil {
		return true
	}
	b := body()
	if b == "" {
		return true // the body could not be found: assume it does
	}
	// The variable as a word anywhere in the body ($h, ${h}, ${!h}, $((h))):
	// only a body that does not name it at all sources nothing.
	return regexp.MustCompile(`\b` + regexp.QuoteMeta(m[1]) + `\b`).MatchString(b)
}

// maxJoinedLine bounds what continued lines are joined into.
const maxJoinedLine = 64 << 10

// maxNestedLines bounds how many lines a quote or a $( ) may span.
const maxNestedLines = 1000

// continues reports whether a line ends in an odd number of backslashes: an
// even number is escaped backslashes, and the line ends.
func continues(code string) bool {
	n := len(code) - len(strings.TrimRight(code, `\`))
	return n%2 == 1
}

// maskPrinted blanks the commands that only print text (echo and printf), so
// that echo 'TMOUT=0' >> file, echo export TMOUT=0 and printf '%s' '. /x' are
// not read as assignments or as sourced files. A command ends at an unquoted
// ; & | ( ) { } and the offsets of the line are kept.
func maskPrinted(code string) string {
	var out []byte
	quote := byte(0)
	start := 0
	flush := func(end int) {
		if isPrinting(code[start:end]) {
			if out == nil {
				out = []byte(code)
			}
			for k := start; k < end; k++ {
				out[k] = ' '
			}
		}
	}
	for k := 0; k < len(code); k++ {
		c := code[k]
		switch {
		case quote == '"' && c == '\\':
			k++ // an escaped character inside double quotes
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\\':
			k++
		case c == '"' || c == '\'':
			quote = c
		case strings.IndexByte(";&|(){}", c) >= 0:
			flush(k)
			start = k + 1
		}
	}
	flush(len(code))
	if out == nil {
		return code
	}
	return string(out)
}

// printingRe is a command that prints: its name after any then, do, else or !.
var printingRe = regexp.MustCompile(`^\s*(?:(?:then|do|else|!)\s+)*(?:echo|printf)(?:\s|$)`)

func isPrinting(cmd string) bool { return printingRe.MatchString(cmd) }

// follow scans the files a line sources: ". file" and "source file", and
// the /etc/profile.d loop of /etc/profile.
func (s *shellScanner) follow(code, src string, cond, loopCond bool, end string, depth int, body func() string) {
	rest := code
	switch m := runPartsLoopRe.FindStringSubmatch(code); {
	case m != nil:
		after := code[len(m[0]):]
		hasRegex := strings.Contains(m[0], "--regex")
		if loopSourcesItems(code, body) {
			s.runParts(m[1]+m[2], hasRegex, m[2] != "", src, depth, loopCond || loopBodyGuarded(code, body), end)
		}
		rest = s.afterLoop(src, after)
	case forRe.MatchString(code) && mentionsProfileD(code):
		rest = s.profileLoop(code, src, depth, loopCond || loopBodyGuarded(code, body), loopSourcesItems(code, body), end)
	case forAnywhereRe.MatchString(code) && mentionsProfileD(code):
		// A loop behind a condition or another command.
		s.unknownLoop(src)
	}
	for _, m := range sourceRe.FindAllStringSubmatch(rest, -1) {
		target := strings.NewReplacer(`"`, "", "'", "").Replace(m[1])
		target = strings.Replace(target, "$HOME", "/root", 1)
		if rest, ok := strings.CutPrefix(target, "~/"); ok {
			target = "/root/" + rest
		}
		if !path.IsAbs(target) || strings.ContainsAny(target, "$`") {
			continue // a variable, such as the profile.d loop's $i
		}
		target = path.Clean(target)
		s.file(target, cond && !slices.Contains(standardSources, target), end, depth+1)
	}
}

// loopBodyGuarded reports whether the body of the for loop on code puts a
// non-stock condition around what it sources.
func loopBodyGuarded(code string, body func() string) bool {
	if loopVarRe.FindStringSubmatch(code) == nil {
		return false
	}
	b := body()
	return b != "" && bodyGuarded(b)
}

func mentionsProfileD(code string) bool {
	return strings.Contains(code, "/etc/profile.d") || strings.Contains(code, "run-parts")
}

// unknownLoop notes a loop whose files are not known. The note names the
// line only: its text may hold secrets.
func (s *shellScanner) unknownLoop(src string) {
	s.skip(src + ": cannot tell which files this loop sources")
}

// afterLoop returns the commands that follow a loop's list on its line. It
// notes the loop as incomplete when the list continues past what was parsed.
func (s *shellScanner) afterLoop(src, after string) string {
	m := loopRestRe.FindStringSubmatch(after)
	if m == nil {
		s.unknownLoop(src)
		return ""
	}
	return m[1]
}

// profileLoop scans the files of a for loop over /etc/profile.d, such as
// "for i in /etc/profile.d/*.sh /etc/profile.d/sh.local; do". The stock loops
// source every readable file they list. A loop whose list is not literal
// paths and globs leaves the facts incomplete: what it sources is unknown,
// not absent.
func (s *shellScanner) profileLoop(code, src string, depth int, cond, sources bool, end string) string {
	list, rest, ok := loopList(code)
	var files, listing []string // what the loop sources, and all it goes over
	listed := ok                // the loop lists literal paths or globs
	for _, word := range strings.Fields(list) {
		word = strings.Trim(word, `"'`)
		if !strings.HasPrefix(word, "/etc/profile.d/") || strings.ContainsAny(word, "$`()~{") {
			listed = false
			break
		}
		if !hostfs.HasMeta(word) {
			files, listing = append(files, word), append(listing, word)
			continue
		}
		matches, problems, err := hostfs.Glob(s.fsys, word)
		if err != nil {
			s.skip(err.Error())
			continue
		}
		for _, p := range problems {
			s.skip(p)
		}
		if len(matches) == 0 { // the loop goes over the pattern itself
			listing = append(listing, word)
			s.trees[word] = &shellNode{parts: []shellPart{{}}}
		}
		listing = append(listing, matches...)
		files = append(files, matches...) // hidden files only if the word names them, as bash's globs do
	}
	if !listed || list == "" {
		s.unknownLoop(src)
		return rest
	}
	s.loops[src] = append(s.loops[src], listing...)
	if !sources {
		return rest // the loop never uses what it lists
	}
	for _, f := range files {
		s.file(f, cond, end, depth+1)
	}
	return rest
}

// loopList splits "for i in LIST; do REST" into LIST and REST. It reports
// false when the line has no "in" list or the list is not closed on the line.
func loopList(code string) (list, rest string, ok bool) {
	i := strings.Index(code, " in ")
	if i < 0 {
		return "", "", false
	}
	body := code[i+4:]
	parens := 0
	for j := 0; j < len(body); j++ {
		switch c := body[j]; {
		case c == '(':
			parens++
		case c == ')':
			parens--
		case parens == 0 && c == ';':
			return body[:j], loopRest(body[j+1:]), true
		case parens == 0 && c == ' ' && (strings.HasPrefix(body[j:], " do ") || body[j:] == " do"):
			return body[:j], loopRest(body[j+1:]), true
		}
	}
	return body, "", false
}

// loopRest returns what follows the "do" of a loop line.
func loopRest(s string) string {
	s = strings.TrimSpace(s)
	if r, ok := strings.CutPrefix(s, "do"); ok {
		return r
	}
	return s
}

// runParts scans what `run-parts --list [--regex expr] /etc/profile.d`
// prints, as debianutils' run-parts does: the regular files, or links to
// them, whose names match, in C-locale order. Root's `[ -r $i ]` always
// holds, so each is sourced. hasRegex is true for an option given even when
// its value is empty (that matches every name).
func (s *shellScanner) runParts(expr string, hasRegex, doubleQuoted bool, src string, depth int, cond bool, end string) {
	re := runPartsNameRe
	if hasRegex {
		if why := notERE(expr, doubleQuoted); why != "" {
			s.skip(fmt.Sprintf("%s: run-parts --regex %s", src, why))
			return
		}
		var err error
		if re, err = regexp.Compile(expr); err != nil {
			s.skip(src + ": run-parts --regex is not a valid expression")
			return
		}
	}
	s.loops[src] = append([]string{}, s.loops[src]...) // it may list none
	entries, err := s.fsys.ReadDir("/etc/profile.d")
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return
	case err != nil:
		s.skip(err.Error())
		return
	}
	var names []string
	modes := map[string]fs.FileMode{}
	for _, e := range entries {
		if name := path.Base(e.Path); re.MatchString(name) {
			names = append(names, name)
			modes[name] = e.Mode
		}
	}
	slices.Sort(names)
	for _, name := range names {
		if s.ctx.Err() != nil {
			return
		}
		if s.files >= maxShellFiles {
			s.skip("/etc/profile.d: more files than vmsctl reads")
			return
		}
		p := path.Join("/etc/profile.d", name)
		mode := modes[name]
		if mode&fs.ModeSymlink != 0 {
			fi, err := s.fsys.Stat(p) // a link counts when it points to a regular file
			switch {
			case errors.Is(err, fs.ErrNotExist):
				continue // a dangling link is not listed
			case err != nil:
				s.skip(err.Error())
				continue
			}
			mode = fi.Mode
		}
		if mode.IsRegular() {
			s.loops[src] = append(s.loops[src], p)
			s.file(p, cond, end, depth+1)
		}
	}
}

// notERE explains why expr, read by run-parts as a POSIX extended regular
// expression, may not mean the same to Go's RE2; "" when it does. A shell
// double-quoted string is also changed by bash before run-parts sees it.
func notERE(expr string, doubleQuoted bool) string {
	if strings.Contains(expr, "(?") {
		return "uses a construct POSIX does not have"
	}
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		switch {
		case c == '[':
			// A bracket expression: "]" first is a member, "[:class:]" nests,
			// and a backslash is an ordinary character in POSIX.
			j := i + 1
			if j < len(expr) && expr[j] == '^' {
				j++
			}
			if j < len(expr) && expr[j] == ']' {
				j++
			}
			for ; j < len(expr) && expr[j] != ']'; j++ {
				switch {
				case expr[j] == '\\':
					return "has a backslash in a bracket expression"
				case expr[j] == '[' && j+1 < len(expr) && expr[j+1] == ':':
					end := strings.Index(expr[j:], ":]")
					if end < 0 {
						return "has an unclosed character class"
					}
					switch class := expr[j+2 : j+end]; class {
					case "alpha", "digit", "alnum", "upper", "lower", "space", "blank", "punct", "print", "graph", "cntrl", "xdigit":
					default:
						return "uses a class POSIX does not have"
					}
					j += end + 1
				}
			}
			if j >= len(expr) {
				return "has an unclosed bracket expression"
			}
			i = j
		case c == '\\':
			// Only these escapes mean the same in POSIX and RE2; \< \> \` \'
			// and \w and the like are GNU extensions.
			if i+1 >= len(expr) || strings.IndexByte(`.-/^$*+?()[]{}|\\`, expr[i+1]) < 0 {
				return "has a backslash escape that POSIX does not define"
			}
			if doubleQuoted && strings.IndexByte("$\\", expr[i+1]) >= 0 {
				return "has an escape that the shell rewrites inside double quotes"
			}
			i++
		case doubleQuoted && (c == '`' || c == '$' && i+1 < len(expr) && (isASCIIAlnum(expr[i+1]) || strings.IndexByte("_{(", expr[i+1]) >= 0)):
			return "has an expansion inside double quotes"
		}
	}
	return ""
}

func isASCIIAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func (s *shellScanner) skip(msg string) {
	s.skipped = addNote(s.skipped, msg)
}

// effectiveTMOUT replays the TMOUT events and returns the value every login
// shell is left with: unconditional events decide it, and a conditional
// unset or non-positive value after them means some shells have none, so
// there is no such value. It returns why when that cannot be told: a
// conditional read-only declaration may block a later change, a change is not
// understood, a return may end the files before one, or an exec may leave the
// session to another program.
func effectiveTMOUT(events []shellEvent) (effective facts.Setting, unknown string) {
	var cur facts.Setting
	frozen, maybeFrozen, broken := false, false, false
	pending := "" // what leaves the value unknown until a later change sets it for certain
	replaced := ""
	for _, e := range events {
		if e.kind == "exec" {
			replaced = cmp.Or(replaced, e.source+": some sessions may go on in another program here, which may not have the TMOUT of the shell")
			continue
		}
		if frozen {
			continue // read-only: later changes fail
		}
		if e.kind == "unread" {
			return facts.Setting{}, e.source + unreadNote("TMOUT")
		}
		if e.cond {
			if e.kind == "readonly" || e.readonly {
				maybeFrozen = true
			}
			if e.kind == "unset" || e.kind == "set" && (!positiveTMOUT.MatchString(e.value) || longerThan(e.value, cur)) {
				broken = true // some shells get no timeout, or a longer one than the value
			}
			continue
		}
		if e.end != "" {
			maybeFrozen = maybeFrozen || e.kind == "readonly" || e.readonly
			has := !broken && positiveTMOUT.MatchString(cur.Value)
			gets := e.kind == "set" && positiveTMOUT.MatchString(e.value)
			if e.kind != "readonly" && pending == "" && (has != gets || gets && longerThan(e.value, cur)) {
				pending = e.end + ": some sessions may end the startup files here, before " + e.source + " changes TMOUT"
			}
			continue
		}
		if maybeFrozen && unknown == "" { // whether this change applies is unknown
			unknown = "a conditional readonly TMOUT may block a later change, so the effective value is unknown"
		}
		if e.kind != "readonly" {
			pending = ""
		}
		switch e.kind {
		case "readonly":
			frozen = true
		case "unset":
			cur, broken = facts.Setting{}, false
		case "set":
			cur, broken = facts.Setting{Value: e.value, Explicit: true, Source: e.source}, false
			frozen = e.readonly
		}
	}
	switch {
	case unknown != "" || pending != "":
		return facts.Setting{}, cmp.Or(unknown, pending)
	case broken:
		return facts.Setting{}, ""
	case replaced != "" && positiveTMOUT.MatchString(cur.Value):
		return facts.Setting{}, replaced
	}
	return cur, ""
}

// decimal is the number bash reads from digits with an optional sign and
// leading zeros: "0600" and "+600" are 600. Anything else ("600s", "0x10", an
// expansion, a lone sign) is no timeout, nor is a number that does not fit in
// the int bash keeps it in: "".
func decimal(v string) string {
	d := strings.TrimPrefix(v, "+")
	if d == "" || len(d) > 18 || strings.Trim(d, "0123456789") != "" {
		return ""
	}
	if d = strings.TrimLeft(d, "0"); d == "" {
		return "0"
	}
	if n, err := strconv.ParseInt(d, 10, 64); err != nil || n > math.MaxInt32 {
		return ""
	}
	return d
}

// longerThan reports whether the timeout v is longer than the one cur holds (none: nothing to compare).
func longerThan(v string, cur facts.Setting) bool {
	if !cur.Explicit {
		return false
	}
	a, errA := strconv.ParseInt(decimal(v), 10, 64)
	b, errB := strconv.ParseInt(decimal(cur.Value), 10, 64)
	return errA != nil || errB != nil || a > b
}

var positiveTMOUT = regexp.MustCompile(`^0*[1-9][0-9]*$`)

// blockWords counts the words that open (if, case, for, while, until,
// select, a function's or a group's "{") and close (fi, esac, done, "}")
// shell blocks on a line.
func blockWords(code string) (opens, closes int) {
	for _, open := range blockSeq(code) {
		if open {
			opens++
		} else {
			closes++
		}
	}
	return opens, closes
}

// blockSeq lists, in order, whether each block word of a line opens (true) or closes (false) a block.
// In quotes, or in a $( ), one is text: eval 'g() { :; }' opens nothing.
func blockSeq(code string) []bool {
	var seq []bool
	for i := 0; i < len(code); {
		if strings.IndexByte(" \t\r\n;&|()", code[i]) >= 0 {
			i++
			continue
		}
		w, n := readShellWord(code[i:], ";&|()")
		i += n
		switch w.raw {
		case "if", "case", "for", "while", "until", "select", "{":
			seq = append(seq, true)
		case "fi", "esac", "done", "}":
			seq = append(seq, false)
		}
	}
	return seq
}

// hasControlOperator reports whether a line has && or || or a subshell
// outside quotes.
func hasControlOperator(code string) bool {
	quote := byte(0)
	for i := 0; i < len(code); i++ {
		c := code[i]
		switch {
		case quote == '"' && c == '\\':
			i++ // an escaped character inside double quotes
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '\\':
			i++
		case (c == '&' || c == '|') && i+1 < len(code) && code[i+1] == c:
			return true
		case c == '(' && (i == 0 || code[i-1] != '$'):
			return true
		}
	}
	return false
}

// opener is an open block of a startup file: the line that opened it, and whether
// the file went on to its else or elif branch (which a condition no longer guards).
type opener struct {
	text     string
	branched bool
}

var branchRe = regexp.MustCompile(`(^|[;\s])(else|elif)(\s|;|$)`)

// updateOpeners applies a line to the stack of open blocks: its block words in
// order (a closing word ends the block opened last), and an else or elif, which
// marks the innermost block as no longer guarded by its condition.
func updateOpeners(stack []opener, code string, opens int) []opener {
	text := strings.TrimSpace(code)
	pushed := 0
	for _, open := range blockSeq(code) {
		if open {
			stack = append(stack, opener{text: text})
			pushed++
		} else if len(stack) > 0 {
			stack = stack[:len(stack)-1]
		}
	}
	// A function header with its brace on the next line opens a block too.
	for ; pushed < opens; pushed++ {
		stack = append(stack, opener{text: text})
	}
	if branchRe.MatchString(code) && len(stack) > 0 {
		stack[len(stack)-1].branched = true
	}
	return stack
}

// stockGuardRe are the conditions around the stock profile.d loops, which hold in
// an interactive login shell: the directory exists, bash is interactive.
var stockGuardRe = regexp.MustCompile(`^if \[ (-d /etc/profile\.d|-n "\$PS1"|"\$PS1") \]\s*;\s*then\s*$`)

// stockGuards reports whether every block around a line was opened by a stock
// guard and is still on its guarded branch.
func stockGuards(openers []opener) bool {
	if len(openers) > maxShellBlocks {
		return false
	}
	for _, o := range openers {
		if o.branched || !stockGuardRe.MatchString(o.text) {
			return false
		}
	}
	return true
}

var (
	// The guards inside the stock loop bodies: the file is readable, bash is
	// interactive (both branches source the file).
	stockBodyGuardRe = regexp.MustCompile(`\bif\s+\[\s+(-r\s+"?\$\w+"?|"\$\{-#\*i\}"\s+!=\s+"\$-")\s+\]\s*;\s*then\b`)
	bodyWordRe       = regexp.MustCompile(`\b(fi|else|done)\b`)
	bodyControlRe    = regexp.MustCompile(`\b(if|elif|case|while|until|select)\b|&&|\|\|`)
)

// bodyGuarded reports whether a loop body puts a condition other than the stock
// ones around what it sources.
func bodyGuarded(body string) bool {
	rest := bodyWordRe.ReplaceAllString(stockBodyGuardRe.ReplaceAllString(body, " "), " ")
	return bodyControlRe.MatchString(rest)
}
