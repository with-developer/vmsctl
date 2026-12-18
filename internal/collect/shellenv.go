package collect

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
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
// run (inside if, case, loops, functions or subshells, or after && or ||);
// rules decide what to accept.
type ShellEnv struct {
	TMOUT []ShellValue `json:"tmout"` // TMOUT assignments and unsets
	Umask []ShellValue `json:"umask"` // umask commands
	Path  []ShellValue `json:"path"`  // PATH assignments
	// Effective maps a variable to what its unconditional assignments and
	// unsets leave, in reading order (once it is read-only, later changes
	// fail). A variable is absent when no value survives. The map is unknown
	// when a conditional change could alter the result. Only TMOUT is
	// tracked.
	Effective map[string]facts.Setting `json:"effective"`
	// SystemEffective is the same for the system-wide files only
	// (/etc/environment, /etc/profile and what it sources): what every
	// user's login shell gets, before their own startup files.
	SystemEffective map[string]facts.Setting `json:"system_effective"`
}

// ShellValue is one occurrence in a startup file.
type ShellValue struct {
	Value       string `json:"value"`
	Readonly    bool   `json:"readonly"`    // readonly or declare -r on the same command
	Conditional bool   `json:"conditional"` // may not run; see ShellEnv
	Unset       bool   `json:"unset"`       // an unset command (TMOUT only); Value is ""
	Source      string `json:"source"`
}

var (
	tmoutRe      = regexp.MustCompile(`(?:^|[;&|\s(])(readonly\s+|export\s+|declare\s+-[a-zA-Z]+\s+|typeset\s+-[a-zA-Z]+\s+)?TMOUT=["']?([^\s;&|)"']*)`)
	unsetTMOUTRe = regexp.MustCompile(`(?:^|[;&|\s(])unset\s+(?:-v\s+)?(?:\w+\s+)*TMOUT\b`)
	// A read-only declaration without an assignment.
	readonlyTMOUTRe = regexp.MustCompile(`(?:^|[;&|\s(])(?:readonly|declare\s+-[a-zA-Z]*r[a-zA-Z]*|typeset\s+-[a-zA-Z]*r[a-zA-Z]*)\s+(?:\w+\s+)*TMOUT\b(?:[^=]|$)`)
	// The first word after umask that is not -p or -S (those only print): an octal
	// number, a symbolic mode, or an expansion, which the rule lists to be reviewed.
	umaskRe  = regexp.MustCompile(`(?:^|[;&|\s(])umask\s+(?:-[pS]\s+)?["']?([^\s;&|)"'-][^\s;&|)"']*)`)
	pathRe   = regexp.MustCompile(`(?:^|[;&|\s(])(?:export\s+)?PATH=("[^"]*"|'[^']*'|[^\s;&|)]*)`)
	sourceRe = regexp.MustCompile(`(?:^|[;&|{(]\s*|\b(?:then|do|else)\s+)(?:\.|source)\s+("[^"]+"|'[^']+'|[^\s;&|)]+)`)
	forRe    = regexp.MustCompile(`^\s*for\s`)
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
)

type shellEnvCollector struct{}

func (shellEnvCollector) Name() string          { return "shell_env" }
func (shellEnvCollector) Version() int          { return 1 }
func (shellEnvCollector) Access() engine.Access { return engine.AccessFilesystem }
func (shellEnvCollector) Type() reflect.Type    { return reflect.TypeFor[ShellEnv]() }

func (shellEnvCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	s := &shellScanner{ctx: ctx, fsys: h.FS, env: &ShellEnv{TMOUT: []ShellValue{}, Umask: []ShellValue{}, Path: []ShellValue{}}, read: map[string]bool{}}
	s.file(envFile, false, 0)
	s.file("/etc/profile", false, 0)
	system := len(s.events)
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
			s.file(f, false, 0)
		}
		break
	}
	if err := ctx.Err(); err != nil {
		return engine.Facts{}, err
	}
	f := engine.Facts{Value: s.env, Complete: len(s.skipped) == 0, Skipped: s.skipped}
	s.env.Effective, s.env.SystemEffective = map[string]facts.Setting{}, map[string]facts.Setting{}
	uncertain := false
	for _, part := range []struct {
		field  string
		events []shellEvent
		into   map[string]facts.Setting
	}{
		{"effective", s.events, s.env.Effective},
		{"system_effective", s.events[:system], s.env.SystemEffective},
	} {
		effective, certain := effectiveTMOUT(part.events)
		switch {
		case !certain:
			f.Unknown = append(f.Unknown, part.field)
			uncertain = true
		case effective.Explicit:
			part.into["TMOUT"] = effective
		}
	}
	if uncertain {
		f.Skipped = append(f.Skipped, "a conditional readonly TMOUT may block a later change, so the effective value is unknown")
	}
	return f, nil
}

// shellEvent is one change to TMOUT, in reading order.
type shellEvent struct {
	kind     string // set, unset or readonly
	value    string
	readonly bool // a set that also makes TMOUT read-only
	cond     bool
	source   string
}

type shellScanner struct {
	ctx     context.Context
	fsys    hostfs.FS
	env     *ShellEnv
	events  []shellEvent
	read    map[string]bool
	files   int
	skipped []string
}

// file scans one file; cond is true when the line that sourced it may not
// run.
func (s *shellScanner) file(name string, cond bool, depth int) {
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
		return
	case err != nil:
		s.skip(err.Error())
		return
	}
	s.files++
	s.read[name] = true

	depthBlocks := 0
	var openers []opener // the blocks still open
	lines := s.logicalLines(name, data)
	for idx, l := range lines {
		code := l.code
		opens, closes := blockWords(code)
		src := fmt.Sprintf("%s:%d", name, l.start)
		// A command may not run inside a block, on a line that opens one,
		// after && or ||, or in a subshell.
		lineCond := cond || depthBlocks > 0 || opens > 0 || hasControlOperator(code)
		// The files a loop over /etc/profile.d sources run under the guards around the
		// loop: the stock ones hold in an interactive login shell, any other (or the
		// else branch of one) makes them conditional.
		loopCond := cond || hasControlOperator(code) || !stockGuards(openers)
		s.scanLine(code, src, lineCond)
		s.follow(code, src, lineCond, loopCond, depth, func() string { return loopBody(lines, idx) })
		depthBlocks = max(depthBlocks+opens-closes, 0)
		openers = updateOpeners(openers, code, opens)
	}
}

// shellLine is one command line of a file: continued lines joined, comments
// cut, printed text blanked; start is the line number it starts on.
type shellLine struct {
	code  string
	start int
}

// logicalLines reads the command lines of a startup file.
func (s *shellScanner) logicalLines(name string, data []byte) []shellLine {
	var out []shellLine
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for line := 1; sc.Scan(); line++ {
		start := line
		code := trimASCII(stripShellComment(sc.Text()))
		// A line ending in an odd number of backslashes continues on the next
		// one (a backslash in a comment does not: the comment is cut off
		// first). The text is joined before comments are cut again, so a quote
		// that spans the join is tracked; a runaway join is cut off.
		for continues(code) && sc.Scan() {
			line++
			if len(code) > maxJoinedLine {
				s.skip(fmt.Sprintf("%s:%d: a continued line is longer than vmsctl reads", name, start))
				break
			}
			code = trimASCII(stripShellComment(strings.TrimSuffix(code, `\`) + " " + sc.Text()))
		}
		if continues(code) && mentionsProfileD(code) {
			s.unknownLoop(fmt.Sprintf("%s:%d", name, start)) // the file ends inside the list
		}
		if word := heredocWord(code); word != "" {
			// The body is text, not commands: skip it up to its terminator.
			for sc.Scan() {
				line++
				if strings.TrimSpace(sc.Text()) == word {
					break
				}
			}
		}
		code = maskPrinted(code)
		if strings.TrimSpace(code) == "" {
			continue
		}
		out = append(out, shellLine{code, start})
	}
	if err := sc.Err(); err != nil {
		s.skip(fmt.Sprintf("%s: %v", name, err))
	}
	return out
}

var (
	heredocRe = regexp.MustCompile(`<<-?\s*(?:"([A-Za-z_]\w*)"|'([A-Za-z_]\w*)'|([A-Za-z_]\w*))`)
	// A shell reading the body runs it: its lines are commands.
	shellReaderRe = regexp.MustCompile(`(?:^|[;&|\s(])(?:sh|bash|dash|zsh|ksh|eval|source|\.)\s`)
	loopVarRe     = regexp.MustCompile(`^\s*for\s+(\w+)\s+in\b`)
	loopOpenRe    = regexp.MustCompile(`(?:^|[;&|{(]\s*|\b(?:then|do|else)\s+)(?:for|while|until|select)\s`)
	loopCloseRe   = regexp.MustCompile(`(?:^|[;&|(){}]\s*|\b(?:then|do|else)\s+)done\b`)
	loopDoRe      = regexp.MustCompile(`(?:^|[;\s])do(?:[\s;]|$)`)
)

// loopBody returns the text of the loop that starts on lines[idx]: after its
// first "do" up to the matching "done" ("" when it cannot be found).
func loopBody(lines []shellLine, idx int) string {
	first := lines[idx].code
	do := len(first)
	if loc := loopDoRe.FindStringIndex(first); loc != nil {
		do = loc[0]
	}
	var b strings.Builder
	b.WriteString(first[do:])
	depth := 1
	for k := idx; k < len(lines) && k < idx+2000; k++ {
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
	out := []byte(code)
	quote := byte(0)
	start := 0
	flush := func(end int) {
		if isPrinting(code[start:end]) {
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
	return string(out)
}

// printingRe is a command that prints: its name after any then, do, else or !.
var printingRe = regexp.MustCompile(`^\s*(?:(?:then|do|else|!)\s+)*(?:echo|printf)(?:\s|$)`)

func isPrinting(cmd string) bool { return printingRe.MatchString(cmd) }

// scanLine records every TMOUT, umask and PATH occurrence on a line, in
// order.
func (s *shellScanner) scanLine(code, src string, cond bool) {
	type hit struct {
		pos int
		ev  shellEvent
	}
	var hits []hit
	for _, m := range tmoutRe.FindAllStringSubmatchIndex(code, -1) {
		prefix := ""
		if m[2] >= 0 {
			prefix = code[m[2]:m[3]]
		}
		hits = append(hits, hit{m[0], shellEvent{kind: "set", value: decimal(code[m[4]:m[5]]), readonly: readonlyPrefix(prefix), cond: cond, source: src}})
	}
	for _, m := range unsetTMOUTRe.FindAllStringIndex(code, -1) {
		hits = append(hits, hit{m[0], shellEvent{kind: "unset", cond: cond, source: src}})
	}
	for _, m := range readonlyTMOUTRe.FindAllStringIndex(code, -1) {
		hits = append(hits, hit{m[0], shellEvent{kind: "readonly", cond: cond, source: src}})
	}
	slices.SortStableFunc(hits, func(a, b hit) int { return a.pos - b.pos })
	for _, h := range hits {
		s.events = append(s.events, h.ev)
		switch h.ev.kind {
		case "set":
			s.env.TMOUT = append(s.env.TMOUT, ShellValue{Value: h.ev.value, Readonly: h.ev.readonly, Conditional: cond, Source: src})
		case "unset":
			s.env.TMOUT = append(s.env.TMOUT, ShellValue{Unset: true, Conditional: cond, Source: src})
		}
	}
	for _, m := range umaskRe.FindAllStringSubmatch(code, -1) {
		s.env.Umask = append(s.env.Umask, ShellValue{Value: m[1], Conditional: cond, Source: src})
	}
	for _, m := range pathRe.FindAllStringSubmatch(code, -1) {
		s.env.Path = append(s.env.Path, ShellValue{Value: strings.Trim(m[1], `"'`), Conditional: cond, Source: src})
	}
}

// follow scans the files a line sources: ". file" and "source file", and
// the /etc/profile.d loop of /etc/profile.
func (s *shellScanner) follow(code, src string, cond, loopCond bool, depth int, body func() string) {
	rest := code
	switch m := runPartsLoopRe.FindStringSubmatch(code); {
	case m != nil:
		after := code[len(m[0]):]
		hasRegex := strings.Contains(m[0], "--regex")
		if loopSourcesItems(code, body) {
			s.runParts(m[1]+m[2], hasRegex, m[2] != "", src, depth, loopCond || loopBodyGuarded(code, body))
		}
		rest = s.afterLoop(src, after)
	case forRe.MatchString(code) && mentionsProfileD(code):
		rest = s.profileLoop(code, src, depth, loopCond || loopBodyGuarded(code, body), loopSourcesItems(code, body))
	case forAnywhereRe.MatchString(code) && mentionsProfileD(code):
		// A loop behind a condition or another command.
		s.unknownLoop(src)
	}
	for _, m := range sourceRe.FindAllStringSubmatch(rest, -1) {
		target := strings.Trim(m[1], `"'`)
		target = strings.Replace(target, "$HOME", "/root", 1)
		if rest, ok := strings.CutPrefix(target, "~/"); ok {
			target = "/root/" + rest
		}
		if !path.IsAbs(target) || strings.ContainsAny(target, "$`") {
			continue // a variable, such as the profile.d loop's $i
		}
		target = path.Clean(target)
		s.file(target, cond && !slices.Contains(standardSources, target), depth+1)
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
func (s *shellScanner) profileLoop(code, src string, depth int, cond, sources bool) string {
	list, rest, ok := loopList(code)
	var files []string
	listed := ok // the loop lists literal paths or globs
	for _, word := range strings.Fields(list) {
		word = strings.Trim(word, `"'`)
		if !strings.HasPrefix(word, "/etc/profile.d/") || strings.ContainsAny(word, "$`()~{") {
			listed = false
			break
		}
		if !hostfs.HasMeta(word) {
			files = append(files, word)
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
		files = append(files, matches...) // hidden files only if the word names them, as bash's globs do

	}
	if !listed || list == "" {
		s.unknownLoop(src)
		return rest
	}
	if !sources {
		return rest // the loop never uses what it lists
	}
	for _, f := range files {
		s.file(f, cond, depth+1)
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
func (s *shellScanner) runParts(expr string, hasRegex, doubleQuoted bool, src string, depth int, cond bool) {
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
			s.file(p, cond, depth+1)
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
	if !slices.Contains(s.skipped, msg) {
		s.skipped = append(s.skipped, msg)
	}
}

// effectiveTMOUT replays the TMOUT events and returns the value every login
// shell is left with: unconditional events decide it, and a conditional
// unset or non-positive value after them means some shells have none, so
// there is no such value. It is uncertain (false) when a conditional
// read-only declaration may block a later change.
func effectiveTMOUT(events []shellEvent) (facts.Setting, bool) {
	var cur facts.Setting
	frozen, maybeFrozen, broken, uncertain := false, false, false, false
	for _, e := range events {
		if frozen {
			continue // read-only: later changes fail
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
		if maybeFrozen {
			uncertain = true // whether this change applies is unknown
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
	case uncertain:
		return facts.Setting{}, false
	case broken:
		return facts.Setting{}, true
	}
	return cur, true
}

// decimal is the number bash reads from digits with an optional sign and
// leading zeros: "0600" and "+600" are 600. Anything else ("600s", "0x10", an
// expansion, a lone sign, a number too large) is no timeout: "".
func decimal(v string) string {
	d := strings.TrimPrefix(v, "+")
	if d == "" || len(d) > 18 || strings.Trim(d, "0123456789") != "" {
		return ""
	}
	if d = strings.TrimLeft(d, "0"); d == "" {
		return "0"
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
func blockSeq(code string) []bool {
	var seq []bool
	for _, w := range strings.FieldsFunc(code, func(r rune) bool { return strings.ContainsRune(" \t;&|()", r) }) {
		switch w {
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

// stripShellComment removes a comment: "#" at the start of a word, outside
// quotes.
func stripShellComment(text string) string {
	quote := byte(0)
	for i := 0; i < len(text); i++ {
		c := text[i]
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
		case c == '#' && (i == 0 || text[i-1] == ' ' || text[i-1] == '\t'):
			return text[:i]
		}
	}
	return text
}

// readonlyPrefix reports whether an assignment's prefix makes TMOUT
// read-only: readonly, or declare/typeset with -r.
func readonlyPrefix(prefix string) bool {
	prefix = trimASCII(prefix)
	if prefix == "readonly" {
		return true
	}
	if word, flags, ok := strings.Cut(prefix, " -"); ok && (word == "declare" || word == "typeset") {
		return strings.Contains(flags, "r")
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

// heredocWord is the terminator of a here-document that a line opens, or "" when it
// opens none or a shell reads it (its body is then commands).
func heredocWord(code string) string {
	m := heredocRe.FindStringSubmatch(code)
	before, _, found := strings.Cut(code, "<<")
	if m == nil || !found || shellReaderRe.MatchString(before) {
		return ""
	}
	for _, w := range m[1:] {
		if w != "" {
			return w
		}
	}
	return ""
}
