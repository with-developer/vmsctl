package collect

import (
	"context"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// This file follows PATH through the startup files, over the commands that
// shellcode.go reads: what each assignment makes of the value before it, on
// every way a login shell may take. What is known of a variable is the set of
// texts it may have. Nothing is ever run, and a text never leaves this file:
// variables may hold secrets.
//
// What is written always counts, whatever following it finds: a line that has
// the current directory before another entry (dotAsWritten) is reported, or
// leaves the result unknown. It never passes.

// What stands for text that is not known. Startup files cannot hold these bytes: plainText replaces them.
const (
	unknownText  = "\x00" // anything: the output of a command, or a variable that is not followed
	systemDirs   = "\x01" // entries that are absolute directories
	markText     = "\x02" // around the assignment that adds the entry it starts, and the one that adds what follows it
	unsetText    = "\x03" // the whole text of a variable that is not set
	sessionText  = "\x04" // in "/\x04", a directory that only the session tells: the home of the user, or what a variable has that no file sets
	lostText     = "\x05" // what is no longer known of a text: entries, of which one may be the current directory
	pieceText    = "\x06" // the same, but without a ":" in it: harmless after a "/"
	unknownBytes = unknownText + lostText + pieceText
)

const (
	maxShellTexts = 16       // the texts kept for one variable
	maxTextLen    = 32 << 10 // of one text
	maxShellCalls = 8        // functions and files inside each other
	maxLoopRuns   = 64
	maxTestWords  = 1000               // of one [ or [[
	maxShellWork  = 20_000_000         // in variables and bytes copied
	maxListDepth  = 4 * maxShellBlocks // lists inside each other, in all the functions and files being run
)

// shellTexts are the texts a variable may have.
type shellTexts []string

// shellState is what is known where the shell gets to a command. It is not
// changed once made; nil is a place the shell does not get to.
type shellState struct {
	vars   map[string]shellTexts
	opaque bool // code ran that is not followed: any variable that no file sets may hold anything
}

// shellFlow is where a command leaves the shell: with success, or without.
type shellFlow struct{ yes, no *shellState }

func either(st *shellState) shellFlow { return shellFlow{st, st} }

// aliasedAt is a function that may have the name of an alias, and what TMOUT may be there.
type aliasedAt struct {
	src     string
	timeout shellTexts
}

type pathWalk struct {
	ctx     context.Context
	scanner *shellScanner
	work    int
	at      string // the line being run: that of the call, for a function
	inCall  bool
	depth   int
	returns *shellFlow      // of the function or file being run
	words   map[string]bool // the variable of a loop, when it is one word that no command in the loop has changed
	breaks  *shellFlow      // of the loop: yes is what breaks out of it, no goes on with the next round
	locals  map[string]shellTexts
	aliased []aliasedAt // in the file being run
	ended   *shellState // sessions that go on in another program
	bodies  []*shellNode
	writes  []ShellValue    // the assignments to PATH that were run
	root    bool            // it is the shell of root, not of any user
	noLogin bool            // the shell being run is not a login shell
	unnamed func(at string) // for the umask_files facts: called for a file or a text that is run and not followed
	modules func(at string) // for them too: called for what environment-modules prints, which unnamed is then not
	reading string          // the file being run
	lists   int             // inside each other
	gaveUp  bool
}

var (
	// Text that sets PATH once a shell runs it, and commands that print such text.
	setsPathRe = regexp.MustCompile(`(?:^|[^\w$])PATH(?:\[[^]]*\])?\+?=`)
	// The variable that a word starts to expand.
	expandedNameRe = regexp.MustCompile(`\$\{?([A-Za-z_]\w*)`)
	// The names that a text sets, or a read in it.
	setNameRe     = regexp.MustCompile(`(?:^|[^\w$])(?:(\w+)\+?=|for\s+(\w+)|(read)\b)`)
	unknownNameRe = regexp.MustCompile(`^\w*[\x00-\x06]+\w*\+?=`)
	printsPathRe  = regexp.MustCompile(`\b(?:echo|printf|cat)\b[^;|&]*[^\w$]PATH\+?=`)
	shellNameRe   = regexp.MustCompile(`^(?:[A-Za-z_]\w*|[0-9]|[-@*#?$!])`)
	shellParamRe  = regexp.MustCompile(`(?s)^([A-Za-z_]\w*|[0-9]+|[-@*#?$!])(.*)$`)
	positionalRe  = regexp.MustCompile(`^(?:[0-9]+|[#@])$`)
	// The value of an assignment as written, up to what ends its word, and an expansion with a word of its own (or a message).
	writtenValueRe   = regexp.MustCompile(`(?s)^(?:"(?:[^"\\]|\\.)*(?:"|\\?$)|'[^']*(?:'|$)|\\.|\\$|[^\s;&|)"'\\])*`)
	writtenDefaultRe = regexp.MustCompile(`(?s)^\$\{\w+:?([-=+?])(.*)\}$`)
	shellAllArgsRe   = regexp.MustCompile(`^(?:"\$(?:@|\{@\})"|\$(?:[@*]|\{[@*]\}))$`)
	anyArgsRe        = regexp.MustCompile(`\$\{(?:\w+\[@\]|@.)`) // any number of words, also in quotes
	printsColonRe    = regexp.MustCompile(`\b(?:echo|printf)\b[^;|&]*:`)
	variableNameRe   = regexp.MustCompile(`\$\{?([A-Za-z_]\w*|[0-9])`)
	userIDRe         = regexp.MustCompile("^(?:\\$\\(|`)\\s*(?:(?:/usr)?/bin/)?id (?:-u|-ru|-u -r|-r -u|--user)\\s*(?:2>\\s*/dev/null)?\\s*[)`]$")
	pathWordRe       = regexp.MustCompile(`\$(?:PATH\b|\{PATH\})`)
	identifierRe     = regexp.MustCompile(`[A-Za-z_]\w*`)
	numberSetsRe     = regexp.MustCompile(`([A-Za-z_]\w*)(?:\[[^]]*\])?\s*(?:(?:[-+*/%&|^]|<<|>>)?=(?:[^=]|$)|\+\+|--)|(?:\+\+|--)\s*([A-Za-z_]\w*)`) // in (( )), $(( )) and let
	// What the stock files of the distributions run: it sets the variables of the
	// locale, of ls and of less, no others.
	stockEvalRe = regexp.MustCompile("^(?:\\$\\(|`)\\s*(?:SHELL=/bin/sh )?(?:(?:/usr)?/bin/)?(?:dircolors|lesspipe|locale-check)\\b[^;|&\n]*[)`]$")
	stockEval   = `$(/usr/bin/sed -r -e 's/^[[:blank:]]*([[:upper:]_]+)=([[:print:][:digit:]\._-]+|"[[:print:][:digit:]\._-]+")/export \1=\2/;t;d' ${config})`
	// The init file of environment-modules or Lmod for the shell that runs, which they ask ps for: this one is bash.
	stockShellRe = regexp.MustCompile(`^(/[\w./-]+/init/)\$(?:my_)?shell$`)
	// What bash-completion keeps in an array: the files of this directory, and one of the user.
	stockCompletion = `"$_comp_init_startup_config"`
	stockListing    = `$(LC_ALL=C command ls "$BASH_COMPLETION_COMPAT_DIR")`                                 // version 2.1, of CentOS 7: the names in the directory
	stockUnset      = []string{"XDG_CONFIG_HOME", "BASH_COMPLETION_COMPAT_DIR", "BASH_COMPLETION_USER_FILE"} // read by bash-completion: no tool is known to print them
	// The guard of the setup package of RHEL 10 and Fedora around /etc/bashrc, which holds in a login shell of bash.
	stockBashrcGuard = []string{`test "$BASH"`, `test -z "$POSIXLY_CORRECT"`, `test "${0#-}" != sh`, `test -r /etc/bashrc`}
	completionConfig = []string{"/etc/bash_completion.d/*", "/root/.bash_completion"}
)

// changesShell are the builtins that an alias, or a variable that holds a command, may hide.
var changesShell = []string{".", "source", "eval", "export", "declare", "typeset", "readonly", "local", "unset", "read", "mapfile", "readarray", "set", "alias", "return", "exit", "exec"}

// dotAsWritten reports whether a line sets PATH, now or in a text that it holds,
// to a value that has the current directory before another entry as it is written.
func dotAsWritten(code string) bool {
	left := 1<<14 + 4*len(code)
	return slices.ContainsFunc(setsPathRe.FindAllStringIndex(code, -1), func(at []int) bool {
		before := ""
		if code[at[1]-2] == '+' {
			before = "$PATH"
		}
		return dotWritten(before, writtenValueRe.FindString(code[at[1]:]), &left)
	})
}

// dotWritten is dotAsWritten for the value before+text: ${X:-word} in text is the word, or a variable.
// left is how much may still be read of the line: it reports true for one that takes more.
func dotWritten(before, text string, left *int) bool {
	if *left -= len(before) + len(text) + 1; *left < 0 {
		return true
	}
	for i := range text {
		n := skipExpansion(text[i:])
		if n == 0 {
			continue
		}
		before += text[:i]
		m, rest := writtenDefaultRe.FindStringSubmatch(text[i:i+n]), text[i+n:]
		if m == nil && strings.HasPrefix(text[i:], "${") && strings.Contains(text[i:i+n], ":") { // entries of its own: ${PATH/#/.:}
			return true
		}
		if m != nil && m[1] != "?" && dotWritten(before, m[2]+rest, left) {
			return true
		}
		if m == nil || m[1] != "+" {
			before += "$x"
		}
		return dotWritten(before, rest, left)
	}
	list := strings.Split(strings.NewReplacer(`"`, "", "'", "").Replace(before+text), ":")
	return slices.ContainsFunc(list[:len(list)-1], func(e string) bool { return e == "" || strings.IndexByte("/~$", e[0]) < 0 })
}

// followPath finds the entries of PATH that are the current directory; login
// is the file of root that bash reads, "" for none.
func (s *shellScanner) followPath(login string) {
	if s.nodes < 0 {
		s.leaves("system_effective", shellTexts{lostText})
		s.leaves("effective", shellTexts{lostText})
		return // noted where the files became too many
	}
	starts := []ShellValue{{}} // what PATH holds before the files: directories that login sets
	settings, _, err := readLoginDefs(s.fsys)
	if err != nil {
		s.unread("PATH", "/etc/login.defs")
	}
	for _, key := range []string{"ENV_SUPATH", "ENV_PATH"} {
		value := strings.TrimPrefix(settings[key].Value, "PATH=")
		if value != "" && slices.ContainsFunc(strings.Split(value, ":"), func(e string) bool { return entryKind(plainText(e)) != "" }) {
			starts = append(starts, ShellValue{Value: value, Source: settings[key].Source})
		}
	}
	for _, start := range starts {
		w := &pathWalk{ctx: s.ctx, scanner: s}
		st := &shellState{vars: map[string]shellTexts{"PATH": {systemDirs}}}
		if start.Source != "" {
			w.at = start.Source
			st = w.setPath(st, shellTexts{plainText(start.Value)}, start.Value)
			w.check(st)
		}
		st = w.environment(st)
		for _, v := range s.env.TMOUT { // as pam_env reads it, not the shell
			if strings.HasPrefix(v.Source, envFile+":") {
				st = w.store(st, "TMOUT", shellTexts{v.Value})
			}
		}
		if setsPathIn(s.trees[envFile]) {
			w.check(st)
		}
		system := w.file("/etc/profile", st)
		w.check(system)
		s.leaves("system_effective", w.timeout(system))
		w.root = true
		for _, name := range []string{"UID", "EUID"} {
			st = w.store(st, name, shellTexts{"0"})
		}
		w.ended = nil
		st = w.file(login, w.file("/etc/profile", st))
		w.check(st)
		s.leaves("effective", w.timeout(st))
		w.inner(w.join(st, w.ended))
		s.work += w.work
		if w.gaveUp || s.nodes < 0 { // a file that was found on the way may be the one too many
			s.unread("PATH", w.at)
			s.leaves("system_effective", shellTexts{lostText})
			s.leaves("effective", shellTexts{lostText})
		}
	}
	if !slices.ContainsFunc(s.env.PathCurrentDir, func(e ShellPathEntry) bool { return !e.Last }) {
		for _, src := range s.dots {
			s.unread("PATH", src)
		}
	}
}

// timeout returns the texts that TMOUT may have in st, none when no session gets there. In
// another program that some sessions went on in, it may not hold.
func (w *pathWalk) timeout(st *shellState) (texts shellTexts) {
	if st != nil {
		texts = w.lookup(st, "TMOUT")
	}
	if w.ended != nil {
		texts = union(texts, shellTexts{lostText})
	}
	return texts
}

// leaves adds to what TMOUT may be at the end of the files that a field is about.
func (s *shellScanner) leaves(field string, texts shellTexts) {
	s.timeouts[field] = union(s.timeouts[field], texts)
}

// lose returns st after code that is not followed at all: it may have changed PATH and TMOUT.
func (w *pathWalk) lose(st *shellState) *shellState {
	return w.set(w.setPath(st, shellTexts{lostText}, ""), "TMOUT", shellTexts{lostText}, "")
}

// inner checks the shells that root starts in a login shell: they get PATH and
// the other variables that are exported, and read the bashrc files again.
func (w *pathWalk) inner(st *shellState) {
	if st == nil {
		return
	}
	inner := &shellState{vars: map[string]shellTexts{}, opaque: st.opaque}
	for name, texts := range st.vars {
		if slices.Contains([]string{"PATH", "HOME", "UID", "EUID"}, name) { // exported, or set by bash again
			inner.vars[name] = texts
		} else if exported := w.lookup(st, "+"+name); !slices.Equal(exported, shellTexts{unsetText}) {
			if slices.Contains(exported, unsetText) {
				texts = union(texts, shellTexts{unsetText})
			}
			inner.vars[name] = notList(texts)
		}
	}
	w.ended, w.noLogin = nil, true
	for _, name := range []string{"/etc/bash.bashrc", "/root/.bashrc"} {
		w.scanner.load(name) // a login shell may not read them
		inner = w.file(name, inner)
	}
	w.check(inner)
}

// environment reads /etc/environment as pam_env does: values are taken as they are written.
func (w *pathWalk) environment(st *shellState) *shellState {
	tree := w.scanner.trees[envFile]
	if tree == nil {
		return st
	}
	for _, part := range tree.parts {
		for _, n := range part.nodes {
			for _, word := range n.cmd.words {
				if m := shellAssignRe.FindStringSubmatch(word.text); m != nil && m[2]+m[3] == "" && m[1] != "TMOUT" {
					w.at = n.src
					st = w.set(w.store(st, "+"+m[1], shellTexts{"exported"}), m[1], shellTexts{plainText(m[4])}, m[4])
				}
			}
		}
	}
	return st
}

// check notes the entries that are the current directory in the PATH of st.
func (w *pathWalk) check(st *shellState) {
	st = w.join(st, w.ended)
	if st == nil {
		return
	}
	type found struct {
		ShellPathEntry
		in, before map[int]bool // the texts that have it, and those that have it before another entry
	}
	var entries []found
	lost, unread := false, false
	texts := w.lookup(st, "PATH")
	for t, text := range texts {
		w.spend(len(text))
		list := strings.Split(text, ":")
		repeats := nothingNew(list)
		for k, e := range list {
			added, after, rest := splitMark(e)
			kind := entryKind(rest)
			if kind == "" {
				continue
			}
			var by ShellValue
			if added >= 0 {
				by = w.writes[added]
			}
			if kind == unknownText {
				if lost = lost || by.Source == ""; by.Source != "" {
					w.scanner.unread("PATH", by.Source)
					unread = true
				}
				continue
			}
			entry := ShellPathEntry{Entry: strings.TrimPrefix(kind, "empty"), Value: by.Value, Source: by.Source, Last: k == len(list)-1 || w.noLogin && repeats[k]}
			if after >= 0 && after != added {
				entry.FollowedBy = w.writes[after].Source
			}
			at := slices.IndexFunc(entries, func(f found) bool {
				return f.Source == entry.Source && f.Value == entry.Value && f.Entry == entry.Entry
			})
			if at < 0 {
				at = len(entries)
				entries = append(entries, found{entry, map[int]bool{}, map[int]bool{}})
			} else if entries[at].Last && !entry.Last {
				entries[at].ShellPathEntry = entry
			}
			entries[at].in[t] = true
			if !entry.Last {
				entries[at].before[t] = true
			}
		}
	}
	if lost && !unread {
		w.scanner.unread("PATH", w.at)
	}
	list := &w.scanner.env.PathCurrentDir
	for _, f := range entries {
		f.Conditional = len(f.in) < len(texts) || !f.Last && len(f.before) < len(texts)
		at := slices.IndexFunc(*list, func(e ShellPathEntry) bool { return e.Source == f.Source && e.Value == f.Value && e.Entry == f.Entry })
		switch {
		case at < 0:
			*list = append(*list, f.ShellPathEntry)
		case (*list)[at].Last && !f.Last, (*list)[at].Last == f.Last && (*list)[at].Conditional && !f.Conditional:
			(*list)[at] = f.ShellPathEntry
		}
	}
}

// nothingNew reports for each entry whether those after it are the current directory
// too, or are before it as well: a shell in a shell adds what is there already.
func nothingNew(list []string) []bool {
	first := map[string]int{}
	added := make([]int, len(list)) // each is new after the entries up to this one, -1 for never
	for k, e := range list {
		e = stripMarks(e)
		if _, ok := first[e]; !ok {
			first[e] = k
		}
		switch kind := entryKind(e); {
		case kind == "empty" || kind == ".":
			added[k] = -1
		case e == systemDirs:
			added[k] = len(list)
		default:
			added[k] = first[e]
		}
	}
	out, latest := make([]bool, len(list)), -1
	for k := len(list) - 1; k >= 0; k-- {
		out[k] = latest < k
		latest = max(latest, added[k])
	}
	return out
}

// entryKind tells what an entry of PATH is, without its mark: "" for an
// absolute directory, "empty", "." or "relative" for the current directory or
// one in it, unknownText for one that may be anything. Unknown text is taken for
// a directory when it is only a part of the entry ($JAVA_HOME/bin).
func entryKind(e string) string {
	switch {
	case e == "":
		return "empty"
	case strings.Trim(e, unknownText) == "", strings.Contains(e, lostText), strings.HasPrefix(strings.TrimLeft(e, unknownText), pieceText), strings.Contains(e, unknownText+systemDirs), strings.Contains(e, systemDirs+unknownText):
		// In $X$PATH, X may end an entry of its own.
		return unknownText
	case strings.TrimRight(e, "/") == ".":
		return "."
	case strings.IndexByte("/~"+systemDirs+unknownText, e[0]) >= 0: // bash looks up a ~ here itself
		return ""
	}
	return "relative"
}

// splitMark returns the assignments in the mark an entry has (-1 for none), and the entry without marks.
func splitMark(e string) (added, after int, rest string) {
	added, after = -1, -1
	for {
		before, mark, ok := strings.Cut(e, markText)
		if !ok {
			return added, after, e
		}
		mark, behind, _ := strings.Cut(mark, markText)
		if added < 0 {
			a, b, _ := strings.Cut(mark, ",")
			added, _ = strconv.Atoi(a)
			after, _ = strconv.Atoi(b)
		}
		e = before + behind
	}
}

// markEntries marks the entries of a new PATH that are the current directory, or unknown, as added by the assignment id.
func markEntries(text string, id int) string {
	if text == unsetText {
		text = ""
	}
	list := strings.Split(text, ":")
	for k, e := range list {
		added, after, rest := splitMark(e)
		if entryKind(rest) == "" {
			list[k] = rest
			continue
		}
		if added < 0 {
			added = id
		}
		if after < 0 && k < len(list)-1 {
			after = id
		}
		list[k] = markText + strconv.Itoa(added) + "," + strconv.Itoa(after) + markText + rest
	}
	return strings.Join(list, ":")
}

// stripMarks returns text without its marks.
func stripMarks(text string) string {
	_, _, rest := splitMark(text)
	return rest
}

// plainText replaces the bytes that stand for something here.
func plainText(text string) string {
	return strings.Map(func(r rune) rune {
		if r < 8 {
			return '?'
		}
		return r
	}, text)
}

// known returns a text as the shell has it, false when a part of it is not known.
func known(text string) (string, bool) {
	if text == unsetText {
		return "", true
	}
	text = stripMarks(text)
	return text, !strings.ContainsAny(text, unknownBytes+systemDirs+sessionText)
}

// isUnknown reports whether nothing is known of a text.
func isUnknown(text string) bool {
	text = stripMarks(text)
	return text != "" && strings.Trim(text, unknownBytes) == ""
}

// changed is what is left of a text when something is done to it that is not followed:
// it may be the current directory then, unless nothing was known of it to begin with.
func changed(text string) string {
	switch {
	case text == "" || text == unsetText:
		return ""
	case strings.ContainsAny(text, ": \t\n"+systemDirs+lostText): // it may be split into words
		return lostText
	case text == unknownText || text == "/"+sessionText:
		return unknownText
	}
	return pieceText
}

// cutEnd returns ${text%pattern}, for a plain pattern and for /*. It reports false when it cannot tell.
func cutEnd(text, pattern string) (string, bool) {
	at := strings.LastIndexByte(text, '/')
	switch {
	case strings.Contains(text, markText):
		return "", false
	case pattern == "/*" && at >= 0 && !strings.ContainsAny(text[at:], unknownBytes+systemDirs+sessionText):
		return text[:at], true
	case strings.ContainsAny(pattern, "*?[(\\\"'$`%"):
		return "", false
	}
	text, ok := known(text)
	return strings.TrimSuffix(text, pattern), ok
}

// coarser keeps of each text only what matters in a PATH: which entries are not absolute, and
// where. An entry that a loop adds again and again is there up to three times.
func coarser(texts shellTexts) shellTexts {
	var out shellTexts
	for _, text := range texts {
		if text != unsetText {
			var list []string
			for _, e := range strings.Split(text, ":") {
				if _, _, rest := splitMark(e); entryKind(rest) == "" {
					if e = systemDirs; len(list) > 0 && list[len(list)-1] == e {
						continue
					}
				}
				if n := len(list); n < 3 || list[n-1] != e || list[n-2] != e || list[n-3] != e {
					list = append(list, e)
				}
			}
			text = strings.Join(list, ":")
		}
		if !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	return out
}

// union returns the texts of both. When they are too many, the last ones are lost.
func union(a, b shellTexts) shellTexts {
	out := slices.Clip(a)
	for _, text := range b {
		if !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	if len(out) > maxShellTexts {
		out = cutTexts(coarser(out))
	}
	return out
}

func cutTexts(texts shellTexts) shellTexts {
	if len(texts) > maxShellTexts {
		texts = append(slices.Clip(texts[:maxShellTexts-1]), lostText)
	}
	return texts
}

// concat returns every text of a followed by every one of b. When they are too many, the last ones are lost.
func (w *pathWalk) concat(a, b shellTexts) shellTexts {
	if len(a)*len(b) > maxShellTexts {
		a, b = coarser(a), coarser(b)
	}
	var out shellTexts
	for _, x := range a {
		for _, y := range b {
			text := strings.TrimSuffix(x, unsetText) + strings.TrimSuffix(y, unsetText)
			if w.spend(len(text)); len(text) > maxTextLen {
				text = lostText
			}
			if !slices.Contains(out, text) {
				out = append(out, text)
			}
		}
	}
	return cutTexts(out)
}

func (w *pathWalk) spend(n int) {
	if w.work += n + 1; w.work > maxShellWork {
		w.gaveUp = true
	}
}

// anyAlias starts the key of the aliases of which only the start of the name is known, up to maxAliasStart bytes.
const (
	anyAlias      = "=" + unknownText
	maxAliasStart = 32
)

// lookup returns the texts a variable may have. "()f" is the function f, and
// "+X" is set when X is exported ("+*": when set -a exports all), "!X" when it
// is read-only. "=a" is the alias a, anyAlias+"a" any that starts with a, and "+=" is set when aliases are off.
func (w *pathWalk) lookup(st *shellState, name string) shellTexts {
	if texts, ok := st.vars[name]; ok {
		return texts
	}
	switch {
	case strings.HasPrefix(name, "=") && !strings.HasPrefix(name, anyAlias):
		var texts shellTexts
		for k := range min(len(name), maxAliasStart) {
			texts = union(texts, st.vars[anyAlias+name[1:k+1]])
		}
		if texts != nil {
			return texts
		}
		return shellTexts{unsetText}
	case (name == "HOME" || name == "PWD") && w.root:
		return shellTexts{"/root"}
	case name == "HOME" || name == "PWD":
		return shellTexts{"/" + sessionText}
	case name == "SHELL":
		if !w.root {
			return shellTexts{"/" + unknownText}
		}
		return shellTexts{"/bin/bash"}
	case name == "IFS":
		return shellTexts{" \t\n"}
	case name == "OSTYPE":
		return shellTexts{"linux-gnu"}
	case name == "BASH":
		return shellTexts{"/bin/bash", "/usr/bin/bash"} // how it was started
	case name == "BASH_VERSINFO": // the first of the array, of any supported distribution
		return shellTexts{"4", "5"}
	case name == "BASH_VERSION":
		return shellTexts{"5" + unknownText}
	case name == "#":
		return shellTexts{"0"}
	case name != "0" && positionalRe.MatchString(name) && slices.Contains(st.vars["#"], unknownText):
		return shellTexts{lostText}
	case name != "0" && positionalRe.MatchString(name) || strings.IndexByte("(+!=", (name + " ")[0]) >= 0:
		return shellTexts{unsetText}
	case slices.Contains(stockUnset, name), name == "ZSH_VERSION": // zsh does not export it
		return shellTexts{unsetText}
	case st.opaque || identifierRe.FindString(name) != name:
		return shellTexts{unknownText}
	}
	return shellTexts{unsetText, "/" + sessionText} // it depends on the session: tmux sets TMUX, ssh SSH_TTY
}

// store returns st with a variable changed, whatever it is.
func (w *pathWalk) store(st *shellState, name string, texts shellTexts) *shellState {
	w.spend(len(st.vars))
	out := *st
	out.vars = make(map[string]shellTexts, len(st.vars)+1)
	for k, v := range st.vars {
		out.vars[k] = v
	}
	out.vars[name] = texts
	return &out
}

// set assigns to a variable; written is the assignment, for PATH.
func (w *pathWalk) set(st *shellState, name string, texts shellTexts, written string) *shellState {
	if name == "PATH" {
		return w.setPath(st, texts, written)
	}
	delete(w.words, name)
	switch locked := w.lookup(st, "!"+name); {
	case slices.Equal(locked, shellTexts{"readonly"}):
		return st
	case len(locked) > 1:
		texts = union(w.lookup(st, name), texts)
	}
	if all := w.lookup(st, "+*"); slices.Contains(all, "exported") { // set -a
		if len(all) > 1 {
			all = union(all, w.lookup(st, "+"+name))
		}
		st = w.store(st, "+"+name, all)
	}
	return w.store(st, name, texts)
}

func (w *pathWalk) setPath(st *shellState, texts shellTexts, written string) *shellState {
	locked := w.lookup(st, "!PATH")
	if slices.Equal(locked, shellTexts{"readonly"}) {
		return st
	}
	write := ShellValue{Value: written, Source: w.at}
	id := slices.Index(w.writes, write)
	if id < 0 {
		id = len(w.writes)
		w.writes = append(w.writes, write)
	}
	w.spend(len(w.writes))
	var out shellTexts
	for _, text := range texts {
		out = union(out, shellTexts{markEntries(text, id)})
	}
	if len(locked) > 1 {
		out = union(out, w.lookup(st, "PATH"))
	}
	return w.store(st, "PATH", out)
}

func (w *pathWalk) join(a, b *shellState) *shellState {
	switch {
	case a == b || b == nil:
		return a
	case a == nil:
		return b
	}
	w.spend(len(a.vars) + len(b.vars))
	out := &shellState{vars: make(map[string]shellTexts, len(a.vars)), opaque: a.opaque || b.opaque}
	for name, texts := range a.vars {
		if other := w.lookup(b, name); slices.Equal(texts, other) {
			out.vars[name] = texts
		} else {
			out.vars[name] = union(texts, other)
		}
	}
	for name, texts := range b.vars {
		if _, ok := a.vars[name]; !ok {
			out.vars[name] = union(w.lookup(a, name), texts)
		}
	}
	return out
}

func (w *pathWalk) same(a, b *shellState) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil || len(a.vars) != len(b.vars) || a.opaque != b.opaque {
		return false
	}
	w.spend(len(a.vars))
	for name, texts := range a.vars {
		if !slices.Equal(texts, b.vars[name]) {
			return false
		}
	}
	return true
}

// file runs a startup file that was read.
func (w *pathWalk) file(name string, st *shellState) (after *shellState) {
	tree := w.scanner.trees[name]
	if tree == nil || st == nil {
		return st
	}
	if !w.root {
		switch w.scanner.readByAll(name) {
		case holds:
		case fails:
			return st
		case unsure:
			before := st
			defer func() { after = w.join(before, after) }()
		}
	}
	defer func(outer string) { w.reading = outer }(w.reading)
	w.reading = name
	f := w.enter(func() shellFlow {
		out := either(st)
		for _, part := range tree.parts { // one, but for each line of /etc/environment
			out = w.list(part.nodes, w.join(out.yes, out.no))
		}
		return out
	})
	out := w.join(f.yes, f.no)
	if tree.kind == "unclear" { // the shell may have run none of it
		return w.join(st, out)
	}
	return out
}

// enter runs a file or the body of a function, which a return ends.
func (w *pathWalk) enter(run func() shellFlow) shellFlow {
	outer, aliased := w.returns, w.aliased
	w.returns, w.aliased = &shellFlow{}, nil
	w.depth++
	f := run()
	end := w.join(f.yes, f.no)
	f = shellFlow{w.join(f.yes, w.returns.yes), w.join(f.no, w.returns.no)}
	if end == nil {
		end = w.join(f.yes, f.no)
	}
	for _, at := range w.aliased { // the first function without which TMOUT is another
		if w.scanner.aliased == "" && !slices.Equal(at.timeout, w.lookup(end, "TMOUT")) {
			w.scanner.aliased = at.src + ": a function here may have the name of an alias, and an interactive shell then does not read the rest of the file"
		}
	}
	w.depth--
	w.returns, w.aliased = outer, aliased
	return f
}

func (w *pathWalk) list(nodes []*shellNode, st *shellState) shellFlow {
	if w.lists++; w.lists > maxListDepth {
		w.gaveUp = true
	}
	defer func() { w.lists-- }()
	cur := shellFlow{yes: st}
	for _, n := range nodes {
		if w.gaveUp || w.ctx.Err() != nil {
			w.gaveUp = true
			return either(w.join(cur.yes, cur.no))
		}
		if len(n.defines) > 0 {
			w.define(n, w.join(cur.yes, cur.no))
		}
		switch n.op {
		case "&&":
			f := w.node(n, cur.yes)
			cur = shellFlow{f.yes, w.join(cur.no, f.no)}
		case "||":
			f := w.node(n, cur.no)
			cur = shellFlow{w.join(cur.yes, f.yes), f.no}
		default:
			cur = w.node(n, w.join(cur.yes, cur.no))
		}
	}
	return cur
}

// define notes that an interactive shell may end the file before a command: a function in what it reads with it
// has the name of an alias, and g() is then grep --color(). A shell that is not interactive goes on.
func (w *pathWalk) define(n *shellNode, st *shellState) {
	if st == nil || slices.Equal(w.lookup(st, "+="), shellTexts{"off"}) || !slices.ContainsFunc(n.defines, func(name string) bool { return w.aliasBreaks(st, name) }) {
		return
	}
	w.returns.yes, w.returns.no = w.join(w.returns.yes, st), w.join(w.returns.no, st)
	w.aliased = append(w.aliased, aliasedAt{n.src, w.lookup(st, "TMOUT")})
}

// aliasBreaks reports whether name() may not be the start of a function, since name is an alias.
func (w *pathWalk) aliasBreaks(st *shellState, names ...string) bool {
	for k := 0; k < len(names); k++ {
		for _, text := range w.lookup(st, "="+names[k]) {
			if text == unsetText {
				continue
			}
			w.spend(len(text))
			value, ok := known(text)
			if !ok || stripShellComment(value) != value {
				return true
			}
			left := maxTestWords
			r := newShellReader(func(shellCommand) {}, func(name string) { ok = ok && !shellAssignRe.MatchString(name) }, &left)
			r.line(value + "() { :; }")
			if !ok || r.invalid || r.confused || !r.between() || left < 0 {
				return true
			}
			for _, name := range r.defines { // which may be another alias
				if !slices.Contains(names, name) {
					names = append(names, name)
				}
			}
		}
	}
	return false
}

// aliasStart returns st after a command that sets an alias of which only the start of the name is known.
func (w *pathWalk) aliasStart(st *shellState, start string) *shellState {
	start = start[:min(len(start), maxAliasStart-1)]
	st = w.store(st, anyAlias+start, shellTexts{lostText})
	for key := range st.vars {
		if strings.HasPrefix(key, "="+start) {
			st.vars[key] = shellTexts{lostText}
		}
	}
	return st
}

// oneName reports whether what stands before the = of an alias command stays in one word: what expands in it
// is in quotes, or the variable of a loop over words.
func (w *pathWalk) oneName(st *shellState, raw string) bool {
	quoted := false
	for i := 0; i < len(raw) && raw[i] != '='; {
		rest := raw[i:]
		n := skipExpansion(rest)
		if m := expandedNameRe.FindStringSubmatchIndex(rest); n == 0 && m != nil && m[0] == 0 {
			n = m[1]
		}
		switch {
		case rest[0] == '"':
			quoted = !quoted
			i++
		case n > 0:
			name := strings.Trim(rest[:n], "${}")
			if !quoted && (!w.words[name] || !slices.Equal(w.lookup(st, "IFS"), shellTexts{" \t\n"})) {
				return false
			}
			i += n
		case quoted && rest[0] != '\\':
			i++
		default:
			i += max(skipQuoted(rest), 1)
		}
	}
	return true
}

// alias returns st after a command that sets, or takes away, the alias that each of the texts is. What is not known
// of a name is a part of it when it is one word.
func (w *pathWalk) alias(st *shellState, texts shellTexts, sets, one bool) *shellState {
	for _, text := range texts {
		name, value, assigned := strings.Cut(text, "=")
		plain, ok := known(name)
		switch {
		case !ok && sets:
			at := strings.IndexAny(name, unknownBytes+systemDirs+markText)
			switch {
			case at < 0: // it has what a session gives a variable that no file sets: no function here has that name
			case !one:
				st = w.aliasStart(st, "")
			default:
				st = w.aliasStart(st, name[:at])
			}
			continue
		case sets && !one && strings.ContainsAny(name, " \t\n"): // alias $a=b with several words in a
			st = w.aliasStart(st, "")
			continue
		case !ok || assigned != sets:
			continue
		case !sets:
			value = unsetText
		}
		after := shellTexts{value}
		if len(texts) > 1 {
			after = union(w.lookup(st, "="+plain), after)
		}
		st = w.store(st, "="+plain, after)
	}
	return st
}

func (w *pathWalk) node(n *shellNode, st *shellState) shellFlow {
	if st == nil {
		return shellFlow{}
	}
	w.spend(1)
	if n.op == "|" && !n.subshell && w.scanner.lastPipe { // it may run in the shell itself
		return either(w.set(st, "TMOUT", shellTexts{lostText}, ""))
	}
	if n.subshell || n.op == "|" {
		return either(st) // a subshell
	}
	if !w.inCall {
		w.at = n.src
	}
	var f shellFlow
	switch {
	case n.function != "":
		id := slices.Index(w.bodies, n)
		if id < 0 {
			id = len(w.bodies)
			w.bodies = append(w.bodies, n)
		}
		return shellFlow{yes: w.store(st, "()"+n.function, shellTexts{strconv.Itoa(id)})}
	case n.kind == "":
		f = w.command(n, st)
	case n.kind == "{":
		f = w.list(n.parts[0].nodes, st)
	case n.kind == "if":
		f = either(w.branches(n, st))
	case n.kind == "case":
		f = either(w.cases(n, st))
	case n.kind == "loop":
		f = either(w.loop(n, st))
	default:
		f = either(st) // a subshell
	}
	if n.cmd.mayFail {
		f.no = w.join(f.no, st)
	}
	if n.negate {
		f.yes, f.no = f.no, f.yes
	}
	return f
}

func (w *pathWalk) branches(n *shellNode, st *shellState) (out *shellState) {
	var cond shellFlow
	start, read := st, len(w.scanner.read)
	for _, part := range n.parts {
		switch part.word {
		case "then":
			f := w.list(part.nodes, cond.yes)
			out, st = w.join(out, w.join(f.yes, f.no)), cond.no
		case "else":
			f := w.list(part.nodes, st)
			out, st = w.join(out, w.join(f.yes, f.no)), nil
		default: // if, elif
			cond = w.list(part.nodes, st)
		}
	}
	if len(w.scanner.read) > read && !w.gaveUp { // if [ -f X ]; then . X; fi: once a file is read, it is there
		return w.branches(n, start)
	}
	after := w.join(out, st)
	if out != nil && len(n.parts) == 2 && slices.EqualFunc(n.parts[0].nodes, stockBashrcGuard, isWritten) {
		for _, name := range []string{"TMOUT", "!TMOUT"} {
			after = w.store(after, name, w.lookup(out, name))
		}
	}
	return after
}

// isWritten reports whether a node is the command text.
func isWritten(n *shellNode, text string) bool {
	var words []string
	for _, word := range n.cmd.words {
		words = append(words, word.raw)
	}
	return strings.Join(words, " ") == text
}

func (w *pathWalk) cases(n *shellNode, st *shellState) (out *shellState) {
	if texts := w.lookup(st, "PATH"); len(texts) > 1 && pathWordRe.MatchString(n.subject.raw) {
		for _, text := range texts { // each takes the branch that it matches
			out = w.join(out, w.cases(n, w.store(st, "PATH", shellTexts{text})))
		}
		return out
	}
	flags := isShellFlags(n.subject.text)
	subject := w.expand(&st, n.subject.raw, false)
	var before *shellState // the branch before goes on to this one
	for _, part := range n.parts {
		match := fails
		for _, p := range part.patterns {
			t := unsure
			switch {
			case p.raw == "*" || flags && matchesI(p):
				t = holds
			case !flags:
				t = w.match(st, p.raw, subject)
			}
			if t == holds || match == holds {
				match = holds
			} else if t == unsure {
				match = unsure
			}
		}
		in := before
		if match != fails {
			in = w.join(in, st)
		}
		if match == holds {
			st = nil
		}
		f := w.list(part.nodes, in)
		done := w.join(f.yes, f.no)
		if before = nil; part.goesOn {
			before, st = done, w.join(st, done)
		} else {
			out = w.join(out, done)
		}
	}
	return w.join(out, st)
}

func (w *pathWalk) loop(n *shellNode, st *shellState) *shellState {
	var head, body []*shellNode
	for _, part := range n.parts {
		if part.word == "do" {
			body = part.nodes
		} else {
			head = part.nodes
		}
	}
	outer := w.breaks
	w.breaks = &shellFlow{}
	defer func() { w.breaks, w.words = outer, nil }()
	round := func(st *shellState) *shellState { // the body, once
		f := w.list(body, st)
		next := w.join(w.join(f.yes, f.no), w.breaks.no)
		w.breaks.no = nil
		return next
	}
	words := []shellWord{{}}
	if len(head) > 0 && len(head[0].cmd.words) > 0 {
		words = head[0].cmd.words
	}
	name := words[0].text
	if (name == "for" || name == "select") && len(words) > 1 && words[1].raw != "((" {
		items, exact := w.items(n, words, &st)
		single := len(words) > 2 && slices.Equal(w.lookup(st, "IFS"), shellTexts{" \t\n"}) && !slices.ContainsFunc(words[min(2, len(words)):], func(word shellWord) bool {
			return hasGlob(word.raw) || skipExpansion(word.raw) < len(word.raw) && strings.ContainsAny(word.raw, `"'\`)
		})
		listed := slices.ContainsFunc(words, func(word shellWord) bool { _, ok := w.arrayItems(st, word.raw); return ok })
		before := st
		for k := 0; k < len(items); k++ {
			if st == nil || w.gaveUp {
				break
			}
			next := w.set(st, words[1].text, shellTexts{items[k]}, "$"+words[1].text)
			w.words = map[string]bool{words[1].text: single}
			next = round(next)
			if !exact || name == "select" { // it may run any number of times
				if next != nil {
					next = w.join(next, round(next))
				}
				next = w.join(st, next)
			}
			st = next
			if listed && !exact && st != nil && k == len(items)-1 { // again, until nothing changes: each may run after any other
				st = w.set(w.store(st, "PATH", coarser(w.lookup(st, "PATH"))), words[1].text, shellTexts{lostText}, "")
				if !w.same(st, before) {
					before, k = st, -1
				}
			}
		}
		return w.join(st, w.breaks.yes)
	}
	if name == "for" { // for (( ))
		head = nil
		if len(words) > 2 {
			st = w.fill("((", words[2:], st)
		}
	}
	var out *shellState
	for run := 0; st != nil && !w.gaveUp; run++ {
		cond := either(st)
		if len(head) > 0 {
			cond = w.list(head, st)
		}
		if n.subject.raw == "until" {
			cond.yes, cond.no = cond.no, cond.yes
		}
		out = w.join(out, cond.no)
		next := round(cond.yes)
		if next == nil {
			break
		}
		if cond.no != nil { // it may end after any round: what matters are the kinds of entries
			next = w.join(st, w.store(next, "PATH", coarser(w.lookup(next, "PATH"))))
		}
		if run >= maxLoopRuns { // what still changes may be anything
			for name, texts := range next.vars {
				if slices.Equal(texts, w.lookup(st, name)) {
					continue
				}
				if name == "PATH" {
					next = w.setPath(next, shellTexts{lostText}, "")
				} else {
					next = w.store(next, name, shellTexts{lostText})
				}
			}
		}
		if w.same(next, st) {
			break
		}
		if run == 2*maxLoopRuns {
			w.scanner.unread("PATH", w.at)
			break
		}
		st = next
	}
	return w.join(out, w.breaks.yes)
}

// items returns what a for loop goes over, exact when that is each of them once.
func (w *pathWalk) items(n *shellNode, words []shellWord, st **shellState) (items []string, exact bool) {
	if files, ok := w.scanner.loops[n.src]; ok && slices.ContainsFunc(words, func(word shellWord) bool { return mentionsProfileD(word.raw) }) {
		for _, f := range files {
			items = append(items, plainText(f))
		}
		return items, true
	}
	list := []shellWord{{raw: `"$@"`}}
	if len(words) > 2 {
		list = words[3:]
	}
	listed, exact := w.fields(st, list)
	for _, texts := range listed {
		if len(texts) != 1 || strings.ContainsAny(texts[0], unknownBytes) {
			exact = false
		}
		items = append(items, texts...)
	}
	if !exact { // the same file may be listed twice
		items = slices.Compact(slices.Sorted(slices.Values(items)))
	}
	return items, exact
}

// fields returns the arguments that words give a command, exact unless there
// may be another number of them.
func (w *pathWalk) fields(st **shellState, words []shellWord) (out []shellTexts, exact bool) {
	exact = true
	for _, word := range words {
		if shellAllArgsRe.MatchString(word.raw) {
			n, ok := known(w.lookup(*st, "#")[0])
			count, err := strconv.Atoi(n)
			ok = ok && err == nil && len(w.lookup(*st, "#")) == 1
			var list []shellTexts
			for k := 1; ok && k <= count; k++ {
				texts := w.lookup(*st, strconv.Itoa(k))
				if list = append(list, texts); word.raw[0] == '$' { // it is split again
					ok = slices.Equal(w.lookup(*st, "IFS"), shellTexts{" \t\n"}) && !slices.ContainsFunc(texts, func(text string) bool {
						return hasText(text) != holds || strings.ContainsAny(text, " \t\n*?[")
					})
				}
			}
			if !ok {
				list, exact = []shellTexts{{lostText}}, false
			}
			out = append(out, list...)
			continue
		}
		if word.raw == stockListing {
			dir := w.lookup(*st, "BASH_COMPLETION_COMPAT_DIR")
			if names, ok := w.glob(dir[0] + "/*"); ok && len(dir) == 1 {
				for _, name := range names {
					out = append(out, shellTexts{path.Base(name)})
				}
				continue
			}
		}
		if items, ok := w.arrayItems(*st, word.raw); ok {
			for _, item := range items {
				out = append(out, shellTexts{item})
			}
			exact = exact && items[0][:1] != "/" // a find lists them in any order
			continue
		}
		if anyArgsRe.MatchString(word.raw) {
			w.expand(st, word.raw, false)
			out, exact = append(out, shellTexts{lostText}), false
			continue
		}
		texts := w.expand(st, word.raw, false)
		written := !strings.ContainsAny(word.raw, "$`") // no name in it holds the value of a variable
		if written {
			w.scanner.shown[texts[0]] = true
		}
		if hasGlob(word.raw) && len(texts) == 1 && !hasBrace(word.raw) {
			if names, ok := w.glob(texts[0]); ok {
				for _, name := range names {
					w.scanner.shown[name] = w.scanner.shown[name] || written || homeRe.ReplaceAllString(word.raw, "") == strings.TrimPrefix(texts[0], "/root")
					out = append(out, shellTexts{name})
				}
				continue
			}
		}
		if strings.ContainsAny(word.raw, `"'`) && !hasGlob(word.raw) {
			out = append(out, texts)
			continue
		}
		for k, text := range texts { // the names of files that a pattern matches
			if at := strings.IndexAny(text, "*?["); at >= 0 {
				texts = slices.Clone(texts)
				switch texts[k], exact = text[:at]+unknownText, false; {
				case strings.ContainsAny(text, ": \t\n"):
					texts[k] = lostText
				case at == 0:
					texts[k] = pieceText
				}
			}
		}
		if hasBrace(word.raw) && strings.Contains(word.raw, ",") { // {a,b}
			out, exact = append(out, shellTexts{lostText}), false
			continue
		}
		if !strings.Contains(word.raw, "$") {
			out = append(out, texts)
			continue
		}
		// An expansion without quotes is split into words.
		ifs := w.lookup(*st, "IFS")
		if slices.Equal(ifs, shellTexts{unsetText}) {
			ifs = shellTexts{" \t\n"}
		}
		one, ok := known(texts[0])
		switch {
		case slices.Equal(ifs, shellTexts{":"}) && len(texts) == 1:
			list := strings.Split(texts[0], ":")
			if hasText(list[len(list)-1]) == fails {
				list = list[:len(list)-1]
			}
			for _, entry := range list {
				exact = exact && !strings.ContainsAny(entry, systemDirs+unknownBytes)
				out = append(out, shellTexts{entry})
			}
		case !slices.Equal(ifs, shellTexts{" \t\n"}) && strings.ContainsAny(strings.Join(texts, ""), ":"+unknownBytes+strings.Join(ifs, "")), len(texts) > 1 && strings.ContainsAny(strings.Join(texts, ""), " \t\n"):
			out, exact = append(out, shellTexts{lostText}), false
		case len(texts) == 1 && ok:
			for _, f := range strings.Fields(one) {
				out = append(out, shellTexts{f})
			}
		default:
			some := slices.DeleteFunc(slices.Clone(texts), func(text string) bool { return hasText(text) == fails }) // no text is no word
			exact = exact && len(some) == len(texts) && !slices.ContainsFunc(some, isUnknown)
			out = append(out, some)
		}
	}
	return out, exact
}

// hasBrace reports whether a word as written has a { or ( that is not of an expansion.
func hasBrace(raw string) bool {
	for i := 0; i < len(raw); {
		if n := skipQuoted(raw[i:]); n > 0 {
			i += n
			continue
		}
		if raw[i] == '{' || raw[i] == '(' {
			return true
		}
		i++
	}
	return false
}

// homeRe is the home directory at the start of a word.
var homeRe = regexp.MustCompile(`^(?:~|"?\$HOME\b"?|"?\$\{HOME\}"?)`)

// glob returns the files that a pattern matches.
func (w *pathWalk) glob(text string) ([]string, bool) {
	if pattern, ok := known(text); ok {
		return w.scanner.glob(pattern)
	}
	return nil, false
}

// expand returns the texts that a word as written may give; an assignment in it (${X:=y}) changes st.
func (w *pathWalk) expand(st **shellState, raw string, quoted bool) shellTexts {
	out := shellTexts{""}
	var literal strings.Builder
	afterPath := false // $PATH is just before
	add := func(texts shellTexts, isPath bool) {
		if literal.Len() > 0 {
			out = w.concat(out, shellTexts{plainText(literal.String())})
			literal.Reset()
			afterPath = false
		}
		// What is not known next to $PATH may end or start with a ":", unlike next to a directory: the entry gets both.
		if isPath {
			out = slices.Clone(out)
			for k := range out {
				if strings.HasSuffix(out[k], unknownText) {
					out[k] += systemDirs
				}
			}
		} else if afterPath {
			texts = slices.Clone(texts)
			for k := range texts {
				if strings.HasPrefix(texts[k], unknownText) {
					texts[k] = systemDirs + texts[k]
				}
			}
		}
		if texts != nil {
			out = w.concat(out, texts)
			afterPath = isPath
		}
	}
	if w.spend(4 * len(raw)); w.gaveUp { // each level of a ${a:-${b:-...}} reads the rest a few times
		return shellTexts{unknownText}
	}
	home := true // a ~ here is a home directory
	for i := 0; i < len(raw); {
		rest, c, start := raw[i:], raw[i], home
		home = false
		switch {
		case c == '\\':
			if i+1 < len(raw) && raw[i+1] != '\n' {
				if quoted && strings.IndexByte("\"\\$`", raw[i+1]) < 0 {
					literal.WriteByte('\\')
				}
				literal.WriteByte(raw[i+1])
			}
			i += 2
		case c == '"':
			quoted = !quoted
			i++
		case c == '\'' && !quoted:
			text, _, _ := strings.Cut(rest[1:], "'")
			literal.WriteString(text)
			i += len(text) + 2
		case strings.HasPrefix(rest, "$'") && !quoted:
			n := skipANSIQuote(rest)
			if text := strings.TrimSuffix(rest[2:n], "'"); strings.Contains(text, `\`) && text != `\n` {
				add(shellTexts{lostText}, false)
			} else {
				literal.WriteString(strings.Replace(text, `\n`, "\n", 1))
			}
			i += n
		case strings.HasPrefix(rest, "${"):
			n := skipExpansion(rest)
			add(w.param(st, strings.TrimSuffix(rest[2:n], "}"), quoted), rest[:n] == "${PATH}")
			i += n
		case (c == '`' || c == '$' || !quoted) && skipExpansion(rest) > 0:
			n := skipExpansion(rest)
			if strings.HasPrefix(rest, "$((") {
				*st = w.fill("((", []shellWord{{text: rest[:n]}}, *st)
			}
			switch {
			case userIDRe.MatchString(rest[:n]):
				add(w.lookup(*st, "UID"), false)
			case printsColonRe.MatchString(rest[:n]): // $(echo .:/opt)/bin
				add(shellTexts{lostText}, false)
			default:
				add(shellTexts{unknownText}, false)
			}
			i += n
		case c == '$' && shellNameRe.MatchString(rest[1:]):
			name := shellNameRe.FindString(rest[1:])
			add(w.param(st, name, quoted), name == "PATH")
			i += 1 + len(name)
		case c == '~' && start && !quoted && !strings.ContainsAny(rest[:strings.IndexAny(rest+"/", "/:")], "='\"$`\\"): // else no name of a user
			user := strings.IndexAny(rest+"/", "/:")
			if user == 1 {
				add(w.lookup(*st, "HOME"), false)
			} else {
				add(shellTexts{"/" + unknownText}, false)
			}
			i += user
		default:
			literal.WriteByte(c)
			home = c == ':' && !quoted
			i++
		}
	}
	add(nil, false)
	return out
}

// param returns what ${body} gives.
func (w *pathWalk) param(st **shellState, body string, quoted bool) shellTexts {
	m := shellParamRe.FindStringSubmatch(body)
	if m == nil {
		return shellTexts{lostText}
	}
	name, op := m[1], m[2]
	if (name == "#" || name == "!") && op != "" { // a length, or another name
		return shellTexts{lostText}
	}
	var texts shellTexts
	switch {
	case name == "*" && !slices.Equal(w.lookup(*st, "IFS"), shellTexts{" \t\n"}): // what joins them
		texts = shellTexts{lostText}
	case name == "@" || name == "*":
		texts = shellTexts{""}
		list, _ := w.fields(st, []shellWord{{raw: `"$@"`}})
		for k, arg := range list {
			if k > 0 {
				texts = w.concat(texts, shellTexts{" "})
			}
			texts = w.concat(texts, arg)
		}
	case name == "BASH_VERSINFO" && op == "[0]:-0":
		return w.lookup(*st, name)
	default:
		texts = notList(w.lookup(*st, name))
	}
	if op != "" && op[0] == '[' { // one of an array
		_, op, _ = strings.Cut(op, "]")
		var some shellTexts
		for _, text := range texts {
			some = union(some, shellTexts{changed(text)})
		}
		texts = some
	}
	if op == "" {
		return texts
	}
	colon := strings.HasPrefix(op, ":")
	op = strings.TrimPrefix(op, ":")
	if op == "" {
		return shellTexts{lostText}
	}
	kind, word := op[0], op[1:]
	if len(texts) > 1 && (kind == '+' || kind == '-') && strings.Contains(word, name) {
		var out shellTexts // in ${X:+$X:} it is the same X
		for _, text := range texts {
			one := w.store(*st, name, shellTexts{text})
			if w.gaveUp {
				return shellTexts{unknownText}
			}
			out = union(out, w.param(&one, body, quoted))
		}
		return out
	}
	missing := func(text string) truth { // whether the word is used instead
		switch {
		case text == unsetText:
			return holds
		case isUnknown(text):
			return unsure
		case colon && stripMarks(text) == "":
			return holds
		}
		return fails
	}
	var out shellTexts
	switch kind {
	case '-', '=', '+', '?':
		instead := w.expand(st, word, quoted)
		for _, text := range texts {
			gone := missing(text)
			if kind == '+' {
				if gone != fails {
					out = union(out, shellTexts{""})
				}
				if gone != holds {
					out = union(out, instead)
				}
				continue
			}
			if gone != holds {
				out = union(out, shellTexts{text})
			}
			if gone != fails && kind != '?' {
				out = union(out, instead)
			}
		}
		if out == nil {
			out = shellTexts{""}
		}
		if kind == '=' && !slices.Equal(out, texts) {
			*st = w.set(*st, name, out, "${"+name+"="+"}")
		}
		return out
	}
	for _, text := range texts {
		cut, ok := "", false
		if kind == '%' && !colon {
			cut, ok = cutEnd(text, word)
		} else if op == "^^" && !colon {
			cut, ok = known(strings.ToUpper(text))
		}
		if !ok {
			cut = changed(text)
		}
		switch {
		case kind == '/' && strings.ContainsAny(word, ":$` \t\n"):
			cut = lostText
		case kind != '%' && cut == unknownText, kind == '/' && cut == "": // the name of a directory is none itself
			cut = pieceText
		}
		out = union(out, shellTexts{cut})
	}
	return out
}

// hasGlob reports whether a pattern as written has more than plain text.
func hasGlob(raw string) bool {
	for i := 0; i < len(raw); {
		if n := skipQuoted(raw[i:]); n > 0 {
			i += n
			continue
		}
		if strings.IndexByte("*?[(", raw[i]) >= 0 {
			return true
		}
		i++
	}
	return false
}

// match tells whether the subject matches a pattern as written: a text with or without a * before and after it.
func (w *pathWalk) match(st *shellState, raw string, subject shellTexts) truth {
	if hasGlob(strings.Trim(raw, "*")) && patternRe.MatchString(raw) {
		return w.matchPattern(raw, subject)
	}
	middle := strings.TrimLeft(raw, "*")
	before := middle != raw
	after := strings.HasSuffix(middle, "*") && !strings.HasSuffix(middle, `\*`)
	if after {
		middle = strings.TrimSuffix(middle, "*")
	}
	if hasGlob(middle) || st == nil {
		return unsure
	}
	texts := w.expand(&st, middle, false)
	quoted := strings.HasPrefix(middle, `"`) && skipQuoted(middle) == len(middle)
	if !quoted && strings.ContainsAny(middle, "$`") && strings.ContainsAny(strings.Join(texts, ""), `*?[(\`) { // a pattern in a variable
		return unsure
	}
	return w.compare(subject, texts, before, after)
}

// patternRe is a pattern with sets of characters and nothing to expand.
var patternRe = regexp.MustCompile(`^(?:[\w/.:*?+=@%,-]|\[[!^]?[\w/.:~+=@%,-]+\])+$`)

// matchPattern is match for those.
func (w *pathWalk) matchPattern(raw string, subject shellTexts) truth {
	w.spend(100 * len(raw))
	parts := strings.NewReplacer("[!", "[^", "[^", "[^", "*", "(?s:.*)", "?", "(?s:.)", ".", `\.`, "+", `\+`).Replace(raw)
	re, err := regexp.Compile("^(?:" + parts + ")$")
	if err != nil || len(raw) > maxTestWords {
		return unsure
	}
	var all []truth
	for _, text := range subject {
		w.spend(len(text))
		one, ok := known(text)
		switch {
		case !ok:
			return unsure
		case re.MatchString(one):
			all = append(all, holds)
		default:
			all = append(all, fails)
		}
	}
	if len(slices.Compact(all)) != 1 {
		return unsure
	}
	return all[0]
}

// compare tells whether every text of a equals (contains, with before and after) every one of b, or none does.
func (w *pathWalk) compare(a, b shellTexts, before, after bool) truth {
	result := unsure
	for k, x := range a {
		for j, y := range b {
			w.spend(len(x))
			t := compareText(x, y, before, after)
			if t == unsure || (k > 0 || j > 0) && t != result {
				return unsure
			}
			result = t
		}
	}
	return result
}

func compareText(text, part string, before, after bool) truth {
	part, ok := known(part)
	if !ok {
		return unsure
	}
	text, ok = known(strings.ReplaceAll(text, "/"+sessionText, sessionText)) // that it has a / is not known either
	contains := strings.Contains(text, part)
	switch {
	case !ok && before && after && contains:
		return holds
	case !ok && !strings.ContainsAny(text, unknownBytes) && before && after && strings.HasPrefix(part, ":") && strings.HasSuffix(part, ":") &&
		len(part) > 1 && entryKind(strings.Trim(part, ":")) != "":
		return fails // an absolute directory is not this one
	case !ok:
		return unsure
	case before && after && contains, before && !after && strings.HasSuffix(text, part), after && !before && strings.HasPrefix(text, part), text == part:
		return holds
	}
	return fails
}

// shellScope is what a condition is read with. All of its methods take nil for nothing known.
type shellScope struct {
	walk *pathWalk
	st   *shellState
}

func (s *shellScope) texts(word shellWord) shellTexts {
	st := s.st
	return s.walk.expand(&st, word.raw, false)
}

// login tells whether the shell is a login shell.
func (s *shellScope) login() truth {
	if s != nil && s.walk.noLogin {
		return fails
	}
	return holds
}

// nonEmpty tells whether a word gives any text.
func (s *shellScope) nonEmpty(word shellWord) truth {
	if s == nil {
		return unsure
	}
	var all []truth
	for _, text := range s.texts(word) {
		all = append(all, hasText(text))
	}
	if len(slices.Compact(all)) > 1 {
		return unsure
	}
	return all[0]
}

// set tells whether a variable is set, for a -v.
func (s *shellScope) set(name string) truth {
	if s == nil || identifierRe.FindString(name) != name {
		return unsure
	}
	texts := s.walk.lookup(s.st, name)
	switch missing := slices.Contains(texts, unsetText); {
	case missing && len(texts) == 1:
		return fails
	case missing || slices.ContainsFunc(texts, isUnknown):
		return unsure
	}
	return holds
}

func hasText(text string) truth {
	switch text = stripMarks(text); {
	case text == "" || text == unsetText:
		return fails
	case isUnknown(text):
		return unsure
	}
	return holds
}

// file tells whether a file test holds: it does for the files that were read.
func (s *shellScope) file(op string, word shellWord, double bool) truth {
	if s == nil {
		return unsure
	}
	texts := s.texts(word)
	name, ok := known(texts[0])
	switch {
	case !ok || len(texts) > 1:
		return unsure
	case name == "" && !double && !strings.Contains(word.raw, `"`):
		return holds // [ -d ] is a test of the text -d
	case name == "":
		return fails
	case op == "-d":
		for read := range s.walk.scanner.read {
			if strings.HasPrefix(read, strings.TrimSuffix(name, "/")+"/") {
				return holds
			}
		}
	case slices.Contains([]string{"-e", "-f", "-r", "-s"}, op) && s.walk.scanner.read[name]:
		switch {
		case s.walk.root:
			return holds
		case op == "-r":
			return s.walk.scanner.readByAll(name)
		}
		return s.walk.scanner.foundByAll(name)
	}
	return unsure
}

// compare evaluates a test with two sides.
func (s *shellScope) compare(left shellWord, op string, right shellWord, double bool) truth {
	if s == nil {
		return unsure
	}
	for _, word := range []shellWord{left, right} { // an empty word without quotes is not there
		if !double && !strings.ContainsAny(word.raw, `"'`) && s.nonEmpty(word) != holds {
			return unsure
		}
	}
	a := s.texts(left)
	switch op {
	case "=", "==", "!=":
		var t truth
		if double {
			t = s.walk.match(s.st, right.raw, a)
		} else {
			t = s.walk.compare(a, s.texts(right), false, false)
		}
		if op == "!=" {
			return t.not()
		}
		return t
	case "=~":
		if strings.HasPrefix(right.raw, `"`) && skipQuoted(right.raw) == len(right.raw) {
			return s.walk.compare(a, s.texts(right), true, true)
		}
	case "-eq", "-ne", "-lt", "-le", "-gt", "-ge":
		b := s.texts(right)
		x, okX := known(a[0])
		y, okY := known(b[0])
		n, errX := strconv.Atoi(x)
		m, errY := strconv.Atoi(y)
		if !okX || !okY || errX != nil || errY != nil || len(a) > 1 || len(b) > 1 {
			return unsure
		}
		if map[string]bool{"-eq": n == m, "-ne": n != m, "-lt": n < m, "-le": n <= m, "-gt": n > m, "-ge": n >= m}[op] {
			return holds
		}
		return fails
	}
	return unsure
}

// refine returns st where a test came out as t, nil when it cannot: after
// [ -n "$X" ], X is not empty. Of each variable in the test, it keeps the texts
// with which the test may come out so.
func (w *pathWalk) refine(st *shellState, words []shellWord, t truth) *shellState {
	var names []string
	for k, word := range words {
		for _, m := range variableNameRe.FindAllStringSubmatch(word.raw, -1) {
			names = append(names, m[1])
		}
		if k > 0 && words[k-1].text == "-v" {
			names = append(names, word.text)
		}
	}
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		texts := w.lookup(st, name)
		if len(texts) < 2 {
			continue
		}
		if w.gaveUp || w.ctx.Err() != nil {
			w.gaveUp = true
			return st
		}
		var kept shellTexts
		for _, text := range texts {
			if conditionOf(words, &shellScope{w, w.store(st, name, shellTexts{text})}) != t.not() {
				kept = append(kept, text)
			}
		}
		if kept == nil {
			return nil
		}
		if len(kept) < len(texts) {
			st = w.store(st, name, kept)
		}
	}
	return st
}

// command runs a simple command.
func (w *pathWalk) command(n *shellNode, st *shellState) shellFlow {
	assigned, words, builtin := n.cmd.split()
	if len(words) == 0 {
		if len(assigned) < len(n.cmd.words) {
			return either(st)
		}
		done := true
		for _, word := range assigned {
			st = w.assign(st, word)
			done = done && word.text == word.own
		}
		if done {
			return shellFlow{yes: st}
		}
		return either(st) // the outcome is that of the $( )
	}
	name, args := words[0].text, words[1:]
	if strings.ContainsAny(name, "$`") {
		texts := w.expand(&st, words[0].raw, false)
		one, ok := known(texts[0])
		declares := func(text string) bool { return slices.Contains([]string{"local", "typeset", "declare"}, text) }
		if !slices.ContainsFunc(texts, func(text string) bool { return !declares(text) }) {
			texts = texts[:1] // in a function they do the same; cloud-init takes the one that the shell has
		}
		if !ok || len(texts) > 1 || one == "" || strings.ContainsAny(one, " \t\n") {
			return either(w.eval(words, st))
		}
		name = one
	}
	if (name == "nvm" || name == "nvm_process_parameters") && w.isFunction("nvm_change_path", st) {
		return either(st) // nvm puts a directory of its own first, in functions that go round in ways that take too long to follow
	}
	run := func(st *shellState) shellFlow { return either(w.source(args, n.cmd.here, st)) }
	switch {
	case !builtin && w.isFunction(name, st):
		run = func(st *shellState) shellFlow { return w.call(w.lookup(st, "()"+name), args, st) }
	case name == "eval":
		run = func(st *shellState) shellFlow {
			return either(w.eval(append(slices.Clone(args), n.cmd.here...), st))
		}
	case name != "." && name != "source":
		if list, ok := w.readList(assigned, args, n.cmd.here, st); ok && name == "read" {
			return either(w.set(st, args[1].raw, shellTexts{list}, ""))
		}
		return w.builtin(name, assigned, args, st)
	}
	before, saved := st, map[string]shellTexts{} // the variables set for it alone
	for _, word := range assigned {
		switch m := shellAssignRe.FindStringSubmatch(word.raw); m[1] {
		case "PATH":
			w.scanner.unread("PATH", w.at) // it may be kept in another variable
		case "TMOUT": // what runs may keep it, or lose what it sets itself
			saved["TMOUT"] = shellTexts{lostText}
			st = w.assign(st, word)
		default:
			saved[m[1]] = w.lookup(before, m[1])
			st = w.assign(st, word)
		}
	}
	f := run(st)
	if len(saved) > 0 {
		f = shellFlow{w.leaveCall(f.yes, before, saved), w.leaveCall(f.no, before, saved)}
	}
	return f
}

// builtin runs a builtin, or a program, which changes nothing here.
func (w *pathWalk) builtin(name string, assigned, args []shellWord, st *shellState) shellFlow {
	for _, word := range args {
		if strings.Contains(word.raw, "$((") { // it may set a variable
			w.expand(&st, word.raw, false)
		}
	}
	switch name {
	case "exec": // the program gets the variables set before it
		session := st
		for _, word := range assigned {
			session = w.assign(session, word)
		}
		if slices.ContainsFunc(args, func(word shellWord) bool { return setsPathRe.MatchString(word.raw) }) {
			session = w.setPath(session, shellTexts{lostText}, "")
		}
		if f := w.leave(name, args, session); f.yes == nil {
			return f
		}
		return shellFlow{yes: st}
	case "return", "exit", "break", "continue":
		return w.leave(name, args, st)
	case "export", "readonly", "declare", "typeset", "local":
		for _, word := range assigned {
			if strings.HasPrefix(word.text, "PATH") {
				st = w.setPath(st, shellTexts{lostText}, "")
			}
		}
		return either(w.declare(name, args, st))
	case "unset":
		return either(w.unset(args, st))
	case "shift":
		return either(w.shift(args, st))
	case "set":
		return either(w.setOptions(args, st))
	case ":":
		for _, word := range args {
			w.expand(&st, word.raw, false)
		}
		return shellFlow{yes: st}
	case "[", "[[", "test":
		return w.test(append([]shellWord{{raw: name, text: name}}, args...), st)
	case "alias", "trap": // text that the shell may run later
		if name == "alias" && len(args) == 1 && !strings.Contains(args[0].raw, "=") { // alias g && unalias g
			key := "=" + args[0].text
			if texts := w.lookup(st, key); !slices.Equal(texts, shellTexts{unsetText}) {
				f := shellFlow{yes: w.store(st, key, slices.DeleteFunc(slices.Clone(texts), func(text string) bool { return text == unsetText }))}
				if slices.Contains(texts, unsetText) {
					f.no = w.store(st, key, shellTexts{unsetText})
				}
				return f
			}
		}
		for _, word := range args {
			text := word.text
			if name == "alias" {
				raws, ok := expandBraces(word.raw)
				if !ok {
					st = w.aliasStart(st, "")
				}
				for _, raw := range raws {
					st = w.alias(st, w.expand(&st, raw, false), true, w.oneName(st, raw))
				}
				var alias string
				alias, text, _ = strings.Cut(text, "=")
				if first := strings.Fields(text + " x")[0]; slices.Contains(changesShell, first) || w.isFunction(first, st) {
					st = w.store(st, "()"+alias, shellTexts{unknownText})
				}
			}
			if storedSetsPath(text) {
				w.scanner.unread("PATH", w.at)
			}
		}
		return either(st)
	case "unalias":
		if slices.ContainsFunc(args, func(word shellWord) bool { return word.text == "-a" }) {
			st = w.store(st, "=", nil)
			maps.DeleteFunc(st.vars, func(key string, _ shellTexts) bool { return strings.HasPrefix(key, "=") })
		}
		names, _ := w.fields(&st, args)
		for _, texts := range names {
			st = w.alias(st, texts, false, true)
		}
		return either(st)
	case "shopt":
		if slices.ContainsFunc(args, func(word shellWord) bool { return word.text == "nocasematch" }) {
			w.scanner.unread("PATH", w.at)
		}
		if len(args) > 1 && slices.ContainsFunc(args[1:], func(word shellWord) bool { return word.text == "expand_aliases" }) {
			switch args[0].text {
			case "-u":
				st = w.store(st, "+=", shellTexts{"off"})
			case "-s":
				st = w.store(st, "+=", shellTexts{unsetText})
			}
		}
	case "read", "mapfile", "readarray", "getopts", "printf", "let", "((":
		return either(w.fill(name, args, st))
	}
	switch conditionOf(append([]shellWord{{raw: name, text: name}}, args...), &shellScope{w, st}) {
	case holds:
		return shellFlow{yes: st}
	case fails:
		return shellFlow{no: st}
	default:
		return either(st)
	}
}

func (w *pathWalk) test(words []shellWord, st *shellState) shellFlow {
	switch conditionOf(words, &shellScope{w, st}) {
	case holds:
		return shellFlow{yes: st}
	case fails:
		return shellFlow{no: st}
	default:
		return shellFlow{w.refine(st, words, holds), w.refine(st, words, fails)}
	}
}

// storedSetsPath reports whether text sets PATH once the shell runs it, not only for a program that it starts.
func storedSetsPath(text string) bool {
	if !setsPathRe.MatchString(text) {
		return false
	}
	sets, functions := anyCommand(text, func(assigned, words []shellWord) bool {
		if len(words) > 0 {
			if !slices.Contains([]string{"export", "readonly", "declare", "typeset", "eval"}, words[0].text) {
				return false
			}
			assigned = append(slices.Clip(assigned), words[1:]...)
		}
		return slices.ContainsFunc(assigned, func(word shellWord) bool { return setsPathRe.MatchString(word.text) })
	})
	return sets || functions != nil
}

// anyCommand reports whether f holds for a command that runs with text, or text
// cannot be read. It returns the functions that text defines too.
func anyCommand(text string, f func(assigned, words []shellWord) bool) (found bool, functions []string) {
	left := maxTestWords
	var r *shellReader
	r = newShellReader(func(cmd shellCommand) {
		if !r.within(func(b shellBlock) bool { return b.function != "" }) {
			assigned, words, _ := cmd.split()
			found = found || f(assigned, words)
		}
	}, func(name string) { functions = append(functions, name) }, &left)
	r.line(text)
	return found || r.confused || left < 0, functions
}

// assign runs NAME=value or NAME+=value.
func (w *pathWalk) assign(st *shellState, word shellWord) *shellState {
	m := shellAssignRe.FindStringSubmatch(word.text)
	if m == nil {
		return st
	}
	var texts shellTexts
	if raw := shellAssignRe.FindStringSubmatch(word.raw); raw != nil {
		texts = w.expand(&st, raw[4], false)
	} else { // the name is inside the quotes
		for _, text := range w.expand(&st, word.raw, false) {
			_, value, _ := strings.Cut(text, "=")
			texts = append(texts, value)
		}
	}
	switch {
	case m[1] == "BASH_ALIASES":
		raw := shellAssignRe.FindStringSubmatch(word.raw)
		if raw == nil || m[2] == "" || m[3] != "" {
			return w.aliasStart(st, "")
		}
		return w.alias(st, w.concat(w.concat(w.expand(&st, raw[2][1:len(raw[2])-1], false), shellTexts{"="}), texts), true, true)
	case m[2]+m[3] == "" && strings.HasPrefix(word.raw, m[1]+"=("):
		texts = shellTexts{w.findList(st, word.raw[len(m[1])+1:])}
	case m[2]+m[3] == "" && readFileRe.MatchString(strings.TrimPrefix(word.raw, m[1]+"=")):
		texts = shellTexts{w.content(st, word.raw[len(m[1])+1:])}
	case m[2] != "" || strings.HasPrefix(m[4], "("): // an array
		texts = shellTexts{lostText}
	case m[3] != "":
		texts = w.concat(w.param(&st, m[1], true), texts)
	}
	return w.set(st, m[1], texts, writtenPath(m))
}

// writtenPath is the value of an assignment that shellAssignRe matched, as written.
func writtenPath(m []string) string {
	if m[3] != "" {
		return "$PATH" + withoutCommands(m[4])
	}
	return withoutCommands(m[4])
}

// withoutCommands returns text as written, without the commands in it: they may hold secrets.
func withoutCommands(text string) string {
	var out strings.Builder
	for i := 0; i < len(text); {
		n := max(skipExpansion(text[i:]), 1)
		switch part := text[i : i+n]; {
		case n > 1 && isSubstitution(part):
			out.WriteString("$(...)")
		case strings.Contains(part, "$(") || strings.Contains(part, "`") || strings.Contains(part, "<(") || strings.Contains(part, ">("):
			out.WriteString("${...}")
		default:
			out.WriteString(part)
		}
		i += n
	}
	return out.String()
}

func (w *pathWalk) declare(name string, args []shellWord, st *shellState) *shellState {
	readonly, exports, array := name == "readonly", name == "export", false
	global := readonly || exports
	for _, word := range args {
		if strings.HasPrefix(word.text, "-") {
			if strings.ContainsAny(word.text, "fF") {
				return st // functions
			}
			readonly = readonly || strings.Contains(word.text, "r")
			if name != "export" && strings.Contains(word.text, "n") { // another name for a variable
				w.scanner.unread("PATH", w.at)
				return st
			}
			array = array || strings.ContainsAny(word.text, "aA")
			global = global || strings.Contains(word.text, "g")
			exports = exports && word.text != "-n" || strings.Contains(word.text, "x")
			continue
		}
		m := shellAssignRe.FindStringSubmatch(word.text)
		if names, assigned := braceNames(word.raw); assigned || !global && w.locals != nil {
			for _, name := range names {
				st = w.set(st, name, shellTexts{lostText}, "")
			}
		}
		if after := w.exportNamed(word, st); after != nil && name == "export" && exports {
			st = after
			continue
		}
		if m == nil && strings.ContainsAny(word.text, "$`") { // the name is in a variable
			st = w.eval([]shellWord{word}, st)
			continue
		}
		variable := word.text
		if m != nil {
			variable = m[1]
		}
		if _, saved := w.locals[variable]; !global && !saved && w.locals != nil {
			w.locals[variable], w.locals["!"+variable] = w.lookup(st, variable), w.lookup(st, "!"+variable)
			if m == nil {
				st = w.set(st, variable, shellTexts{unsetText}, "")
			}
		}
		if exports && identifierRe.FindString(variable) == variable {
			st = w.store(st, "+"+variable, shellTexts{"exported"})
		}
		switch {
		case m != nil && array:
			st = w.set(st, variable, shellTexts{lostText}, "")
		case m != nil:
			st = w.assign(st, word)
		}
		if readonly && identifierRe.FindString(variable) == variable {
			st = w.store(st, "!"+variable, shellTexts{"readonly"})
		}
	}
	return st
}

// names returns the variables that a word names, for a command that sets them.
// One that is not known may be PATH or TMOUT, unless it starts with something else.
func (w *pathWalk) names(word shellWord, st *shellState) ([]string, *shellState) {
	at := strings.IndexAny(word.text, "$`")
	if at < 0 || !slices.Contains([]string{"", "P", "PA", "PAT", "PATH", "T", "TM", "TMO", "TMOU", "TMOUT"}, word.text[:at]) {
		return []string{word.text}, st
	}
	var names []string
	list, exact := w.fields(&st, []shellWord{word})
	for _, texts := range list {
		name, ok := known(texts[0])
		names, exact = append(names, name), exact && ok && len(texts) == 1
	}
	if exact {
		return names, st
	}
	if word.text[0] == 'T' {
		return nil, w.set(st, "TMOUT", shellTexts{lostText}, "")
	}
	return nil, opaque(w.lose(st))
}

// expandBraces returns what the shell makes of a word with names in braces: a and b of {a,b}. It reports false when it
// does not read them: {a..z}, or too many.
func expandBraces(raw string) (words []string, ok bool) {
	for i := 0; i < len(raw); i += max(skipQuoted(raw[i:]), 1) {
		if raw[i] != '{' || skipQuoted(raw[i:]) > 0 {
			continue
		}
		if len(raw) > maxExpansions {
			return nil, false
		}
		end := i + skipNested(raw[i:], 1, '{', '}')
		if skipNested(raw[i:]+"x", 1, '{', '}') > end-i { // it is not closed
			continue
		}
		var parts []string
		for k, from, depth := i+1, i+1, 0; k < end; {
			n := skipQuoted(raw[k:end])
			switch {
			case n > 0:
				k += n
				continue
			case raw[k] == '{':
				depth++
			case raw[k] == '}' && depth > 0:
				depth--
			case (raw[k] == ',' || k == end-1) && depth == 0:
				parts = append(parts, raw[from:k])
				from = k + 1
			}
			k++
		}
		if len(parts) < 2 {
			if strings.Contains(raw[i:end], "..") {
				return nil, false
			}
			continue
		}
		for _, part := range parts {
			if len(words) > maxExpansions {
				return nil, false
			}
			more, ok := expandBraces(raw[:i] + part + raw[end:])
			if !ok {
				return nil, false
			}
			words = append(words, more...)
		}
		return words, true
	}
	return []string{raw}, true
}

// braceNames tells whether the names that a word has in braces, {TMOUT,X} or TMOU{T,X}, may be TMOUT and PATH, and
// whether they are given a value.
func braceNames(raw string) (names []string, assigned bool) {
	if !hasBrace(raw) || !strings.Contains(raw, ",") || shellAssignRe.MatchString(raw) {
		return nil, false
	}
	words, ok := expandBraces(raw)
	if !ok {
		return []string{"TMOUT", "PATH"}, true
	}
	for _, word := range words {
		w, _ := readShellWord(word, commandStop)
		name, _, sets := strings.Cut(w.text, "=")
		assigned = assigned || sets
		for _, one := range []string{"TMOUT", "PATH"} {
			if (name == one || strings.ContainsAny(name, "$`")) && !slices.Contains(names, one) {
				names = append(names, one)
			}
		}
	}
	return names, assigned
}

func (w *pathWalk) unset(args []shellWord, st *shellState) *shellState {
	functions := false
	for _, word := range args {
		switch name := word.text; {
		case strings.HasPrefix(name, "-"):
			functions = strings.Contains(name, "f")
		case functions:
			st = w.store(st, "()"+name, shellTexts{unsetText})
		default:
			names, _ := braceNames(word.raw)
			for _, name := range names {
				st = w.set(st, name, shellTexts{lostText}, "")
			}
			names, st = w.names(word, st)
			for _, name := range names {
				st = w.set(st, name, shellTexts{unsetText}, "")
			}
		}
	}
	return st
}

// setOptions runs set: options, then what the arguments become.
func (w *pathWalk) setOptions(args []shellWord, st *shellState) *shellState {
	for k := 0; k < len(args); k++ {
		option := args[k].text
		if option == "--" || option == "-" {
			if option == "-" && k == len(args)-1 {
				return st
			}
			list, exact := w.fields(&st, args[k+1:])
			return w.positional(st, list, exact)
		}
		if len(option) < 2 || option[0] != '-' && option[0] != '+' {
			list, exact := w.fields(&st, args[k:])
			return w.positional(st, list, exact)
		}
		all := strings.Contains(option, "a")
		if strings.HasSuffix(option, "o") && k+1 < len(args) {
			k++
			all = all || args[k].text == "allexport"
		}
		if all && option[0] == '-' {
			st = w.store(st, "+*", shellTexts{"exported"})
		} else if all {
			st = w.store(st, "+*", shellTexts{unsetText})
		}
	}
	return st
}

// positional returns st with the arguments of a function, or of set. When they
// are not exact, each may be in the place of another.
func (w *pathWalk) positional(st *shellState, args []shellTexts, exact bool) *shellState {
	w.spend(len(st.vars) + len(args))
	out := *st
	out.vars = make(map[string]shellTexts, len(st.vars)+len(args)+1)
	for name, texts := range st.vars {
		if !positionalRe.MatchString(name) {
			out.vars[name] = texts
		}
	}
	every := shellTexts{unsetText}
	for _, texts := range args {
		every = union(every, texts)
	}
	if slices.ContainsFunc(every, func(text string) bool { return strings.ContainsAny(text, unknownBytes+systemDirs) }) {
		every = shellTexts{lostText}
	}
	for k, texts := range args {
		if !exact {
			texts = every
		}
		out.vars[strconv.Itoa(k+1)] = texts
	}
	out.vars["#"] = shellTexts{strconv.Itoa(len(args))}
	if !exact {
		out.vars["#"] = shellTexts{unknownText}
	}
	return &out
}

func (w *pathWalk) shift(args []shellWord, st *shellState) *shellState {
	by := 1
	if len(args) > 0 {
		n, err := strconv.Atoi(args[0].text)
		if err != nil || n < 0 {
			return st
		}
		by = n
	}
	if list, exact := w.fields(&st, []shellWord{{raw: `"$@"`}}); by <= len(list) {
		return w.positional(st, list[by:], exact)
	}
	return st
}

// leave runs a command after which the shell does not go on to the next one.
func (w *pathWalk) leave(name string, args []shellWord, st *shellState) shellFlow {
	switch name {
	case "exec":
		if !slices.ContainsFunc(args, func(word shellWord) bool { return !strings.HasPrefix(word.text, "-") }) {
			return shellFlow{yes: st} // only redirections
		}
		w.ended = w.join(w.ended, st)
	case "return":
		if w.returns == nil {
			return either(st)
		}
		f := either(st)
		if len(args) > 0 {
			if n, err := strconv.Atoi(args[0].text); err == nil && n&255 == 0 {
				f.no = nil
			} else if err == nil {
				f.yes = nil
			}
		}
		w.returns.yes, w.returns.no = w.join(w.returns.yes, f.yes), w.join(w.returns.no, f.no)
	case "break", "continue":
		if len(args) > 0 && args[0].text != "1" { // out of more than one loop
			w.scanner.unread("PATH", w.at)
		}
		switch {
		case w.breaks == nil:
			return either(st)
		case name == "break":
			w.breaks.yes = w.join(w.breaks.yes, st)
		default:
			w.breaks.no = w.join(w.breaks.no, st)
		}
	}
	return shellFlow{}
}

// call runs a function: one of the bodies it may have.
func (w *pathWalk) call(bodies shellTexts, args []shellWord, st *shellState) (out shellFlow) {
	values, exact := w.fields(&st, args)
	for _, id := range bodies {
		k, err := strconv.Atoi(id)
		switch {
		case id == unsetText: // no function here
			out = shellFlow{out.yes, w.join(out.no, st)}
			continue
		case err == nil && inChild(w.bodies[k]):
			out = shellFlow{w.join(out.yes, st), w.join(out.no, st)}
			continue
		case err != nil || w.depth >= maxShellCalls || w.bodies[k].kind != "{": // an alias, or a function that is not followed
			w.notNamed()
			st := opaque(w.lose(st))
			out = shellFlow{w.join(out.yes, st), w.join(out.no, st)}
			continue
		}
		body := w.bodies[k]
		locals, breaks, inCall := w.locals, w.breaks, w.inCall
		w.locals, w.breaks, w.inCall = map[string]shellTexts{}, nil, true
		f := w.enter(func() shellFlow { return w.list(body.parts[0].nodes, w.positional(st, values, exact)) })
		saved := w.locals
		w.locals, w.breaks, w.inCall = locals, breaks, inCall
		f.yes, f.no = w.leaveCall(f.yes, st, saved), w.leaveCall(f.no, st, saved)
		if body.cmd.mayFail {
			f.no = w.join(f.no, st)
		}
		out = shellFlow{w.join(out.yes, f.yes), w.join(out.no, f.no)}
	}
	return out
}

// inChild reports whether the body of a function is a subshell, which changes nothing here. One that starts with
// another may be a (( )), which does.
func inChild(body *shellNode) bool {
	return body.kind == "(" && len(body.parts[0].nodes) > 0 && body.parts[0].nodes[0].kind != "("
}

// leaveCall gives st the arguments and local variables that were there before the call.
func (w *pathWalk) leaveCall(st, before *shellState, locals map[string]shellTexts) *shellState {
	if st == nil {
		return nil
	}
	w.words = nil
	w.spend(len(st.vars))
	out := *st
	out.vars = make(map[string]shellTexts, len(st.vars))
	for name, texts := range st.vars {
		if !positionalRe.MatchString(name) {
			out.vars[name] = texts
		}
	}
	for name, texts := range before.vars {
		if positionalRe.MatchString(name) {
			out.vars[name] = texts
		}
	}
	for name, texts := range locals {
		out.vars[name] = texts
	}
	return &out
}

func opaque(st *shellState) *shellState {
	out := *st
	out.opaque, out.vars = true, maps.Clone(st.vars)
	for name, texts := range st.vars {
		out.vars[name] = notList(texts)
	}
	return &out
}

// evalSets reports whether text may set PATH once it is run, and TMOUT: it says so,
// the name it sets is not known, or it runs a file or a function. The functions
// that it defines are not followed.
func (w *pathWalk) evalSets(text string, st *shellState) (setsPath, setsTMOUT bool, after *shellState) {
	own := map[string]bool{}
	for _, m := range setNameRe.FindAllStringSubmatch(text, -1) {
		own[m[1]+m[2]+m[3]] = true
	}
	setsAny, functions := anyCommand(text, func(_, words []shellWord) bool {
		if len(words) > 0 && (words[0].text == "alias" || words[0].text == "unalias") {
			for _, word := range words[1:] {
				st = w.alias(st, w.expand(&st, word.raw, false), words[0].text == "alias", false)
			}
		}
		if len(words) > 0 && slices.Contains([]string{"export", "readonly", "declare", "typeset", "unset", "read", "printf"}, words[0].text) {
			args := words[1:]
			if words[0].text == "printf" { // only -v names a variable
				switch {
				case len(args) > 1 && args[0].text == "-v":
					args = args[1:2]
				case len(args) > 0 && strings.HasPrefix(args[0].text, "-v"):
					args = []shellWord{{raw: args[0].raw, text: args[0].text[2:]}}
				default:
					return false
				}
			}
			for _, word := range args {
				names := shellTexts{word.text}
				switch m := expandedNameRe.FindStringSubmatch(word.text); {
				case m != nil && (own[m[1]] || own["read"]): // the text sets it first
					names = shellTexts{unknownText}
				case strings.ContainsAny(word.text, "$`"): // what the eval runs expands it
					names = w.expand(&st, word.raw, false)
				}
				if !strings.Contains(word.raw, `"`) {
					names = strings.Fields(strings.Join(names, " "))
				}
				for _, text := range names {
					name, _, assigned := strings.Cut(text, "=")
					unknown := strings.ContainsAny(name, unknownBytes)
					sets := unknown || assigned || slices.Contains([]string{"unset", "read", "printf"}, words[0].text)
					setsPath, setsTMOUT = setsPath || sets && (unknown || name == "PATH"), setsTMOUT || sets && (unknown || name == "TMOUT")
				}
			}
		}
		return len(words) > 0 && (words[0].text == "." || words[0].text == "source" || strings.ContainsAny(words[0].text, "$`") || w.isFunction(words[0].text, st))
	})
	for _, name := range functions {
		st = w.store(st, "()"+name, shellTexts{unknownText})
	}
	setsAny = setsAny || unknownNameRe.MatchString(text)
	return setsPath || setsAny || setsPathRe.MatchString(text), setsTMOUT || setsAny || textSetsTMOUTRe.MatchString(text), st
}

func (w *pathWalk) isFunction(name string, st *shellState) bool {
	return !slices.Equal(w.lookup(st, "()"+name), shellTexts{unsetText})
}

// eval runs text that is not followed: PATH is unknown after it when the text names it.
func (w *pathWalk) eval(words []shellWord, st *shellState) *shellState {
	if w.modules != nil && modulesAutoinit[w.reading] != "" && len(words) == 1 && slices.Contains(modulesEvals, words[0].raw) {
		w.modules(w.at)
		return opaque(st)
	}
	stock := len(words) == 1 && (stockEvalRe.MatchString(words[0].text) || words[0].text == stockEval)
	for _, word := range words {
		sets := setsPathRe.MatchString(word.own) || printsPathRe.MatchString(word.text)
		for _, text := range w.expand(&st, word.raw, false) {
			if !stock && (strings.ContainsAny(text, unknownBytes) || textSourcesRe.MatchString(text) || textNamedCommandRe.MatchString(text) || slices.ContainsFunc(strings.FieldsFunc(text, notInName), func(name string) bool {
				return name == "umask" || w.isFunction(name, st)
			})) {
				w.notNamed()
			}
			var one, setsTMOUT bool
			if one, setsTMOUT, st = w.evalSets(text, st); setsTMOUT {
				st = w.set(st, "TMOUT", shellTexts{lostText}, "")
			}
			sets = sets || one
		}
		if sets {
			st = w.setPath(st, shellTexts{lostText}, "")
		}
	}
	if stock {
		return st
	}
	return opaque(st)
}

// source runs the files that a word names. One whose name is not known may do
// anything to PATH; one in the home directory of a user whom the shell may be of
// is that user's own, as the startup files there are.
func (w *pathWalk) source(args, here []shellWord, st *shellState) *shellState {
	if len(args) == 0 {
		return st
	}
	if isSubstitution(args[0].raw) || strings.HasPrefix(args[0].text, "/dev/") { // what a command prints, as for an eval
		return w.eval(append([]shellWord{args[0]}, here...), st)
	}
	if args[0].raw == stockCompletion {
		for _, pattern := range completionConfig {
			names, _ := w.scanner.glob(pattern)
			for _, name := range names {
				if w.root || !strings.HasPrefix(name, "/root/") {
					st = w.join(st, w.sourceText(args[0], nil, name, st))
				}
			}
			if names == nil {
				w.notNamed()
				st = w.join(st, w.lose(st))
			}
		}
		return st
	}
	if m := stockShellRe.FindStringSubmatch(args[0].raw); m != nil {
		return w.join(st, w.sourceText(args[0], args[1:], m[1]+"bash", st))
	}
	var out *shellState
	for _, text := range w.expand(&st, args[0].raw, false) {
		out = w.join(out, w.sourceText(args[0], args[1:], text, st))
	}
	return out
}

var (
	// Text for a shell that reads a file, or that runs a command whose name is in a variable. A "." that is no command is in the text of
	// other programs too, such as Perl in the completion of bash.
	textSourcesRe      = regexp.MustCompile(textCommandStart + "[\\\\\"']*(?:\\.|source)[\"']*\\s+\\S")
	textNamedCommandRe = regexp.MustCompile(textCommandStart + "[\"']?[$`]")
)

const textCommandStart = "(?:^|[\n;&|({`])\\s*(?:(?:if|then|elif|else|while|until|do|time|!|builtin|command|\\w+=\\S*)\\s+)*"

func notInName(r rune) bool { return strings.ContainsRune(" \t\n;&|(){}<>`\"'\\", r) }

// notNamed tells the umask_files facts that something runs here which may have any umask command in it.
func (w *pathWalk) notNamed() {
	if w.unnamed != nil {
		w.unnamed(w.at)
	}
}

func (w *pathWalk) sourceText(word shellWord, args []shellWord, text string, st *shellState) *shellState {
	unread := func() *shellState {
		w.notNamed()
		return w.join(st, opaque(w.lose(st)))
	}
	name, ok := known(text)
	if hasGlob(word.raw) || hasGlob(text) && !strings.ContainsAny(word.raw, `"'`) {
		if names, all := w.glob(text); all {
			name = names[0]
		} else {
			ok = false
		}
	}
	switch {
	case ok && name == "", strings.HasPrefix(name, "/"+sessionText):
		return st
	case !ok || !path.IsAbs(name):
		return unread()
	}
	if len(args) > 0 { // the file has arguments of its own
		list, exact := w.fields(&st, args)
		return w.leaveCall(w.sourceText(word, nil, text, w.positional(st, list, exact)), st, nil)
	}
	name = path.Clean(name)
	raw := homeRe.ReplaceAllString(word.raw, "")
	if !strings.ContainsAny(raw, "$`") {
		w.scanner.shown[name] = true
	}
	w.scanner.loadSourced(name, w.at+": "+withoutCommands(word.text), !w.root)
	if w.depth >= maxShellCalls {
		return unread()
	}
	return w.file(name, st)
}

// The options that take the next word, of read (but -a, which takes a name) and of mapfile, where -t takes none.
var (
	readArgsRe = regexp.MustCompile(`^-[ersE]*[dinNptu]$`)
	mapArgsRe  = regexp.MustCompile(`^-t*[dnOsuCc]$`)
)

// fill runs a command that sets the variables it names to what is not known here.
func (w *pathWalk) fill(command string, args []shellWord, st *shellState) *shellState {
	var names []string
	value := lostText
	if command == "let" || command == "((" {
		value = unknownText // a number
	}
	add := func(word shellWord) {
		var more []string
		more, st = w.names(word, st)
		names = append(names, more...)
	}
	before := ""
	for k, word := range args {
		previous := before
		before = word.text
		switch command {
		case "let", "((":
			for _, m := range numberSetsRe.FindAllStringSubmatch(word.text, -1) {
				if name := m[1] + m[2]; name != "PATH" { // a number is no directory
					names = append(names, name)
				}
			}
		case "printf":
			if name, ok := strings.CutPrefix(word.text, "-v"); ok && k == 0 && name != "" {
				names = append(names, name)
			} else if k == 1 && previous == "-v" {
				add(word)
			}
		default:
			takes := readArgsRe
			if command == "mapfile" || command == "readarray" {
				takes = mapArgsRe
			}
			if takes.MatchString(previous) {
				before = "" // a value is no option
				continue
			}
			add(word)
		}
	}
	for _, name := range names {
		name, _, _ = strings.Cut(name, "[")
		if name != "" && identifierRe.FindString(name) == name {
			texts := shellTexts{value}
			if value == unknownText { // or it stays: X && Y=1, and $( (Y=1) ) without the blank
				texts = union(w.lookup(st, name), texts)
			}
			st = w.set(st, name, texts, "")
		}
	}
	return st
}

// setsPathIn reports whether a command, or one inside it, names PATH as what it sets.
func setsPathIn(n *shellNode) bool {
	if n == nil {
		return false
	}
	for _, word := range n.cmd.words {
		if setsPathRe.MatchString(word.raw) {
			return true
		}
	}
	return slices.ContainsFunc(n.parts, func(p shellPart) bool { return slices.ContainsFunc(p.nodes, setsPathIn) })
}
