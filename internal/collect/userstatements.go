package collect

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file finds the statements for the umask and PATH in the startup files of users, one by one as they are written: where they are and
// what is wrong with them, whether a session gets to them or not. shellenv.go follows the files of root instead. Nothing is ever run, and
// no text of a file leaves this file but a number, a mode and the path of a directory: startup files can hold secrets.

// certainty is what is known of a statement.
type certainty int

const (
	fine   certainty = iota
	wrong            // whatever the rest of the file does
	unread           // it cannot be told
)

// userStatement is a statement that is not fine.
type userStatement struct {
	what      string // umask or path
	certainty certainty
	line      int
	why       string // of a wrong one: what it sets
}

// userScript is what the text of one file has.
type userScript struct {
	statements []userStatement
	sources    []string // the files that it reads, those in the home of the user only
	masks      []cshMask
	// Of a file for csh: the absolute paths and patterns of the files that it reads, but for those in the home of the user, and the lines that read one whose
	// name is not known.
	absolute []string
	unnamed  []int
}

// cshMask is a command of csh for the umask, with a value as it is written.
type cshMask struct {
	line  int
	value string
	// runs is false when csh may not get there for another reason than a condition, or when more than the command is on its line.
	runs bool
}

func (u *userScript) add(what string, v certainty, line int, why string) {
	if v == fine {
		return
	}
	of := 0 // how many there are of the same kind
	for _, s := range u.statements {
		if s.what == what && s.certainty == v {
			of++
			if s.line == line {
				return
			}
		}
	}
	if of < maxUserStatements {
		u.statements = append(u.statements, userStatement{what, v, line, why})
	}
}

// maxUserStatements bounds those of one file that are told, for each of umask and PATH: the wrong ones, and those that cannot be told.
const maxUserStatements = 100

const (
	valueEnd  = " \t\r\n;&|()'\"`" // what ends the value of an assignment in the middle of a text
	maxInText = 50                 // assignments in the middle of the text of one line that are looked at
)

var (
	mentionsStatementRe = regexp.MustCompile(`(?i)umask|path`)
	pathAssignRe        = regexp.MustCompile(`(?s)^PATH(\[[^]]*\])?(\+?)=(.*)$`)
	zshPathRe           = regexp.MustCompile(`(?s)^path(\[[^]]*\])?\+?=(.*)$`)
	// A command that sets the variable PATH by its name.
	pathByNameRe   = regexp.MustCompile(`(?:^|[;&|({\s])(?:read|for|select|getopts)\s(?:[^;&|]*\s)?PATH(?:\s|;|$)`)
	printsToPathRe = regexp.MustCompile(`\bprintf\s+-v\s*["']?PATH\b`)
	// A variable or an alias whose whole value is the command umask: what it is run with is somewhere else.
	namesUmaskRe = regexp.MustCompile(`=(?:\(\s*)?(?:\$?["'][\s\\]*(?:(?:command|builtin)\s+(?:-\w+\s+)*)*\\?umask\s*["']|\\?umask(?:[\s;&|)}]|$))|\$\{\w+:?[-=+]["'\\]*umask["']?\}`)
	homePrefixRe = regexp.MustCompile(`^(?:~|\$HOME|\$\{HOME\}|\$home)/`)
	// The array path of zsh, which is PATH as well.
	setsZshPathRe = regexp.MustCompile(`(?:^|[^\w$])path(?:\[[^]]*\])?\+?=|\bset\s+-A\s+["']?path\b`)
	readsFileRe   = regexp.MustCompile(`(?:\.|source)\s`)
	quotesRe      = regexp.MustCompile("\\\\\r?\n|[\\\\\"']")
)

// ownFile returns the path of a file that a shell is told to read, when it is one of the home by what is written; "" otherwise.
// users has the homes of the accounts.
func ownFile(word, home string, users map[string]string) string {
	if m := homePrefixRe.FindString(word); m != "" {
		word = home + "/" + word[len(m):]
	} else if user, name, ok := strings.Cut(word, "/"); ok && user != "" && user[0] == '~' {
		word = users[user[1:]] + "/" + name
	} else if word != "" && !strings.ContainsRune("/-", rune(word[0])) { // a session starts in the home
		word = home + "/" + word
	}
	if home == "/" || !path.IsAbs(word) || strings.ContainsAny(word, "$`*?[{\\\"'") || !strings.HasPrefix(path.Clean(word), home+"/") {
		return ""
	}
	if strings.Contains(word, "..") {
		return word // as the kernel finds it
	}
	return path.Clean(word)
}

// readUserScript reads a file for sh, bash, ksh or zsh. home is the directory of the user whose file it is, and shell is startupShell of
// the startup file.
func readUserScript(ctx context.Context, fsys hostfs.FS, name, home, shell string, users map[string]string, data []byte) *userScript {
	u := &userScript{}
	// The name of a command can have quotes in it.
	if !mentionsStatementRe.Match(quotesRe.ReplaceAll(data, nil)) && !readsFileRe.Match(data) {
		return u
	}
	if joinsTooMuch(data) {
		u.add("umask", unread, 0, "")
		u.add("path", unread, 0, "")
		return u
	}
	e := &pathEntries{home: home, quotedTilde: shell == "bash", shown: isUserStartup(name)}
	zsh := shell == "zsh"
	scanner := newShellScanner(ctx, fsys)
	lines, understood := scanner.logicalLines(name, name, data)
	at, masks, paths, zshPaths := 0, 0, 0, 0 // the line being read, and how many statements for each were found on it
	assign := func(w shellWord) {
		if m := pathAssignRe.FindStringSubmatch(w.raw); m != nil {
			paths++
			if m[1] != "" || strings.HasPrefix(m[3], "(") {
				u.add("path", unread, at, "")
				return
			}
			before := ""
			if m[2] != "" {
				before = pathMark
			}
			v, why := e.judge(before + e.expand(m[3], before))
			u.add("path", v, at, why)
		} else if m := zshPathRe.FindStringSubmatch(w.raw); m != nil && zsh {
			zshPaths++
			v, why := e.list(m[2])
			if m[1] != "" {
				v = unread
			}
			u.add("path", v, at, why)
		}
	}
	reader := newShellReader(func(cmd shellCommand) {
		assigned, words, _ := cmd.split()
		for _, w := range assigned {
			assign(w)
		}
		if len(words) == 0 {
			return
		}
		switch args := words[1:]; words[0].text {
		case "umask":
			raw := words[0].raw
			for _, w := range args {
				raw += " " + w.raw
			}
			if textSetsUmaskRe.MatchString(raw) { // counted below in the text of the line as well
				masks++
			}
			v, why := judgeUmask(args)
			u.add("umask", v, at, why)
		case "export", "declare", "typeset", "readonly", "local", "env":
			for _, w := range args {
				assign(w)
			}
		case ".", "source":
			if len(args) > 1 && args[0].text == "--" {
				args = args[1:]
			}
			if len(args) > 0 {
				if own := ownFile(args[0].text, home, users); own != "" {
					u.sources = append(u.sources, own)
				}
			}
		}
	}, func(string) {}, &scanner.nodes)
	for _, l := range lines {
		if ctx.Err() != nil {
			return u
		}
		at, masks, paths, zshPaths = l.start, 0, 0, 0
		reader.returned = l.ret
		reader.line(l.raw)
		// What a command takes as text, such as eval, alias or trap, may set them too.
		if len(textSetsUmaskRe.FindAllString(l.code, -1)) > masks || namesUmaskRe.MatchString(l.code) {
			u.add("umask", unread, at, "")
		}
		if zsh && len(setsZshPathRe.FindAllString(l.code, -1)) > zshPaths {
			u.add("path", unread, at, "")
		}
		if pathByNameRe.MatchString(l.code) || printsToPathRe.MatchString(l.raw) {
			u.add("path", unread, at, "")
		}
		if found := setsPathRe.FindAllStringIndex(l.code, -1); len(found) > paths {
			for n, f := range found {
				before := ""
				if l.code[f[1]-2] == '+' {
					before = pathMark
				}
				value := l.code[f[1]:]
				if end := strings.IndexAny(value, valueEnd); end >= 0 {
					value = value[:end]
				}
				if v, _ := e.judge(before + e.expand(value, before)); v != fine || n == maxInText {
					u.add("path", unread, at, "")
					break
				}
			}
		}
	}
	if !understood || reader.confused || reader.invalid || reader.deep || len(reader.blocks) > 1 || scanner.nodes < 0 || len(scanner.skipped) > 0 {
		// The shell may read the file in another way, or none of it.
		if bytes.Contains(data, []byte("umask")) {
			u.add("umask", unread, 0, "")
		}
		if setsPathRe.Match(data) || zsh && bytes.Contains(data, []byte("path")) {
			u.add("path", unread, 0, "")
		}
	}
	return u
}

// joinsTooMuch reports whether a file has so many continued lines that putting them together takes long: joinLines reads what it has again
// for each, and any user can write such a file.
func joinsTooMuch(data []byte) bool {
	joined, total := 0, 0
	for line := range bytes.Lines(data) {
		if joined += len(line); !bytes.HasSuffix(bytes.TrimRight(line, "\r\n"), []byte(`\`)) || joined > maxJoinedLine {
			joined = 0
			continue
		}
		if total += joined; total > maxJoinedText {
			return true
		}
	}
	return false
}

// maxJoinedText bounds what joinsTooMuch counts.
const maxJoinedText = 32 << 20

// cshCondition matches comparisons of what every session has: numbers, the ids of the user, whether a variable is set, and the umask.
const cshCondition = cshComparison + `(?:\s*(?:&&|\|\|)\s*` + cshComparison + `)*`

const (
	cshNumber     = "(?:\\$e?[ug]id|\\$\\?[A-Za-z]\\w*|0|[1-9]\\d{0,8}|0[0-7]{1,3}|`umask`)"
	cshID         = "\"`(?:/usr)?/bin/id -[gu]n`\""
	cshComparison = `(?:!\s*)?(?:` + cshNumber + `(?:\s+(?:[=!]=|[<>]=?)\s+` + cshNumber + `)?|` + cshID + `\s+[=!]=\s+` + cshID + `)`
)

// cshOdd are the variables that csh does more with than keep them: it may not take the value, reads its input in another way, or has the ids of the user in them.
var cshOdd = []string{"histchars", "LS_COLORS", "LSCOLORS", "uid", "gid", "euid", "egid"}

// cshReach follows a file for csh from line to line to know which of them every session gets to.
type cshReach struct {
	left   bool   // csh may have stopped before: a line may have failed, or left the file
	blocks []bool // the open ifs, true after the else
}

// pass goes over a line.
func (r *cshReach) pass(text string) {
	word := strings.TrimSpace(text)
	switch m := cshIfRe.FindStringSubmatch(text); {
	case r.left, word == "", cshAloneRe.MatchString(text):
	case m != nil && m[1] == "":
		r.left = len(r.blocks) == maxUserStatements
		r.blocks = append(r.blocks, false)
	case m != nil || word == "else": // csh looks for the end of an if that is not there, and passes over all the rest
		if last := len(r.blocks) - 1; last < 0 || r.blocks[last] {
			r.left = true
		} else {
			r.blocks[last] = m == nil
		}
	case word == "endif":
		r.blocks = r.blocks[:max(0, len(r.blocks)-1)]
	default:
		m := cshConstantRe.FindStringSubmatch(text)
		if m == nil {
			r.left = true
			return
		}
		name := m[1] + m[2] + m[3]
		r.left = slices.Contains(cshOdd, name) || (name == "history" || name == "killring") && !cshNumberRe.MatchString(m[4])
	}
}

var (
	cshStart = `(?:^|[;&|({)]|\bthen\b|\belse\b)\s*`
	// A command of csh for the umask, for PATH and for path, the list that csh keeps equal to it.
	cshUmaskRe  = regexp.MustCompile(cshStart + `umask\s+([^\s;&|)]+)`)
	cshPrintsRe = regexp.MustCompile(cshStart + "umask\\s*(?:$|[;&|)])|`umask`")
	cshSetenvRe = regexp.MustCompile(cshStart + `setenv\s+PATH\s+`)
	cshSetRe    = regexp.MustCompile(cshStart + `set\s+(?:-[fl]\s+)?path\s*=\s*`)
	cshPathRe   = regexp.MustCompile(`\bsetenv\s+["']?PATH\b|\bset\b[^;]*\bpath\b\s*(?:=|\[)|\bPATH=`)
	cshSourceRe = regexp.MustCompile(cshStart + `source\s+(?:-h\s+)?([^\s;&|)]+)`)
	cshWordRe   = regexp.MustCompile(`\bumask\b`)
	// The lines after which csh goes on for certain: it leaves a file at the first error, which can be a variable that is not set or a directory that is
	// not there. These are a umask that is all there is on its line, the parts of an if with a condition that has a value in every session, and variables
	// set to plain text.
	cshAloneRe    = regexp.MustCompile(`^\s*(?:if\s*\(\s*` + cshCondition + `\s*\)\s*)?umask\s+0*[0-7]{1,3}\s*;?\s*$`)
	cshIfRe       = regexp.MustCompile(`^\s*(else\s+)?if\s*\(\s*` + cshCondition + `\s*\)\s*then\s*$`)
	cshConstantRe = regexp.MustCompile(`^\s*set(?:\s+([A-Za-z]\w*)\s*=\s+|\s+([A-Za-z]\w*)=|env\s+([A-Za-z]\w*)\s+)([\w./:@%+,-][\w./:@%+,=-]{0,999})\s*;?\s*$`)
	cshWantedRe   = regexp.MustCompile(`^\s*umask\s+0*77\s*;?\s*$`)
	cshNumberRe   = regexp.MustCompile(`^\d{1,9}$`)
	cshForeachRe  = regexp.MustCompile(`^\s*foreach\s+(\w+)\s*\((.*)\)\s*$`)
	cshSetsRe     = regexp.MustCompile(`^\s*end\s*$|\b(?:set|setenv|unset|shift)\b|@`)
	cshVariableRe = regexp.MustCompile(`^\$(?:(\w+)|\{(\w+)\})$`)
	pathPatternRe = regexp.MustCompile(`^/[\w./+@,*?-]{1,1000}$`)
	cshHomeRe     = regexp.MustCompile(`^(?:~|\$home|\$HOME|\$\{(?:home|HOME)\})/`)
	cshQuotedRe   = regexp.MustCompile(`^["'](.*)["']$`)
	// What eval is told to run by the files of the distribution: it sets the colors of ls, less and the locale.
	cshEvalRe      = regexp.MustCompile(`\beval\b`)
	cshStockEvalRe = regexp.MustCompile("\\beval\\s+(?:\"?`\\s*(?:/usr/bin/|/bin/)?(?:dircolors\\b[^;|&]*|lesspipe(?:\\.sh)?\\s*)`\"?\\s*$|'test [^'`]*'|`/usr/bin/sed -r -e 's/\\^\\[\\[:blank:\\]\\]\\*\\(\\[\\[:upper:\\]_\\]\\+\\)=.*' \\$\\{config\\}`\\s*$)")
	cshSourcesRe   = regexp.MustCompile(`\bsource\b`)
)

// readCshScript reads a file for csh or tcsh, line by line.
func readCshScript(name, home string, users map[string]string, data []byte) *userScript {
	u := &userScript{}
	e := &pathEntries{home: home, csh: true, shown: isUserStartup(name)}
	lines := strings.Split(string(data), "\n")
	reach := &cshReach{}
	certain := false               // a umask 077 before is one that every session runs
	loops := map[string][]string{} // the lists of foreach, by the variable
	for next := 0; next < len(lines); {
		at := next + 1
		text := lines[next]
		for next++; continues(text) && next < len(lines) && len(text) < maxJoinedLine; next++ {
			text = text[:len(text)-1] + " " + lines[next]
		}
		returned := strings.HasSuffix(text, "\r")
		text = cshComment(strings.TrimSuffix(text, "\r"))
		runs := certain || !reach.left && !returned && cshAloneRe.MatchString(text)
		if reach.pass(text); returned {
			reach.left = true
		}
		certain = certain || runs && len(reach.blocks) == 0 && cshWantedRe.MatchString(text)
		if len(loops) > 0 && cshSetsRe.MatchString(text) {
			clear(loops) // what a variable is after its loop, or once it is set, is not followed
		}
		if m := cshForeachRe.FindStringSubmatch(text); m != nil {
			if delete(loops, m[1]); len(loops) < maxUserStatements && len(m[2]) < 1<<10 {
				loops[m[1]] = strings.Fields(m[2])
			}
		}
		if len(cshEvalRe.FindAllString(text, -1)) > len(cshStockEvalRe.FindAllString(text, -1)) || len(cshSourcesRe.FindAllString(text, -1)) > len(cshSourceRe.FindAllString(text, -1)) {
			u.notNamed(at)
		}
		if !mentionsStatementRe.MatchString(text) && !strings.Contains(text, "source") {
			continue
		}
		if len(text) > maxJoinedLine || tooManyExpansions(text) {
			u.add("umask", unread, at, "")
			u.add("path", unread, at, "")
			continue
		}
		found := cshUmaskRe.FindAllStringSubmatch(text, -1)
		for _, m := range found {
			v, why := judgeUmask([]shellWord{{text: m[1]}})
			u.add("umask", v, at, why)
			if len(u.masks) < maxUserStatements {
				u.masks = append(u.masks, cshMask{at, m[1], runs})
			} else {
				u.notNamed(at)
			}
		}
		if len(cshWordRe.FindAllString(text, -1)) > len(found)+len(cshPrintsRe.FindAllString(text, -1)) {
			u.add("umask", unread, at, "")
		}
		paths := 0
		for _, m := range cshSetenvRe.FindAllStringIndex(text, -1) {
			paths++
			w, _ := readShellWord(text[m[1]:]+" ", ";&|<>")
			v, why := e.judge(e.expand(w.raw, ""))
			u.add("path", v, at, why)
		}
		for _, m := range cshSetRe.FindAllStringIndex(text, -1) {
			paths++
			v, why := e.list(text[m[1]:])
			u.add("path", v, at, why)
		}
		if len(cshPathRe.FindAllString(text, -1)) > paths {
			u.add("path", unread, at, "")
		}
		for _, m := range cshSourceRe.FindAllStringSubmatch(text, -1) {
			if own := ownFile(strings.Trim(m[1], `"`), home, users); own != "" {
				u.sources = append(u.sources, own)
			}
			u.cshSource(m[1], at, loops)
		}
	}
	return u
}

// cshComment cuts the comment of a line. A backslash before a quote in quotes ends them or not, by a setting of tcsh: such a line is kept.
func cshComment(text string) string {
	quote := byte(0)
	for k := 0; k < len(text); k++ {
		switch c := text[k]; {
		case c == '\\' && quote == 0:
			k++
		case c == '\\' && k+1 < len(text) && text[k+1] == quote:
			return text
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '#' && (k == 0 || strings.IndexByte(" \t;&|(", text[k-1]) >= 0):
			return text[:k]
		}
	}
	return text
}

var (
	octalRe        = regexp.MustCompile(`^[0-7]+$`)
	symbolicMaskRe = regexp.MustCompile(`^[ugoa]*[-+=][rwxX]*(?:[-+=][rwxX]*)*$`)
	maskActionRe   = regexp.MustCompile(`([-+=])([rwxX]*)`)
)

// cshSource notes the file that a source of csh names, or the list of files when it is the variable of a foreach.
func (u *userScript) cshSource(word string, line int, loops map[string][]string) {
	names := []string{word}
	if m := cshQuotedRe.FindStringSubmatch(word); m != nil {
		names[0] = m[1]
	}
	if m := cshVariableRe.FindStringSubmatch(names[0]); m != nil {
		names = loops[m[1]+m[2]]
	}
	known := len(names) > 0
	for _, name := range names {
		switch {
		case cshHomeRe.MatchString(name):
		case pathPatternRe.MatchString(name) && len(u.absolute) < maxUserStatements:
			u.absolute = append(u.absolute, name)
		default:
			known = false
		}
	}
	if !known {
		u.notNamed(line)
	}
}

// notNamed notes a line of a file for csh that runs what is not followed.
func (u *userScript) notNamed(line int) {
	if len(u.unnamed) < maxUserStatements {
		u.unnamed = append(u.unnamed, line)
	}
}

// judgeUmask says whether the arguments of umask leave the group and others a permission: the mask is to have all of 077.
func judgeUmask(args []shellWord) (certainty, string) {
	value := ""
	for _, w := range args {
		if value == "" && (w.text == "-S" || w.text == "-p" || w.text == "--") {
			continue
		}
		if value = w.text; value != "" {
			break
		}
	}
	switch {
	case value == "" && len(args) > 0 && args[len(args)-1].raw != args[len(args)-1].text:
		return unread, "" // an empty word
	case value == "":
		return fine, "" // it only prints the mask
	case octalRe.MatchString(value):
		n, err := strconv.ParseUint(value, 8, 32)
		if err != nil || n > 0o7777 {
			return unread, "" // the shell refuses it
		}
		if n&0o077 != 0o077 {
			return wrong, "sets the umask " + value[max(0, len(value)-4):]
		}
		return fine, ""
	}
	allowed, ok := symbolicMask(value)
	if !ok {
		return unread, ""
	}
	out := fine
	for _, bit := range []string{"gr", "gw", "gx", "or", "ow", "ox"} {
		switch allowed[bit] {
		case 1:
			return wrong, "sets a umask that lets the group or others in"
		case 0:
			out = unread
		}
	}
	return out, ""
}

// symbolicMask reads a symbolic mode, which says what is allowed: 0 for what stays as it was, 1 for allowed, 2 for refused, by the class ("u", "g"
// and "o") and the permission. It reports false for one that it cannot read.
func symbolicMask(value string) (allowed map[string]int, ok bool) {
	allowed = map[string]int{}
	for clause := range strings.SplitSeq(value, ",") {
		if !symbolicMaskRe.MatchString(clause) {
			return nil, false
		}
		k := strings.IndexAny(clause, "-+=")
		who := clause[:k]
		if who == "" || strings.Contains(who, "a") {
			who = "ugo"
		}
		for _, action := range maskActionRe.FindAllStringSubmatch(clause[k:], -1) {
			for _, class := range who {
				for _, bit := range "rwx" {
					has := strings.ContainsRune(strings.ToLower(action[2]), bit)
					switch {
					case has && action[1] != "-":
						allowed[string(class)+string(bit)] = 1
					case has || action[1] == "=":
						allowed[string(class)+string(bit)] = 2
					}
				}
			}
		}
	}
	return allowed, true
}

// symbolicOpen is what maskOf returns for a symbolic mode that lets the group or others in.
const symbolicOpen = "symbolic"

// maskOf returns the umask that a umask command sets, in octal with three digits or more ("077"), symbolicOpen, or "" when it cannot be told.
func maskOf(args []shellWord) string {
	for len(args) > 0 && slices.Contains([]string{"-S", "-p", "--"}, args[0].text) {
		args = args[1:]
	}
	if len(args) == 0 {
		return ""
	}
	value := args[0].text
	if octalRe.MatchString(value) {
		n, err := strconv.ParseUint(value, 8, 32)
		if err != nil || n > 0o7777 {
			return "" // the shell refuses it
		}
		return fmt.Sprintf("%03o", n&0o777) // the other bits have no effect
	}
	allowed, ok := symbolicMask(value)
	if !ok || strings.Contains(value, "X") { // of X, shells make different things
		return ""
	}
	mask, all := 0, true
	for i, bit := range []string{"ur", "uw", "ux", "gr", "gw", "gx", "or", "ow", "ox"} {
		switch allowed[bit] {
		case 0:
			all = false
		case 1:
			if i > 2 {
				return symbolicOpen
			}
		case 2:
			mask |= 0o400 >> i
		}
	}
	if !all {
		return ""
	}
	return fmt.Sprintf("%03o", mask)
}

// What stands for a part of a value of PATH. The text of a file cannot hold these bytes: expand takes them for what is not known.
const (
	lostMark = "\x00" // not known
	pathMark = "\x01" // what PATH had before
	homeMark = "\x02" // the home directory of the user
)

// pathEntries judges values of PATH in the files of the user with that home.
type pathEntries struct {
	home        string
	quotedTilde bool // bash, which also takes a ~ of PATH for the home when it was in quotes
	csh         bool // in which $path is PATH and $home is HOME
	shown       bool // the file is a startup file: a directory is told by its name. In another file, PATH may be something else.
}

var (
	userVariableRe = regexp.MustCompile(`^\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\}|[0-9@*#?$!-])`)
	cshModifierRe  = regexp.MustCompile(`^:(g?[a-zA-Z&])`)
	ifSetRe        = regexp.MustCompile(`(?s)^\$\{PATH:?\+(.*)\}$`)
	shownPathRe    = regexp.MustCompile(`^/[\w./+-]{1,200}$`)
)

// withoutMarks takes the bytes that are marks out of the text of a file.
func withoutMarks(text string) string {
	return strings.NewReplacer(pathMark, lostMark, homeMark, lostMark).Replace(text)
}

// expand returns the value of a word as written, after before.
func (e *pathEntries) expand(raw, before string) string {
	out := []byte(before)
	e.write(&out, raw, false, 0)
	return string(out[len(before):])
}

func (e *pathEntries) write(out *[]byte, raw string, quoted bool, depth int) {
	put := func(s string) { *out = append(*out, s...) }
	if depth > maxShellDepth {
		put(lostMark)
		return
	}
	for i := 0; i < len(raw); {
		rest := raw[i:]
		n := 1
		switch c := raw[i]; {
		case c < 3:
			put(lostMark)
		case c == '\'' && !quoted:
			n = skipQuoted(rest)
			put(withoutMarks(strings.Trim(rest[:n], "'")))
		case c == '"' && !quoted:
			n = skipDoubleQuote(rest)
			e.write(out, strings.TrimSuffix(rest[1:n], `"`), true, depth+1)
		case c == '\\' && len(rest) > 1:
			if quoted && strings.IndexByte("\"\\$`", rest[1]) < 0 {
				put(`\`)
			}
			put(withoutMarks(rest[1:2]))
			n = 2
		case c == '~' && (len(*out) == 0 || (*out)[len(*out)-1] == ':' && !e.csh) && (len(rest) == 1 || rest[1] == '/' || rest[1] == ':'):
			if quoted && !e.quotedTilde {
				put(lostMark)
			} else {
				put(homeMark)
			}
		case c == '$' && userVariableRe.MatchString(rest):
			m := userVariableRe.FindStringSubmatch(rest)
			n = len(m[0])
			switch name := m[1] + m[2]; {
			case name == "PATH" || e.csh && name == "path":
				put(pathMark)
			case name == "HOME" || e.csh && name == "home":
				put(homeMark)
			default:
				put(lostMark)
			}
			if m := cshModifierRe.FindStringSubmatch(rest[n:]); e.csh && m != nil {
				if n += len(m[0]); m[1] != "q" && m[1] != "x" { // these two change nothing but how it is split
					put(lostMark)
				}
			}
		case skipExpansion(rest) > 0:
			n = skipExpansion(rest)
			if m := ifSetRe.FindStringSubmatch(rest[:n]); m != nil {
				e.write(out, m[1], quoted, depth+1)
			} else {
				put(lostMark)
			}
		case strings.HasPrefix(rest, "$'") || strings.HasPrefix(rest, `$"`):
			n = 1 + skipQuoted(rest[1:])
			put(lostMark)
		default:
			put(raw[i : i+1])
		}
		i += n
	}
}

// judge says whether all entries of a value are in the home of the user, or what PATH had before.
func (e *pathEntries) judge(value string) (v certainty, why string) {
	for entry := range strings.SplitSeq(value, ":") {
		switch one, what := e.entry(entry); one {
		case fine:
		case wrong:
			return wrong, what
		case unread:
			v = unread
		}
	}
	return v, ""
}

// list judges the entries of path=(a b), in zsh and csh.
func (e *pathEntries) list(raw string) (v certainty, why string) {
	if !strings.HasPrefix(raw, "(") {
		w, _ := readShellWord(raw+" ", commandStop)
		if strings.TrimSpace(w.raw) == "" {
			return unread, ""
		}
		return e.judge(e.expand(w.raw, ""))
	}
	end := skipParens(raw)
	if !strings.HasSuffix(raw[:end], ")") {
		return unread, ""
	}
	for inner := strings.TrimSpace(raw[1 : end-1]); inner != ""; inner = strings.TrimSpace(inner) {
		w, n := readShellWord(inner, commandStop)
		inner = inner[n:]
		text := ""
		switch {
		case !e.csh && slices.Contains([]string{"$path", `"$path[@]"`, "${path[@]}", `"${path[@]}"`}, w.raw):
			text = pathMark
		case strings.HasPrefix(inner, "("): // a qualifier of a pattern
			inner = inner[skipParens(inner):]
			text = lostMark
		case strings.ContainsAny(strings.ReplaceAll(w.raw, "${", ""), "*?[{^"):
			text = lostMark
		default:
			text = e.expand(w.raw, "")
		}
		switch one, what := e.judge(text); one {
		case fine:
		case wrong:
			return wrong, what
		case unread:
			v = unread
		}
	}
	return v, ""
}

// entry judges one entry.
func (e *pathEntries) entry(entry string) (certainty, string) {
	within := func(dir, home string) bool {
		return home != "/" && (dir == home || strings.HasPrefix(dir, home+"/"))
	}
	literal, _, lost := strings.Cut(entry, lostMark)
	switch {
	case entry == "":
		return wrong, "adds the current directory to PATH"
	case entry == pathMark:
		return fine, ""
	case strings.Contains(entry, pathMark), strings.Contains(strings.TrimPrefix(entry, homeMark), homeMark), literal == "":
		return unread, ""
	case strings.HasPrefix(entry, homeMark):
		rest := strings.TrimPrefix(literal, homeMark)
		switch {
		case lost:
			return unread, ""
		case rest == "" || rest[0] == '/' && within(path.Clean("/home/user"+rest), "/home/user"):
			return fine, ""
		}
		return wrong, "adds a directory outside of the home directory to PATH"
	case entry[0] == '~': // the home of another user, or a directory of zsh
		return unread, ""
	case entry[0] != '/':
		return wrong, "adds a directory to PATH that is looked up in the current one"
	case lost:
		dir := path.Clean(literal[:strings.LastIndexByte(literal, '/')+1])
		if within(dir, e.home) || within(e.home, dir) {
			return unread, ""
		}
		return wrong, "adds a directory outside of the home directory to PATH"
	case within(path.Clean(entry), path.Clean(e.home)):
		return fine, ""
	case e.shown && shownPathRe.MatchString(entry):
		return wrong, fmt.Sprintf("adds %s to PATH", entry)
	}
	return wrong, "adds a directory outside of the home directory to PATH"
}
