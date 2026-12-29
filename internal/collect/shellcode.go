package collect

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// This file reads the commands of a shell startup file one by one: enough of
// the shell's grammar to tell what a command is called with, and whether an
// interactive bash login shell gets to it. Nothing is ever run.

// shellWord is one word of a command: raw is as written, text has its quotes
// and escapes removed (expansions stay as written), and own is text without
// its command substitutions, which run in a subshell and change nothing here.
type shellWord struct{ raw, text, own string }

// shellCommand is one simple command: here holds its here-strings, and mayFail
// says that it has a redirection to or from a file: without the file, it does not run.
// A block has no words of its own, but may have the redirection.
type shellCommand struct {
	words      []shellWord
	here       []shellWord
	mayFail    bool
	redirected bool // it has any redirection, or is a time without a command
}

// reached says whether an interactive login shell gets to a command.
type reached int

const (
	neverRuns reached = iota
	mayRun
	alwaysRuns
)

// truth is what a condition evaluates to in an interactive bash login shell.
type truth int

const (
	unsure truth = iota
	holds
	fails
)

func (t truth) not() truth {
	switch t {
	case holds:
		return fails
	case fails:
		return holds
	default:
		return unsure
	}
}

// when is where a branch guarded by t runs, inside a block that is reached as r.
func (r reached) when(t truth) reached {
	switch t {
	case holds:
		return r
	case fails:
		return neverRuns
	default:
		return min(r, mayRun)
	}
}

// shellNode is a command or block of a file, as it was read: what follows a
// value through the files (shellpath.go) walks them.
type shellNode struct {
	kind     string // "" for a simple command, else the kind of its block
	cmd      shellCommand
	src      string // its line
	op       string // what joins it to the one before: "", && or || or |
	negate   bool
	subshell bool      // its output goes to the next one, or it runs in the background: it changes nothing here
	function string    // the function whose body it is
	subject  shellWord // of a case, or the word a while or until loop starts with
	parts    []shellPart
	parent   *shellNode // the block it is in
	defines  []string   // the functions that it, and what the shell reads with it, define as name(): an alias takes the place of the name
}

// inSubshell reports whether a command runs in a child of the shell, where it
// changes nothing here. With lastPipe, the last command of a pipeline may run in the shell itself.
func (n *shellNode) inSubshell(lastPipe bool) bool {
	for ; n != nil; n = n.parent {
		if n.subshell || n.kind == "(" || n.op == "|" && !lastPipe {
			return true
		}
	}
	return false
}

// harmless reports whether the shell reads on after a command, or a block, whatever comes of it: a subshell, a (( ))
// of numbers, or assignments of plain text. A read-only variable is not looked for.
func (n *shellNode) harmless() bool {
	words := n.cmd.words
	switch {
	case n.kind == "(":
		return true
	case n.kind != "" || n.cmd.mayFail || len(words) == 0:
		return false
	case words[0].raw == "((":
		return plainNumberRe.MatchString(words[1].raw)
	}
	return !slices.ContainsFunc(words, func(w shellWord) bool { return !plainAssignRe.MatchString(w.raw) || ownVariableRe.MatchString(w.raw) })
}

var (
	plainNumberRe = regexp.MustCompile(`^\(\(\s*\d+\s*\)\)$`)
	// x=a or x=(a "b c"), without an expansion or a pattern.
	plainAssignRe = regexp.MustCompile("^[A-Za-z_]\\w*\\+?=\\(?(?:[\\w\\s./:@%+,=-]|\"[^\"$`\\\\]*\"|'[^']*')*\\)?$")
	// What bash keeps itself: it may refuse an array, or read the value as a number.
	ownVariableRe = regexp.MustCompile(`^(?:BASH|COMP_|DIRSTACK|EPOCH|FUNCNAME|GROUPS|HIST|LINENO|OPT|PIPESTATUS|RANDOM|READLINE|SECONDS|SRANDOM)`)
	integerRe     = regexp.MustCompile(`^(?:0|-?[1-9]\d{0,17})$`)
)

// shellPart is a list of commands of a block: what follows its word (if, then,
// elif, else, do), or the patterns of a branch of a case.
type shellPart struct {
	word     string
	patterns []shellWord
	goesOn   bool // it ends in ;& or ;;&
	nodes    []*shellNode
}

type shellBlock struct {
	node     *shellNode
	kind     string  // file, if, loop, case, "{" or "("
	base     reached // the commands of the branch being read
	rest     reached // the branches still to come (if and case)
	function string  // the function whose body it is: it does not run where it is written
	flags    bool    // a case over $-
	patterns bool    // the next words are the patterns of a case
	subject  shellWord
	op       string // the list the block is part of
	status   truth
	negate   bool
	word     string // the last reserved word of it: if, then, elif, else or do
}

// shellReader follows the blocks and lists of a file, line by line. It calls
// run for each simple command.
type shellReader struct {
	noLogin  bool // the shell is no login shell
	run      func(shellCommand)
	function func(name string)
	blocks   []shellBlock
	op       string // what joins the next command to the one before: "", && or || or |
	status   truth  // of the last command
	negate   bool
	header   string      // the function whose header was read: its body follows
	confused bool        // the blocks do not match up: the file is not understood
	src      string      // the line being read
	left     *int        // how many nodes and words may still be kept, for all files
	deep     bool        // the blocks are inside too many others: they are not kept
	closed   *shellNode  // what just ended, a block or a [[ ]]: a redirection here is its own
	node     *shellNode  // the command that run is called for
	alone    bool        // a time or ! was read, and no command yet: before a ; or newline, it is one
	extglob  bool        // *(a) may be a pattern
	first    *shellNode  // of the commands that the shell reads together, before it runs any of them
	defines  []string    // see shellNode
	subject  []shellWord // a case and its word, when the in is on a line after it
	heredoc  bool        // there is a << or <<< since first, in which an expansion may fail
	checked  int         // how many commands of the file certain has looked at, for plain and harmless
	plain    bool        // those since first are definitions of functions
	harmless bool        // or nothing else that keeps the shell from the next command
	returned bool        // the line has a carriage return at its end, which is a word
	invalid  bool        // a syntax error (a &; b), so the shell runs nothing of what follows; or the body of a function is a (( ))
}

// maxShellNotes bounds what is said of the changes that are not read, and of what cannot be read at all.
const maxShellNotes = 100

// maxShellBlocks bounds the blocks inside each other: what reads them calls
// itself for each, and Go cannot recover from a stack that overflows.
const maxShellBlocks = 1000

func newShellReader(run func(shellCommand), function func(string), left *int) *shellReader {
	return &shellReader{run: run, function: function, left: left, status: holds, blocks: []shellBlock{{kind: "file", base: alwaysRuns, node: &shellNode{kind: "file", parts: []shellPart{{}}}}}}
}

// add puts a node into the block that is open.
func (p *shellReader) add(n *shellNode) {
	n.parent = p.top().node
	if p.first == nil {
		p.first = n
	}
	if *p.left -= 1 + len(n.cmd.words); *p.left < 0 || p.deep {
		return
	}
	in := p.top().node
	if len(in.parts) == 0 { // a case, before its first pattern
		in.parts = []shellPart{{}}
	}
	list := &in.parts[len(in.parts)-1].nodes
	if n.op == "|" && len(*list) > 0 {
		(*list)[len(*list)-1].subshell = true
	}
	*list = append(*list, n)
}

// background marks the commands that a & ends: those since the last ; or newline.
func (p *shellReader) background() {
	if in := p.top().node; len(in.parts) > 0 {
		list := in.parts[len(in.parts)-1].nodes
		for k := len(list) - 1; k >= 0; k-- {
			list[k].subshell = true
			if list[k].op == "" {
				break
			}
		}
	}
}

// part starts the next list of the open block.
func (p *shellReader) part(word string, patterns []shellWord) {
	if *p.left -= 1 + len(patterns); *p.left < 0 || p.deep {
		return
	}
	n := p.top().node
	n.parts = append(n.parts, shellPart{word: word, patterns: patterns})
}

func (p *shellReader) top() *shellBlock { return &p.blocks[len(p.blocks)-1] }

// open reports whether the reader is inside a block, or in the middle of a list
// that goes on after && or ||.
func (p *shellReader) open() bool {
	return len(p.blocks) > 1 || p.op == "&&" || p.op == "||" || p.subject != nil
}

// between reports whether the shell runs what it has read before it reads on. An alias, or an extglob, counts from there.
func (p *shellReader) between() bool {
	return len(p.blocks) == 1 && p.op == "" && p.header == "" && p.subject == nil
}

// certain reports whether the shell gets to the command that run is called for, whatever else it reads together with
// it: it is in no block or list, and only what cannot fail in a way that ends the line is before it there. After another
// command it may not, as an error in an expansion or an assignment does that; one of its own does too. A line that
// the shell cannot read is noted once the file is read, and an assignment to a read-only variable by shellFile.fail.
// With traps, one on a command that fails may leave the file.
func (p *shellReader) certain(traps bool) bool {
	list := p.blocks[0].node.parts[0].nodes
	if p.heredoc || p.confused || p.deep || p.open() || len(list) == 0 || list[len(list)-1] != p.node || p.node.op != "" || p.node.cmd.mayFail {
		return false
	}
	for ; p.checked < len(list)-1; p.checked++ {
		n := list[p.checked]
		p.plain = p.plain && n.function != ""
		p.harmless = p.harmless && (n.function != "" || n.harmless())
	}
	return (p.plain || p.harmless && !traps) && !slices.ContainsFunc(p.node.cmd.words, func(w shellWord) bool {
		m := shellAssignRe.FindStringSubmatch(w.text)
		return strings.ContainsAny(w.raw, "$`(") || m != nil && m[1] != "TMOUT"
	})
}

// within reports whether any open block satisfies f.
func (p *shellReader) within(f func(shellBlock) bool) bool { return slices.ContainsFunc(p.blocks, f) }

// here is where the next command runs.
func (p *shellReader) here() reached {
	r := p.top().base
	switch p.op {
	case "&&":
		r = r.when(p.status)
	case "||":
		r = r.when(p.status.not())
	}
	if p.confused {
		return mayRun
	}
	return r
}

// finish records the outcome of a command or block of the list.
func (p *shellReader) finish(t truth) {
	if p.negate {
		t = t.not()
	}
	runs := holds
	switch p.op {
	case "&&":
		runs = p.status
	case "||":
		runs = p.status.not()
	case "|":
		t = unsure
	}
	switch runs {
	case holds:
		p.status = t
	case unsure:
		p.status = unsure
	case fails: // it does not run: what was before it still stands
	}
	p.op, p.negate = "", false
}

func (p *shellReader) push(b shellBlock) {
	p.alone = false
	b.function, p.header = p.header, ""
	if len(p.blocks) > maxShellBlocks {
		p.confused, p.deep = true, true
		return
	}
	b.base, b.op, b.status, b.negate = p.here(), p.op, p.status, p.negate
	b.rest = b.base
	b.node = &shellNode{kind: b.kind, src: p.src, op: b.op, negate: b.negate, function: b.function, subject: b.subject}
	if b.kind != "case" {
		b.node.parts = []shellPart{{word: b.kind}}
	}
	p.add(b.node)
	p.blocks = append(p.blocks, b)
	p.op, p.status, p.negate = "", holds, false
}

// pop ends the innermost block, which must be of the given kind.
func (p *shellReader) pop(kind string, t truth) {
	for k := len(p.blocks) - 1; k > 0; k-- {
		if p.blocks[k].kind != kind {
			p.confused = true // a block that is not closed
			continue
		}
		p.op, p.status, p.negate, p.closed = p.blocks[k].op, p.blocks[k].status, p.blocks[k].negate, p.blocks[k].node
		p.blocks = p.blocks[:k]
		p.finish(t)
		return
	}
	p.confused = true
}

// close notes a list without any command, or with only a time or an && at its end, that a reserved word (or a parenthesis) ends.
func (p *shellReader) close() {
	if in := p.top().node; p.alone || p.op != "" || p.header != "" || *p.left >= 0 && in.kind != "case" && in.kind != "file" && len(in.parts) > 0 && len(in.parts[len(in.parts)-1].nodes) == 0 {
		p.invalid = true
	}
}

// keyword applies a reserved word at the start of a command. It reports false for any other word.
func (p *shellReader) keyword(w string) bool {
	top := p.top()
	branch := func(kind string, after ...string) bool {
		if top.kind != kind {
			p.confused = true
			return false
		}
		p.invalid = p.invalid || !slices.Contains(after, top.word)
		top.word = w
		return true
	}
	switch w {
	case "then", "elif", "else", "fi", "do", "done", "}":
		p.close()
	}
	switch w {
	case "if":
		p.push(shellBlock{kind: "if"})
	case "then":
		if branch("if", "", "elif") {
			top.base, top.rest = top.rest.when(p.status), top.rest.when(p.status.not())
			p.part(w, nil)
		}
		p.op, p.status = "", holds
	case "elif", "else":
		if branch("if", "then") {
			top.base = top.rest
			p.part(w, nil)
		}
		p.op, p.status = "", holds
	case "fi":
		branch("if", "then", "else")
		p.pop("if", unsure)
	case "while", "until":
		p.push(shellBlock{kind: "loop", subject: shellWord{raw: w}})
	case "do":
		if branch("loop", "") {
			top.base = min(top.base, mayRun)
			p.part(w, nil)
		}
		p.op, p.status = "", holds
	case "done":
		branch("loop", "do")
		p.pop("loop", unsure)
	case "esac":
		p.pop("case", unsure)
	case "{":
		p.push(shellBlock{kind: "{"})
	case "}":
		p.pop("{", p.status)
	case "!":
		p.negate, p.alone = !p.negate, true
		p.invalid = p.invalid || p.op == "|"
	case "time":
		p.alone = true
	default:
		return false
	}
	return true
}

// arm starts a branch of a case: the shell takes the first one with a pattern that matches.
func (p *shellReader) arm(patterns []shellWord) {
	top := p.top()
	match := unsure
	for _, w := range patterns {
		if w.raw == "*" || top.flags && matchesI(w) {
			match = holds
		}
	}
	top.base, top.rest = top.rest.when(match), top.rest.when(match.not())
	top.patterns = false
	p.part("", patterns)
	p.op, p.status = "", holds
}

// line reads one logical line.
func (p *shellReader) line(code string) {
	if p.between() {
		p.first, p.defines, p.heredoc = nil, nil, false
		p.checked, p.plain, p.harmless = len(p.blocks[0].node.parts[0].nodes), true, true
	}
	defer func() {
		if p.first != nil {
			p.first.defines = p.defines
		}
	}()
	p.heredoc = p.heredoc || strings.Contains(code, "<<")
	var cmd shellCommand
	flush := func() *shellNode {
		p.invalid = p.invalid || len(cmd.words) == 1 && slices.Contains([]string{"function", "case", "for", "select"}, cmd.words[0].raw)
		n := &shellNode{cmd: cmd, src: p.src, op: p.op, negate: p.negate}
		switch {
		case len(cmd.words) > 0:
			p.add(n)
			p.node, p.alone = n, false
			p.run(cmd)
			t := conditionOf(cmd.words, nil)
			if p.noLogin && cmd.words[0].text == "shopt" {
				t = t.not()
			}
			p.finish(t)
		case cmd.mayFail && p.closed != nil:
			p.closed.cmd.mayFail, p.status = true, unsure
		case cmd.redirected && p.closed == nil:
			p.add(n)
			p.finish(unsure)
		}
		cmd, p.closed = shellCommand{}, nil
		return n
	}
	newline := func() {
		if len(cmd.words) == 2 && cmd.words[0].raw == "case" && !cmd.redirected {
			p.subject, cmd = cmd.words, shellCommand{}
			return
		}
		if p.alone && len(cmd.words) == 0 {
			cmd.redirected, p.alone = true, false
		}
		flush()
	}
	// end is flush before what must follow a command. A missing one gets a node, so that
	// a | or & is not taken to be about the command on the line before.
	end := func() {
		if len(cmd.words) == 0 && !cmd.redirected && p.closed == nil {
			p.invalid = true
			p.add(&shellNode{src: p.src, op: p.op, negate: p.negate})
		}
		p.alone = false
		flush()
	}
	after := func(k int) byte { // the next character that is not blank
		for ; k < len(code); k++ {
			if code[k] != ' ' && code[k] != '\t' {
				return code[k]
			}
		}
		return 0
	}
	subshells := 0 // that start with ((
	for i := 0; i < len(code); {
		rest := code[i:]
		top := p.top()
		switch c := code[i]; {
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case p.subject != nil && c != '\n': // only the in of the case may come
			w, n := readShellWord(rest, commandStop)
			if cmd.words, p.subject = p.subject, nil; w.raw != "in" || p.returned && trimASCII(rest[n:]) == "" { // with a return, it is another word
				p.confused = true
				continue
			}
			i += n
			p.push(shellBlock{kind: "case", patterns: true, flags: isShellFlags(cmd.words[1].text), subject: cmd.words[1]})
			cmd = shellCommand{}
		case top.patterns: // the patterns of a case, up to ")"
			switch {
			case c == ')':
				p.invalid = p.invalid || len(cmd.words) == 0 || strings.HasSuffix(strings.TrimRight(code[:i], " \t"), "|")
				p.arm(cmd.words)
				cmd = shellCommand{}
				i++
			case strings.IndexByte("(|\n;&<>", c) >= 0:
				p.invalid = p.invalid || strings.IndexByte(";&<>", c) >= 0
				i++
			default:
				w, n := readShellWord(rest, commandStop)
				i += n
				if len(cmd.words) == 0 && w.raw == "esac" {
					p.keyword("esac")
					continue
				}
				p.glob(w)
				p.invalid = p.invalid || len(cmd.words) > 0 && !strings.HasSuffix(strings.TrimRight(code[:i-n], " \t"), "|")
				cmd.words = append(cmd.words, w)
			}
		case len(cmd.words) > 0 && cmd.words[0].raw == "[[" && c == '\n':
			i++
		case len(cmd.words) > 0 && cmd.words[0].raw == "[[": // a condition has its own operators
			w, n := readShellWord(rest, commandStop)
			switch {
			case cmd.words[len(cmd.words)-1].raw == "=~": // in a regular expression, parentheses are text
				w, n = readShellWord(rest, regexStop)
			case strings.HasPrefix(rest, "&&") || strings.HasPrefix(rest, "||"):
				w, n = shellWord{rest[:2], rest[:2], rest[:2]}, 2
			}
			i += n
			if cmd.words = append(cmd.words, w); w.raw == "]]" {
				p.invalid = p.invalid || !isCondition(cmd.words[1:len(cmd.words)-1])
				if p.header == "" {
					p.closed = flush()
					continue
				}
				p.closed = &shellNode{kind: "[[", src: p.src, op: p.op, negate: p.negate, function: p.header} // the body of a function
				p.add(p.closed)
				p.finish(holds)
				p.header, cmd = "", shellCommand{}
			}
		case c == '\n':
			i++
			newline()
		case strings.HasPrefix(rest, ";;") || strings.HasPrefix(rest, ";&"):
			flush()
			if top := p.top(); top.kind == "case" {
				top.patterns = true
			} else {
				p.confused = true
			}
			i += 2
			if rest[1] == '&' || strings.HasPrefix(rest, ";;&") {
				if len(top.node.parts) > 0 { // goes on to the next branch, or to the next pattern
					top.node.parts[len(top.node.parts)-1].goesOn = true
				}
				top.rest = max(top.rest, min(top.base, mayRun))
				i += strings.Count(rest[2:min(len(rest), 3)], "&")
			}
			p.op = ""
		case strings.HasPrefix(rest, "&&") || strings.HasPrefix(rest, "||"):
			end()
			p.op = rest[:2]
			i += 2
		case strings.HasPrefix(rest, "&>"):
			i++ // a redirection, read next
		case c == '|':
			end()
			p.op = "|"
			i++
			if strings.HasPrefix(code[i:], "&") {
				i++
			}
		case c == '&':
			end()
			p.background()
			p.op = ""
			i++
		case c == ';':
			if p.alone {
				newline()
			} else {
				end()
			}
			p.op = ""
			i++
		case c == '!' && strings.HasPrefix(rest, "!(") && len(cmd.words) == 0 && p.closed == nil && p.header == "" && !p.extglob: // a ! before a subshell
			p.keyword("!")
			i++
		case c == '(':
			switch {
			case (len(cmd.words) == 1 || p.header != "" && len(cmd.words) == 0) && after(i+1) == ')':
				if len(cmd.words) == 1 { // name()
					p.header = cmd.words[0].text
					p.function(p.header)
					p.invalid = p.invalid || cmd.redirected || slices.Contains([]string{"case", "function", "coproc"}, cmd.words[0].raw)
					if cmd.words[0].raw == p.header { // in quotes, it is no alias
						p.defines = append(p.defines, p.header)
					}
				}
				cmd = shellCommand{}
				i += strings.IndexByte(rest, ')') + 1
			case (len(cmd.words) == 0 && isArithmetic(rest) || len(cmd.words) > 0 && cmd.words[0].raw == "for" && strings.HasPrefix(rest, "((")) && p.header == "":
				n := skipParens(rest)
				cmd.words = append(cmd.words, shellWord{raw: "((", text: "((", own: "(("}, shellWord{raw: rest[:n], text: rest[:n], own: rest[:n]})
				i += n
				p.invalid = p.invalid || !strings.HasSuffix(rest[:n], ")") || skipParens(rest+"x") > n || cmd.words[0].raw == "for" && strings.Count(rest[:n], ";") < 2
				if cmd.words[0].raw == "((" {
					p.closed = flush()
				}
			default:
				p.invalid = p.invalid || len(cmd.words) > 0 && cmd.words[0].raw != "coproc" || p.closed != nil // after a word, there is no subshell
				flush()
				if strings.HasPrefix(rest, "((") {
					if subshells++; subshells > maxDoubleParens {
						p.confused = true
						return
					}
					// The body of a function is not read, and bash fails on ((a) at the end of a line.
					p.invalid = p.invalid || p.header != "" || strings.HasPrefix(rest[1+skipParens(rest[1:]):], "\n")
				}
				p.push(shellBlock{kind: "("})
				i++
			}
		case c == ')':
			flush()
			p.close()
			p.pop("(", p.status)
			i++
		case (c == '<' || c == '>') && !strings.HasPrefix(rest, "<(") && !strings.HasPrefix(rest, ">("):
			op := redirectionRe.FindString(rest)
			i += len(op)
			cmd.redirected = true
			for i < len(code) && (code[i] == ' ' || code[i] == '\t') {
				i++
			}
			if i < len(code) && !strings.HasSuffix(op, "&-") && (strings.IndexByte("\n;&|()<>", code[i]) < 0 || strings.HasPrefix(code[i:], "<(") || strings.HasPrefix(code[i:], ">(")) {
				w, n := readShellWord(code[i:], commandStop)
				i += n
				if op == "<<<" {
					cmd.here = append(cmd.here, w)
				} else if op != "<<" && op != "<<-" && !fileDescriptorRe.MatchString(op+w.text) && w.text != "/dev/null" && !strings.HasPrefix(w.raw, "<(") && !strings.HasPrefix(w.raw, ">(") {
					cmd.mayFail = true
				}
			} else if !strings.HasSuffix(op, "&-") && op != "<<" && op != "<<-" { // to nothing
				p.invalid = true
			}
		default:
			w, n := readShellWord(rest, commandStop)
			i += n
			if i < len(code) && (code[i] == '<' || code[i] == '>') && descriptorRe.MatchString(w.raw) {
				continue // the file descriptor of a redirection
			}
			p.glob(w)
			if len(cmd.words) == 0 {
				// A word after a fi. After a ]], only bash 5.2 takes a then without a ; before it.
				p.invalid = p.invalid || p.closed != nil && (p.closed.kind == "" || p.closed.kind == "[[" || !slices.Contains([]string{"then", "elif", "else", "fi", "do", "done", "esac", "}"}, w.raw))
				p.closed = nil
				if p.keyword(w.raw) || w.raw == "-p" { // an option of time
					continue
				}
				if w.raw == "for" || w.raw == "select" {
					p.push(shellBlock{kind: "loop"})
				} else if p.header != "" && w.raw != "case" && w.raw != "[[" {
					p.invalid = true // a function without a body
				}
			}
			if w.raw == "do" && (len(cmd.words) == 2 && (cmd.words[0].raw == "for" || cmd.words[0].raw == "select") || len(cmd.words) == 3 && cmd.words[1].raw == "((") { // for i do
				newline()
				p.keyword("do")
				continue
			}
			cmd.words = append(cmd.words, w)
			switch {
			case len(cmd.words) == 2 && cmd.words[0].raw == "function":
				p.function(w.text)
				p.header, cmd = w.text, shellCommand{}
			case len(cmd.words) == 3 && cmd.words[0].raw == "case" && w.raw == "in":
				p.push(shellBlock{kind: "case", patterns: true, flags: isShellFlags(cmd.words[1].text), subject: cmd.words[1]})
				cmd = shellCommand{}
			}
		}
	}
	if !p.top().patterns {
		p.invalid = p.invalid || p.returned && p.closed != nil && len(cmd.words) == 0 && !cmd.redirected
		newline()
	} else if len(cmd.words) > 0 { // the ")" is on the same line
		p.invalid = true
	}
}

// glob notes a pattern that is a syntax error, since no file turns it on: *(a), also the *(N) of zsh.
func (p *shellReader) glob(w shellWord) {
	p.invalid = p.invalid || !p.extglob && extglobRe.MatchString(w.raw) && !strings.ContainsAny(w.raw, "\\'\"$`")
}

var (
	extglobRe = regexp.MustCompile(`[@?*+!]\(`)
	// The operator of a redirection, and what may be written before it.
	redirectionRe = regexp.MustCompile(`^(?:<<<|<<-|<<|<&-|<&|<>|<|>>|>&-|>&|>\||>)`)
	descriptorRe  = regexp.MustCompile(`^(?:[0-9]+|\{\w+\})$`)
	comparisonRe  = regexp.MustCompile(`^(?:<|>|-(?:eq|ne|lt|le|gt|ge|nt|ot|ef))$`)
	unaryRe       = regexp.MustCompile(`^-[a-hknoprstuvwxzGLNORS]$`)
)

// isCondition reports whether the shell can read the words of a [[ ]]. It does not look into patterns.
func isCondition(words []shellWord) bool {
	is := func(k int, texts ...string) bool { return k < len(words) && slices.Contains(texts, words[k].raw) }
	operand := func(k int) bool { return k < len(words) && !is(k, "&&", "||", "(", ")", "<", ">", "&", "|", ";") }
	depth := 0
	for k := 0; ; k++ {
		for ; is(k, "!", "("); k++ {
			if words[k].raw == "(" {
				depth++
			}
		}
		if !operand(k) {
			return false
		}
		switch {
		case is(k+1, "=", "==", "!=", "=~"):
			if !operand(k + 2) {
				return false
			}
			k += 3
		case k+1 < len(words) && comparisonRe.MatchString(words[k+1].raw):
			if !operand(k + 2) {
				return false
			}
			k += 3
		case unaryRe.MatchString(words[k].raw) && operand(k+1):
			k += 2
		default:
			k++
		}
		for ; is(k, ")"); k++ {
			depth--
		}
		if k == len(words) {
			return depth == 0
		}
		if depth < 0 || !is(k, "&&", "||") {
			return false
		}
	}
}

// commandStop is what ends a word besides a blank.
const commandStop = ";&|()<>"

// regexStop is what ends a regular expression in a [[ ]] besides a blank, outside of its parentheses.
const regexStop = ";&<>)"

// fileDescriptorRe is a redirection to another one, 2>&1.
var fileDescriptorRe = regexp.MustCompile(`&[0-9]+-?$`)

// readShellWord reads the word code starts with and returns how long it is (at least 1).
func readShellWord(code, stop string) (w shellWord, n int) {
	var text, own strings.Builder
	both := func(s string) { text.WriteString(s); own.WriteString(s) }
	i := 0
scan:
	for i < len(code) {
		rest := code[i:]
		switch c := code[i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			break scan
		case c == '\\':
			if i+1 < len(code) {
				both(code[i+1 : i+2])
			}
			i += 2
		case c == '\'':
			end := strings.IndexByte(rest[1:], '\'')
			if end < 0 {
				end = len(rest) - 1
			}
			both(rest[1 : 1+end])
			i += end + 2
		case strings.HasPrefix(rest, "$'"):
			n := skipANSIQuote(rest)
			both(strings.TrimSuffix(rest[2:n], "'"))
			i += n
		case c == '"':
			k := i + 1
			for k < len(code) && code[k] != '"' {
				switch {
				case code[k] == '\\' && k+1 < len(code):
					if strings.IndexByte("\"\\$`", code[k+1]) < 0 {
						both(`\`)
					}
					both(code[k+1 : k+2])
					k += 2
				default:
					n := skipExpansion(code[k:])
					if n == 0 {
						both(code[k : k+1])
						k++
						continue
					}
					text.WriteString(code[k : k+n])
					if !isSubstitution(code[k:]) {
						own.WriteString(code[k : k+n])
					}
					k += n
				}
			}
			i = k + 1
		case skipExpansion(rest) > 0:
			n := skipExpansion(rest)
			text.WriteString(rest[:n])
			if !isSubstitution(rest) {
				own.WriteString(rest[:n])
			}
			i += n
		case c == '(' && (stop == regexStop || i > 0 && strings.IndexByte("=@+?*!", code[i-1]) >= 0): // a regular expression, an array, or an extended glob
			n := skipParens(rest)
			both(rest[:n])
			i += n
		case strings.IndexByte(stop, c) >= 0:
			if i == 0 {
				both(rest[:1])
			}
			break scan
		default:
			both(rest[:1])
			i++
		}
	}
	i = min(max(i, 1), len(code))
	w = shellWord{raw: code[:i], text: text.String(), own: own.String()}
	if w.own == w.text {
		w.own = w.text // one copy is enough to keep
	}
	return w, i
}

// isSubstitution reports whether code starts with commands that run in a subshell (or with a process that does).
func isSubstitution(code string) bool {
	return code[0] == '`' || code[0] == '<' || code[0] == '>' || strings.HasPrefix(code, "$(") && !strings.HasPrefix(code, "$((")
}

// skipExpansion returns the length of the $( ), ${ }, ` ` or <( ) that code
// starts with, 0 when it starts with none of them.
func skipExpansion(code string) int {
	switch {
	case strings.HasPrefix(code, "$("), strings.HasPrefix(code, "<("), strings.HasPrefix(code, ">("):
		return min(1+skipParens(code[1:]), len(code))
	case strings.HasPrefix(code, "${"):
		return skipNested(code, 2, 0, '}') // a { of its own does not nest: ${x%%{*}
	case strings.HasPrefix(code, "$["): // the old $(( ))
		return skipNested(code, 2, '[', ']')
	case strings.HasPrefix(code, "`"):
		for i := 1; i < len(code); i++ {
			switch code[i] {
			case '\\':
				i++
			case '`':
				return i + 1
			}
		}
		return len(code)
	}
	return 0
}

// maxDoubleParens bounds the (( on a line that are two subshells: each is read up to its end to tell.
const maxDoubleParens = 10

// isArithmetic reports whether code starts with a (( )), or one that may go on after the end of code. When the ) of the second ( has
// no other right after it, the shell reads two subshells: ((a); (b)). So ((a) (b)) is a syntax error.
func isArithmetic(code string) bool {
	if !strings.HasPrefix(code, "((") {
		return false
	}
	n := 1 + skipParens(code[1:])
	return n >= len(code) || code[n] == ')'
}

// skipParens returns the length of the ( ) that code starts with.
func skipParens(code string) int { return skipNested(code, 1, '(', ')') }

// skipNested returns where the block that starts before i ends: just after its
// closing character, or the length of code when there is none. open is what
// nests in it, 0 for nothing.
func skipNested(code string, i int, open, shut byte) int {
	for depth := 1; i < len(code); {
		n := skipQuoted(code[i:])
		switch {
		case n > 0:
			i += n
			continue
		case code[i] == open:
			depth++
		case code[i] == shut:
			if depth--; depth == 0 {
				return i + 1
			}
		}
		i++
	}
	return len(code)
}

// skipQuoted returns the length of the escaped character, quoted string or
// expansion that code starts with, 0 when it starts with none.
func skipQuoted(code string) int {
	switch {
	case code[0] == '\\':
		return min(2, len(code))
	case code[0] == '\'':
		if end := strings.IndexByte(code[1:], '\''); end >= 0 {
			return end + 2
		}
		return len(code)
	case strings.HasPrefix(code, "$'"):
		return skipANSIQuote(code)
	case code[0] == '"':
		return skipDoubleQuote(code)
	}
	return skipExpansion(code)
}

func skipDoubleQuote(code string) int {
	for i := 1; i < len(code); {
		switch code[i] {
		case '"':
			return i + 1
		case '\\':
			i += 2
		default:
			i += max(skipExpansion(code[i:]), 1)
		}
	}
	return len(code)
}

// skipANSIQuote returns the length of the $'...' that code starts with.
func skipANSIQuote(code string) int {
	for i := 2; i < len(code); i++ {
		switch code[i] {
		case '\\':
			i++
		case '\'':
			return i + 1
		}
	}
	return len(code)
}

// shellText is what a line leaves for the next ones: where its comment starts
// (its length when it has none), whether it is still inside a quote, a $( ), an
// array or a [[ ]], and the terminators of its here-documents, in order (after
// a tab when it may be indented with tabs), with where the first one starts.
func shellText(code string) (comment int, open bool, heredocs []string, first int) {
	var in []byte // what is open: a double quote, and the $( and =( with the parentheses in them
	condition := false
	subshells := 0
	for i := 0; i < len(code); {
		rest := code[i:]
		quoted := len(in) > 0 && in[len(in)-1] == '"'
		if quoted {
			switch {
			case rest[0] == '"':
				in = in[:len(in)-1]
				i++
			case rest[0] == '\\':
				i += 2
			case strings.HasPrefix(rest, "$(") && !strings.HasPrefix(rest, "$(("): // here-documents can start inside
				in = append(in, '(')
				i += 2
			default:
				i += max(skipExpansion(rest), 1)
			}
			continue
		}
		start := i == 0 || strings.IndexByte(" \t\n;&|(!", code[i-1]) >= 0 // a word starts here
		switch {
		case rest[0] == '#' && (i == 0 || strings.IndexByte(" \t\n", code[i-1]) >= 0 || !condition && strings.IndexByte(";&|()", code[i-1]) >= 0):
			return i, len(in) > 0 || condition, heredocs, first
		case strings.HasPrefix(rest, "$(("), strings.HasPrefix(rest, "((") && start && len(in) == 0 && !condition && (subshells >= maxDoubleParens || isArithmetic(rest)):
			arithmetic := strings.TrimPrefix(rest, "$")
			n := skipParens(arithmetic)
			if skipParens(arithmetic+"x") > n {
				return len(code), true, heredocs, first
			}
			i += n + len(rest) - len(arithmetic)
		case strings.HasPrefix(rest, "((") && start && len(in) == 0 && !condition:
			subshells++
			i++
		case strings.HasPrefix(rest, "[[") && start && !condition && len(rest) > 2 && strings.IndexByte(" \t\n", rest[2]) >= 0:
			condition = true
			i += 2
		case strings.HasPrefix(rest, "]]") && start && condition:
			condition = false
			i += 2
		case strings.HasPrefix(rest, "<<<"):
			i += 3
		case strings.HasPrefix(rest, "<<") && !condition:
			if len(heredocs) == 0 {
				first = i
			}
			i += 2
			tabs := ""
			if i < len(code) && code[i] == '-' {
				tabs = "\t"
				i++
			}
			for i < len(code) && strings.IndexByte(" \t", code[i]) >= 0 {
				i++
			}
			if i < len(code) {
				w, n := readShellWord(code[i:], commandStop)
				heredocs = append(heredocs, tabs+w.text)
				i += n
			}
		case strings.HasPrefix(rest, "$("), strings.HasPrefix(rest, "=("):
			in = append(in, '(')
			i += 2
		case rest[0] == '(' && len(in) > 0:
			in = append(in, '(')
			i++
		case rest[0] == ')' && len(in) > 0:
			in = in[:len(in)-1]
			i++
		case rest[0] == '"':
			in = append(in, '"')
			i++
		default:
			n := skipQuoted(rest)
			if n == len(rest) && rest[0] != '\\' && skipQuoted(rest+"x") > n { // it goes on past the line
				return len(code), true, heredocs, first
			}
			i += max(n, 1)
		}
	}
	return len(code), len(in) > 0 || condition, heredocs, first
}

// stripShellComment removes a comment: "#" at the start of a word, outside quotes.
func stripShellComment(text string) string {
	comment, _, _, _ := shellText(text)
	return text[:comment]
}

// matchesI reports whether a pattern is *i*, which the options of an interactive shell match. A quoted "*" stands for itself.
func matchesI(w shellWord) bool { return w.raw == "*i*" || w.raw == `*"i"*` || w.raw == "*'i'*" }

// isShellFlags reports whether text is $-, the options of the shell.
func isShellFlags(text string) bool { return text == "$-" || text == "${-}" }

// conditionOf is what a command returns in an interactive bash login shell on
// a terminal, for the few that startup files use to tell one. scope holds what
// is known of the variables, nil for nothing.
func conditionOf(words []shellWord, scope *shellScope) truth {
	name := words[0].text
	switch {
	case len(words) > maxTestWords: // evaluated in quadratic time
		return unsure
	case name == "[" && words[len(words)-1].text == "]" || name == "[[" && words[len(words)-1].text == "]]":
		return evalTest(words[1:len(words)-1], name == "[[", scope)
	case name == "test":
		return evalTest(words[1:], false, scope)
	case len(words) == 1 && (name == "true" || name == ":"):
		return holds
	case len(words) == 1 && name == "false":
		return fails
	case len(words) == 2 && name == "tty" && words[1].text == "-s":
		return holds
	case len(words) == 3 && name == "shopt" && words[1].text == "-q" && words[2].text == "login_shell":
		return scope.login()
	}
	return unsure
}

// splitTest finds the -o or || an expression is made of, or else its -a or &&,
// outside of parentheses, and the outcome that one side of it decides (0 when
// it has none).
func splitTest(args []shellWord) (k int, wins truth) {
	or, and, depth := 0, 0, 0
	for k, w := range args {
		switch w.text {
		case "(":
			depth++
		case ")":
			depth--
		case "-o", "||":
			if depth == 0 && or == 0 {
				or = k
			}
		case "-a", "&&":
			if depth == 0 && and == 0 {
				and = k
			}
		}
	}
	if or > 0 {
		return or, holds
	}
	return and, fails
}

// evalTest evaluates the expression of [ ], test or [[ ]].
func evalTest(args []shellWord, double bool, scope *shellScope) truth {
	if k, wins := splitTest(args); k > 0 {
		a, b := evalTest(args[:k], double, scope), evalTest(args[k+1:], double, scope)
		switch {
		case a == wins || b == wins:
			return wins
		case a == unsure || b == unsure:
			return unsure
		}
		return wins.not()
	}
	if len(args) > 1 && args[0].raw == "!" {
		return evalTest(args[1:], double, scope).not()
	}
	if n := len(args); n > 2 && args[0].text == "(" && args[n-1].text == ")" && !strings.Contains(args[1].text, "=") {
		return evalTest(args[1:n-1], double, scope)
	}
	truthOf := func(b bool) truth {
		if b {
			return holds
		}
		return fails
	}
	// Outside [[ ]] an expansion without quotes is split into words: an empty one is no word at all, and a prompt may be several.
	variable := func(w shellWord) (set, known bool) {
		if set, known = shellVariableSet(w.text); !known {
			t := scope.nonEmpty(w)
			set, known = t == holds, t != unsure
		}
		if !double && !strings.Contains(w.raw, `"`) && (!set || strings.Contains(w.raw, "PS1")) {
			return set, false
		}
		return set, known
	}
	switch len(args) {
	case 1:
		if args[0].text == args[0].raw && strings.Contains(args[0].raw, "!(") { // [[ !($X) ]]
			return unsure
		}
		if set, known := variable(args[0]); known {
			return truthOf(set)
		}
		return scope.nonEmpty(args[0])
	case 2:
		set, known := variable(args[1])
		if args[0].text == "-z" { // no words, or several, are no more empty than one
			if set, known = shellVariableSet(args[1].text); !known {
				t := scope.nonEmpty(args[1])
				set, known = t == holds, t != unsure
			}
		}
		switch op := args[0].text; {
		case op == "-n" && known:
			return truthOf(set)
		case op == "-z" && known:
			return truthOf(!set)
		case op == "-t" && slices.Contains([]string{"0", "1", "2"}, args[1].text):
			return holds
		case op == "-v":
			return scope.set(args[1].text)
		case fileTestRe.MatchString(op):
			return scope.file(op, args[1], double)
		}
	case 3:
		left, op, right := args[0].text, args[1].text, args[2].text
		equal := unsure
		switch set, known := variable(args[0]); {
		case known && right == "" && (op == "=" || op == "==" || op == "!="):
			equal = truthOf(!set)
		case double && isShellFlags(left) && matchesI(args[2]) && (op == "=" || op == "==" || op == "!="),
			double && isShellFlags(left) && right == "i" && op == "=~":
			equal = holds
		case withoutIRe.MatchString(left) && isShellFlags(right) && (op == "=" || op == "==" || op == "!="):
			equal = fails
		default:
			return scope.compare(args[0], op, args[2], double)
		}
		if op == "!=" {
			return equal.not()
		}
		return equal
	}
	return unsure
}

var (
	fileTestRe = regexp.MustCompile(`^-[edfrswxhL]$`)
	// $- with its i cut out, which differs from $- in an interactive shell.
	withoutIRe = regexp.MustCompile(`^\$\{-(?:##?\*i|%%?i\*|//?i/?)\}$`)
	// A variable, with what the expansion gives when it is not set (-) or set (+).
	variableRe = regexp.MustCompile(`^\$(?:(\w+)|\{(\w+)(?::?([-+])([^}]*))?\})$`)
)

// shellVariableSet reports whether an expansion gives any text, for the
// variables whose state an interactive bash login shell is sure of.
func shellVariableSet(text string) (set, known bool) {
	m := variableRe.FindStringSubmatch(text)
	if m == nil {
		return false, false
	}
	switch m[1] + m[2] {
	case "PS1", "BASH", "BASH_VERSION":
		return m[3] != "+" || m[4] != "", true
	case "ZSH_VERSION", "KSH_VERSION":
		return false, m[3] != "-" || m[4] == ""
	}
	return false, false
}

// shellFile is what one startup file does, read command by command.
type shellFile struct {
	scanner   *shellScanner
	reader    *shellReader
	src       string        // the line being read
	cond      bool          // it may not run
	outer     bool          // the line that sources the file may not run
	end       string        // the return before it that some sessions may take
	sourceEnd string        // the same, for the files the line sources
	sourced   bool          // another file sources this one
	masks     []shellListed // its umask commands
	timeouts  []shellListed // its changes to TMOUT
	failed    []*shellNode  // the commands that an error may end, with the rest of what the shell reads together with them
}

// shellListed is a command of a file that a list of the facts has at index at.
type shellListed struct {
	at   int
	node *shellNode
}

// inShell returns the list without the commands that run in a child of the shell:
// a | or & after them, or after their block, tells only once the file is read.
func (c *shellFile) inShell(list []ShellValue, listed []shellListed) []ShellValue {
	kept := list[:0]
	for k, v := range list {
		if len(listed) == 0 || listed[0].at != k {
			kept = append(kept, v)
			continue
		}
		if !listed[0].node.inSubshell(c.scanner.lastPipe) {
			kept = append(kept, v)
		}
		listed = listed[1:]
	}
	return kept
}

// leaveOut takes the changes that children of the shell make out of what was read, of which the events start at first.
func (c *shellFile) leaveOut(first int) {
	s := c.scanner
	s.env.TMOUT, s.env.Umask = c.inShell(s.env.TMOUT, c.timeouts), c.inShell(s.env.Umask, c.masks)
	kept := slices.DeleteFunc(slices.Clone(s.events[first:]), func(e shellEvent) bool { return e.node.inSubshell(s.lastPipe) })
	s.events = append(s.events[:first], kept...)
}

// mayEnd is the return (or break) that some sessions may take before the line
// being read, "" for none.
func (c *shellFile) mayEnd() string { return cmp.Or(c.scanner.broken, c.end) }

func unreadNote(what string) string {
	return ": vmsctl cannot tell what this does to " + what
}

// unread notes a change to TMOUT, the umask or PATH that is not read: what the lists
// hold is not all there is.
func (s *shellScanner) unread(what, src string) {
	field := strings.ToLower(what)
	if what == "PATH" {
		field = "path_current_dir"
	}
	if !slices.Contains(s.partial, field) {
		s.partial = append(s.partial, field)
	}
	if what == "TMOUT" {
		s.events = append(s.events, shellEvent{kind: "unread", source: src})
	}
	s.notes = addNote(s.notes, src+unreadNote(what))
}

// addNote adds what is not there yet, up to maxShellNotes of them.
func addNote(notes []string, note string) []string {
	switch {
	case len(notes) > maxShellNotes || slices.Contains(notes, note):
		return notes
	case len(notes) == maxShellNotes:
		note = "there is more that vmsctl does not read, or cannot tell the effect of"
	}
	return append(notes, note)
}

var (
	shellAssignRe = regexp.MustCompile(`(?s)^([A-Za-z_]\w*)(\[[^]]*\])?(\+?)=(.*)$`)
	// ${TMOUT:=600} and $((TMOUT = 0)) set the variable wherever they are.
	expansionSetsRe  = regexp.MustCompile(`\$\{TMOUT:?=|\$\(\([^)]*(?:\bTMOUT\s*(?:[-+*/%&|^]|<<|>>)?=[^=]|\bTMOUT\s*(?:\+\+|--)|(?:\+\+|--)\s*TMOUT\b)`)
	arithmeticSetsRe = regexp.MustCompile(`\bTMOUT\s*(?:(?:[-+*/%&|^]|<<|>>)?=(?:[^=]|$)|\+\+|--)|(?:\+\+|--)\s*TMOUT\b`)
	// ${X:?} fails when X is not set, and ${X:=1} when it is read-only.
	expansionFailsRe = regexp.MustCompile(`\$\{!?([\w@*]+)(?:\[[^]]*\])?:?([?=])`)
	quotedRe         = regexp.MustCompile(`(?s)"(?:[^"\\]|\\.)*"|'[^']*'|\\.`)
	escapedRe        = regexp.MustCompile(`(?s)\\.`)
	// Text that sets one of the two once a shell runs it.
	textSetsTMOUTRe = regexp.MustCompile(`\bTMOUT(?:\[[^]]*\])?\+?=|\b(?:unset|read|readarray|mapfile|getopts|printf|for|let|declare|typeset|local|export|readonly)\b[^;&|\n]*\bTMOUT\b`)
	textSetsUmaskRe = regexp.MustCompile(`(?:^|[\s;&|({'"\\=])umask["']?\s+(?:-S\s+)?["'\\]*(?:[0-7$]|[ugoa]*[-+=])`)
	// The signals that no command of a file raises. A trap on another one, ERR, DEBUG or CHLD, may return from the file.
	quietSignalRe = regexp.MustCompile(`(?i)^(?:0|1|2|3|15|(?:SIG)?(?:EXIT|HUP|INT|QUIT|TERM|TSTP|WINCH|USR[12]))$`)
	umaskEndRe    = regexp.MustCompile("[\\s;&|)\"']")
)

// split returns the assignments a command starts with and its other words,
// without the "command" or "builtin" before a name (builtin is true then). It
// returns no words for a "command -v", which only says what a name is.
func (cmd shellCommand) split() (assigned, words []shellWord, builtin bool) {
	words = cmd.words
	for len(words) > 0 && shellAssignRe.MatchString(words[0].raw) {
		words = words[1:]
	}
	assigned = cmd.words[:len(cmd.words)-len(words)]
	for len(words) > 0 && (words[0].text == "command" || words[0].text == "builtin") {
		builtin = true
		words = words[1:]
		for len(words) > 0 && strings.HasPrefix(words[0].text, "-") {
			if strings.ContainsAny(words[0].text, "vV") {
				return assigned, nil, true
			}
			words = words[1:]
		}
	}
	return assigned, words, builtin
}

// command reads one command: what it does to TMOUT and the umask, and whether
// the shell goes on to the next one.
func (c *shellFile) command(cmd shellCommand) {
	s := c.scanner
	for _, w := range cmd.words {
		if expansionSetsRe.MatchString(w.own) {
			s.unread("TMOUT", c.src)
		}
	}
	assigned, words, _ := cmd.split()
	if len(words) > 0 && (slices.ContainsFunc(cmd.words, c.expansionFails) || slices.ContainsFunc(cmd.here, c.expansionFails)) {
		c.fail()
	}
	setsTMOUT := slices.ContainsFunc(assigned, func(w shellWord) bool { return strings.HasPrefix(w.text, "TMOUT") })
	if len(words) == 0 {
		if len(assigned) == len(cmd.words) {
			for _, w := range assigned {
				if m := shellAssignRe.FindStringSubmatch(w.text); s.readOnly[m[1]] || s.integers[m[1]] && !integerRe.MatchString(m[4]) || c.expansionFails(w) {
					c.fail()
				}
				c.assign(w, false)
			}
		}
		return
	}
	name, args := words[0].text, words[1:]
	switch name {
	case "return", "exec", "break", "continue":
		c.leave(name, args)
	case "umask":
		c.umask(args)
	case "export", "readonly", "declare", "typeset", "local":
		c.declare(name, args)
		// "TMOUT=600 export TMOUT" sets it; before any other command it is set for that command only.
		if setsTMOUT {
			s.unread("TMOUT", c.src)
		}
	case "unset":
		c.unset(args)
	case "((", "let":
		if slices.ContainsFunc(args, func(w shellWord) bool { return arithmeticSetsRe.MatchString(w.text) }) {
			s.unread("TMOUT", c.src)
		}
	case "for", "select", "read", "mapfile", "readarray", "getopts", "wait", "printf":
		c.names(name, args)
	case "eval", "source", ".", "trap", "alias":
		s.traps = s.traps || name == "eval" && slices.ContainsFunc(args, func(w shellWord) bool { return strings.Contains(w.text, "trap") }) ||
			name == "trap" && len(args) > 1 && slices.ContainsFunc(args[1:], func(w shellWord) bool { return !quietSignalRe.MatchString(w.text) })
		c.text(append(slices.Clone(args), cmd.here...))
		if name == "eval" && c.evaluated(args) {
			s.unread("umask", c.src)
			s.unread("TMOUT", c.src)
		}
	case "shopt":
		s.lastPipe = s.lastPipe || slices.ContainsFunc(args, func(w shellWord) bool { return w.text == "lastpipe" })
	default:
		// A program cannot change the shell that starts it; a function, or a
		// name that is not known, can run its arguments.
		if s.functions[name] || strings.ContainsAny(name, "$`") {
			c.text(args)
		}
		if setsTMOUT && strings.ContainsAny(name, "$`") { // without a command, once it is empty, TMOUT=0 $X sets it
			s.unread("TMOUT", c.src)
		}
		if s.execs[name] {
			c.leave("exec", words)
		}
		if s.failing[name] {
			c.fail()
		}
	}
	if name == "source" || name == "." {
		c.sourceEnd = c.mayEnd()
	}
}

// evaluated reports whether the words that eval is called with run a file in the shell. What in them may end the
// file that has the eval, or the shell, is noted as it is without the eval.
func (c *shellFile) evaluated(args []shellWord) (sources bool) {
	var text strings.Builder
	for _, w := range args {
		text.WriteString(w.own + " ")
	}
	left := maxTestWords
	var r *shellReader
	r = newShellReader(func(cmd shellCommand) {
		_, words, _ := cmd.split()
		if len(words) == 0 {
			return
		}
		name, function := words[0].text, ""
		if k := slices.IndexFunc(r.blocks, func(b shellBlock) bool { return b.function != "" }); k >= 0 {
			function = r.blocks[k].function
		}
		inside := func(kind string) bool { return r.within(func(b shellBlock) bool { return b.kind == kind }) }
		switch {
		case function != "": // it runs where the function is called
			if name == "exec" && len(words) > 1 {
				c.scanner.execs[function] = true
			}
		case name == "." || name == "source":
			sources = true
		case inside("("):
		case name == "return" || name == "exec", (name == "break" || name == "continue") && !inside("loop"):
			c.leave(name, words[1:])
		case c.scanner.execs[name]:
			c.leave("exec", words)
		}
	}, func(string) {}, &left)
	r.line(text.String())
	return sources
}

// leave notes a command after which some sessions may read no further: a
// return (or a continue of the loop that sources the file) ends the file, a
// break of that loop every file after it too, and after an exec another
// program has the session, with or without the TMOUT of the shell. An exit is
// not one: it ends the session, which leaves no idle shell behind.
func (c *shellFile) leave(name string, args []shellWord) {
	subshell := c.reader.op == "|" || c.reader.within(func(b shellBlock) bool { return b.kind == "(" || b.op == "|" })
	if subshell || c.reader.here() == neverRuns {
		return
	}
	if name == "exec" && !slices.ContainsFunc(args, func(w shellWord) bool { return !strings.HasPrefix(w.text, "-") }) {
		return // with redirections only, the shell goes on
	}
	if k := slices.IndexFunc(c.reader.blocks, func(b shellBlock) bool { return b.function != "" }); k >= 0 {
		if name == "exec" { // it runs where the function is called
			c.scanner.execs[c.reader.blocks[k].function] = true
		}
		return
	}
	inLoop := c.reader.within(func(b shellBlock) bool { return b.kind == "loop" })
	switch name {
	case "return":
		c.end = cmp.Or(c.end, c.src)
	case "continue":
		if c.sourced && !inLoop {
			c.end = cmp.Or(c.end, c.src)
		}
	case "break":
		if c.sourced && !inLoop {
			c.scanner.broken = cmp.Or(c.scanner.broken, c.src)
		}
	case "exec":
		c.scanner.left = true
		c.scanner.events = append(c.scanner.events, shellEvent{kind: "exec", source: c.src})
	}
}

// expansionFails reports whether an expansion in a word may end the command by an error.
func (c *shellFile) expansionFails(w shellWord) bool {
	fails := func(text string) bool {
		return slices.ContainsFunc(expansionFailsRe.FindAllStringSubmatch(text, -1), func(m []string) bool { return m[2] == "?" || c.scanner.readOnly[m[1]] })
	}
	return fails(w.own) && fails(quotedRe.ReplaceAllStringFunc(w.raw, func(s string) string { // in single quotes, or after a backslash, it is text
		if s[0] == '"' {
			return escapedRe.ReplaceAllString(s, "")
		}
		return ""
	}))
}

// fail notes that an error may end the command being read, and with it what follows on the line. In a function, it
// does where that is called.
func (c *shellFile) fail() {
	if k := slices.IndexFunc(c.reader.blocks, func(b shellBlock) bool { return b.function != "" }); k >= 0 {
		c.scanner.failing[c.reader.blocks[k].function] = true
		return
	}
	c.failed = append(c.failed, c.reader.node)
}

// assign reads NAME=value, which readonly may make read-only.
func (c *shellFile) assign(w shellWord, readonly bool) {
	m := shellAssignRe.FindStringSubmatch(w.text)
	switch {
	case m == nil:
	case m[1] != "TMOUT": // some command may run its value later
		if v := shellAssignRe.FindStringSubmatch(w.own); v != nil {
			c.text([]shellWord{{text: v[4]}})
		}
	case m[2] != "" || m[3] != "":
		c.scanner.unread("TMOUT", c.src)
	default:
		c.event(shellEvent{kind: "set", value: decimal(trimASCII(m[4])), readonly: readonly})
	}
}

// goesOn takes back that the changes to TMOUT from the given ones on are certain: they are on a line that a block or
// list goes on after, and the shell runs nothing of it when it cannot read the rest.
func (c *shellFile) goesOn(event, listed int) {
	if c.reader.between() {
		return
	}
	for k := range c.scanner.events[event:] {
		c.scanner.events[event+k].cond = c.cond || c.scanner.events[event+k].cond
	}
	for k := range c.scanner.env.TMOUT[listed:] {
		c.scanner.env.TMOUT[listed+k].Conditional = c.cond || c.scanner.env.TMOUT[listed+k].Conditional
	}
}

func (c *shellFile) event(e shellEvent) {
	s := c.scanner
	for len(c.failed) > 0 && c.failed[0].inSubshell(s.lastPipe) {
		c.failed = c.failed[1:]
	}
	e.cond, e.end, e.source, e.node = c.outer || len(c.failed) > 0 || c.cond && !c.reader.certain(s.traps), c.mayEnd(), c.src, c.reader.node
	s.events = append(s.events, e)
	if e.kind != "readonly" {
		c.timeouts = append(c.timeouts, shellListed{len(s.env.TMOUT), e.node})
		s.env.TMOUT = append(s.env.TMOUT, ShellValue{Value: e.value, Readonly: e.readonly, Unset: e.kind == "unset", Conditional: e.cond, Source: e.source})
	}
}

// declare reads the arguments of export, readonly, declare, typeset and local.
func (c *shellFile) declare(name string, args []shellWord) {
	readonly, odd := name == "readonly", false
	fixed, integer := readonly, false
	for _, w := range args {
		n := w.text
		if m := shellAssignRe.FindStringSubmatch(n); m != nil {
			n = m[1]
		}
		if (fixed || integer) && n != "TMOUT" && !c.reader.within(func(b shellBlock) bool { return b.kind == "(" }) {
			c.scanner.readOnly[n], c.scanner.integers[n] = c.scanner.readOnly[n] || fixed, true
		}
		switch {
		case strings.HasPrefix(w.text, "-"):
			if strings.ContainsAny(w.text, "fF") {
				return // functions
			}
			readonly = readonly || strings.Contains(w.text, "r")
			if name != "local" && name != "export" { // a reference may be to a read-only one
				fixed, integer = fixed || strings.ContainsAny(w.text, "nr"), integer || strings.Contains(w.text, "i")
			}
			odd = odd || strings.ContainsAny(w.text, "aA") || name != "export" && strings.Contains(w.text, "n") // an array or a reference
		case odd && strings.HasPrefix(w.text, "TMOUT"):
			c.scanner.unread("TMOUT", c.src)
		case w.text == "TMOUT":
			if readonly {
				c.event(shellEvent{kind: "readonly"})
			}
		default:
			c.assign(w, readonly)
		}
	}
}

func (c *shellFile) unset(args []shellWord) {
	for _, w := range args {
		switch {
		case w.text == "-f":
			return
		case w.text == "TMOUT":
			c.event(shellEvent{kind: "unset"})
		case strings.HasPrefix(w.text, "TMOUT["):
			c.scanner.unread("TMOUT", c.src)
		}
	}
}

// umask reads the first argument of umask that is not an option: an octal
// number, a symbolic mode, or an expansion, which the rule lists to be
// reviewed. Without one, umask prints.
func (c *shellFile) umask(args []shellWord) {
	for _, w := range args {
		if strings.HasPrefix(w.text, "-") {
			continue
		}
		value := w.text
		if loc := umaskEndRe.FindStringIndex(value); loc != nil {
			value = value[:loc[0]]
		}
		s := c.scanner
		c.masks = append(c.masks, shellListed{len(s.env.Umask), c.reader.node})
		v := ShellValue{Value: value, Conditional: c.cond, Source: c.src, idle: c.end != "" || s.left || c.reader.here() == neverRuns ||
			c.reader.node.cmd.redirected || c.reader.within(func(b shellBlock) bool { return b.function != "" })}
		if !c.reader.returned { // a carriage return is a part of the last word, which umask refuses
			v.mask = maskOf(args)
		}
		s.env.Umask = append(s.env.Umask, v)
		return
	}
}

// names reads the arguments of a command that sets the variables it names.
func (c *shellFile) names(command string, args []shellWord) {
	for k, w := range args {
		if command == "printf" && !strings.HasPrefix(w.text, "-v") && (k == 0 || args[k-1].text != "-v") {
			return // only prints
		}
		n := strings.TrimPrefix(w.text, "-v")
		if n == "TMOUT" || strings.HasPrefix(n, "TMOUT[") || strings.HasPrefix(n, "((") && arithmeticSetsRe.MatchString(n) {
			c.scanner.unread("TMOUT", c.src)
			return
		}
	}
}

// text reads words that a shell may run, now or later.
func (c *shellFile) text(words []shellWord) {
	var all strings.Builder
	for _, w := range words {
		all.WriteString(w.text + " ")
	}
	if t := all.String(); strings.TrimSpace(t) == "TMOUT" || textSetsTMOUTRe.MatchString(t) {
		c.scanner.unread("TMOUT", c.src)
	}
	if t := all.String(); strings.TrimSpace(t) == "umask" || textSetsUmaskRe.MatchString(t) || c.scanner.umasks && textSourcesRe.MatchString(t) {
		c.scanner.unread("umask", c.src)
	}
}
