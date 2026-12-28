package collect

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file reads the configuration language of rsyslog the way rsyslogd 8.2604 does: the lexer has the same rules and states as its grammar/lexer.l, where the
// longest match counts, and the parser the same statements as grammar/grammar.y, in both notations. What rsyslogd reports as an error it often passes over, with a
// result that is hard to tell, so the first one ends the reading here. No problem quotes the configuration: it can hold passwords.

const (
	rsyslogMaxDepth = 50        // of blocks and parentheses within each other
	rsyslogMaxSize  = 256 << 10 // of a file
	rsyslogMaxLine  = 10238     // rsyslogd cuts a longer line in two
)

// The states of the lexer.
const (
	rsyslogScript = iota
	rsyslogObject // between the parentheses of an object
	rsyslogExpr   // from if to then, or from set to the semicolon
	rsyslogCall   // the name after call
)

type rsyslogTokenKind int

const (
	rsyslogNoToken   rsyslogTokenKind = iota
	rsyslogBlank                      // blanks and comments
	rsyslogWord                       // a keyword, a brace or &; in an object or expression a name or a sign
	rsyslogString                     // in quotes or backticks
	rsyslogNumber                     // in an expression
	rsyslogVariable                   // in an expression, without the $
	rsyslogBegin                      // the name of an object with its opening parenthesis
	rsyslogPriority                   // auth,authpriv.*
	rsyslogProperty                   // :msg, contains, "x"
	rsyslogOldAction                  // an action of the old notation
	rsyslogDirective                  // a line with a $
	rsyslogRefused                    // what rsyslogd no longer takes, or what vmsctl does not follow
	rsyslogEnd
)

type rsyslogToken struct {
	kind  rsyslogTokenKind
	text  string // of a string its value
	plain bool   // of a string: text is the value, without an escape or something from outside
	where string
}

type rsyslogPattern struct {
	kind      rsyslogTokenKind
	lineStart bool
	re        *regexp.Regexp
}

func rsyslogPatterns(kind rsyslogTokenKind, lineStart bool, pattern string) rsyslogPattern {
	re := regexp.MustCompile(`^(?i:` + pattern + `)`)
	re.Longest()
	return rsyslogPattern{kind, lineStart, re}
}

const (
	rsyslogObjects = `main_queue|timezone|parser|global|template|ruleset|property|constant|input|module|lookup_table|dyn_stats|percentile_stats|ratelimit|include|action`
	rsyslogEscape  = `\\x[0-9a-f][0-9a-f]|\\[0-7][0-7][0-7]`
)

// rsyslogRules are the rules of the lexer for every state. Of matches with the same length the first one counts.
var rsyslogRules = [][]rsyslogPattern{
	rsyslogScript: {
		rsyslogPatterns(rsyslogRefused, false, `foreach|reload_lookup_table|call_indirect`),
		rsyslogPatterns(rsyslogWord, false, `if|stop|else|call|set|reset|unset|continue|[&{}]`),
		rsyslogPatterns(rsyslogBlank, false, `preprocfilelinenumber\([0-9]+\)|[ \t\n]|#[^\n]*\n`),
		rsyslogPatterns(rsyslogBegin, false, `(`+rsyslogObjects+`)[ \t\n]*\(`),
		rsyslogPatterns(rsyslogProperty, true, `[ \t]*:\$?[a-z-]+ *, *!?[a-z]+ *, *"(\\"|[^"])*"`),
		rsyslogPatterns(rsyslogPriority, true, `[ \t]*[*a-z]+[0-7]*[.,][,!=;.*a-z0-7]+`),
		rsyslogPatterns(rsyslogRefused, true, `[ \t]*[+-][a-z0-9.:-]+[ \t]*\n`),
		rsyslogPatterns(rsyslogRefused, false, `[+-]\*[ \t\n]*(#[^\n]*)?\n`),
		rsyslogPatterns(rsyslogOldAction, false, `[~*]|-?/[^*][^\n]*|:[a-z0-9]+:[^\n]*|[|.@^?~>-][^\n]+|[a-z0-9_][a-z0-9_+,;-]*`),
		rsyslogPatterns(rsyslogDirective, false, `\$[a-z]+[^\n]*`),
	},
	rsyslogObject: {
		rsyslogPatterns(rsyslogWord, false, `[a-z][a-z0-9_.]*|[])[=,]`),
		rsyslogPatterns(rsyslogString, false, `"([^"\\]|\\['"?\\abfnrtv]|\\[0-7]{1,3})*"|`+"`([^`\\\\]|\\\\['`?\\\\abfnrtv]|\\\\[0-7]{1,3})*`"),
		rsyslogPatterns(rsyslogBlank, false, `[ \t\n]+|#[^\n]*`),
	},
	rsyslogExpr: {
		rsyslogPatterns(rsyslogWord, false, `[a-z][a-z0-9_]*|[][()=,*/%+&;<>-]|==|<=|>=|!=|<>`),
		rsyslogPatterns(rsyslogNumber, false, `0[0-7]+|0x[0-9a-f]+|[1-9][0-9]*|0`),
		rsyslogPatterns(rsyslogVariable, false, `\$[$!./]?[@a-z_]*[]!@a-z0-9_.[-]*`),
		rsyslogPatterns(rsyslogString, false, `'([^'\\]|\\['"\\$bntr]|`+rsyslogEscape+`)*'|"([^"\\$]|\\["'\\$bntr]|`+rsyslogEscape+`)*"|`+"`([^`\\\\]|\\\\['`\"\\\\bntr]|"+rsyslogEscape+")*`"),
		rsyslogPatterns(rsyslogBlank, false, `[ \t\n]+`),
	},
	rsyslogCall: {
		rsyslogPatterns(rsyslogWord, false, `[a-z][a-z0-9_.-]+`), // it refuses a name of one letter
		rsyslogPatterns(rsyslogBlank, false, `[ \t\n]+`),
	},
}

// rsyslogText is a file being read.
type rsyslogText struct {
	file, text string
	pos        int
	lines      []int // where every line begins in text
}

func (t *rsyslogText) where() string {
	i, found := slices.BinarySearch(t.lines, t.pos)
	if found { // lines of nothing begin at one place: the last one has the text
		for i+1 < len(t.lines) && t.lines[i+1] == t.pos {
			i++
		}
		i++
	}
	return t.file + ":" + strconv.Itoa(max(i, 1))
}

// newRsyslogText joins the lines that end in a backslash to the next one, also in a comment, as rsyslogd does before it looks at anything else. After such a line
// it writes a note into the text, which breaks an object. Other characters than those of ASCII are never part of a name: one character stands for them all.
func newRsyslogText(file string, data []byte) (*rsyslogText, string) {
	if len(data) > rsyslogMaxSize {
		return nil, file + " is too large for vmsctl to read"
	}
	t, b, joined, note := &rsyslogText{file: file}, strings.Builder{}, false, false
	for line := range strings.Lines(string(data)) {
		t.lines = append(t.lines, b.Len())
		if len(line) > rsyslogMaxLine || strings.ContainsRune(line, 0) {
			return nil, t.file + ":" + strconv.Itoa(len(t.lines)) + ": a line that is too long, or has a null character"
		}
		if note {
			b.WriteString("PreprocFileLineNumber(1)\n")
			t.lines[len(t.lines)-1] = b.Len()
		}
		before := joined
		if joined {
			line = strings.TrimLeft(line, " \t\n\v\f\r")
		}
		line, joined = strings.CutSuffix(strings.TrimRight(line, " \t\n\v\f\r"), `\`)
		note = before && !joined
		for i := range len(line) {
			b.WriteByte(min(line[i], 0x7f))
		}
		if !joined {
			b.WriteByte('\n')
		}
	}
	if t.text = b.String(); joined {
		return nil, file + ": a line that goes on after the end of the file"
	}
	return t, ""
}

// rsyslogStatement is a statement that has to do with where messages go.
type rsyslogStatement struct {
	// An action, unless one of the others is set.
	action rsyslogOutput
	stop   bool
	none   bool   // it does nothing, and rsyslogd takes it out
	call   string // the name of a ruleset, in small letters
	filter bool   // then for the messages for which the condition is true, otherwise for the others

	yes, maybe      rsyslogMask // the messages for which the condition of a filter is true, and those for which it can be
	then, otherwise []rsyslogStatement
	where           string
}

// empty says whether nothing is left of a statement once what does nothing is taken out.
func (s rsyslogStatement) empty() bool {
	full := func(s rsyslogStatement) bool { return !s.empty() }
	return s.none || s.action.none || s.filter && !slices.ContainsFunc(s.then, full) && !slices.ContainsFunc(s.otherwise, full)
}

type rsyslogRuleset struct {
	statements []rsyslogStatement
	queue      bool // it gets a copy of the message, and what it stops goes on for whoever called it
	last       int  // where what was added last begins
}

// add puts statements behind the others. Of what is added at once (an action and what & adds to it, or the block of ruleset()) rsyslogd forgets all but the first
// statement when another one comes after it.
func (s *rsyslogRuleset) add(list []rsyslogStatement) {
	if len(list) == 0 {
		return
	}
	if len(s.statements) > 0 {
		s.statements = s.statements[:s.last+1]
	}
	s.last = len(s.statements)
	s.statements = append(s.statements, list...)
}

type rsyslogReader struct {
	ctx      context.Context
	fsys     hostfs.FS
	texts    []*rsyslogText // the files being read: the last one was included by the one before it
	files    int
	state    int
	ahead    *rsyslogToken
	depth    int
	problem  string // the first one
	settings rsyslogSettings
	rulesets map[string]*rsyslogRuleset // by their name in small letters
	current  *rsyslogRuleset            // the one that statements outside of a ruleset go to
}

// fail notes the first thing that cannot be read. After it there are no more tokens.
func (r *rsyslogReader) fail(where, problem string) {
	if r.problem == "" {
		r.problem = where + ": " + problem
	}
}

// stopped says whether there is no use in going on. The collector's time can be over in a large configuration.
func (r *rsyslogReader) stopped(where string) bool {
	if r.ctx.Err() != nil {
		r.fail(where, "there was not enough time to read the configuration of rsyslog")
	}
	return r.problem != ""
}

const rsyslogNotRead = "a statement that vmsctl cannot read, or that rsyslogd refuses"

func (r *rsyslogReader) peek() rsyslogToken {
	if r.ahead == nil {
		t := r.lex()
		r.ahead = &t
	}
	if r.problem != "" {
		return rsyslogToken{kind: rsyslogEnd}
	}
	return *r.ahead
}

// next is only for a token that is needed: the lexer reads what an action needs in time, and follows an include, when it gets there.
func (r *rsyslogReader) next() rsyslogToken {
	t := r.peek()
	r.ahead = nil
	return t
}

func (r *rsyslogReader) is(word string) bool {
	t := r.peek()
	return t.kind == rsyslogWord && t.text == word
}

func (r *rsyslogReader) eat(word string) bool {
	found := r.is(word)
	if found {
		r.ahead = nil
	}
	return found
}

// expect takes a word that must be there.
func (r *rsyslogReader) expect(word string) {
	if t := r.peek(); !r.eat(word) {
		r.fail(cmp.Or(t.where, rsyslogConf), rsyslogNotRead)
	}
}

func (r *rsyslogReader) lex() rsyslogToken {
	for {
		t := r.texts[len(r.texts)-1]
		where, rest := t.where(), t.text[t.pos:]
		if r.stopped(where) {
			break
		}
		if rest == "" {
			if r.state != rsyslogScript {
				r.fail(where, rsyslogNotRead)
			} else if r.texts = r.texts[:len(r.texts)-1]; len(r.texts) == 0 {
				r.texts = append(r.texts, t)
				return rsyslogToken{kind: rsyslogEnd, where: where}
			}
			continue
		}
		if n := len(rest) - len(strings.TrimLeft(rest, "\n")); n > 0 {
			t.pos += n
			continue
		}
		if r.state != rsyslogCall && strings.HasPrefix(rest, "/*") {
			end := strings.Index(rest[2:], "*/")
			if end < 0 {
				r.fail(where, "a comment without an end")
				continue
			}
			t.pos += end + 4
			continue
		}
		kind, length := rsyslogRefused, 0
		for _, p := range rsyslogRules[r.state] {
			if p.lineStart && t.pos > 0 && t.text[t.pos-1] != '\n' {
				continue
			}
			if m := p.re.FindStringIndex(rest); m != nil && m[1] > length {
				kind, length = p.kind, m[1]
			}
		}
		token := rsyslogToken{kind: kind, text: rest[:length], where: where}
		if t.pos += length; kind == rsyslogBlank {
			continue
		}
		switch kind {
		case rsyslogRefused:
			r.fail(where, rsyslogNotRead)
		case rsyslogBegin:
			token.text = strings.ToLower(strings.TrimRight(token.text, "( \t\n"))
			r.state = rsyslogObject
		case rsyslogString:
			token.plain = token.text[0] != '`' && !strings.Contains(token.text, `\`)
			token.text = token.text[1 : length-1]
		case rsyslogWord:
			token.text = strings.ToLower(token.text)
			switch {
			case r.state == rsyslogScript && slices.Contains([]string{"if", "set", "reset", "unset"}, token.text):
				r.state = rsyslogExpr
			case r.state == rsyslogScript && token.text == "call":
				r.state = rsyslogCall
			case r.state == rsyslogObject && token.text == ")", r.state == rsyslogCall,
				r.state == rsyslogExpr && slices.Contains([]string{"then", "do", ";"}, token.text):
				r.state = rsyslogScript
			}
		case rsyslogDirective:
			// Directives count at once, wherever they are; only the change to another ruleset is a statement.
			name, value := rsyslogDirectiveWords(token.text)
			if !strings.HasPrefix(strings.ToLower(token.text), "$ruleset ") {
				if strings.HasPrefix(strings.ToLower(token.text), "$includeconfig ") {
					file, rest, _ := strings.Cut(value, " ")
					t.pos -= len(rest)
					r.include(where, file, true, false)
				} else {
					r.settings.directive(r, where, name, value)
				}
				continue
			}
			token.text = value
		default: // the text as it is
		}
		return token
	}
	return rsyslogToken{kind: rsyslogEnd}
}

// rsyslogDirectiveWords are the name of a directive in small letters and the rest of its line, with spaces for tabs.
func rsyslogDirectiveWords(line string) (name, value string) {
	name, value, _ = strings.Cut(strings.ReplaceAll(line[1:], "\t", " "), " ")
	return strings.ToLower(name), strings.TrimSpace(value)
}

// include puts files in front of the rest of the text. The old notation stops reading everything after it when a file is missing.
func (r *rsyslogReader) include(where, pattern string, old, optional bool) {
	if !strings.HasPrefix(pattern, "/") || strings.ContainsAny(pattern, "[\\\x7f") || strings.Contains(pattern, "..") {
		r.fail(where, "an include that vmsctl does not follow")
		return
	}
	if fi, err := r.fsys.Stat(pattern); err == nil && fi.IsDir() {
		pattern += "*"
	}
	files := []string{path.Clean(pattern)}
	if hostfs.HasMeta(pattern) {
		var problems []string
		var err error
		if files, problems, err = hostfs.Glob(r.fsys, pattern); err != nil || len(problems) > 0 {
			r.fail(where, "the files that it includes cannot be listed")
			return
		}
	}
	for _, file := range slices.Backward(files) {
		fi, err := r.fsys.Stat(file)
		if err == nil && fi.IsDir() {
			// It would read all files of the directory.
			r.fail(where, "an include that vmsctl does not follow")
			return
		}
		if errors.Is(err, fs.ErrNotExist) && !old {
			if optional {
				continue
			}
			r.fail(where, "a file that it includes is missing")
			return
		}
		if slices.ContainsFunc(r.texts, func(t *rsyslogText) bool { return t.file == file }) || slices.Contains([]string{".yaml", ".yml"}, path.Ext(file)) {
			r.fail(where, "an include that vmsctl does not follow")
			return
		}
		if err == nil && !fi.IsRegular() {
			continue
		}
		r.open(where, file)
	}
}

func (r *rsyslogReader) open(where, file string) {
	data, err := r.fsys.ReadFile(file)
	if r.files++; err != nil || r.files > rsyslogMaxFiles {
		r.fail(where, "a file that it includes is missing or cannot be read (run vmsctl as root), or there are too many")
		return
	}
	text, problem := newRsyslogText(file, data)
	if problem != "" {
		r.fail(where, problem)
		return
	}
	r.texts = append(r.texts, text)
}

// config reads everything.
func (r *rsyslogReader) config() {
	for r.problem == "" {
		switch t := r.peek(); {
		case t.kind == rsyslogEnd:
			return
		case t.kind == rsyslogDirective: // $RuleSet
			r.ahead = nil
			name, _, _ := strings.Cut(strings.ToLower(t.text), " ")
			if strings.Contains(name, "\x7f") {
				r.fail(t.where, "a ruleset whose name vmsctl cannot read")
			}
			if r.current = r.rulesets[name]; r.current == nil {
				r.current = &rsyslogRuleset{}
				r.rulesets[name] = r.current
			}
		case t.kind == rsyslogBegin && t.text == "ruleset":
			r.ahead = nil
			p := r.params(t.where)
			name := strings.ToLower(p.value("name"))
			r.expect("{")
			s := &rsyslogRuleset{statements: r.block(t.where)}
			if p.off {
				continue
			}
			s.queue = slices.ContainsFunc(p.names, func(n string) bool { return strings.HasPrefix(n, "queue.") }) && !strings.EqualFold(p.value("queue.type"), "direct")
			if p.kinds("queue."); p.drops() {
				r.fail(t.where, rsyslogDrops)
			}
			if name == "" || r.rulesets[name] != nil || strings.Contains(name, "\x7f") {
				r.fail(t.where, "a ruleset without a name of its own")
			}
			r.rulesets[name] = s
		case t.kind == rsyslogBegin && t.text != "action" && t.text != "include":
			r.ahead = nil
			r.object(t.where, t.text)
		default:
			r.current.add(r.statement())
		}
	}
}

// block reads statements up to the brace that ends them.
func (r *rsyslogReader) block(where string) (list []rsyslogStatement) {
	for r.problem == "" && !r.eat("}") {
		if r.peek().kind == rsyslogEnd {
			r.fail(where, "a block without an end")
		}
		list = append(list, r.statement()...)
	}
	return list
}

// statement reads one statement, or an action with those that & adds to it. It is none for an include: what the file has comes after it.
func (r *rsyslogReader) statement() []rsyslogStatement {
	t := r.next()
	if r.depth++; r.depth > rsyslogMaxDepth {
		r.fail(t.where, "too many blocks within each other")
	}
	defer func() { r.depth-- }()
	s := rsyslogStatement{where: t.where, filter: true}
	switch {
	case t.kind == rsyslogEnd:
		r.fail(cmp.Or(t.where, rsyslogConf), rsyslogNotRead)
		return nil
	case t.kind == rsyslogPriority:
		m, ok := rsyslogMessages(strings.TrimLeft(t.text, " \t"))
		if !ok {
			r.fail(t.where, "a selector with a facility or priority that rsyslogd does not know")
		}
		s.yes, s.maybe = m, m
		s.then = r.body()
	case t.kind == rsyslogProperty:
		s.maybe = rsyslogAll
		s.then = r.body()
	case t.kind == rsyslogWord && t.text == "if":
		c := r.expression(0).condition()
		r.expect("then")
		s.yes, s.maybe = c.yes, c.maybe
		if s.then = r.body(); r.eat("else") {
			s.otherwise = r.body()
		}
	case t.kind == rsyslogWord && (t.text == "set" || t.text == "reset" || t.text == "unset"):
		if v := r.next(); v.kind != rsyslogVariable {
			r.fail(t.where, rsyslogNotRead)
		}
		if t.text != "unset" {
			r.expect("=")
			r.expression(0)
		}
		r.expect(";")
		return []rsyslogStatement{{where: t.where}}
	case t.kind == rsyslogBegin && t.text == "include":
		p := r.params(t.where)
		mode := p.value("mode")
		if p.off {
			return nil
		}
		if !p.has("file") || p.has("text") || !slices.Contains([]string{"", "required", "optional", "abort-if-missing"}, mode) {
			r.fail(t.where, "an include that vmsctl does not follow")
			return nil
		}
		r.include(t.where, p.value("file"), false, mode == "optional")
		return nil
	default:
		return r.actions(t)
	}
	return []rsyslogStatement{s}
}

// body is what a filter is for.
func (r *rsyslogReader) body() []rsyslogStatement {
	if t := r.peek(); r.eat("{") {
		if r.is("}") {
			r.fail(t.where, rsyslogNotRead)
		}
		return r.block(t.where)
	}
	return r.statement()
}

// actions reads an action and those that an & adds to it.
func (r *rsyslogReader) actions(t rsyslogToken) (list []rsyslogStatement) {
	for {
		s := rsyslogStatement{where: t.where}
		switch {
		case t.kind == rsyslogBegin && t.text == "action":
			if p := r.params(t.where); p.off {
				s.none = true
			} else {
				s.action = r.settings.action(r, t.where, p)
			}
		case t.kind == rsyslogOldAction:
			s.action, s.stop = r.settings.oldAction(r, t.where, t.text)
		case t.kind == rsyslogWord && t.text == "stop":
			s.stop = true
		case t.kind == rsyslogWord && t.text == "continue":
			s.none = true
		case t.kind == rsyslogWord && t.text == "call":
			s.call = r.next().text
		default:
			r.fail(t.where, rsyslogNotRead)
		}
		if list = append(list, s); !r.eat("&") {
			return list
		}
		t = r.next()
	}
}

// rsyslogParams are what is between the parentheses of an object.
type rsyslogParams struct {
	r      *rsyslogReader
	where  string
	names  []string // in small letters
	values map[string][]rsyslogToken
	off    bool // config.enabled is something else than on
}

func (p rsyslogParams) has(name string) bool { return p.values[name] != nil }

// all are the values of a parameter. One that comes from outside, such as an environment variable, cannot be told.
func (p rsyslogParams) all(name string) (all []string) {
	for _, v := range p.values[name] {
		if !v.plain {
			p.r.fail(p.where, "a value that vmsctl does not read: it has an escape or comes from outside of the file")
		}
		all = append(all, v.text)
	}
	return all
}

func (p rsyslogParams) value(name string) string {
	all := p.all(name)
	if len(all) > 1 {
		p.r.fail(p.where, "a list where rsyslogd wants one value")
	}
	return strings.Join(all, "")
}

// texts are the parameters as they are written.
func (p rsyslogParams) texts() map[string]string {
	texts := map[string]string{}
	for name, v := range p.values {
		texts[name] = v[0].text
	}
	return texts
}

func (r *rsyslogReader) params(where string) rsyslogParams {
	p := rsyslogParams{r: r, where: where, values: map[string][]rsyslogToken{}}
	for r.problem == "" && !r.eat(")") {
		name := r.next()
		if name.kind != rsyslogWord || !rsyslogName.MatchString(name.text) || p.has(name.text) {
			r.fail(where, "an object that rsyslogd refuses, or with a parameter that is there twice")
		}
		r.expect("=")
		list := r.eat("[")
		for more := true; more; more = list && r.eat(",") {
			v := r.next()
			if v.kind != rsyslogString {
				r.fail(where, rsyslogNotRead)
			}
			p.values[name.text] = append(p.values[name.text], v)
		}
		if list {
			r.expect("]")
		}
		p.names = append(p.names, name.text)
	}
	p.off = p.has("config.enabled") && p.value("config.enabled") != "on"
	return p
}

var rsyslogName = regexp.MustCompile(`^[a-z][a-z0-9_.]*$`)

// rsyslogValue is a part of an expression: a condition about messages, a variable, a constant, or something that vmsctl knows nothing about.
type rsyslogValue struct {
	kind       rsyslogTokenKind // rsyslogVariable, rsyslogNumber, rsyslogString, or 0
	text       string
	known      bool        // yes and maybe are set
	yes, maybe rsyslogMask // the messages for which it is true, and those for which it can be
}

func (v rsyslogValue) condition() rsyslogValue {
	if !v.known {
		return rsyslogValue{known: true, maybe: rsyslogAll}
	}
	return v
}

// How strong the operators bind. and and or are equal, and so are all comparisons: the first one goes first.
var rsyslogOperators = map[string]int{
	"and": 1, "or": 1, "==": 2, "!=": 2, "<>": 2, "<=": 2, ">=": 2, "<": 2, ">": 2, "contains": 2, "contains_i": 2, "startswith": 2, "startswith_i": 2, "endswith": 2,
	"+": 3, "-": 3, "&": 3, "*": 4, "/": 4, "%": 4,
}

func (r *rsyslogReader) expression(above int) rsyslogValue {
	left := r.operand()
	for r.problem == "" {
		t := r.peek()
		level := rsyslogOperators[t.text]
		if t.kind != rsyslogWord || level <= above {
			break
		}
		r.ahead = nil
		right := r.expression(level)
		switch {
		case t.text == "and":
			a, b := left.condition(), right.condition()
			left = rsyslogValue{known: true, yes: a.yes.and(b.yes), maybe: a.maybe.and(b.maybe)}
		case t.text == "or":
			a, b := left.condition(), right.condition()
			left = rsyslogValue{known: true, yes: a.yes.or(b.yes), maybe: a.maybe.or(b.maybe)}
		case level == 2:
			left = rsyslogCompare(left, t.text, right)
		default:
			left = rsyslogValue{}
		}
	}
	return left
}

// operand reads what is between operators.
func (r *rsyslogReader) operand() rsyslogValue {
	t := r.next()
	if r.depth++; r.depth > rsyslogMaxDepth {
		r.fail(t.where, "too many parentheses within each other")
	}
	defer func() { r.depth-- }()
	switch {
	case t.kind == rsyslogVariable:
		return rsyslogValue{kind: t.kind, text: t.text[1:]}
	case t.kind == rsyslogNumber, t.kind == rsyslogString && t.plain:
		return rsyslogValue{kind: t.kind, text: t.text}
	case t.kind == rsyslogString:
		return rsyslogValue{}
	case t.kind != rsyslogWord:
	case t.text == "not":
		v := r.operand().condition()
		return rsyslogValue{known: true, yes: rsyslogAll.without(v.maybe), maybe: rsyslogAll.without(v.yes)}
	case t.text == "-":
		r.operand()
		return rsyslogValue{}
	case t.text == "(":
		v := r.expression(0)
		r.expect(")")
		return v
	case t.text == "[":
		for more := true; more; more = r.eat(",") {
			if r.next().kind != rsyslogString {
				r.fail(t.where, rsyslogNotRead)
			}
		}
		r.expect("]")
		return rsyslogValue{}
	case rsyslogOperators[t.text] == 0 && t.text != "then" && t.text != "do" && t.text != "in" && rsyslogName.MatchString(t.text):
		r.expect("(")
		v := rsyslogValue{}
		if !r.is(")") {
			v = r.expression(0)
			for r.eat(",") {
				r.expression(0)
				v = rsyslogValue{}
			}
		}
		r.expect(")")
		if m, ok := rsyslogMessages(v.text); t.text == "prifilt" && v.kind == rsyslogString && ok {
			return rsyslogValue{known: true, yes: m, maybe: m}
		}
		return rsyslogValue{}
	}
	r.fail(cmp.Or(t.where, rsyslogConf), rsyslogNotRead)
	return rsyslogValue{}
}

// The texts of a message's facility and severity. A selector knows more names (security, panic), which no message has here.
var (
	rsyslogFacilityTexts = strings.Fields("kern user mail daemon auth syslog lpr news uucp cron authpriv ftp - - - - local0 local1 local2 local3 local4 local5 local6 local7")
	rsyslogSeverityTexts = strings.Fields("emerg alert crit err warning notice info debug")
)

// rsyslogCompare knows comparisons of the facility and the severity with a constant.
func rsyslogCompare(left rsyslogValue, operator string, right rsyslogValue) rsyslogValue {
	if left.kind != rsyslogVariable {
		return rsyslogValue{}
	}
	at, known, last := 0, false, 7
	switch name := strings.TrimSuffix(left.text, "-text"); {
	case name != left.text && right.kind != rsyslogString, name == left.text && right.kind != rsyslogNumber:
	case left.text == "syslogfacility-text":
		at = slices.Index(rsyslogFacilityTexts, right.text)
		known = at >= 0 && right.text != "-" && slices.Contains([]string{"==", "!=", "<>"}, operator)
	case left.text == "syslogseverity-text":
		at = slices.Index(rsyslogSeverityTexts, right.text)
		known = at >= 0 && slices.Contains([]string{"==", "!=", "<>"}, operator)
	case name == "syslogfacility", name == "syslogseverity":
		n, err := strconv.ParseInt(right.text, 0, 32)
		if name == "syslogfacility" {
			last = len(rsyslogMask{}) - 1
		}
		at, known = int(n), err == nil && n <= int64(last)
	}
	if !known {
		return rsyslogValue{}
	}
	v := rsyslogValue{known: true}
	for facility := range v.yes {
		for severity := range 8 {
			is := facility
			if strings.HasPrefix(left.text, "syslogseverity") {
				is = severity
			}
			if map[string]bool{"==": is == at, "!=": is != at, "<>": is != at, "<": is < at, "<=": is <= at, ">": is > at, ">=": is >= at}[operator] {
				v.yes[facility] |= 1 << severity
			}
		}
	}
	v.maybe = v.yes
	return v
}
