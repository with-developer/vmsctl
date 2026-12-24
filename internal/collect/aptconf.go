package collect

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file reads the configuration of apt into a tree the way apt does (apt.conf(5); ReadConfigFile and
// Configuration::Lookup in apt-pkg/contrib/configuration.cc): the block form, lists, #clear and #include, so that what a
// check decides on is what `apt-config dump` shows.

const (
	aptConfDir  = "/etc/apt/apt.conf.d"
	aptConfFile = "/etc/apt/apt.conf"
)

// Limits on configuration that nobody trusts (an image). No real configuration comes near them.
const (
	maxAptIncludes = 200  // files read
	maxAptName     = 1024 // the length of a name with the blocks around it
	maxAptBytes    = 1 << 20
	maxAptText     = 64 << 10 // the length of one statement
)

// aptFileName is what apt reads in apt.conf.d: letters, digits, "-" and "_", with no extension or ".conf" (apt-config(5)).
var aptFileName = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.conf)?$`)

// aptItem is one item of the tree. The items of a list have no name.
type aptItem struct {
	value    string
	source   string // file and line of the value, "" when it has none
	children []*aptItem
	named    map[string]*aptItem // the children that have a name, in lower case
}

// child finds the item below i with a name; with create, it adds one. An empty name is always a new item of a list.
func (i *aptItem) child(name string, create bool) *aptItem {
	name = strings.ToLower(name)
	if c := i.named[name]; name != "" && c != nil {
		return c
	}
	if !create {
		return nil
	}
	c := &aptItem{}
	i.children = append(i.children, c)
	if name != "" {
		if i.named == nil {
			i.named = map[string]*aptItem{}
		}
		i.named[name] = c
	}
	return c
}

// lookup finds the item of a full name (APT::Periodic::Enable). A name that ends in "::" is a new item of a list.
func (i *aptItem) lookup(name string, create bool) *aptItem {
	// As in apt, a separator is not looked for right after another one: "a::::b" is a and "::b".
	for from := 0; i != nil; from = 1 {
		end := strings.Index(name[min(from, len(name)):], "::")
		if end < 0 {
			return i.child(name, create)
		}
		end += from
		i, name = i.child(name[:end], create), name[end+2:]
	}
	return nil
}

// setting is the value of an item and where it was set; ok is false when no file makes the setting.
func (i *aptItem) setting(name string) (value, source string, ok bool) {
	c := i.lookup(name, false)
	if c == nil || c.source == "" {
		return "", "", false
	}
	return c.value, c.source, true
}

// list returns the items below an item, named or not: python-apt's value_list, which unattended-upgrades reads.
func (i *aptItem) list(name string) []*aptItem {
	c := i.lookup(name, false)
	if c == nil {
		return nil
	}
	return c.children
}

// bool is a setting as apt's FindB reads it: what is not a boolean is the default.
func (i *aptItem) bool(name string, def bool) bool {
	v, _, _ := i.setting(name)
	switch strings.ToLower(v) {
	case "0", "no", "false", "without", "off", "disable":
		return false
	case "1", "yes", "true", "with", "on", "enable":
		return true
	}
	return def
}

// aptReader reads the files of the configuration into root.
type aptReader struct {
	ctx     context.Context
	fsys    hostfs.FS
	root    *aptItem
	present bool // there is a file
	files   int
	bytes   int
	// skipped are the files that could not be read; what they set is not known.
	skipped []string
}

// errAptConf is a configuration that apt refuses (it then reads none of the rest), or with limit, one that is not read here.
type errAptConf struct {
	where, why string
	limit      bool
}

func (e *errAptConf) Error() string { return e.where + ": " + e.why }

// readAptConf reads the files in the order apt does: those of apt.conf.d by name, then apt.conf.
func readAptConf(ctx context.Context, fsys hostfs.FS) *aptReader {
	r := &aptReader{ctx: ctx, fsys: fsys, root: &aptItem{}}
	err := r.dir(aptConfDir, aptConfDir, 0)
	if err == nil {
		err = r.file(aptConfFile, aptConfFile, 0)
	}
	if err != nil {
		text := err.Error()
		var refused *errAptConf
		if errors.As(err, &refused) && !refused.limit {
			text += ": apt stops at this error, and nothing that needs its configuration runs"
		}
		r.skipped = append(r.skipped, text)
	}
	return r
}

// dir reads the files of a directory. where is what a message calls it: the path of an #include is text of the
// configuration, which no message shows.
func (r *aptReader) dir(dir, where string, depth int) error {
	entries, err := r.fsys.ReadDir(dir)
	switch {
	case hostfs.IsMissing(err):
		return nil
	case err != nil:
		r.skip(dir, where, err)
		return nil
	}
	r.present = r.present || len(entries) > 0
	var files []string
	for _, e := range entries {
		if !aptFileName.MatchString(e.Name()) {
			continue
		}
		fi, err := r.fsys.Stat(e.Path)
		switch {
		case hostfs.IsMissing(err): // a link to nothing
		case err != nil:
			r.skipped = append(r.skipped, fmt.Sprintf("%s: %v", e.Path, err))
		case fi.IsRegular():
			files = append(files, e.Path)
		}
	}
	slices.Sort(files)
	for _, f := range files {
		if err := r.file(f, f, depth); err != nil {
			return err
		}
	}
	return nil
}

func (r *aptReader) skip(name, where string, err error) {
	if name == where {
		r.skipped = append(r.skipped, fmt.Sprintf("%s: %v", name, err))
	} else {
		r.skipped = append(r.skipped, where+": what this #include names cannot be read")
	}
}

func (r *aptReader) file(name, where string, depth int) error {
	if r.files++; r.files > maxAptIncludes {
		return &errAptConf{where, "too many files are included", true}
	}
	data, err := r.fsys.ReadFile(name)
	switch {
	case hostfs.IsMissing(err) && name == where:
		return nil
	case hostfs.IsMissing(err):
		return &errAptConf{where, "an #include names a file that does not exist", false}
	case err != nil:
		r.skip(name, where, err)
		return nil
	}
	r.present = true
	if r.bytes += len(data); r.bytes > maxAptBytes {
		return &errAptConf{where, "the configuration is too long to be read", true}
	}
	return r.parse(name, string(data), depth)
}

// parse adds the statements of a file to the tree. The errors name a place and never show text of the file, which may
// hold a password (a proxy).
func (r *aptReader) parse(file, data string, depth int) error {
	var (
		buffer    string   // the statement so far
		scope     string   // the names of the blocks around it
		outer     []string // the scopes outside of that one
		inComment bool
		where     string
	)
	if strings.Contains(data, "\x00") {
		return &errAptConf{file, "not a text file", false}
	}
	statement := func(term byte) error {
		if term == '{' && buffer == "" {
			return &errAptConf{where, "a block has no name", false}
		}
		if buffer == "" {
			return nil
		}
		tag, rest, ok := aptQuoteWord(buffer)
		if !ok {
			return &errAptConf{where, "malformed name", false}
		}
		word, hasWord := "", true
		if w, ok := aptCWord(rest); ok {
			word, rest = w, ""
		} else if w, after, ok := aptQuoteWord(rest); ok {
			word, rest = w, after
		} else if term != '{' {
			word, tag = tag, ""
		} else {
			hasWord = false
		}
		if rest != "" {
			return &errAptConf{where, "text after the value (a missing semicolon?)", false}
		}
		buffer = ""
		if term == '{' {
			outer = append(outer, scope)
			if scope != "" {
				scope += "::"
			}
			scope += tag
			tag = ""
		}
		item := tag
		switch {
		case scope != "" && (term != '{' || tag != ""):
			item = scope + "::" + tag
		case scope != "":
			item = scope
		}
		if len(item) > maxAptName {
			return &errAptConf{where, "a name is too long", true}
		}
		if strings.HasPrefix(tag, "#") {
			if scope != "" {
				return &errAptConf{where, "a directive inside a block", false}
			}
			return r.directive(tag[1:], word, where, depth)
		}
		if tag == "" && hasWord && word == "#clear" {
			return &errAptConf{where, "#clear names nothing", false}
		}
		if hasWord {
			i := r.root.lookup(item, true)
			i.value, i.source = word, where
		}
		return nil
	}

	line := 0
	for text := range strings.Lines(data) {
		line++
		where = fmt.Sprintf("%s:%d", file, line)
		if line%1024 == 0 && r.ctx.Err() != nil {
			return &errAptConf{where, r.ctx.Err().Error(), true}
		}
		text = trimASCII(strings.ReplaceAll(text, "\t", "        "))
		text, inComment = aptStripComments(text, inComment)
		inQuote, start := false, 0
		for i := range len(text) {
			c := text[i]
			if c == '"' {
				inQuote = !inQuote
			}
			if inQuote || (c != '{' && c != ';' && c != '}') {
				continue
			}
			buffer = joinAptText(buffer, text[start:i])
			start = i + 1
			if err := statement(c); err != nil {
				return err
			}
			if c == '}' {
				scope = ""
				if n := len(outer); n > 0 {
					scope, outer = outer[n-1], outer[:n-1]
				}
			}
		}
		if buffer = joinAptText(buffer, text[start:]); len(buffer) > maxAptText {
			return &errAptConf{where, "a statement is too long (a missing semicolon?)", true}
		}
	}
	if buffer != "" {
		return &errAptConf{where, "the file ends in the middle of a statement (a missing semicolon?)", false}
	}
	return nil
}

func joinAptText(buffer, text string) string {
	text = trimASCII(text)
	if buffer != "" && text != "" {
		buffer += " "
	}
	return buffer + text
}

func (r *aptReader) directive(name, arg, where string, depth int) error {
	switch name {
	case "clear":
		if i := r.root.lookup(arg, false); i != nil {
			*i = aptItem{}
		}
		return nil
	case "include":
		if depth > 10 {
			return &errAptConf{where, "too many nested includes", false}
		}
		if !path.IsAbs(arg) {
			r.skipped = append(r.skipped, where+": an #include of a relative path is not read")
			return nil
		}
		if len(arg) > 2 && strings.HasSuffix(arg, "/") {
			return r.dir(path.Clean(arg), where, depth+1)
		}
		return r.file(path.Clean(arg), where, depth+1)
	case "x-apt-configure-index":
		return nil
	}
	return &errAptConf{where, "a directive that apt does not know", false}
}

// aptStripComments removes the comments of one line: // and # to its end, and /* */, which can go on over lines. A quote
// protects them, and #clear and #include are no comments.
func aptStripComments(line string, inComment bool) (text string, still bool) {
	if inComment {
		end := strings.Index(line, "*/")
		if end < 0 {
			return "", true
		}
		line = line[end+2:]
	}
	line = aptCut(line, "//", nil)
	line = aptCut(line, "#", []string{"clear", "include", "x-apt-configure-index"})
	var b strings.Builder
	quotes := 0
	for i := 0; i < len(line); {
		if strings.HasPrefix(line[i:], "/*") && quotes%2 == 0 {
			end := strings.Index(line[i+2:], "*/")
			if end < 0 {
				return b.String(), true
			}
			i += 2 + end + 2
			continue
		}
		if line[i] == '"' {
			quotes++
		}
		b.WriteByte(line[i])
		i++
	}
	return b.String(), false
}

// aptCut cuts line at the first mark outside quotes that none of the words follows.
func aptCut(line, mark string, except []string) string {
	quotes := 0
	for i := range len(line) {
		if line[i] == '"' {
			quotes++
		}
		if quotes%2 == 0 && strings.HasPrefix(line[i:], mark) &&
			!slices.ContainsFunc(except, func(w string) bool { return strings.HasPrefix(line[i+len(mark):], w) }) {
			return line[:i]
		}
	}
	return line
}

// aptQuoteWord is apt's ParseQuoteWord: a word up to white space outside quotes and brackets, without its quotes and with
// %XX decoded.
func aptQuoteWord(s string) (word, rest string, ok bool) {
	s = strings.TrimLeft(s, " ")
	if s == "" {
		return "", "", false
	}
	i := 0
	for i < len(s) && !strings.ContainsRune(asciiSpace, rune(s[i])) {
		for _, pair := range []string{`""`, "[]"} {
			if i < len(s) && s[i] == pair[0] {
				end := strings.IndexByte(s[i+1:], pair[1])
				if end < 0 {
					return "", "", false
				}
				i += 1 + end
			}
		}
		i++
	}
	var b strings.Builder
	for j := 0; j < i; j++ {
		if s[j] == '%' && j+2 < i {
			if c, err := strconv.ParseUint(s[j+1:j+3], 16, 8); err == nil {
				b.WriteByte(byte(c))
				j += 2
				continue
			}
		}
		if s[j] != '"' {
			b.WriteByte(s[j])
		}
	}
	return b.String(), strings.TrimLeft(s[i:], asciiSpace), true
}

// aptCWord is apt's ParseCWord: strings in quotes, joined; ok is false for anything else.
func aptCWord(s string) (word string, ok bool) {
	s = strings.TrimLeft(s, " ")
	if s == "" {
		return "", false
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch space := strings.IndexByte(asciiSpace, s[i]) >= 0; {
		case s[i] == '"':
			end := strings.IndexByte(s[i+1:], '"')
			if end < 0 {
				return "", false
			}
			b.WriteString(s[i+1 : i+1+end])
			i += 1 + end
		case !space:
			return "", false
		case i > 0 && strings.IndexByte(asciiSpace, s[i-1]) >= 0:
		default:
			b.WriteByte(' ')
		}
	}
	return b.String(), true
}
