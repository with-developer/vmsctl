package collect

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

const aideConfFile = "/etc/aide.conf"

// Limits of a configuration of AIDE that vmsctl follows.
const (
	aideMaxDepth = 9 // of files that include others: AIDE 0.16 takes ten files at once, its own line for the first one included
	aideMaxFiles = 1000
	aideMaxLines = 200000
	aideMaxLine  = 64 << 10 // of a line of AIDE 0.16 once its variables are in it
)

// aideAttrs is a set of attributes of AIDE, a bit for each of aideNames.
type aideAttrs uint64

// aideNames are the attributes, by the name that a rule has for them. "caps" and the checksums that the package of Enterprise Linux leaves out are known to AIDE too.
var aideNames = strings.Fields("l p u g s a c m i b n md5 sha1 rmd160 tiger crc32 haval acl S I ANF ARF sha256 sha512 selinux xattrs ftype e2fsattrs " + // AIDE 0.16
	"gost crc32b whirlpool caps stribog256 stribog512 growing compressed sha512_256 sha3_256 sha3_512 fstype")

const aideOldNames = 28 // how many of them AIDE 0.16 has

// The checksums that the package of AIDE 0.19 can make, and those that it knows by name only.
const (
	aideHashNames   = "md5 sha1 rmd160 gost sha256 sha512 stribog256 stribog512 sha512_256 sha3_256 sha3_512"
	aideNoHashNames = "tiger crc32 crc32b haval whirlpool"
)

func aideAttr(name string) aideAttrs {
	if i := slices.Index(aideNames, name); i >= 0 {
		return 1 << i
	}
	return 0
}

func (a aideAttrs) names() []string {
	out := []string{}
	for i, name := range aideNames {
		if a&(1<<i) != 0 {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// aideGroups are the groups that AIDE defines itself.
func aideGroups(old bool) map[string]aideAttrs {
	groups := map[string]aideAttrs{"E": 0}
	names := aideNames
	if old {
		names = names[:aideOldNames]
	}
	for _, name := range names {
		groups[name] = aideAttr(name)
	}
	union := func(text string) (a aideAttrs) {
		for name := range strings.SplitSeq(text, "+") {
			a |= groups[name]
		}
		return a
	}
	groups["X"] = union("acl+selinux+xattrs+e2fsattrs")
	groups["L"] = union("p+ftype+i+n+u+g+l+X")
	if old {
		groups["R"], groups[">"] = union("p+ftype+i+n+u+g+s+l+m+c+md5+X"), union("p+ftype+i+n+u+g+l+S+X")
	} else {
		groups["R"], groups[">"], groups["H"] = union("p+ftype+i+n+u+g+s+l+m+c+sha3_256+X"), union("p+ftype+i+n+u+g+l+s+growing+X"), union("sha256+sha512+stribog256+stribog512+sha512_256+sha3_256+sha3_512")
	}
	return groups
}

// aideRule is a line that selects files ('/'), files right in a directory ('='), or leaves files out ('!', and '-' for a directory with all that is in it).
type aideRule struct {
	kind   byte
	node   string         // the directory that AIDE looks the rule up for, and for what is below it
	regex  *regexp.Regexp // nil when vmsctl does not know what it matches
	types  string         // the types of files it is for, "" for all
	onFS   bool           // it is for a type of filesystem
	attrs  aideAttrs
	source string
}

// aideConfig is what AIDE gets out of its configuration. Its texts can hold a password (the address of a database, a name, a comment), so that problem and everything else which gets into facts
// has only the place of a line.
type aideConfig struct {
	fsys    hostfs.FS
	version string // 0.19.2
	release int    // of the package: the 7 of 0.19.2-7.el9
	old     bool   // AIDE 0.16
	// problem is why vmsctl does not know what AIDE makes of the configuration: AIDE may refuse it as a whole.
	problem string

	vars   map[string]string
	groups map[string]aideAttrs
	rules  []aideRule
	files  int
	lines  int

	database   string // the file of the database that is compared, "" when vmsctl does not know
	databaseAt string
	output     string // the file that a new database gets into, "" when vmsctl does not know
	outputAt   string
	reports    []aideReport
	ignored    aideAttrs // report_ignore_changed_attrs as it is now
}

type aideReport struct {
	kind    string // file, stdout, syslog ...
	file    string
	ignored aideAttrs // changes that are not in it
	source  string
}

// aideHost stands for the name of the host in a value.
const aideHost = "\x00"

// aideVersionRe are the versions whose grammar vmsctl knows: those of the packages of Enterprise Linux 8 to 10.
var aideVersionRe = regexp.MustCompile(`^(0\.16|0\.19\.2)-([0-9]{1,6})[.]`)

// readAIDEConfig reads /etc/aide.conf as the AIDE of this package version does. Lines that AIDE takes but hardly anybody writes are a problem too.
func readAIDEConfig(fsys hostfs.FS, version string) *aideConfig {
	c := &aideConfig{fsys: fsys, vars: map[string]string{}}
	m := aideVersionRe.FindStringSubmatch(version)
	if m == nil {
		c.problem = "vmsctl does not know the configuration file of this version of AIDE"
		return c
	}
	c.version, c.old = m[1], m[1] == "0.16"
	c.release, _ = strconv.Atoi(m[2])
	c.groups = aideGroups(c.old)
	c.file(aideConfFile, "", "", 0)
	if c.problem != "" {
		return c
	}
	if c.databaseAt == "" {
		c.database, c.databaseAt = "/etc/aide.db", "the default"
	}
	if c.outputAt == "" {
		c.output, c.outputAt = "/etc/aide.db.new", "the default"
	}
	if len(c.reports) == 0 {
		c.reports = []aideReport{{kind: "stdout", ignored: c.ignored, source: "the default"}}
	}
	if c.old {
		for i := range c.reports { // one list for all of them, as it is in the end
			c.reports[i].ignored = c.groups["report_ignore_changed_attrs"]
			if a, ok := c.groups["ignore_list"]; ok {
				c.reports[i].ignored |= a
			}
		}
	}
	return c
}

// fail says why the configuration is not known. The first reason stays.
func (c *aideConfig) fail(format string, args ...any) {
	if c.problem == "" {
		c.problem = fmt.Sprintf(format, args...)
	}
}

func (c *aideConfig) unknown(source string) {
	c.fail("AIDE refuses the line %s, or vmsctl does not follow it (see aide --config-check)", source)
}

// notReported are the attributes whose changes are in no report.
func (c *aideConfig) notReported() aideAttrs {
	out := ^aideAttrs(0)
	for _, r := range c.reports {
		out &= r.ignored
	}
	return out
}

// aideBlock is an @@if that is open.
type aideBlock struct {
	outer     bool // the lines around it count
	condition bool
	other     bool // after @@else
	empty     bool
}

// file reads the lines of a file that comes from the line from, "" for the first one. prefix is put before the paths of its rules.
func (c *aideConfig) file(name, from, prefix string, depth int) {
	if c.files++; c.files > aideMaxFiles || depth > aideMaxDepth {
		c.fail("the configuration of AIDE includes too many files")
		return
	}
	data, err := c.fsys.ReadFile(name)
	switch {
	case err != nil && from == "":
		c.fail("%v", err)
		return
	case err != nil:
		c.fail("the file that %s includes cannot be read", from)
		return
	}
	var blocks []aideBlock
	for i, line := range strings.Split(string(data), "\n") {
		source := name + ":" + strconv.Itoa(i+1)
		if c.lines++; c.lines > aideMaxLines {
			c.fail("the configuration of AIDE is too long")
			return
		}
		line = strings.TrimLeft(line, " \t")
		if line == "" || line[0] == '#' {
			continue
		}
		if c.old {
			if line = c.substitute(line); line == "" { // only variables without a value
				continue
			}
		}
		if strings.ContainsAny(line, "\r\x00") {
			c.unknown(source)
		}
		active := len(blocks) == 0 || blocks[len(blocks)-1].active(c.old)
		if word, rest, _ := strings.Cut(strings.ReplaceAll(line, "\t", " "), " "); strings.HasPrefix(word, "@@") && c.problem == "" {
			if (word == "@@else" || word == "@@endif") && len(blocks) > 0 && aideOnlyComment(rest) {
				b := &blocks[len(blocks)-1]
				if b.empty && !c.old || word == "@@else" && b.other {
					c.unknown(source)
				}
				if b.other, b.empty = true, true; word == "@@endif" {
					blocks = blocks[:len(blocks)-1]
				}
				continue
			}
			if condition, is := c.condition(word, rest, source, active); is {
				if len(blocks) > 0 {
					blocks[len(blocks)-1].empty = false
				}
				blocks = append(blocks, aideBlock{outer: active, condition: condition, empty: true})
				continue
			}
		}
		if len(blocks) > 0 {
			blocks[len(blocks)-1].empty = false
		}
		if c.problem == "" {
			c.statement(line, source, prefix, depth, active)
		}
		if c.problem != "" {
			return
		}
	}
	if len(blocks) > 0 {
		c.fail("an @@if in %s has no @@endif", name)
	}
}

// active says whether the lines at this place count. AIDE 0.16 reads those after @@else whatever the condition is.
func (b aideBlock) active(old bool) bool {
	return b.outer && (b.condition != b.other || b.other && old)
}

func aideOnlyComment(rest string) bool {
	rest = strings.TrimLeft(rest, " \t")
	return rest == "" || rest[0] == '#'
}

var (
	aideOldVarRe  = regexp.MustCompile(`@@\{[A-Za-z0-9_]+\}`)
	aideVarRe     = regexp.MustCompile(`^@@\{([A-Za-z0-9_]+)\}`)
	aideNameRe    = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	aideEqualsRe  = regexp.MustCompile(`^([A-Za-z0-9_]+) *= *(.*)$`)
	aideOptionRe  = regexp.MustCompile(`^[a-z]+(_[a-z]+)+$`)
	aideOldPathRe = regexp.MustCompile("^(?:[a-zA-Z0-9_=$@&/!^~;:.,?{}()\\[\\]<>\\-+*|'`]|\\\\[!-~ ])*")
	aideOldWordRe = regexp.MustCompile("^[a-zA-Z0-9_=$@&/!^~;:.,?{}()\\[\\]<>\\-+*|'`]+")
	aideTokenRe   = regexp.MustCompile(`^(?:[A-Za-z0-9_>]+|[-+,=])`)
	aideNumberRe  = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,9}){0,2}$`)
)

// substitute puts the values of the variables into a line, which AIDE 0.16 does before it reads it.
func (c *aideConfig) substitute(line string) string {
	for range 100 {
		at := aideOldVarRe.FindStringIndex(line)
		if at == nil {
			break
		}
		if line = line[:at[0]] + c.vars[line[at[0]+3:at[1]-1]] + line[at[1]:]; len(line) > aideMaxLine {
			break
		}
	}
	if strings.Contains(line, "@@{") {
		return "\x00" // no line of AIDE
	}
	return strings.TrimLeft(line, " \t")
}

// words reads strings of AIDE 0.19 with a blank between them, up to the end or a comment (when there may be one), with the values of their variables. ok is false for what vmsctl does not follow.
func (c *aideConfig) words(text string, comment bool) (out []string, ok bool) {
	for {
		blanks := len(text) - len(strings.TrimLeft(text, " \t"))
		if text = text[blanks:]; text == "" || comment && len(out) > 0 && text[0] == '#' {
			return out, blanks == 0 || comment
		}
		var word string
		word, text, ok = c.word(text)
		if out = append(out, word); !ok {
			return nil, false
		}
	}
}

// word reads one string of AIDE 0.19, up to a blank.
func (c *aideConfig) word(text string) (word, rest string, ok bool) {
	var b strings.Builder
	for text != "" && text[0] != ' ' && text[0] != '\t' {
		switch {
		case text[0] == '\\' && len(text) > 1 && strings.IndexByte(`\@ `, text[1]) >= 0:
			b.WriteByte(text[1])
			text = text[2:]
		case strings.HasPrefix(text, "@@{"):
			m := aideVarRe.FindStringSubmatch(text)
			if m == nil {
				return "", "", false
			}
			value, set := c.vars[m[1]]
			switch {
			case set:
			case m[1] == "HOSTNAME":
				value = aideHost
			case m[1] == "AIDE_VERSION":
				value = c.version
			}
			if b.WriteString(value); b.Len() > aideMaxLine {
				return "", "", false
			}
			text = text[len(m[0]):]
		default:
			b.WriteByte(text[0])
			text = text[1:]
		}
	}
	return b.String(), text, true
}

// condition reads the line of an @@if. is is false for another line.
func (c *aideConfig) condition(word, rest, source string, active bool) (condition, is bool) {
	not := false
	switch word {
	case "@@ifdef", "@@ifndef":
		not, rest = word == "@@ifndef", "defined "+rest
	case "@@if":
		if c.old {
			return false, false
		}
	case "@@ifhost", "@@ifnhost":
		c.fail("%s depends on the name of the host", source)
		return false, true
	default:
		return false, false
	}
	rest = strings.TrimLeft(rest, " \t")
	for strings.HasPrefix(rest, "not ") {
		not, rest = !not, strings.TrimLeft(rest[4:], " \t")
	}
	function, operand, _ := strings.Cut(rest, " ")
	if c.old {
		name, comment, _ := strings.Cut(strings.TrimLeft(operand, " \t"), " ")
		if !aideNameRe.MatchString(name) || !aideOnlyComment(comment) {
			c.unknown(source)
		}
		_, set := c.vars[name]
		return set != not, true
	}
	words, ok := c.words(rest, true)
	switch {
	case !ok:
	case len(words) == 2 && function == "hostname":
		c.fail("%s depends on the name of the host", source)
		return false, true
	case strings.Contains(rest, `\`) || slices.ContainsFunc(words, func(w string) bool { return strings.Contains(w, aideHost) }):
	case len(words) == 2 && function == "defined":
		_, set := c.vars[words[1]]
		return set != not, true
	case len(words) == 2 && function == "exists":
		if _, err := c.fsys.Stat(words[1]); active && err != nil && !hostfs.IsMissing(err) {
			c.fail("whether the path in %s exists is not known", source)
		} else {
			condition = err == nil
		}
		return condition != not, true
	case len(words) == 3 && words[1] == "version_ge" && aideNumberRe.MatchString(words[0]) && aideNumberRe.MatchString(words[2]):
		return aideVersionGE(words[0], words[2]) != not, true
	}
	c.unknown(source)
	return false, true
}

func aideVersionGE(a, b string) bool {
	x, y := strings.Split(a+".0.0", "."), strings.Split(b+".0.0", ".")
	for i := range 3 {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m > n
		}
	}
	return true
}

// statement reads one line that is no @@if, @@else or @@endif. When active is false, AIDE reads it but does not use it.
func (c *aideConfig) statement(line, source, prefix string, depth int, active bool) {
	switch {
	case strings.HasPrefix(line, "@@"):
		c.directive(line, source, prefix, depth, active)
	case line[0] == '/':
		c.rule('/', line, source, prefix, active)
	case strings.HasPrefix(line, "=/") || strings.HasPrefix(line, "!/") || strings.HasPrefix(line, "-/") && !c.old:
		c.rule(line[0], line[1:], source, prefix, active)
	default:
		m := aideEqualsRe.FindStringSubmatch(line)
		if m == nil {
			c.unknown(source)
			return
		}
		name, value := m[1], m[2]
		if known, ok := c.option(name, value, source, active); known || aideOptionRe.MatchString(name) && !c.old {
			if !ok {
				c.unknown(source)
			}
			return
		}
		attrs, ok := c.expression(value, active)
		if !ok {
			c.unknown(source)
		} else if active {
			c.groups[name] = attrs
		}
	}
}

func (c *aideConfig) directive(line, source, prefix string, depth int, active bool) {
	word, rest, _ := strings.Cut(strings.ReplaceAll(line, "\t", " "), " ")
	rest = strings.TrimLeft(rest, " ")
	switch word {
	case "@@define":
		name, value, _ := strings.Cut(rest, " ")
		value = strings.TrimLeft(value, " ")
		if c.old {
			text := value
			value = aideOldWordRe.FindString(text)
			if value == "" || !aideOnlyComment(text[len(value):]) || !aideNameRe.MatchString(name) {
				c.unknown(source)
				return
			}
		} else if value != "" {
			words, ok := c.words(value, true)
			if !ok || len(words) != 1 {
				c.unknown(source)
				return
			}
			value = words[0]
		}
		if !aideNameRe.MatchString(name) {
			c.unknown(source)
		} else if active {
			c.vars[name] = value
		}
	case "@@undef":
		if rest = strings.TrimRight(rest, " "); !aideNameRe.MatchString(rest) {
			c.unknown(source)
		} else if active {
			delete(c.vars, rest)
		}
	case "@@x_include":
		if active {
			c.fail("the lines that the program of %s prints are not known: vmsctl does not run it", source)
		}
	case "@@include":
		c.include(rest, source, prefix, depth, active)
	default:
		c.unknown(source)
	}
}

func (c *aideConfig) include(rest, source, prefix string, depth int, active bool) {
	var words []string
	var ok bool
	if c.old {
		name, comment, _ := strings.Cut(rest, " ")
		words, ok = []string{name}, aideOnlyComment(comment)
	} else {
		words, ok = c.words(rest, false)
	}
	if !ok || len(words) == 0 || len(words) > 3 || !strings.HasPrefix(words[0], "/") || strings.Contains(strings.Join(words, ""), aideHost) {
		c.unknown(source)
		return
	}
	if !active {
		if c.old {
			c.unknown(source) // AIDE 0.16 opens the file nevertheless
		}
		return
	}
	name := path.Clean(words[0])
	// What others can write or own is refused by later packages of AIDE 0.19, and vmsctl does not look at which ones.
	trusted := func(fi hostfs.FileInfo) bool { return c.old || fi.UID == 0 && fi.Perm()&0o022 == 0 }
	if len(words) == 1 {
		fi, err := c.fsys.Lstat(name)
		if c.old && err == nil {
			fi, err = c.fsys.Stat(name)
		}
		if err != nil || !fi.IsRegular() || !trusted(fi) {
			c.fail("AIDE does not include the file that %s names", source)
			return
		}
		c.file(name, source, prefix, depth+1)
		return
	}
	regex, ok := aideRegex(words[1], false)
	if !ok || regex == nil {
		c.unknown(source)
		return
	}
	if len(words) == 3 {
		if words[2] = strings.TrimSuffix(words[2], "/"); words[2] != "" && words[2][0] != '/' || strings.HasSuffix(words[2], `\`) {
			c.unknown(source)
			return
		}
		prefix += words[2]
	}
	fi, err := c.fsys.Stat(name)
	var entries []hostfs.FileInfo
	if err == nil && fi.IsDir() && trusted(fi) {
		entries, err = c.fsys.ReadDir(name)
	} else if err == nil {
		err = fs.ErrInvalid
	}
	if err != nil {
		c.fail("AIDE does not include the directory that %s names, or vmsctl cannot read it", source)
		return
	}
	for _, e := range entries {
		file := path.Join(name, e.Name())
		fi, err := c.fsys.Stat(file)
		switch {
		case err != nil:
			c.fail("AIDE refuses the directory that %s names: it cannot look at %s", source, file)
		case !fi.IsRegular() || !regex.MatchString(e.Name()):
			continue
		case !trusted(fi):
			c.fail("AIDE does not include %s: others can change it", file)
		default:
			c.file(file, source, prefix, depth+1)
		}
		if c.problem != "" {
			return
		}
	}
}

// tokens splits what is after a name or a path: words, and + - , =. AIDE 0.16 takes a comment after it.
func (c *aideConfig) tokens(text string) (out []string, ok bool) {
	for {
		if text = strings.TrimLeft(text, " \t"); text == "" || c.old && text[0] == '#' {
			return out, true
		}
		token := aideTokenRe.FindString(text)
		if token == "" {
			return nil, false
		}
		out, text = append(out, token), text[len(token):]
	}
}

// aideSign reports whether a token is not a word.
func aideSign(token string) bool { return strings.IndexByte("+-,=", token[0]) >= 0 }

func (c *aideConfig) expression(text string, active bool) (aideAttrs, bool) {
	tokens, ok := c.tokens(text)
	if !ok {
		return 0, false
	}
	return c.attributes(tokens, active)
}

// attributes is the value of A+B-C, from left to right.
func (c *aideConfig) attributes(tokens []string, active bool) (out aideAttrs, ok bool) {
	if len(tokens)%2 == 0 {
		return 0, false
	}
	for i := 0; i < len(tokens); i += 2 {
		value, defined := c.groups[tokens[i]]
		if !defined && active || tokens[i] == "0" || aideSign(tokens[i]) {
			return 0, false
		}
		switch {
		case i == 0 || tokens[i-1] == "+":
			out |= value
		case tokens[i-1] == "-":
			out &^= value
		default:
			return 0, false
		}
	}
	return out, true
}

// aideFilesystems are the names of filesystems that the package of Enterprise Linux knows.
var aideFilesystems = strings.Fields("9p autofs bcachefs binfmt bpf btrfs cgroup cgroup2 configfs debugfs devpts efivarfs exfat ext f2fs fuse fusectl hugetlbfs mqueue nfs nilfs overlayfs proc pstore ramfs securityfs selinuxfs squashfs sysfs tmpfs tracefs udf vfat xfs")

func (c *aideConfig) rule(kind byte, text, source, prefix string, active bool) {
	r := aideRule{kind: kind, source: source}
	var rx, rest string
	var ok bool
	if c.old {
		rx = aideOldPathRe.FindString(text)
		rest = text[len(rx):]
		ok = rest == "" || strings.IndexByte(" \t#", rest[0]) >= 0
	} else {
		rx, rest, ok = c.word(text)
		rx = prefix + rx
	}
	tokens, parsed := c.tokens(rest)
	if !ok || !parsed {
		c.unknown(source)
		return
	}
	tokens, ok = c.restriction(&r, tokens)
	positive := kind == '/' || kind == '='
	if positive && ok {
		r.attrs, ok = c.attributes(tokens, active)
	} else if len(tokens) > 0 {
		ok = false
	}
	if !ok {
		c.unknown(source)
		return
	}
	if !active {
		return
	}
	if r.attrs, ok = c.supported(r.attrs &^ aideAttr("caps")); !ok { // the package is built without caps
		c.unknown(source)
		return
	}
	r.regex, ok = aideRegex(rx, true)
	r.node = aideNode(rx, c.old)
	if !c.old && (!ok || strings.Contains(r.node, "//")) {
		c.unknown(source) // one that is none is an error for the whole file
		return
	}
	c.rules = append(c.rules, r)
}

// restriction takes the types of files off the tokens of a rule: f,d or f=xfs, or 0 for none.
func (c *aideConfig) restriction(r *aideRule, tokens []string) (rest []string, ok bool) {
	word := func(i int) bool { return i < len(tokens) && !aideSign(tokens[i]) }
	negative := r.kind == '!' || r.kind == '-'
	if len(tokens) == 0 {
		return nil, true
	}
	if c.old && negative {
		return nil, false // AIDE 0.16 reads it as something else, depending on the lines before
	}
	if tokens[0] == "0" && !c.old {
		return tokens[1:], true
	}
	n := 0
	if word(0) {
		if !negative && !word(1) && (len(tokens) < 2 || tokens[1] != "," && tokens[1] != "=") {
			return tokens, true // the attributes come first
		}
		n = 1
		for n+1 < len(tokens) && tokens[n] == "," && word(n+1) {
			n += 2
		}
		types := "fdplbcs"
		if c.old {
			types += "DP"
		}
		for i := 0; i < n; i += 2 {
			if len(tokens[i]) != 1 || !strings.Contains(types, tokens[i]) {
				return nil, false
			}
			r.types += tokens[i]
		}
	}
	if n < len(tokens) && tokens[n] == "=" {
		if c.old || !word(n+1) || !slices.Contains(aideFilesystems, tokens[n+1]) {
			return nil, false
		}
		r.onFS = true
		n += 2
	}
	return tokens[n:], n > 0
}

// aideNode is the directory that a rule belongs to: that of the path as far as it has no character that is special in a regular expression. AIDE takes some that are for plain ones.
func aideNode(rx string, old bool) string {
	special := "(^$?*["
	if old {
		special = "(^$*["
	}
	p, slash := []byte(rx), 1
	p[0] = '/'
	for i := 1; i < len(p); i++ {
		switch {
		case p[i] == '/':
			slash = i
		case p[i] == '\\':
			p = slices.Delete(p, i, i+1) // what follows is skipped, whatever it is
		case strings.IndexByte(special, p[i]) >= 0:
			return string(p[:min(slash, len(p))])
		}
	}
	return string(p[:min(slash, len(p))])
}

// aideRegex compiles a regular expression of PCRE, if Go reads it in the same way. ok is false when PCRE may refuse it, and regex is nil with ok for what Go has nothing like: (?!...). AIDE matches a path from
// its start, not up to its end.
func aideRegex(rx string, anchored bool) (regex *regexp.Regexp, ok bool) {
	var b strings.Builder
	ahead := false
	last := byte('^') // what a quantifier would be for: ^ for nothing
	for i := 0; i < len(rx); i++ {
		ch := rx[i]
		if ch < ' ' || ch > '~' {
			return nil, false
		}
		switch ch {
		case '\\':
			if i++; i == len(rx) || rx[i] < ' ' || rx[i] > '~' || isAlnum(rx[i]) && strings.IndexByte("dDwWsS", rx[i]) < 0 {
				return nil, false
			}
			b.WriteByte('\\')
		case '(':
			switch rest := rx[i+1:]; {
			case strings.HasPrefix(rest, "?:"):
				b.WriteString("(?:")
				i, last = i+2, '^'
				continue
			case strings.HasPrefix(rest, "?!"), strings.HasPrefix(rest, "?="):
				ahead = true
				b.WriteString("(?:")
				i, last = i+2, '^'
				continue
			case strings.HasPrefix(rest, "?"), strings.HasPrefix(rest, "*"):
				return nil, false
			}
			b.WriteByte('(')
			last = '^'
			continue
		case '|', '^', '$':
			b.WriteByte(ch)
			last = '^'
			continue
		case '*', '+', '?', '{':
			n := 1
			if ch == '{' {
				if n = len(aideRepeatRe.FindString(rx[i:])); n == 0 {
					return nil, false
				}
			}
			if last == '^' || last == '*' && (ch != '?' || n > 1) {
				return nil, false
			}
			b.WriteString(rx[i : i+n])
			i += n - 1
			if last == '*' {
				last = '^' // a third one would be for nothing
			} else {
				last = '*'
			}
			continue
		case '[':
			n := aideClass(rx[i:])
			if n == 0 {
				return nil, false
			}
			b.WriteString(rx[i : i+n])
			i, last = i+n-1, 'x'
			continue
		}
		b.WriteByte(rx[i])
		last = 'x'
	}
	text := b.String()
	if anchored {
		text = `\A(?:` + text + `)`
	}
	regex, err := regexp.Compile(text)
	if err != nil {
		return nil, false
	}
	if ahead {
		return nil, true
	}
	return regex, true
}

var aideRepeatRe = regexp.MustCompile(`^\{[0-9]{1,3}(,[0-9]{0,3})?\}`)

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

var aideClassNameRe = regexp.MustCompile(`^\[:(alnum|alpha|ascii|blank|cntrl|digit|graph|lower|print|punct|space|upper|word|xdigit):\]`)

// aideClass returns the length of the [ ] that rx starts with, 0 for one that is not closed or that the two libraries may read differently.
func aideClass(rx string) int {
	i := 1
	if i < len(rx) && rx[i] == '^' {
		i++
	}
	if i < len(rx) && strings.IndexByte(":.=", rx[i]) >= 0 {
		if end := strings.IndexByte(rx[i+1:], ']'); end > 0 && rx[i+end] == rx[i] {
			return 0 // [:alpha:] without the second pair
		}
	}
	for first := i; i < len(rx); i++ {
		switch ch := rx[i]; {
		case ch < ' ' || ch > '~':
			return 0
		case ch == ']' && i > first:
			return i + 1
		case ch == '\\':
			if i++; i == len(rx) || isAlnum(rx[i]) && strings.IndexByte("dDwWsS", rx[i]) < 0 {
				return 0
			}
			if isAlnum(rx[i]) && i+2 < len(rx) && rx[i+1] == '-' && rx[i+2] != ']' {
				return 0
			}
		case ch == '[' && i+1 < len(rx) && strings.IndexByte(":.=", rx[i+1]) >= 0:
			n := len(aideClassNameRe.FindString(rx[i:]))
			if n == 0 {
				return 0
			}
			i += n - 1
			if i+2 < len(rx) && rx[i+1] == '-' && rx[i+2] != ']' {
				return 0
			}
		}
	}
	return 0
}

var (
	aideBools     = []string{"yes", "true", "no", "false"}
	aideLevels    = strings.Fields("minimal summary database_attributes list_entries changed_attributes added_removed_attributes added_removed_entries")
	aideLogLevels = strings.Fields("error warning notice info compare rule config debug limit thread trace")
	// aideOptions are options with the values that they take, nil for any.
	aideOptions = map[string][]string{
		"warn_dead_symlinks": aideBools, "report_grouped": aideBools, "report_summarize_changes": aideBools, "acl_no_symlink_follow": aideBools, "database_add_metadata": aideBools,
		"report_detailed_init": aideBools, "report_base16": aideBools, "report_quiet": aideBools, "report_append": aideBools, "gzip_dbout": aideBools, "config_check_warn_unrestricted_rules": aideBools,
		"report_format": {"plain", "json"}, "report_level": aideLevels, "log_level": aideLogLevels, "report_ignore_e2fsattrs": nil, "config_version": nil,
	}
	aideOldOptions = map[string][]string{
		"warn_dead_symlinks": aideBools, "grouped": aideBools, "summarize_changes": aideBools, "acl_no_symlink_follow": aideBools, "database_add_metadata": aideBools, "report_detailed_init": aideBools,
		"report_base16": aideBools, "report_quiet": aideBools, "gzip_dbout": aideBools, "syslog_format": aideBools, "config_version": nil, "recstop": nil,
	}
	aideWorkersRe = regexp.MustCompile(`^([0-9]{1,4}|([0-9]{1,2}|100)%)$`)
)

// option sets an option. known is false for another name, and ok for a value that AIDE refuses or vmsctl does not follow.
func (c *aideConfig) option(name, text, source string, active bool) (known, ok bool) {
	switch name {
	case "database_attrs", "report_ignore_added_attrs", "report_ignore_removed_attrs", "report_ignore_changed_attrs", "report_force_attrs":
		if c.old && name != "database_attrs" {
			return false, false // a group like others, that AIDE looks at in the end
		}
		attrs, ok := c.expression(text, active)
		if name == "database_attrs" && ok {
			_, supported := c.supported(attrs)
			return true, attrs&^aideHashes(aideHashNames+" "+aideNoHashNames) == 0 && (supported || !active)
		}
		if ok && active && name == "report_ignore_changed_attrs" {
			c.ignored = attrs
		}
		return true, ok
	}
	value, good := "", false
	if c.old {
		if name == "report_ignore_e2fsattrs" {
			text = strings.TrimLeft(text, " \t")
		}
		value = aideOldWordRe.FindString(text)
		good = value != "" && aideOnlyComment(text[len(value):])
	} else if words, ok := c.words(text, true); ok && len(words) == 1 && text[0] != '\t' { // AIDE 0.19 takes only blanks after the =
		value, good = words[0], true
	}
	options := aideOptions
	if c.old {
		options = aideOldOptions
	}
	if values, is := options[name]; is {
		return true, good && (values == nil || slices.Contains(values, value))
	}
	switch {
	case !good:
		// Another name is that of a group.
	case name == "database_in" && !c.old, name == "database" && c.old, name == "database_out", name == "database_new":
		kind, file, known := aideURL(value)
		if input := name != "database_out"; !known || input && kind == "stdout" || !input && kind == "stdin" || kind == "stderr" || kind == "syslog" {
			return true, false
		}
		if active && c.databaseAt == "" && (name == "database_in" || name == "database") { // the first one counts
			c.database, c.databaseAt = file, source
		}
		if active && c.outputAt == "" && name == "database_out" {
			c.output, c.outputAt = file, source
		}
		return true, true
	case name == "report_url":
		kind, file, known := aideURL(value)
		if !known || kind == "stdin" {
			return true, false
		}
		if active && c.old && kind != "syslog" && slices.ContainsFunc(c.reports, func(r aideReport) bool { return r.kind == kind && r.file == file }) {
			return true, false // it crashes
		}
		if active {
			c.reports = append(c.reports, aideReport{kind: kind, file: file, ignored: c.ignored, source: source})
		}
		return true, true
	case name == "root_prefix":
		if value != "/" && active {
			c.fail("%s has AIDE look at another root", source)
		}
		return true, true
	case name == "num_workers" && !c.old:
		return true, aideWorkersRe.MatchString(value)
	case name == "syslog_format" && !c.old && c.release >= 6: // of a patch of the package
		return true, slices.Contains(aideBools, value)
	case name == "verbose" && c.old:
		n, err := strconv.Atoi(value)
		return true, err == nil && n <= 255
	case name == "report_ignore_e2fsattrs" && c.old:
		return true, value == "0" || aideNameRe.MatchString(value) && !strings.ContainsAny(value, "_0123456789")
	}
	return false, false
}

// supported leaves out the checksums that the package of AIDE 0.19 cannot make. ok is false when no other one is left: AIDE refuses the whole configuration then. AIDE 0.16 takes all of them, but ends at once when it has to make that of haval.
func (c *aideConfig) supported(attrs aideAttrs) (out aideAttrs, ok bool) {
	none := aideHashes(aideNoHashNames)
	if c.old {
		return attrs, attrs&aideAttr("haval") == 0
	}
	if attrs&none == 0 {
		return attrs, true
	}
	return attrs &^ none, attrs&aideHashes(aideHashNames) != 0
}

func aideHashes(names string) (out aideAttrs) {
	for name := range strings.FieldsSeq(names) {
		out |= aideAttr(name)
	}
	return out
}

// aideURL reads the address of a database or a report. file is "" unless it is the path of a file.
func aideURL(text string) (kind, file string, ok bool) {
	kind, rest, _ := strings.Cut(text, ":")
	switch kind {
	case "stdin", "stdout", "stderr", "syslog", "http", "https", "ftp", "fd":
		return kind, "", true
	case "file":
		if strings.HasPrefix(rest, "///") {
			rest = rest[2:]
		}
		if !strings.HasPrefix(rest, "/") || strings.HasPrefix(rest, "//") {
			return kind, "", false
		}
		if file = path.Clean(rest); strings.Contains(file, aideHost) || strings.HasSuffix(rest, "/") {
			file = ""
		}
		return kind, file, true
	}
	return "", "", false
}

// match reports whether the rule is for a file of this type (f or d).
func (r *aideRule) match(name, kind string) truth {
	switch {
	case r.regex == nil:
		return unsure
	case !r.regex.MatchString(name) || r.types != "" && !strings.Contains(r.types, kind):
		return fails
	case r.onFS:
		return unsure
	}
	return holds
}

// aideCover says whether AIDE checks a file.
type aideCover struct {
	rule    *aideRule // the rule that selects it; nil when none does
	out     *aideRule // the rule that leaves it out
	problem string    // why it is not known
}

// covers finds the rule that AIDE takes for a regular file, which need not exist.
func (c *aideConfig) covers(name string) (out aideCover) {
	nodes := aideAbove(path.Dir(name))
	doubt := func(r *aideRule) aideCover {
		return aideCover{problem: "whether " + r.source + " is for " + name + " is not known"}
	}
	find := func(nodes []string, kinds string, file, kind string) (*aideRule, bool) {
		for _, node := range nodes {
			for i := range c.rules {
				if r := &c.rules[i]; r.node == node && strings.IndexByte(kinds, r.kind) >= 0 {
					switch r.match(file, kind) {
					case holds:
						return r, true
					case unsure:
						return r, false
					case fails:
					}
				}
			}
		}
		return nil, true
	}
	r, known := find(nodes[:1], "=", name, "f")
	if r == nil {
		r, known = find(nodes, "/", name, "f")
	}
	if !known {
		return doubt(r)
	}
	if r == nil {
		return aideCover{}
	}
	out.rule = r
	slices.Reverse(nodes)
	if r, known = find(nodes, "!-", name, "f"); !known {
		return doubt(r)
	}
	out.out = r
	for _, dir := range nodes {
		if out.out != nil || dir == "/" && c.old {
			continue
		}
		above := aideAbove(path.Dir(dir))
		if !c.old {
			slices.Reverse(above)
			if r, known = find(above, "!-", dir, "d"); !known {
				return doubt(r)
			}
			if r != nil && r.kind == '-' { // a line before it that leaves out only the directory counts instead
				out.out = r
			}
			continue
		}
		// AIDE 0.16 goes into a directory that has rules for what is in it, or that is selected itself.
		if slices.ContainsFunc(c.rules, func(r aideRule) bool { return r.node == dir || strings.HasPrefix(r.node, dir+"/") }) {
			continue
		}
		equal, known := find(above[:1], "=", dir, "d")
		selected, known2 := find(above, "/", dir, "d")
		left, known3 := find(above, "!", dir, "d")
		if !known || !known2 || !known3 || equal != nil || selected == nil || left != nil {
			return aideCover{problem: "whether AIDE looks into " + dir + " is not known"}
		}
	}
	return out
}

// aideAbove returns dir and the directories above it, the deepest first.
func aideAbove(dir string) []string {
	out := []string{dir}
	for dir != "/" {
		dir = path.Dir(dir)
		out = append(out, dir)
	}
	return out
}

// selections are the lines that select files, each with what AIDE checks and reports of them.
func (c *aideConfig) selections() []AIDESelection {
	out := []AIDESelection{}
	hidden := c.notReported()
	for _, r := range c.rules {
		if r.kind != '/' && r.kind != '=' {
			continue
		}
		s := AIDESelection{Source: r.source, Attributes: (r.attrs &^ hidden).names(), Unreported: (r.attrs & hidden).names()}
		out = append(out, s)
	}
	return out
}
