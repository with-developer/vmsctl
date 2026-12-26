package hostfs

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// BindConfig is what BIND's configuration says about who may transfer and
// update its zones, without any secret. named.conf can hold TSIG keys
// (key "k" { secret "..."; };), so its files are on the denylist (ADR 0004)
// and only this parser reads them; it never keeps a string.
type BindConfig struct {
	// Present is true when the configuration file exists.
	Present bool
	// File is that file, "" when there is none.
	File string
	// CryptoPolicy is true when the options include BindCryptoPolicy.
	CryptoPolicy bool
	// Zones are the zones the server is primary, secondary or a mirror for, with
	// the settings that apply to them (zone, then view, then options).
	Zones []BindZone
	// Skipped lists what could not be read or understood.
	Skipped []string
}

// BindZone is one zone and who may transfer or update it.
type BindZone struct {
	Name string
	Type string // primary, master, secondary, slave or mirror
	View string // "" outside a view
	// Transfer is "any" (everyone may transfer the zone), "restricted" (some
	// addresses or keys) or "none"; "" when nothing sets it, and the default of
	// the version of BIND counts.
	Transfer string
	// Update is "any", "restricted" or "none" (the default); update-policy counts as restricted.
	// Of a secondary it is who may send updates that it passes on to its primary (allow-update-forwarding).
	Update string
	// Local is true for a zone every installation defines for the host itself
	// (localhost, 127.in-addr.arpa, ...) with the file the packages ship for it:
	// it holds nothing worth protecting.
	Local bool
	Where string // file:line
}

// BindCryptoPolicy is what the crypto policy of Enterprise Linux says about BIND: the algorithms of DNSSEC that it does not take.
const BindCryptoPolicy = "/etc/crypto-policies/back-ends/bind.config"

// BindServer is how a named is started, as far as it decides which files it reads (named(8)). The zero value is one without options.
type BindServer struct {
	// File is -c, with its full path; "" for the file that is built in.
	File string
	// Prefixes are the directories that a named built from source may be installed in, such as /usr/local; none for that of a package.
	Prefixes []string
	// Root is -t: all paths are below it. "" is /.
	Root string
	// Mounted are the files and directories that are bind mounted at the same path below Root when they are missing or empty there.
	Mounted []string
	// Dir is the working directory, "" for /.
	Dir string
	// Patterns says whether an include takes a pattern, as it does since BIND 9.17.0, a development version: known is false when the version is not known. It is only
	// called when there is one.
	Patterns func() (yes, known bool)
}

// bindConfigFiles are the files that the packages are built with: that of Debian and Alpine, and that of the others.
var bindConfigFiles = []string{"/etc/bind/named.conf", "/etc/named.conf"}

const (
	bindMaxFiles  = 4096
	bindMaxBytes  = 64 << 20  // of all files
	bindMaxLooked = 1_000_000 // names that are compared with the patterns of the includes, and parts of paths that are looked up
	bindMaxDepth  = 16
	bindMaxTokens = 1 << 20
	bindMaxString = 4096 // bytes of a quoted string
)

// bindLocalZones are the zones installations define for the host itself, and
// bindLocalFiles the zone files the packages ship for them (Debian, Ubuntu, RHEL).
var (
	bindLocalZones = []string{
		"localhost", "localhost.localdomain", "127.in-addr.arpa", "0.in-addr.arpa", "255.in-addr.arpa",
		"1.0.0.127.in-addr.arpa", "0.0.127.in-addr.arpa",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa", "0.ip6.arpa",
	}
	bindLocalFiles = []string{
		"db.local", "db.127", "db.0", "db.255", "db.empty",
		"named.localhost", "named.loopback", "named.empty", "named.ca",
	}
)

// bindStmt is a statement of named.conf: its words, and the statements of its
// block when it has one.
type bindStmt struct {
	words  []string
	quoted []bool // which of the words are strings
	block  []bindStmt
	hasB   bool
	open   bool // no ; ends it
	file   string
	line   int
}

func (s bindStmt) where() string { return fmt.Sprintf("%s:%d", s.file, s.line) }

// is reports whether the statement is of a kind; BIND takes its name in any case.
func (s bindStmt) is(kind string) bool {
	return len(s.words) > 0 && strings.EqualFold(s.words[0], kind)
}

// ReadBindConfig parses the configuration file of a server and the files it includes. That the file does not exist is no error.
func ReadBindConfig(fsys FS, server BindServer) (*BindConfig, error) {
	sr, ok := fsys.(sensitiveReader)
	if !ok {
		return nil, &fs.PathError{Op: "read", Path: bindConfigFiles[0], Err: errors.ErrUnsupported}
	}
	p := &bindParser{fsys: fsys, read: sr.readBind, server: server, dir: cmp.Or(server.Dir, "/"), stack: map[string]bool{}}
	p.mounted = p.mounts()
	files := []string{server.File}
	if server.File == "" {
		files = slices.Clone(bindConfigFiles)
		for _, prefix := range server.Prefixes { // "configure" gives /etc, or with --prefix the directory there
			files = append(files, path.Join(prefix, "etc/named.conf"))
		}
	}
	var found []string
	var stmts []bindStmt
	var used string // the file that is read, without the links to it
	for _, name := range files {
		at, _ := p.locate(name)
		file, _ := followLinks(cmp.Or(at, "/"), fsys.ReadLink)
		if len(found) > 0 {
			// Only whether a second file exists matters: it is not read.
			if _, err := fsys.Stat(file); err == nil && at != "" && file != used {
				found = append(found, name)
			}
			continue
		}
		var err error
		switch stmts, err = p.file(name, 0); {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return nil, err
		}
		found, used = append(found, name), file
	}
	if len(found) > 1 {
		// named loads one of them, and which was decided when it was built.
		p.problem(fmt.Sprintf("both %s and %s exist; the first is read", found[0], found[1]))
	}
	zones, problems := interpretBind(stmts)
	cfg := &BindConfig{Present: len(found) > 0, CryptoPolicy: p.policy, Zones: zones, Skipped: slices.Concat(p.skipped, problems)}
	if cfg.Present {
		cfg.File = found[0]
	}
	return cfg, nil
}

type bindParser struct {
	fsys   FS
	read   func(string) ([]byte, error)
	server BindServer
	// dir is the directory that a path without a leading slash is in: the one the server is started in, until the options name another.
	dir     string
	stack   map[string]bool // the files being read: an include of one of them is a cycle
	mounted []bindMount
	reads   int
	bytes   int
	looked  int
	tokens  int
	full    bool   // there is more than a limit allows, which is said once
	block   string // the statement whose block is read, in small letters
	policy  bool   // see BindConfig.CryptoPolicy
	skipped []string
}

// problem adds one of what could not be read. Only the first are kept, so that a file with a problem in every line does not fill the memory.
func (p *bindParser) problem(text string) { p.skipped = addProblem(p.skipped, errors.New(text)) }

// limit reports whether there is more to read than a limit allows.
func (p *bindParser) limit(over bool) bool {
	if over && !p.full {
		p.full = true
		p.problem("too many included files")
	}
	return p.full
}

// locate returns where a file that the server names is on the host.
func (p *bindParser) locate(name string) (string, error) {
	at, err := p.resolve(name)
	if err != nil {
		return "", err
	}
	return p.host(at), nil
}

// resolve returns the full path of a file that the server names, as the server sees it. Below a new root it has no links.
func (p *bindParser) resolve(name string) (string, error) {
	if !path.IsAbs(name) {
		name = p.dir + "/" + name
	}
	if p.looked += strings.Count(name, "/"); p.limit(p.looked > bindMaxLooked) || len(name) > bindMaxString {
		return "", &fs.PathError{Op: "read", Path: name, Err: errors.New("the path is too long")}
	}
	if p.server.Root != "" && p.server.Root != "/" {
		return followLinks(name, func(at string) (string, error) {
			if slices.ContainsFunc(p.mounted, func(m bindMount) bool { return m.over == at }) {
				return "", fs.ErrInvalid // a mount is no link, also when what is mounted is named by one
			}
			return p.fsys.ReadLink(p.host(at))
		})
	}
	clean := path.Clean(name)
	if strings.Contains(name+"/", "/../") {
		// After a link, ".." is the directory above that which the link leads to.
		there, err := followLinks(name, p.fsys.ReadLink)
		if err != nil {
			return "", err
		}
		if at, err := followLinks(clean, p.fsys.ReadLink); err != nil || at != there {
			return "", &fs.PathError{Op: "read", Path: name, Err: errors.New("the path goes up from a symbolic link")}
		}
	}
	return clean, nil
}

// host returns where a path without links that the server sees is on the host.
func (p *bindParser) host(at string) string {
	for _, m := range p.mounted {
		if rest, below := strings.CutPrefix(at, m.over); below && (rest == "" || rest[0] == '/') {
			return m.from + rest
		}
	}
	return path.Join(cmp.Or(p.server.Root, "/"), at)
}

// bindMount is one of BindServer.Mounted, and where the server sees it.
type bindMount struct{ from, over string }

// mounts returns the mounts that are still to be made: what is mounted is there and nothing is below the new root yet.
func (p *bindParser) mounts() (mounted []bindMount) {
	for _, m := range p.server.Mounted {
		over, err := followLinks(m, func(at string) (string, error) { return p.fsys.ReadLink(path.Join(p.server.Root, at)) })
		if err != nil {
			continue // a path to it is an error too
		}
		if _, err := p.fsys.Stat(m); err == nil && emptyOrMissing(p.fsys, path.Join(p.server.Root, over)) {
			mounted = append(mounted, bindMount{m, over})
		}
	}
	return mounted
}

// emptyOrMissing reports whether there is nothing at name, or an empty file or directory.
func emptyOrMissing(fsys FS, name string) bool {
	fi, err := fsys.Stat(name)
	switch {
	case err != nil:
		return IsMissing(err)
	case fi.Mode.IsDir():
		entries, err := fsys.ReadDir(name)
		return err == nil && len(entries) == 0
	}
	return fi.Size == 0
}

// followLinks returns name without links, which readLink reads: one leads to a path from the same root directory, and not out of it.
func followLinks(name string, readLink func(string) (string, error)) (string, error) {
	at, rest := "/", strings.Split(strings.Trim(name, "/"), "/")
	for links := 0; len(rest) > 0; {
		next := path.Join(at, rest[0]) // ".." of / is /
		if rest = rest[1:]; next == at {
			continue
		}
		target, err := readLink(next)
		if err != nil {
			at = next // no link, or nothing there
			continue
		}
		if links++; links > bindMaxDepth {
			return "", &fs.PathError{Op: "read", Path: name, Err: errors.New("too many links")}
		}
		if path.IsAbs(target) {
			at = "/"
		}
		rest = append(strings.Split(strings.Trim(target, "/"), "/"), rest...)
	}
	return at, nil
}

// file parses one file, with its includes spliced in where they appear.
func (p *bindParser) file(name string, depth int) ([]bindStmt, error) {
	name, err := p.locate(name)
	switch {
	case err != nil:
		return nil, err
	case depth > bindMaxDepth:
		p.problem(name + ": included too deeply")
		return nil, nil
	case p.stack[name]: // BIND goes on until it has too many open files, and does not start
		if problem := name + ": the file includes itself"; !slices.Contains(p.skipped, problem) {
			p.problem(problem)
		}
		return nil, nil
	case p.limit(p.reads >= bindMaxFiles || p.bytes > bindMaxBytes || p.looked > bindMaxLooked):
		return nil, nil
	}
	p.reads++
	p.stack[name] = true
	defer delete(p.stack, name)
	// Only BIND's own files are read past the denylist: a path an include names is
	// read as any other file is, so it cannot be used to reach a secret elsewhere.
	data, err := p.read(name)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	p.bytes += len(data)
	toks, err := bindTokens(name, data, &p.tokens)
	if err != nil {
		p.problem(err.Error())
		return nil, nil
	}
	if n := len(toks); depth > 0 && n > 0 && (toks[n-1].str || toks[n-1].text != ";") {
		// BIND goes on with the statement in the file that it reads next.
		p.problem(name + ": the last statement does not end in the file")
	}
	stmts, rest, err := bindParse(toks, 0)
	if err != nil || len(rest) > 0 {
		if err == nil {
			err = fmt.Errorf("%s: unbalanced braces", name)
		}
		p.problem(err.Error())
	}
	return p.splice(stmts, depth), nil
}

// splice replaces include statements by the statements of the file, at any
// depth of blocks. The server changes to the directory of the options as soon as it
// reads that line, so the ones after it are relative to that directory.
func (p *bindParser) splice(stmts []bindStmt, depth int) []bindStmt {
	var out []bindStmt
	for _, s := range stmts {
		if s.is("include") && len(s.words) == 2 && !s.hasB {
			p.policy = p.policy || p.block == "options" && s.words[1] == BindCryptoPolicy
			out = append(out, p.include(s.words[1], s.where(), depth+1)...)
			continue
		}
		if s.hasB {
			above := p.block
			if p.block = "a statement below " + above; above == "" && len(s.words) == 1 {
				p.block = strings.ToLower(s.words[0])
			}
			s.block = p.splice(s.block, depth)
			p.block = above
		}
		if s.is("directory") && len(s.words) == 2 {
			if dir, err := p.resolve(s.words[1]); err == nil {
				p.dir = dir
			} else if !p.full {
				p.problem(fmt.Sprintf("%s: the directory is not known: %v", s.where(), bindReason(err)))
			}
		}
		out = append(out, s)
	}
	return out
}

// include reads the files of an include statement.
func (p *bindParser) include(name, where string, depth int) (out []bindStmt) {
	if p.full {
		return nil
	}
	files, matched := []string{name}, false
	if HasMeta(name) {
		known := false
		if p.server.Patterns != nil {
			matched, known = p.server.Patterns()
		}
		if !known {
			p.problem(where + ": the include has a pattern, which only BIND 9.18 and later take, and the version of BIND is not known")
			return nil
		}
	}
	if matched {
		var err error
		switch files, err = p.glob(name); {
		case p.full:
			return nil
		case err != nil:
			p.problem(fmt.Sprintf("%s: the files that match the include cannot be listed: %v", where, bindReason(err)))
			return nil
		case len(files) == 0:
			p.problem(where + ": no file matches the include") // BIND does not start
		}
	}
	for _, f := range files {
		stmts, err := p.file(f, depth)
		switch {
		case p.full:
		case err != nil && matched: // the name is one of the host
			p.problem(fmt.Sprintf("%s: %s, which matches the include, cannot be read: %v", where, f, bindReason(err)))
		case errors.Is(err, fs.ErrNotExist) && HasMeta(name):
			p.problem(where + ": the file that is included does not exist (BIND before 9.18 takes no pattern)")
		case errors.Is(err, fs.ErrNotExist):
			p.problem(where + ": the file that is included does not exist")
		case err != nil:
			p.problem(fmt.Sprintf("%s: the file that is included cannot be read: %v", where, bindReason(err)))
		}
		out = append(out, stmts...)
	}
	return out
}

// bindReason is err without the name of the file, which is text of the configuration.
func bindReason(err error) error {
	if pe, ok := errors.AsType[*fs.PathError](err); ok {
		return pe.Err
	}
	return err
}

// bindClasses are what a pattern can have a "[" in: a character after a backslash, a class of plain characters and ranges, and one without
// a "]", which is a character.
var bindClasses = regexp.MustCompile(`\\.|\[[!^]?([A-Za-z0-9_.](-[A-Za-z0-9])?)+\]|\[[^][\\]*$`)

// glob returns the files that the pattern of an include matches, in the order in which BIND reads them. It is that of glob(3) from the
// end: BIND opens them all, each on top of the last. It does so in the C locale, where a character is a byte. They have their full path,
// because one of them may change the directory.
func (p *bindParser) glob(pattern string) ([]string, error) {
	if strings.HasSuffix(pattern, "/") {
		return nil, ErrNotRegular
	}
	found := []string{"/"}
	if !path.IsAbs(pattern) {
		found[0] = strings.TrimSuffix(p.dir, "/") + "/"
	}
	elems := splitPath(pattern)
	for i, elem := range elems {
		var match string // elem for path.Match, "" when it is a name
		if HasMeta(elem) {
			if rest := bindClasses.ReplaceAllString(elem, ""); strings.ContainsAny(rest, `[\`) {
				return nil, errors.New("a pattern that vmsctl does not know")
			}
			match = bindBytes(bindClasses.ReplaceAllStringFunc(elem, func(c string) string {
				switch {
				case c[0] == '[' && c[len(c)-1] != ']':
					return `\` + c
				case strings.HasPrefix(c, "[!"):
					return "[^" + c[2:]
				}
				return c
			}))
		}
		var next []string
		for _, dir := range found {
			names := []string{elem}
			if match != "" {
				var err error
				if names, err = p.list(dir); err != nil {
					return nil, err
				}
			}
			for _, name := range names {
				if p.looked++; p.limit(p.looked > bindMaxLooked) {
					return nil, nil
				}
				if match != "" && !matchElem(match, bindBytes(name), false) {
					continue
				}
				last := i == len(elems)-1
				switch ok, err := p.exists(dir, name, !last); {
				case err != nil:
					return nil, err
				case ok && last:
					next = append(next, dir+name)
				case ok:
					next = append(next, dir+name+"/")
				}
			}
		}
		found = next
	}
	slices.Sort(found)
	slices.Reverse(found)
	return found, nil
}

// bindBytes returns s with each byte as a character of its own.
func bindBytes(s string) string {
	r := make([]rune, len(s))
	for i := range len(s) {
		r[i] = rune(s[i])
	}
	return string(r)
}

// list returns the names in a directory of the server, as readdir(3) does.
func (p *bindParser) list(dir string) ([]string, error) {
	at, err := p.resolve(dir)
	if err != nil {
		return nil, err
	}
	entries, truncated, err := ReadDirN(p.fsys, p.host(at), maxGlobMatches)
	if err != nil {
		return nil, err
	}
	p.limit(truncated)
	names := []string{".", ".."}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	for _, m := range p.mounted {
		if rest, below := strings.CutPrefix(m.over, strings.TrimSuffix(at, "/")+"/"); below {
			if name, _, _ := strings.Cut(rest, "/"); !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	return names, nil
}

// exists reports whether the server sees a name in dir, and with isDir also whether that is a directory.
func (p *bindParser) exists(dir, name string, isDir bool) (bool, error) {
	at, err := p.locate(dir + name)
	if err != nil {
		return false, err
	}
	fi, err := p.fsys.Stat(at)
	if err == nil || !IsMissing(err) {
		return err == nil && (!isDir || fi.IsDir()), err
	}
	// A link that leads nowhere is not passed over: what it leads to may be missing for vmsctl only.
	if at, err = p.locate(dir); err == nil {
		if _, err := p.fsys.Lstat(path.Join(at, name)); err == nil {
			return false, errors.New("a symbolic link leads to a file that does not exist")
		}
	}
	return false, err
}

type bindTok struct {
	text string
	file string
	line int
	str  bool // a quoted string
}

func (t bindTok) where() string { return fmt.Sprintf("%s:%d", t.file, t.line) }

// bindTokens splits named.conf into words, quoted strings and the punctuation
// { } ;. Comments are // , # and /* */. A quoted string's content is kept (a
// file name) but never reported: secret values are dropped by the interpreter.
func bindTokens(name string, data []byte, count *int) ([]bindTok, error) {
	var toks []bindTok
	line := 1
	for i := 0; i < len(data); {
		c := data[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#' || (c == '/' && i+1 < len(data) && data[i+1] == '/'):
			for i < len(data) && data[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(data) && data[i+1] == '*':
			end := bytes.Index(data[i+2:], []byte("*/"))
			if end < 0 {
				return nil, fmt.Errorf("%s:%d: unterminated comment", name, line)
			}
			line += bytes.Count(data[i:i+2+end], []byte("\n"))
			i += end + 4
		case c == '{' || c == '}' || c == ';':
			toks = append(toks, bindTok{text: string(c), file: name, line: line})
			i++
		case c == '"':
			// A quoted string may continue over lines when it is a key or a secret (the
			// base64 text of named.root.key follows the algorithm number): a stray quote
			// anywhere else must not swallow the rest of the file.
			multiline := false
			if n := len(toks); n > 0 && !toks[n-1].str {
				multiline = toks[n-1].text == "secret" || strings.Trim(toks[n-1].text, "0123456789") == ""
			}
			j := i + 1
			startLine := line
			for j < len(data) && data[j] != '"' {
				if data[j] == '\n' && !multiline {
					break
				}
				if data[j] == '\\' && j+1 < len(data) {
					j++
				}
				if data[j] == '\n' {
					line++
				}
				j++
				if j-i > bindMaxString {
					return nil, fmt.Errorf("%s:%d: unterminated string", name, startLine)
				}
			}
			if j >= len(data) || data[j] != '"' {
				return nil, fmt.Errorf("%s:%d: unterminated string", name, startLine)
			}
			toks = append(toks, bindTok{text: string(data[i+1 : j]), file: name, line: startLine, str: true})
			i = j + 1
		default:
			// A comment ends a word, and a "!" is one of its own.
			j := i + 1
			for c != '!' && j < len(data) && !strings.ContainsRune(" \t\r\n{};\"!#", rune(data[j])) &&
				!bytes.HasPrefix(data[j:], []byte("//")) && !bytes.HasPrefix(data[j:], []byte("/*")) {
				j++
			}
			toks = append(toks, bindTok{text: string(data[i:j]), file: name, line: line})
			if i = j; c != '!' && bytes.HasPrefix(data[j:], []byte("/*")) {
				// BIND reads the slash that closes this comment again: it does not start, unless that begins another comment.
				end := bytes.Index(data[j+2:], []byte("*/"))
				if end < 0 {
					return nil, fmt.Errorf("%s:%d: unterminated comment", name, line)
				}
				line += bytes.Count(data[j:j+2+end], []byte("\n"))
				i += end + 3
			}
		}
	}
	if *count += len(toks); *count > bindMaxTokens {
		return nil, fmt.Errorf("%s: too large", name)
	}
	return toks, nil
}

// bindParse parses statements until a closing brace or the end; it returns the
// tokens left, starting with the closing brace.
func bindParse(toks []bindTok, depth int) ([]bindStmt, []bindTok, error) {
	if depth > bindMaxDepth {
		return nil, nil, errors.New("blocks nested too deeply")
	}
	var out []bindStmt
	for len(toks) > 0 {
		if toks[0].text == "}" && !toks[0].str {
			return out, toks, nil
		}
		var s bindStmt
		s.file, s.line = toks[0].file, toks[0].line
		for len(toks) > 0 {
			t := toks[0]
			if !t.str && t.text == ";" {
				toks = toks[1:]
				break
			}
			if !t.str && t.text == "}" {
				s.open = true
				break // the statement ends at the block's end without a ;
			}
			if !t.str && t.text == "{" {
				block, rest, err := bindParse(toks[1:], depth+1)
				if err != nil {
					return nil, nil, err
				}
				if len(rest) == 0 {
					return nil, nil, fmt.Errorf("%s: block is not closed", t.where())
				}
				s.block, s.hasB, toks = block, true, rest[1:]
				if s.open = len(toks) == 0 || toks[0].str || toks[0].text != ";"; !s.open {
					toks = toks[1:]
				}
				break
			}
			s.words, s.quoted = append(s.words, t.text), append(s.quoted, t.str)
			toks = toks[1:]
		}
		if len(s.words) > 0 || s.hasB {
			out = append(out, s)
		}
	}
	return out, nil, nil
}

// bindACLs says whom the address match lists of a configuration match.
type bindACLs struct {
	lists    map[string][]bindStmt // by name, in lower case: BIND does not tell the case apart
	matches  map[string]bindMatch  // of those that were looked at
	problems []string
}

// bindMatch is what an address match list says about the clients that nothing is known of: no key, and any address of a range.
type bindMatch struct {
	in   bindRange // whom the list lets in without a doubt
	some bool      // it lets some addresses or keys in
}

// bindRange are the eighths of the IPv4 addresses (the lower byte) and of the IPv6 addresses. One that is let in is as good as
// everybody: 2000::/3 has all that there are on the internet.
type bindRange uint16

const bindEverybody bindRange = 1<<16 - 1

func (m bindMatch) String() string {
	switch {
	case m.in != 0:
		return "any"
	case m.some:
		return "restricted"
	}
	return "none"
}

// match reads a list as BIND does: the first element that matches a client counts. A list in the list, and an acl, that turns a client
// away does not match it, so the next element counts; one with a "!" turns away those that it matches.
func (a *bindACLs) match(list []bindStmt, depth int) (m bindMatch) {
	if depth > bindMaxDepth {
		a.problems = addProblem(a.problems, errors.New("address match lists nested too deeply"))
		return bindMatch{some: true}
	}
	var out bindRange // whom it turned away
	for _, e := range list {
		negated := len(e.words) > 0 && e.words[0] == "!" && !e.quoted[0]
		if negated {
			e.words, e.quoted = e.words[1:], e.quoted[1:]
		}
		var sub bindMatch
		switch single := len(e.words) == 1 && !e.hasB && !e.open; {
		case single && strings.EqualFold(e.words[0], "any"):
			sub.in = bindEverybody
		case single && strings.EqualFold(e.words[0], "none"): // the same as !any, and !none as any
			sub.in, negated = bindEverybody, !negated
		default:
			sub = a.element(e, depth)
		}
		switch {
		case m.in|out == bindEverybody: // nobody is left for this element, which named reads all the same
		case negated:
			out |= sub.in &^ m.in
		default:
			m.in |= sub.in &^ out
			m.some = m.some || sub.some
		}
	}
	return m
}

// bindLower returns s in lower case as BIND compares names: only A to Z have a case, and what is no UTF-8 stays as it is.
func bindLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// bindSlash is a slash with what words that are joined by blanks have around it: to BIND it is a word of its own.
var bindSlash = regexp.MustCompile(" ?/ ?")

// element is what an element without its "!" matches: a list, an acl, an address, a key or another keyword. A string is the name of an acl,
// also when it has the text of something else, except for the names that are built in.
func (a *bindACLs) element(e bindStmt, depth int) bindMatch {
	name, plain, slash := bindLower(strings.Join(e.words, " ")), true, false
	for i, w := range e.words {
		plain = plain && !e.quoted[i]
		slash = slash || !e.quoted[i] && strings.Contains(w, "/")
	}
	if plain {
		name = bindSlash.ReplaceAllString(name, "/")
	}
	const other = "an element of an address match list that is not known"
	switch {
	case e.open || e.hasB != (len(e.words) == 0):
		return a.unknown(e, other)
	case e.hasB:
		return a.match(e.block, depth+1)
	case plain && bindAddress(name):
		return bindMatch{in: bindRangeOf(name), some: true}
	case slash: // of a network that is none
		return a.unknown(e, other)
	case len(e.words) > 1 && !e.quoted[0] && (e.is("key") && len(e.words) == 2 || e.is("geoip")):
		return bindMatch{some: true}
	case len(e.words) > 1 || plain && name == "key":
		return a.unknown(e, other)
	case name == "localhost" || name == "localnets":
		return bindMatch{some: true}
	}
	m, seen := a.matches[name]
	list, ok := a.lists[name]
	switch {
	case seen:
	case !ok:
		m = a.unknown(e, "an acl that is not defined")
	default:
		a.matches[name] = bindMatch{some: true} // of an acl in itself
		m = a.match(list, depth+1)
	}
	a.matches[name] = m
	return m
}

// unknown is for an element that vmsctl does not know, most often one that BIND does not start with. Its text is not said: what is in the wrong place may be a secret.
func (a *bindACLs) unknown(e bindStmt, problem string) bindMatch {
	a.problems = addProblem(a.problems, errors.New(e.where()+": "+problem))
	return bindMatch{some: true}
}

// bindDefaults are the lists that zones take from their view, or else from the options; "" for one that is not set.
type bindDefaults struct{ transfer, update, forwarding string }

// in returns the defaults of a block in the scope of others.
func (d bindDefaults) in(a *bindACLs, block []bindStmt) bindDefaults {
	d.transfer = a.option(block, "allow-transfer", d.transfer)
	d.update = a.option(block, "allow-update", d.update)
	d.forwarding = a.option(block, "allow-update-forwarding", d.forwarding)
	return d
}

// option returns whom the list with a name in a block lets in, or inherited when there is none.
func (a *bindACLs) option(block []bindStmt, name, inherited string) string {
	for i := len(block) - 1; i >= 0; i-- {
		if s := block[i]; s.is(name) && s.hasB { // allow-transfer port 853 transport tls { ... };
			return a.match(s.block, 0).String()
		}
	}
	return inherited
}

// interpretBind finds the zones and what applies to each.
func interpretBind(stmts []bindStmt) (zones []BindZone, problems []string) {
	acls := &bindACLs{lists: map[string][]bindStmt{}, matches: map[string]bindMatch{}}
	var findACLs func([]bindStmt)
	findACLs = func(ss []bindStmt) {
		for _, s := range ss {
			if s.is("acl") && len(s.words) == 2 && s.hasB {
				acls.lists[bindLower(s.words[1])] = s.block
			}
			if s.hasB {
				findACLs(s.block)
			}
		}
	}
	findACLs(stmts)
	var global bindDefaults
	for _, s := range stmts {
		if s.is("options") && len(s.words) == 1 && s.hasB {
			global = global.in(acls, s.block)
		}
	}
	var collect func(ss []bindStmt, view string, defaults bindDefaults)
	collect = func(ss []bindStmt, view string, defaults bindDefaults) {
		for _, s := range ss {
			switch {
			case s.is("view") && len(s.words) >= 2 && s.hasB:
				collect(s.block, s.words[1], global.in(acls, s.block))
			case s.is("zone") && len(s.words) >= 2 && s.hasB:
				if z, ok := acls.zone(s, defaults); ok {
					z.View = view
					zones = append(zones, z)
				}
			}
		}
	}
	collect(stmts, "", global)
	return zones, acls.problems
}

// zone reads a zone statement. ok is false for a kind of zone with nothing to transfer or update.
func (a *bindACLs) zone(s bindStmt, defaults bindDefaults) (z BindZone, ok bool) {
	z = BindZone{Name: strings.ToLower(strings.TrimSuffix(s.words[1], ".")), Where: s.where()}
	file, policy := "", false
	for _, f := range s.block {
		switch {
		case f.is("type") && len(f.words) == 2:
			z.Type = strings.ToLower(f.words[1])
		case f.is("file") && len(f.words) == 2:
			file = f.words[1]
		case f.is("update-policy"): // with a block, or "local;"
			policy = true
		case f.is("template"): // BIND 9.21
			a.problems = addProblem(a.problems, errors.New(f.where()+": the template of a zone is not read"))
		}
	}
	own := defaults.in(a, s.block)
	z.Transfer = own.transfer
	switch z.Type {
	case "master", "primary":
		// Every rule of a policy needs a key, or gives a client the names of its own address. It counts before an allow-update.
		if z.Update = cmp.Or(own.update, "none"); policy {
			z.Update = "restricted"
		}
	case "slave", "secondary":
		z.Update = cmp.Or(own.forwarding, "none")
	case "mirror":
		z.Transfer = a.option(s.block, "allow-transfer", "none") // not that of the view or the options
		z.Update = cmp.Or(own.forwarding, "none")
	default:
		return z, false // hint, forward, stub, static-stub, redirect; or in-view, a zone of another view
	}
	z.Local = slices.Contains(bindLocalZones, z.Name) && slices.Contains(bindLocalFiles, path.Base(file))
	return z, true
}

// bindAddress reports whether w is an IP address or a network; BIND takes 10/8 for 10.0.0.0/8. What only looks like one (256, 010) is a name.
func bindAddress(w string) bool {
	address, size, network := strings.Cut(w, "/")
	if !strings.Contains(address, ":") {
		address += strings.Repeat(".0", max(0, 3-strings.Count(address, ".")))
	}
	if !network {
		return net.ParseIP(address) != nil
	}
	_, _, err := net.ParseCIDR(address + "/" + size) // BIND before 9.16 takes 10.0.0.1/8 too
	return err == nil
}

// WideNetwork reports whether a network has every IPv4 or IPv6 address, or an eighth or more of them: 0.0.0.0/0, 0.0.0.0/1, 2000::/3.
func WideNetwork(network string) bool {
	address, _, _ := strings.Cut(network, "/")
	return (address == "0" || net.ParseIP(address) != nil) && bindRangeOf(network) != 0
}

// bindRangeOf returns the ranges that a network has all of: those of 0/0, ::/0, 0.0.0.0/1 and the like. It has none when it is smaller.
func bindRangeOf(network string) (r bindRange) {
	address, size, _ := strings.Cut(network, "/")
	bits, err := strconv.Atoi(size)
	if err != nil || bits > 3 {
		return 0
	}
	first, shift := 0, 0 // the first byte of the address
	if ip := net.ParseIP(address); ip != nil && strings.Contains(address, ":") {
		first, shift = int(ip.To16()[0]), 8
	} else {
		octet, _, _ := strings.Cut(address, ".")
		first, _ = strconv.Atoi(octet)
	}
	for i := range 8 {
		if i>>(3-bits) == first>>5>>(3-bits) {
			r |= 1 << (shift + i)
		}
	}
	return r
}

// bindFile reports whether name is one of BIND's own configuration files, which can hold keys: those in the etc directory of the host, of a
// chroot or of where a named was built for. They are on the denylist, and only this parser reads them.
func bindFile(name string) bool {
	return bindFiles.MatchString(name) || bindChrootFiles.MatchString(name)
}

var (
	bindFiles = regexp.MustCompile(`/etc/(bind/(named\.conf[^/]*|[^/]*\.key|rndc\.[^/]*)|rndc\.[^/]*|named\.conf(\.[^/]*)?|named\.[^/]*\.key|named/[^/]*\.(conf|key))$`)
	// The chroot of Red Hat, whose etc directory has nothing but the files of BIND.
	bindChrootFiles = regexp.MustCompile(`^/var/named/(chroot/etc/([^/]+/)?[^/]+|[^/]*\.key)$`)
)
