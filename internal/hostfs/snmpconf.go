package hostfs

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
)

// SNMPConfig is what the net-snmp agent's configuration files say about who can
// reach it, without any secret. The files hold community strings and SNMPv3
// passphrases, so they are on the denylist (ADR 0004) and only this parser reads
// them: a community string is classified here (well-known, short) and dropped.
type SNMPConfig struct {
	// Present is true when at least one of the configuration files exists.
	Present bool
	// Communities are the SNMPv1 and v2c access entries.
	Communities []SNMPCommunity
	// Listen are the agentAddress addresses, as written.
	Listen []string
	// LoopbackOnly is true when agentAddress is set and every address is loopback.
	LoopbackOnly bool
	// Skipped lists what could not be read or understood: the config is then
	// incomplete.
	Skipped []string
}

// SNMPCommunity is one v1 or v2c access entry, without its string.
type SNMPCommunity struct {
	Directive string // rocommunity, rwcommunity, authcommunity, com2sec, ...
	// Weak says why the string is easy to guess ("a well-known name" or
	// "shorter than 8 characters"), "" when it is not.
	Weak string
	// Unrestricted is true when the entry answers every source address.
	Unrestricted bool
	// Source is the address the entry is limited to, "" for none.
	Source string
	// Where is file:line.
	Where string
}

// SNMPAgent is how an agent is started, as far as it decides its configuration
// (snmpd(8), snmp_config(5)). The zero value is an agent without options.
type SNMPAgent struct {
	// Name is -n: the agent reads <Name>.conf. "" is snmpd.
	Name string
	// Files are the files of -c, read after the usual ones.
	Files []string
	// NoDefaults is -C: the usual files are not read.
	NoDefaults bool
	// Lines are the settings of the command line (--rocommunity=..., -Y): lines
	// of the configuration, which can hold a community string.
	Lines []SNMPLine
	// Listen are the addresses of the command line. Those of the files are
	// added to them.
	Listen []string
	// ConfDirs are the only directories that the agent looks in
	// (SNMPCONFPATH); empty for the usual ones.
	ConfDirs []string
	// PersistentDir is where the agent keeps its state
	// (SNMP_PERSISTENT_DIR); "" for the usual directories.
	PersistentDir string
	// Home is the home directory of the agent, "" when it has none.
	Home string
}

// SNMPLine is a line of the configuration that is not in one of its files.
type SNMPLine struct {
	Text  string
	Where string
}

// The directories that net-snmp looks for its files in, whichever exist: the
// packages are built with different library and persistent directories.
var (
	snmpConfDirs       = []string{"/etc/snmp", "/usr/share/snmp", "/usr/lib/snmp", "/usr/lib64/snmp"}
	snmpMultiarchDirs  = "/usr/lib/*-linux-*/snmp"
	snmpPersistentDirs = []string{"/var/lib/snmp", "/var/lib/net-snmp", "/var/net-snmp"}
)

// snmpOwnFiles are the agent's own configuration files. They hold community
// strings and SNMPv3 passphrases, so they are on the denylist, and only this
// parser reads them. Those of /etc have the copies that a package or an editor
// leaves next to them (snmpd.conf.rpmsave). See also snmpHomeFile.
var snmpOwnFiles = []string{
	"/etc/snmp/*.conf*", "/etc/snmp/*/*.conf*", "/usr/share/snmp/*.conf", "/usr/local/etc/snmp/*.conf*",
	"/usr/lib/snmp/*.conf", "/usr/lib64/snmp/*.conf", "/usr/lib/*/snmp/*.conf",
	"/var/lib/net-snmp/*", "/var/lib/snmp/*", "/var/net-snmp/*",
}

// wellKnownCommunities are names scanners and vendors' defaults use.
var wellKnownCommunities = []string{
	"public", "private", "community", "snmp", "snmpd", "admin", "secret", "test", "default", "manager",
	"monitor", "read", "write", "cisco", "ilmi", "all", "mngt", "password", "root", "internal",
}

const (
	snmpMinCommunity = 8
	snmpMaxFiles     = 50
	snmpMaxDepth     = 4
	snmpMaxBackups   = 10
	snmpMaxDirs      = 50
)

// ReadSNMPConfig parses the configuration of an agent. A file of /etc/snmp that
// cannot be read, other than for not existing, is an error.
func ReadSNMPConfig(fsys FS, agent SNMPAgent) (*SNMPConfig, error) {
	sr, ok := fsys.(sensitiveReader)
	if !ok {
		return nil, &fs.PathError{Op: "read", Path: "/etc/snmp/snmpd.conf", Err: errors.ErrUnsupported}
	}
	p := &snmpParser{
		fsys: fsys, read: sr.readSensitive, readHome: sr.readSNMPHome, name: cmp.Or(agent.Name, "snmpd"), seen: map[string]bool{},
		cfg: &SNMPConfig{Communities: []SNMPCommunity{}, Listen: []string{}},
	}
	p.dirs = agent.ConfDirs
	if len(p.dirs) > snmpMaxDirs {
		p.dirs, p.skipped = p.dirs[:snmpMaxDirs], append(p.skipped, "too many configuration directories")
	}
	own := len(p.dirs) > 0 // with directories of its own, the agent does not read its state
	if !own {
		multiarch, problems, _ := Glob(fsys, snmpMultiarchDirs)
		p.dirs, p.skipped = slices.Concat(snmpConfDirs, multiarch), append(p.skipped, problems...)
		if agent.Home != "" {
			p.dirs = append(p.dirs, path.Join(agent.Home, ".snmp"))
		}
	}
	if !agent.NoDefaults {
		for _, dir := range p.dirs {
			if err := p.usualFiles(dir, own); err != nil && dir == snmpConfDirs[0] {
				return nil, err
			}
		}
	}
	for _, name := range agent.Files {
		if !path.IsAbs(name) {
			p.skipped = append(p.skipped, "the agent is started with a configuration file without a full path")
			continue
		}
		name = path.Clean(name)
		if err := p.file(name, p.name, 0); err != nil {
			p.skipped = append(p.skipped, "a configuration file that the agent is started with: "+err.Error())
			continue
		}
		p.cfg.Present = true
	}
	for _, l := range agent.Lines {
		p.cfg.Present = true
		p.option(l.Text, l.Where)
	}
	for _, a := range agent.Listen {
		p.listen(a)
	}
	if !agent.NoDefaults && !own {
		p.readState(cmp.Or(p.state, agent.PersistentDir))
	}
	p.cfg.Skipped = p.skipped
	p.cfg.LoopbackOnly = len(p.cfg.Listen) > 0 && !slices.ContainsFunc(p.cfg.Listen, func(a string) bool { return !snmpLoopback(a) })
	return p.cfg, nil
}

// usualFiles reads what an agent reads of a directory without being told: its
// own files, and those for all programs of net-snmp and for AgentX. With state,
// the files that were being saved there too. The error is that of its own file.
func (p *snmpParser) usualFiles(dir string, state bool) (own error) {
	for _, kind := range []string{p.name, "snmp", "agentx"} {
		for _, name := range snmpFilesOf(p.fsys, dir, kind, state) {
			if err := p.usualFile(name, kind); err != nil && kind == p.name && own == nil {
				own = err
			}
		}
	}
	return own
}

// snmpFilesOf are the files with a name that net-snmp looks for in a directory.
func snmpFilesOf(fsys FS, dir, name string, state bool) (files []string) {
	for n := 0; state && n <= snmpMaxBackups; n++ {
		file := path.Join(dir, name+"."+strconv.Itoa(n)+".conf")
		if _, err := fsys.Stat(file); err != nil {
			break
		}
		files = append(files, file)
	}
	return append(files, path.Join(dir, name+".conf"), path.Join(dir, name+".local.conf"))
}

// readState reads the directories where the agent keeps its state: those that
// the last persistentDir names, or the environment, or the usual ones.
func (p *snmpParser) readState(named string) {
	dirs := snmpPersistentDirs
	if named != "" {
		dirs = slices.DeleteFunc(strings.Split(named, ":"), func(d string) bool { return d == "" })
	}
	if len(dirs) > snmpMaxDirs || slices.ContainsFunc(dirs, func(d string) bool { return !path.IsAbs(d) }) {
		p.skipped = append(p.skipped, "the directories where the agent keeps its state are not known")
		return
	}
	before := p.state
	for _, dir := range dirs {
		_ = p.usualFiles(dir, true)
		for _, s := range p.searches {
			p.search(dir, s, true)
		}
	}
	if p.state != before {
		p.skipped = append(p.skipped, "the state of the agent names another directory for its state")
	}
}

// usualFile reads a file that need not be there. An error is also in skipped.
func (p *snmpParser) usualFile(name, kind string) error {
	switch err := p.file(name, kind, 0); {
	case err == nil:
		// The settings for all programs do not make an agent.
		p.cfg.Present = p.cfg.Present || kind == p.name
	case !IsMissing(err):
		p.skipped = append(p.skipped, err.Error())
		return err
	}
	return nil
}

// snmpSearch is a name of includeSearch.
type snmpSearch struct {
	name, section string
	depth         int
}

type snmpParser struct {
	fsys FS
	read func(string) ([]byte, error)
	// readHome is for the files in a home directory.
	readHome func(string) ([]byte, error)
	name     string   // of the agent: only the settings for it count
	dirs     []string // the configuration directories
	// state is what the last persistentDir names, directories.
	state    string
	searches []snmpSearch
	files    int // read
	cfg      *SNMPConfig
	seen     map[string]bool
	skipped  []string
}

// file reads a file. section says which program its settings are for, until a
// line of the file switches to another ("[snmpd]").
func (p *snmpParser) file(name, section string, depth int) error {
	key := section + " " + name
	switch {
	case depth > snmpMaxDepth:
		p.skipped = append(p.skipped, name+": included too deeply")
		return nil
	case p.seen[key]:
		return nil // an include cycle, or a file included twice
	case p.files >= snmpMaxFiles:
		if !slices.Contains(p.skipped, "too many included files") {
			p.skipped = append(p.skipped, "too many included files")
		}
		return nil
	}
	p.seen[key] = true
	// Only the agent's own files are read past the denylist: a path a configuration names
	// is read as any other file is, so it cannot be used to reach a secret elsewhere.
	read := p.readHome
	if snmpOwnFile(name) {
		read = p.read
	}
	data, err := read(name)
	if err != nil {
		return err
	}
	p.files++
	defer clear(data)
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		section = p.line(sc.Text(), section, fmt.Sprintf("%s:%d", name, line), path.Dir(name), depth)
	}
	if err := sc.Err(); err != nil {
		p.skipped = append(p.skipped, fmt.Sprintf("%s:%d: the rest of the file was not read (%v)", name, line+1, err))
	}
	return nil
}

// line reads one line of a file and returns the section of the next one. A
// section alone on a line is for the rest of the file, one before a setting only
// for it. net-snmp ignores a line with a section that it does not know.
func (p *snmpParser) line(text, section, where, dir string, depth int) string {
	fields, ok := snmpFields(text)
	if !ok {
		// Never echo the line: it may hold a secret.
		p.skipped = append(p.skipped, where+": unbalanced quote")
		return section
	}
	if len(fields) == 0 {
		return section
	}
	first := fields[0]
	switch key := strings.ToLower(first); {
	case len(first) > 2 && first[0] == '[' && first[len(first)-1] == ']':
		of := first[1 : len(first)-1]
		switch known := of == p.name || of == "snmp" || of == "agentx"; {
		case known && len(fields) == 1:
			return of
		case known: // an include is not a setting of a section
			p.setting(strings.ToLower(fields[1]), fields[2:], text, of, where)
		}
	case key == "includefile" || key == "includedir" || key == "includesearch":
		// The name is all that follows, quotes and comments too.
		if name, ok := snmpRest(text, key); !ok {
			p.skipped = append(p.skipped, where+": an include that is not understood")
		} else if name != "" {
			p.include(key, name, section, where, dir, depth)
		}
	default:
		p.setting(key, fields[1:], text, section, where)
	}
	return section
}

// option reads a setting of the command line: it is for every section, and
// includes and sections are not for it.
func (p *snmpParser) option(text, where string) {
	fields, ok := snmpFields(text)
	switch {
	case !ok:
		p.skipped = append(p.skipped, where+": unbalanced quote")
	case len(fields) == 0:
	case strings.HasPrefix(fields[0], "["):
		p.skipped = append(p.skipped, where+": a setting with a section")
	default:
		key := strings.ToLower(fields[0])
		p.setting(key, fields[1:], text, p.name, where)
		p.setting(key, fields[1:], text, "snmp", where)
	}
}

// setting applies a setting of a section.
func (p *snmpParser) setting(key string, args []string, text, section, where string) {
	switch {
	case section == "snmp" && key == "persistentdir" && len(args) > 0:
		// The name is all that follows, or a word in double quotes.
		name, ok := snmpRest(text, key)
		if strings.HasPrefix(name, `"`) {
			name = args[0]
		}
		if p.state = name; !ok || name == "" {
			p.skipped = append(p.skipped, where+": a persistentDir that is not understood")
		}
	case section == p.name:
		p.directive(key, args, where)
	}
}

// snmpRest returns what follows a key, in lower case, in a line.
func snmpRest(text, key string) (rest string, ok bool) {
	for i := 0; i+len(key) <= len(text); i++ {
		if strings.EqualFold(text[i:i+len(key)], key) {
			return strings.TrimLeft(text[i+len(key):], " \t\r\v\f"), true
		}
	}
	return "", false
}

// listen adds the addresses of an agentAddress setting or of the command line.
func (p *snmpParser) listen(addresses string) {
	for _, a := range strings.Split(addresses, ",") {
		if a = strings.TrimSpace(a); a != "" {
			p.cfg.Listen = append(p.cfg.Listen, a)
		}
	}
}

func (p *snmpParser) directive(key string, args []string, where string) {
	add := func(community, source string) {
		src := snmpSource(source)
		p.cfg.Communities = append(p.cfg.Communities, SNMPCommunity{
			Directive: key, Weak: weakCommunity(community), Unrestricted: src == "", Source: src, Where: where,
		})
	}
	switch key {
	case "rocommunity", "rwcommunity", "rocommunity6", "rwcommunity6":
		// rocommunity COMMUNITY [SOURCE [OID | -V VIEW [CONTEXT]]]
		if len(args) >= 1 {
			add(args[0], argOr(args, 1))
		}
	case "authcommunity":
		// authcommunity TYPES COMMUNITY [SOURCE [OID | -V VIEW [CONTEXT]]]
		if len(args) >= 2 {
			add(args[1], argOr(args, 2))
		}
	case "com2sec", "com2sec6":
		// com2sec [-Cn CONTEXT] SECNAME SOURCE COMMUNITY
		a := args
		if len(a) >= 2 && a[0] == "-Cn" {
			a = a[2:]
		}
		if len(a) >= 3 {
			add(a[2], a[1])
		}
	case "agentaddress":
		p.listen(strings.Join(args, ""))
	}
}

func argOr(args []string, i int) string {
	if i < len(args) {
		return args[i]
	}
	return ""
}

// include reads a file named by includeFile, the .conf files of a directory
// named by includeDir, or the files with a name in the configuration
// directories (includeSearch). A file without a full path is next to the one
// that has the line (dir); a directory would be in the agent's working
// directory.
func (p *snmpParser) include(key, name, section, where, dir string, depth int) {
	switch {
	case key == "includesearch":
		if len(name) > len(".conf") {
			name = strings.TrimSuffix(name, ".conf")
		}
		s := snmpSearch{name, section, depth}
		p.searches = append(p.searches, s)
		for _, dir := range p.dirs {
			p.search(dir, s, false)
		}
	case key == "includefile":
		if !path.IsAbs(name) {
			name = path.Join(dir, name)
		}
		// A file that is nowhere could hold anything: the config is
		// incomplete.
		p.includeOne(path.Clean(name), section, depth)
	case !path.IsAbs(name):
		p.skipped = append(p.skipped, where+": includeDir without a full path")
	default:
		entries, err := p.fsys.ReadDir(path.Clean(name))
		switch {
		case errors.Is(err, fs.ErrNotExist): // ignored, as net-snmp does
		case err != nil:
			p.skipped = append(p.skipped, err.Error())
		}
		for _, e := range entries {
			if RegularFile(p.fsys, e) && strings.HasSuffix(path.Base(e.Path), ".conf") {
				p.includeOne(e.Path, section, depth)
			}
		}
	}
}

// search reads what includeSearch names of a directory.
func (p *snmpParser) search(dir string, s snmpSearch, state bool) {
	for _, file := range snmpFilesOf(p.fsys, dir, s.name, state) {
		if _, err := p.fsys.Stat(file); !IsMissing(err) {
			p.includeOne(file, s.section, s.depth)
		}
	}
}

func (p *snmpParser) includeOne(name, section string, depth int) {
	if err := p.file(name, section, depth+1); err != nil {
		p.skipped = append(p.skipped, err.Error())
	}
}

// snmpFields splits a line into words. A quote starts a quoted word only at the
// start of a word, as in net-snmp (an apostrophe inside a word is literal), a
// backslash quotes the next character, and a word starting with # ends the
// line. ok is false for an unbalanced quote.
func snmpFields(line string) (fields []string, ok bool) {
	var cur strings.Builder
	inWord, quote := false, byte(0)
	flush := func() {
		if inWord {
			fields = append(fields, cur.String())
			cur.Reset()
			inWord = false
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && i+1 < len(line):
			i++
			cur.WriteByte(line[i])
			inWord = true
		case quote != 0:
			if c == quote {
				quote = 0
				flush() // the word ends, also without a space
			} else {
				cur.WriteByte(c)
			}
		case (c == '"' || c == '\'') && !inWord:
			quote, inWord = c, true
		case c == '#' && !inWord:
			return fields, true
		case strings.IndexByte(" \t\r\v\f", c) >= 0:
			flush()
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, false
	}
	flush()
	return fields, true
}

// snmpSource returns the address an entry is limited to, or "" when it answers
// every address: "default", an unspecified address, or any prefix of length 0.
func snmpSource(s string) string {
	switch strings.ToLower(s) {
	case "", "default":
		return ""
	}
	host, mask, hasMask := strings.Cut(s, "/")
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return ""
	}
	if hasMask {
		if mask == "0" {
			return ""
		}
		if m := net.ParseIP(mask); m != nil && m.IsUnspecified() {
			return ""
		}
	}
	return s
}

// weakCommunity says why a community string is easy to guess, without
// returning the string.
func weakCommunity(c string) string {
	if slices.Contains(wellKnownCommunities, strings.ToLower(c)) {
		return "a well-known name"
	}
	if len(c) < snmpMinCommunity {
		return "shorter than 8 characters"
	}
	return ""
}

// snmpLoopback reports whether an agentAddress entry ([proto:]address[:port])
// is a loopback address. A bare port or a wildcard is not.
func snmpLoopback(addr string) bool {
	a := addr
	if i := strings.Index(a, ":"); i > 0 {
		switch strings.ToLower(a[:i]) {
		case "udp", "tcp", "udp6", "tcp6", "udp4", "tcp4", "dtlsudp", "tlstcp", "ssh", "unix":
			if strings.EqualFold(a[:i], "unix") {
				return true
			}
			a = a[i+1:]
		}
	}
	host := a
	if strings.HasPrefix(a, "[") {
		if j := strings.Index(a, "]"); j > 0 {
			host = a[1:j]
		}
	} else if strings.Count(a, ":") == 1 {
		host, _, _ = strings.Cut(a, ":")
	}
	if host == "" {
		return false // a bare port: every interface
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// snmpOwnFile reports whether name, a clean path, is one of snmpOwnFiles.
func snmpOwnFile(name string) bool {
	return slices.ContainsFunc(snmpOwnFiles, func(pattern string) bool {
		ok, _ := path.Match(pattern, name)
		return ok
	})
}

// snmpHomeFile reports whether name, a clean path, is a file of net-snmp in a
// home directory, wherever that is, or a copy of one. Programs of net-snmp keep
// the communities and passphrases of their user there (snmp_config(5)).
func snmpHomeFile(name string) bool {
	dir, base := path.Split(name)
	ok, _ := path.Match("*.conf*", base)
	return ok && strings.Contains(dir, "/.snmp/")
}
