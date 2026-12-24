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
// parser reads them.
var snmpOwnFiles = []string{
	"/etc/snmp/*.conf", "/etc/snmp/*/*.conf", "/usr/share/snmp/*.conf",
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
		fsys: fsys, read: sr.readSensitive, name: cmp.Or(agent.Name, "snmpd"), seen: map[string]bool{},
		cfg: &SNMPConfig{Communities: []SNMPCommunity{}, Listen: []string{}},
	}
	p.dirs = agent.ConfDirs
	if len(p.dirs) > snmpMaxDirs {
		p.dirs, p.skipped = p.dirs[:snmpMaxDirs], append(p.skipped, "too many configuration directories")
	}
	persistent := []string(nil) // with directories of its own, the agent does not read its state
	if len(p.dirs) == 0 {
		multiarch, problems, _ := Glob(fsys, snmpMultiarchDirs)
		p.dirs, p.skipped = slices.Concat(snmpConfDirs, multiarch), append(p.skipped, problems...)
		if agent.Home != "" {
			p.dirs = append(p.dirs, path.Join(agent.Home, ".snmp"))
		}
		if persistent = snmpPersistentDirs; agent.PersistentDir != "" {
			persistent = []string{agent.PersistentDir}
		}
	}
	for _, l := range agent.Lines {
		p.cfg.Present = true
		p.line(l.Text, p.name, l.Where, "/", 0)
	}
	for _, a := range agent.Listen {
		p.listen(a)
	}
	if !agent.NoDefaults {
		if err := p.usualFiles(persistent); err != nil {
			return nil, err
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
	p.cfg.Skipped = p.skipped
	p.cfg.LoopbackOnly = len(p.cfg.Listen) > 0 && !slices.ContainsFunc(p.cfg.Listen, func(a string) bool { return !snmpLoopback(a) })
	return p.cfg, nil
}

// usualFiles reads what an agent reads without being told: its own files, and
// those for all programs of net-snmp and for AgentX, in the configuration
// directories and in the ones where it keeps its state.
func (p *snmpParser) usualFiles(persistent []string) error {
	kinds := []string{p.name, "snmp", "agentx"}
	for _, dir := range p.dirs {
		for _, kind := range kinds {
			for _, name := range []string{kind + ".conf", kind + ".local.conf"} {
				if err := p.usualFile(path.Join(dir, name), kind); err != nil && kind == p.name && dir == snmpConfDirs[0] {
					return err
				}
			}
		}
	}
	if len(persistent) > 0 {
		persistent = append(slices.Clone(persistent), p.persistent...)
	}
	for _, dir := range persistent {
		for _, kind := range kinds {
			for n := range snmpMaxBackups { // a state that was being saved
				name := path.Join(dir, kind+"."+strconv.Itoa(n)+".conf")
				if _, err := p.fsys.Stat(name); err != nil {
					break
				}
				_ = p.usualFile(name, kind)
			}
			_ = p.usualFile(path.Join(dir, kind+".conf"), kind)
			_ = p.usualFile(path.Join(dir, kind+".local.conf"), kind)
		}
	}
	return nil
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

type snmpParser struct {
	fsys FS
	read func(string) ([]byte, error)
	name string   // of the agent: only the settings for it count
	dirs []string // the configuration directories
	// persistent are the directories that persistentDir names.
	persistent []string
	files      int // read
	cfg        *SNMPConfig
	seen       map[string]bool
	skipped    []string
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
	read := p.read
	if !snmpOwnFile(name) {
		read = p.fsys.ReadFile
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

// line reads one line and returns the section of the next one. A section alone
// on a line is for the rest of the file, one before a setting only for it. One
// that the agent does not know changes nothing.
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
	of := section
	if f := fields[0]; len(f) > 2 && f[0] == '[' && f[len(f)-1] == ']' {
		if slices.Contains([]string{p.name, "snmp", "agentx"}, f[1:len(f)-1]) {
			of = f[1 : len(f)-1]
		}
		if fields = fields[1:]; len(fields) == 0 {
			return of
		}
	}
	switch key := strings.ToLower(fields[0]); {
	case key == "includefile" || key == "includedir" || key == "includesearch":
		// The name is all that follows, quotes and comments too.
		at := strings.Index(strings.ToLower(text), key) + len(key)
		if name := strings.TrimSpace(text[at:]); name != "" {
			p.include(key, name, of, where, dir, depth)
		}
	case key == "persistentdir" && of == "snmp" && len(fields) > 1:
		if !path.IsAbs(fields[1]) {
			p.skipped = append(p.skipped, where+": persistentDir without a full path")
			break
		}
		p.persistent = append(p.persistent, fields[1])
		if len(p.persistent) > snmpMaxDirs {
			p.persistent, p.skipped = p.persistent[:1], append(p.skipped, "too many persistentDir settings")
		}
	case of == p.name:
		p.directive(key, fields[1:], where)
	}
	return section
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
		for _, d := range p.dirs {
			if file := path.Join(d, name+".conf"); p.exists(file) {
				p.includeOne(file, section, depth)
			}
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

func (p *snmpParser) exists(name string) bool {
	_, err := p.fsys.Stat(name)
	return !IsMissing(err)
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
			} else {
				cur.WriteByte(c)
			}
		case (c == '"' || c == '\'') && !inWord:
			quote, inWord = c, true
		case c == '#' && !inWord:
			return fields, true
		case c == ' ' || c == '\t' || c == '\r':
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
