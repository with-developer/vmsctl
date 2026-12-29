package collect

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file reads what systemd starts for a unit: the unit file with its
// drop-ins, and the command lines with the variables of the unit's
// environment filled in (systemd.unit(5), systemd.service(5),
// systemd.exec(5)). A service's configuration can depend on them: sshd -o
// overrides sshd_config, snmpd -c and vsftpd name another file.
//
// An environment file may hold secrets, and so may a command line. Only the
// variables that a command line uses are looked up, and nothing here puts the
// text of a command line or of a variable into an error or a problem.

const systemdSpace = " \t\n\r"

// maxCommandLine is how long a command's arguments may get once its variables
// are filled in: about what Linux takes. A unit file and a variable of an image
// that nobody trusts could make them as long as they like.
const maxCommandLine = 1 << 20

// unitSettings are the settings of a unit that decide what it starts.
type unitSettings struct {
	exec      []unitCommand // ExecStart=
	pre, post []unitCommand // ExecStartPre= and ExecStartPost=
	stop      []unitCommand // ExecStop= and ExecStopPost=, without what an empty line takes back
	env       []envEntry    // Environment=, in order
	envFiles  []string      // EnvironmentFile=, in order, with the "-"
	passEnv   []string
	unsetEnv  []string
	user      string            // User=
	dir       string            // WorkingDirectory=, "" for /
	accept    bool              // a socket's Accept=
	listens   []string          // a socket's ListenStream=, in order
	ownPorts  bool              // one of them is not from a file of a package
	activates string            // the unit a socket, timer or path unit names
	ownTree   map[string]string // the lines that may give the service another /etc, by setting
	// noAudit are the lines that keep the service from controlling the audit system, by setting: it is not root then, not that of the
	// target, or has no CAP_AUDIT_CONTROL.
	noAudit map[string]string
	capsSet bool // a CapabilityBoundingSet= was read
	// ownFiles has a setting that may give the service other files than those of the target, in any place.
	ownFiles map[string]bool
	// confined are the lines that may keep the service from writing files or from the network, by setting.
	confined map[string]string
	// hides is a line that may hide or replace files of the target for the service, in any place; "" for none.
	hides    string
	wants    []string // the units that Wants= and Upholds= name
	requires []string // the units that Requires= and BindsTo= name
	after    []string // the units that After= names
	before   []string // the units that Before= names
	// conditions are the Condition*=, Assert*= and ExecCondition= lines, the empty ones that take back others too.
	conditions []updateUnitLine
	problems   []string // what could not be read
	// vars are the variables looked up so far (unitFiles.variable).
	vars map[string]unitVariable
}

// unitVariable is a variable in the environment of a unit's commands.
type unitVariable struct {
	envEntry
	state varState
}

// unitCommand is one command line of a service.
type unitCommand struct {
	program string   // without systemd's prefixes
	words   []string // what follows it, unquoted; specifiers and variables are not filled in
	argv0   bool     // the first word is argv[0], not an argument (prefix @)
	noEnv   bool     // variables are not filled in (prefix :)
	shell   bool     // a shell runs it (prefix |)
	mayFail bool     // the unit goes on when it fails (prefix -)
	invalid bool     // systemd refuses the line
	source  string
}

// envEntry is one variable of an environment.
type envEntry struct {
	name, value, source string
	// unsure is true when versions of systemd read the entry differently.
	unsure bool
}

// commandArg is one argument of a command, as the program gets it.
type commandArg struct {
	text string
	// open is where in text something begins that is not known (a variable
	// that systemd or the running system sets, kept as ${NAME}); -1 when
	// all of it is known.
	open int
	// source is the file and line that the argument comes from: of the
	// variable's value, or of the command line.
	source string
}

// startCommand is a command that a unit runs, with its arguments.
type startCommand struct {
	program string
	argv0   string // the name that the program is given
	args    []commandArg
	source  string
	mayFail bool // see unitCommand
	// problem says why the arguments are not known; "" when they are.
	problem string
}

// unitFiles are the unit files and drop-in directories of the target.
type unitFiles struct {
	// ctx is that of the collector: no more commands are followed when it is done, see commandReader.spend.
	ctx  context.Context
	fsys hostfs.FS
	live bool
	// files maps a unit's name to the path of its file (or the link to it)
	// that systemd loads.
	files map[string]string
	// aliasOf maps an alias to the unit it is a link to.
	aliasOf map[string]string
	// dropins maps the name of a drop-in directory (ssh.service.d) to where
	// there is one, highest precedence first.
	dropins map[string][]string
	loaded  map[string]*unitSettings
	manager *unitSettings // see managerSettings
	// noScripts are the programs that were read and are no scripts of a shell.
	noScripts map[string]bool
	// daemonRuns are what runsOf returns, by unit, and daemonPrograms the index of the watched daemon that a program is, -1 for none.
	daemonRuns     map[string][]*daemonRuns
	daemonPrograms map[string]int
	// places are the paths of the programs that findProgram looked for by their name, "" for those that are not there, and
	// links what linked returned, by path. Both have maxDaemonPrograms at most.
	places, links map[string]string
	tcpds         map[string]bool // what isTcpd returned, by path, with the same limit
}

func newUnitFiles(ctx context.Context, fsys hostfs.FS, live bool) *unitFiles {
	return &unitFiles{
		ctx: ctx, fsys: fsys, live: live, files: map[string]string{}, aliasOf: map[string]string{},
		dropins: map[string][]string{}, loaded: map[string]*unitSettings{}, noScripts: map[string]bool{},
		daemonRuns: map[string][]*daemonRuns{}, daemonPrograms: map[string]int{},
		places: map[string]string{}, links: map[string]string{}, tcpds: map[string]bool{},
	}
}

// canonical follows aliases to the unit they name.
func (u *unitFiles) canonical(name string) string {
	for range 8 {
		target, ok := u.aliasOf[name]
		if !ok || target == name {
			break
		}
		name = target
	}
	return name
}

// service returns the service unit that a unit starts: itself, or what a
// socket, timer or path unit activates.
func (u *unitFiles) service(name string) string {
	name = u.canonical(name)
	prefix, instance, suffix, template := unitNameParts(name)
	switch suffix {
	case ".socket", ".timer", ".path":
	default:
		return name
	}
	s := u.load(name)
	if s.activates != "" {
		if target, known := expandSpecifiers(s.activates, name); known {
			return u.canonical(target)
		}
	}
	if s.accept {
		return u.canonical(prefix + "@.service") // an instance for each connection
	}
	if template {
		prefix += "@" + instance
	}
	return u.canonical(prefix + ".service")
}

// unitNameParts splits foo-bar@inst.service into foo-bar, inst and .service.
func unitNameParts(name string) (prefix, instance, suffix string, template bool) {
	if dot := strings.LastIndex(name, "."); dot >= 0 {
		name, suffix = name[:dot], name[dot:]
	}
	prefix, instance, template = strings.Cut(name, "@")
	return prefix, instance, suffix, template
}

// file is the path of the file systemd loads for a unit: its own, or its
// template's.
func (u *unitFiles) file(name string) string {
	if f := u.files[name]; f != "" {
		return f
	}
	if prefix, instance, suffix, template := unitNameParts(name); template && instance != "" {
		return u.files[u.canonical(prefix+"@"+suffix)]
	}
	return ""
}

// dropinNames lists the names that a unit's drop-in directories may have,
// without .d, the most specific first: the unit's own, its template's, and
// for foo-bar.service also foo-.service.
func dropinNames(name string) []string {
	names := []string{name}
	prefix, instance, suffix, template := unitNameParts(name)
	at := ""
	if template {
		at = "@" + instance
	}
	if instance != "" {
		names = append(names, dropinNames(prefix+"@"+suffix)...)
	}
	cut := strings.LastIndex(strings.TrimSuffix(prefix, "-"), "-")
	if cut > 0 {
		if instance == "" {
			at = "" // the shorter names of a template are plain units
		}
		names = append(names, dropinNames(prefix[:cut+1]+at+suffix)...)
	}
	return names
}

// load reads the settings of a unit.
func (u *unitFiles) load(name string) *unitSettings {
	name = u.canonical(name)
	if s, ok := u.loaded[name]; ok {
		return s
	}
	s := &unitSettings{}
	u.loaded[name] = s
	// systemd can make the unit of an init script, which has no file here. Its drop-ins count.
	if file := u.file(name); file != "" {
		u.parse(s, file, true)
	}
	names := dropinNames(name)
	for _, alias := range slices.Sorted(mapsKeys(u.aliasOf)) {
		if alias != name && u.canonical(alias) == name {
			names = append(names, dropinNames(alias)...)
		}
	}
	_, _, suffix, _ := unitNameParts(name)
	names = append(names, strings.TrimPrefix(suffix, ".")) // service.d, for every service
	var dirs []string
	for _, n := range names {
		dirs = append(dirs, u.dropins[n+".d"]...)
	}
	for _, f := range u.confFiles(s, dirs) {
		u.parse(s, f, false)
	}
	return s
}

func mapsKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// confFiles lists the *.conf files of directories, sorted by name; of files
// with the same name, the one in the earliest directory counts.
func (u *unitFiles) confFiles(s *unitSettings, dirs []string) []string {
	files := map[string]string{}
	for _, dir := range dirs {
		entries, err := u.fsys.ReadDir(dir)
		if err != nil {
			if !hostfs.IsMissing(err) {
				s.problems = append(s.problems, err.Error())
			}
			continue
		}
		for _, e := range entries {
			if name := e.Name(); strings.HasSuffix(name, ".conf") && files[name] == "" {
				files[name] = e.Path
			}
		}
	}
	out := make([]string, 0, len(files))
	for _, name := range slices.Sorted(mapsKeys(files)) {
		out = append(out, files[name])
	}
	return out
}

// read returns the text of a unit file, configuration file or drop-in. ok is false when it is not there or masked, and when it cannot be read, which is a
// problem of s.
func (u *unitFiles) read(s *unitSettings, file string) (data []byte, ok bool) {
	data, err := u.fsys.ReadFile(file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, false
	case err != nil:
		if target, lerr := u.fsys.ReadLink(file); lerr == nil && target == "/dev/null" {
			return nil, false // a masked drop-in
		}
		s.problems = append(s.problems, err.Error())
		return nil, false
	}
	return data, true
}

// parse adds the settings of a unit file, a drop-in or a configuration file to s. It returns false when systemd stops in the middle of the file, which is a
// problem of s. Of a unit's own file, whole, the settings count to the end all the same: systemd does not load such a unit, and what it would start is not to
// look harmless. Of another file only those before the broken line do.
func (u *unitFiles) parse(s *unitSettings, file string, whole bool) bool {
	data, ok := u.read(s, file)
	if !ok {
		return true
	}
	lines, good, broken := unitLines(data)
	if broken > 0 {
		s.problems = append(s.problems, brokenFile(file, broken))
		if !whole {
			lines = lines[:good]
		}
	}
	for _, l := range lines {
		src := file + ":" + strconv.Itoa(l.line)
		if l.section == "Unit" && (strings.HasPrefix(l.key, "Condition") || strings.HasPrefix(l.key, "Assert")) {
			s.conditions = append(s.conditions, updateUnitLine{l.section + "." + l.key, l.value, src})
		}
		switch l.section + "." + l.key {
		// An empty one of these does nothing: a dependency cannot be taken back.
		case "Unit.Wants", "Unit.Upholds":
			s.wants = append(s.wants, strings.Fields(l.value)...)
		case "Unit.Requires", "Unit.BindsTo":
			s.requires = append(s.requires, strings.Fields(l.value)...)
		case "Unit.After":
			s.after = append(s.after, strings.Fields(l.value)...)
		case "Unit.Before":
			s.before = append(s.before, strings.Fields(l.value)...)
		case "Service.ExecCondition":
			s.conditions = append(s.conditions, updateUnitLine{l.section + "." + l.key, l.value, src})
		case "Service.ExecStart":
			s.exec = addUnitCommands(s.exec, l.value, src)
		case "Service.ExecStartPre":
			s.pre = addUnitCommands(s.pre, l.value, src)
		case "Service.ExecStartPost":
			s.post = addUnitCommands(s.post, l.value, src)
		case "Service.ExecStop", "Service.ExecStopPost":
			s.stop = append(s.stop, addUnitCommands(nil, l.value, src)...)
		case "Service.Environment", "Manager.DefaultEnvironment":
			s.env = addEnvironment(s.env, l.value, src)
		case "Service.EnvironmentFile":
			if l.value == "" {
				s.envFiles = nil
			} else {
				s.envFiles = append(s.envFiles, l.value)
			}
		case "Service.User":
			s.user = l.value
			s.setNoAudit(l.key, src, !slices.Contains([]string{"", "root", "0"}, l.value))
			s.setConfined(l.key, src, !slices.Contains([]string{"", "root", "0"}, l.value))
		case "Service.ProtectSystem":
			s.setConfined(l.key, src, l.value == "strict")
		case "Service.ReadOnlyPaths", "Service.ReadOnlyDirectories", "Service.IPAddressDeny", "Service.NetworkNamespacePath":
			s.setConfined(l.key, src, l.value != "")
		case "Service.PrivateNetwork":
			s.setConfined(l.key, src, !slices.Contains([]string{"", "0", "no", "n", "false", "f", "off"}, strings.ToLower(l.value)))
		case "Service.DynamicUser", "Service.PrivateUsers":
			s.setNoAudit(l.key, src, !slices.Contains([]string{"", "0", "no", "n", "false", "f", "off"}, strings.ToLower(l.value)))
			s.setConfined(l.key, src, !slices.Contains([]string{"", "0", "no", "n", "false", "f", "off"}, strings.ToLower(l.value)))
		case "Service.CapabilityBoundingSet":
			// The first line sets what is left, an empty one nothing, and the others add to it, or with ~ take away.
			names, without := strings.CutPrefix(l.value, "~")
			named := slices.ContainsFunc(strings.Fields(names), func(name string) bool {
				name = strings.Trim(name, `"'`)
				return strings.EqualFold(name, "CAP_AUDIT_CONTROL") || name == "30"
			})
			if l.value == "~" { // all, as without a line
				delete(s.noAudit, l.key)
				s.capsSet = false
				continue
			}
			if named || l.value == "" || !without && !s.capsSet {
				s.setNoAudit(l.key, src, without || !named)
			}
			s.capsSet = true
		case "Service.WorkingDirectory":
			s.dir = strings.TrimPrefix(l.value, "-")
		case "Service.PassEnvironment":
			s.passEnv = addNames(s.passEnv, l.value)
		case "Service.UnsetEnvironment":
			s.unsetEnv = addNames(s.unsetEnv, l.value)
		case "Service.InaccessiblePaths", "Service.InaccessibleDirectories":
			if l.value != "" {
				s.hides = src
			}
		case "Service.RootDirectory", "Service.RootImage", "Service.ExtensionImages", "Service.ExtensionDirectories",
			"Service.BindPaths", "Service.BindReadOnlyPaths", "Service.TemporaryFileSystem", "Service.MountImages":
			if s.ownTree == nil {
				s.ownTree, s.ownFiles = map[string]string{}, map[string]bool{}
			}
			if l.value != "" {
				s.hides = src
			}
			// Only what can bring files. The two kinds of BindPaths= are one list.
			if key := strings.Replace(l.key, "ReadOnly", "", 1); key != "TemporaryFileSystem" {
				s.ownFiles[key] = l.value != "" && (key != "RootDirectory" || l.value != "/")
			}
			switch {
			case l.value == "":
				delete(s.ownTree, l.key)
			case replacesEtc(l.key, l.value):
				s.ownTree[l.key] = src
			case strings.HasPrefix(l.key, "Root"):
				delete(s.ownTree, l.key)
			}
		case "Socket.Accept":
			s.accept = slices.Contains([]string{"1", "yes", "y", "true", "t", "on"}, strings.ToLower(l.value))
		case "Socket.ListenStream":
			if l.value == "" {
				s.listens = nil
			} else {
				s.listens = append(s.listens, l.value)
				s.ownPorts = s.ownPorts || !strings.HasPrefix(file, "/usr/lib/") && !strings.HasPrefix(file, "/lib/")
			}
		case "Socket.Service":
			s.activates = l.value
		case "Timer.Unit", "Path.Unit":
			// The first one counts, unlike other settings: systemd ignores the ones after it, and one that is no name of a unit.
			if s.activates == "" && isUnitName(l.value) {
				s.activates = l.value
			}
		}
	}
	return broken == 0
}

// brokenFile says that systemd does not read a file to its end.
func brokenFile(file string, line int) string {
	return file + ":" + strconv.Itoa(line) + ": systemd cannot read this line and what follows it"
}

func (s *unitSettings) setNoAudit(key, source string, lost bool) {
	if s.noAudit == nil {
		s.noAudit = map[string]string{}
	}
	if delete(s.noAudit, key); lost {
		s.noAudit[key] = source
	}
}

func (s *unitSettings) setConfined(key, source string, confined bool) {
	if s.confined == nil {
		s.confined = map[string]string{}
	}
	if delete(s.confined, key); confined {
		s.confined[key] = source
	}
}

// replacesEtc reports whether a setting may put something else where a service
// reads /etc.
func replacesEtc(key, value string) bool {
	switch key {
	case "RootDirectory":
		return value != "/"
	case "RootImage", "ExtensionImages", "ExtensionDirectories":
		return true
	}
	// SOURCE:DESTINATION:OPTIONS, or a path alone; a specifier can be any path.
	if strings.Contains(value, "/etc") || strings.Contains(value, "%") {
		return true
	}
	for _, mount := range strings.Fields(value) {
		if slices.Contains(strings.Split(strings.Trim(mount, `"'`), ":"), "/") {
			return true
		}
	}
	return false
}

// unitLine is one assignment of a unit file.
type unitLine struct {
	section, key, value string
	line                int // where it starts
}

// maxSystemdLine is LONG_LINE_MAX of systemd.
const maxSystemdLine = 1 << 20

// systemdLine cuts the first line off a text as read_line of systemd does: a line feed, a carriage return and a NUL each end one, and two different
// ones in a row are one end, but nothing goes on after a NUL.
func systemdLine(text string) (line, rest string) {
	const ends = "\n\r\x00"
	end := strings.IndexAny(text, ends)
	if end < 0 {
		return text, ""
	}
	next := end + 1
	for next < len(text) && text[next-1] != 0 && strings.IndexByte(ends, text[next]) >= 0 && strings.IndexByte(text[end:next], text[next]) < 0 {
		next++
	}
	return text[:end], text[next:]
}

// validForSystemd is utf8_is_valid of systemd, which has no noncharacters either.
func validForSystemd(text string) bool {
	return utf8.ValidString(text) && !strings.ContainsFunc(text, func(r rune) bool { return r >= 0xfdd0 && r <= 0xfdef || r&0xfffe == 0xfffe })
}

// unitLines splits a unit file, or a configuration file of systemd, into its assignments as config_parse of systemd does: a line that ends in a
// backslash goes on in the next one, and a comment line in between is left out. systemd stops at a line that is broken: a section header without its
// "]" at the end or with a quote in it, text that is no UTF-8, or 1 MiB in a line. broken is that line, 0 for none, and systemd takes only the first
// good assignments. What follows is there for the callers that cannot pass over it.
func unitLines(data []byte) (out []unitLine, good, broken int) {
	section, joined, start, open := "", []byte(nil), 0, false
	stop := func(line int) {
		if broken == 0 {
			good, broken = len(out), line
		}
	}
	add := func(text string, line int) {
		if text = strings.Trim(text, systemdSpace); !validForSystemd(text) {
			stop(line)
		}
		if strings.HasPrefix(text, "[") {
			name, closed := strings.CutSuffix(text[1:], "]")
			if !closed || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || strings.ContainsRune("\"'\\\x7f", r) }) {
				stop(line)
			}
			section = name
			return
		}
		if key, value, ok := strings.Cut(text, "="); ok && key != "" {
			out = append(out, unitLine{section, strings.Trim(key, systemdSpace), strings.Trim(value, systemdSpace), line})
		}
	}
	n, marked := 0, false
	for line, rest := "", string(data); rest != ""; {
		n++
		if line, rest = systemdLine(rest); len(line) >= maxSystemdLine {
			stop(n)
		}
		if t := strings.TrimLeft(line, systemdSpace); t != "" && (t[0] == '#' || t[0] == ';') {
			continue
		}
		if !marked {
			line, marked = strings.CutPrefix(line, "\ufeff")
		}
		if !open {
			start, joined = n, joined[:0]
		} else if len(joined)+len(line) > maxSystemdLine {
			stop(n)
		}
		joined = append(joined, line...)
		slashes := len(joined) - len(bytes.TrimRight(joined, `\`))
		if open = slashes%2 == 1; open {
			joined[len(joined)-1] = ' '
			continue
		}
		add(string(joined), start)
	}
	if open {
		add(string(joined), start)
	}
	if broken == 0 {
		good = len(out)
	}
	return out, good, broken
}

// addUnitCommands adds the commands of an Exec line; an empty one takes out
// those before it. A word that is only a semicolon separates two commands.
func addUnitCommands(cmds []unitCommand, value, source string) []unitCommand {
	if value == "" {
		return nil
	}
	for rest := value; rest != ""; {
		var c unitCommand
		first, after, ok := unitWord(rest, wordExec)
		if !ok {
			return append(cmds, unitCommand{invalid: true, source: source})
		}
		rest = after
		if first == ";" {
			continue
		}
		c.source = source
	prefixes:
		for ; first != ""; first = first[1:] {
			switch first[0] {
			case '-':
				c.mayFail = true
			case '+', '!':
			case '@':
				c.argv0 = true
			case ':':
				c.noEnv = true
			case '|':
				c.shell = true
			default:
				break prefixes
			}
		}
		c.program, c.invalid = first, first == ""
		for rest != "" {
			// Only an unquoted semicolon separates; "\;" is a plain one.
			bare, more := rest, ""
			if i := strings.IndexAny(rest, systemdSpace); i >= 0 {
				bare, more = rest[:i], strings.TrimLeft(rest[i:], systemdSpace)
			}
			if bare == ";" {
				rest = more
				break
			}
			if bare == `\;` {
				c.words, rest = append(c.words, ";"), more
				continue
			}
			word, more, ok := unitWord(rest, wordExec)
			if !ok {
				c.invalid = true
				rest = ""
				break
			}
			c.words, rest = append(c.words, word), more
		}
		cmds = append(cmds, c)
	}
	return cmds
}

// addEnvironment adds the NAME=value words of an Environment= line.
func addEnvironment(env []envEntry, value, source string) []envEntry {
	if value == "" {
		return nil
	}
	for rest := value; rest != ""; {
		word, more, ok := unitWord(rest, wordStrict)
		if !ok {
			break // systemd keeps what it read before
		}
		rest = more
		if name, v, ok := strings.Cut(word, "="); ok {
			env = append(env, envEntry{name: name, value: v, source: source})
		}
	}
	return env
}

func addNames(names []string, value string) []string {
	if value == "" {
		return nil
	}
	for rest := value; rest != ""; {
		word, more, ok := unitWord(rest, wordStrict)
		if !ok {
			break
		}
		names, rest = append(names, word), more
	}
	return names
}

// How unitWord reads escapes and quotes.
type wordMode int

const (
	wordStrict wordMode = iota // C escapes; an unknown one is an error
	wordExec                   // C escapes; an unknown one is kept as it is
	wordValue                  // a variable's value: a backslash quotes the next character, and nothing is an error
)

// unitWord takes the first word off s, as systemd's extract_first_word:
// quotes may begin and end anywhere in a word. rest begins at the next word.
func unitWord(s string, mode wordMode) (word, rest string, ok bool) {
	s = strings.TrimLeft(s, systemdSpace)
	var b strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 == len(s):
			if mode == wordStrict || quote != 0 && mode != wordValue {
				return "", "", false
			}
			if mode == wordExec {
				b.WriteByte(c)
			}
		case c == '\\' && mode == wordValue:
			i++
			b.WriteByte(s[i])
		case c == '\\':
			n := unescapeC(&b, s[i+1:])
			if n == 0 {
				if mode == wordStrict {
					return "", "", false
				}
				b.WriteString(s[i : i+2])
				n = 1
			}
			i += n
		case quote != 0 && c == quote:
			quote = 0
		case quote != 0:
			b.WriteByte(c)
		case c == '"' || c == '\'':
			quote = c
		case strings.IndexByte(systemdSpace, c) >= 0:
			return b.String(), strings.TrimLeft(s[i:], systemdSpace), true
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), "", quote == 0 || mode == wordValue
}

// unescapeC writes the character that the escape at the start of s (without
// its backslash) stands for, and returns the escape's length, 0 when it is
// not one.
func unescapeC(b *strings.Builder, s string) int {
	if i := strings.IndexByte(`abfnrtv\"'s`, s[0]); i >= 0 {
		b.WriteByte("\a\b\f\n\r\t\v\\\"' "[i])
		return 1
	}
	switch width := map[byte]int{'x': 2, 'u': 4, 'U': 8}[s[0]]; {
	case width > 0 && len(s) > width && s[0] != 'x':
		n, err := strconv.ParseUint(s[1:1+width], 16, 31)
		if err != nil || n == 0 || n > unicode.MaxRune || !utf8.ValidRune(rune(n)) {
			return 0
		}
		b.WriteRune(rune(n))
		return 1 + width
	case s[0] == 'x' && len(s) > width, s[0] >= '0' && s[0] <= '7' && len(s) >= 3:
		digits, base := s[:3], 8
		if s[0] == 'x' {
			digits, base = s[1:3], 16
		}
		n, err := strconv.ParseUint(digits, base, 8)
		if err != nil || n == 0 {
			return 0
		}
		b.WriteByte(byte(n))
		return 3
	}
	return 0
}

// envFileEntries reads the assignments of an EnvironmentFile= to the variable
// name. It follows systemd's parser, not a shell's: no variables, a value's
// quotes may begin and end anywhere, and a line that ends in a backslash goes
// on in the next one.
func envFileEntries(data []byte, file, name string) []envEntry {
	const (
		preKey = iota
		inKey
		preValue
		inValue
		valueEscape
		singleQuote
		doubleQuote
		doubleEscape
		comment
		commentEscape
	)
	var (
		out        []envEntry
		key, value []byte
		blank      = -1 // where white space at the end of an unquoted value begins
		state      = preKey
		line, at   = 1, 1
		// afterComment is true on the line after a comment that ends in a
		// backslash: part of the comment before systemd 254.
		afterComment, unsure bool
	)
	push := func() {
		if state == inValue && blank >= 0 {
			value = value[:blank]
		}
		if k := strings.Trim(string(key), systemdSpace); k == name {
			out = append(out, envEntry{name: k, value: string(value), source: file + ":" + strconv.Itoa(at), unsure: unsure})
		}
		key, value, state, blank = nil, nil, preKey, -1
	}
	for _, c := range data {
		newline := c == '\n' || c == '\r'
		space := strings.IndexByte(systemdSpace, c) >= 0
		switch state {
		case preKey:
			switch {
			case c == '#' || c == ';':
				state = comment
			case !space:
				state, at, key, unsure = inKey, line, []byte{c}, afterComment
			}
			if !space || c == '\n' {
				afterComment = false
			}
		case inKey:
			switch {
			case newline:
				state, key = preKey, nil
			case c == '=':
				state = preValue
			default:
				key = append(key, c)
			}
		case preValue:
			switch {
			case newline:
				push()
			case c == '\'':
				state = singleQuote
			case c == '"':
				state = doubleQuote
			case c == '\\':
				state = valueEscape
			case !space:
				state, blank = inValue, -1
				value = append(value, c)
			}
		case inValue:
			switch {
			case newline:
				push()
			case c == '\\':
				state, blank = valueEscape, -1
			default:
				if !space {
					blank = -1
				} else if blank < 0 {
					blank = len(value)
				}
				value = append(value, c)
			}
		case valueEscape:
			state = inValue
			if !newline {
				value = append(value, c)
			}
		case singleQuote:
			if c == '\'' {
				state = preValue
			} else {
				value = append(value, c)
			}
		case doubleQuote:
			switch c {
			case '"':
				state = preValue
			case '\\':
				state = doubleEscape
			default:
				value = append(value, c)
			}
		case doubleEscape:
			state = doubleQuote
			switch {
			case strings.IndexByte("\"\\`$", c) >= 0:
				value = append(value, c)
			case c != '\n':
				value = append(value, '\\', c)
			}
		case comment:
			switch {
			case c == '\\':
				state = commentEscape
			case newline:
				state = preKey
			}
		case commentEscape:
			state = comment
			if newline {
				state, afterComment = preKey, true
			}
		}
		if c == '\n' {
			line++
		}
	}
	if state >= preValue && state <= doubleEscape {
		push()
	}
	return out
}

// commands returns the commands that a service unit runs when it starts, with
// their arguments.
func (u *unitFiles) commands(name string) []startCommand {
	s := u.load(name)
	var out []startCommand
	for _, c := range slices.Concat(s.pre, s.exec, s.post) {
		out = append(out, u.startCommand(s, u.canonical(name), c))
	}
	return out
}

func (u *unitFiles) startCommand(s *unitSettings, unit string, c unitCommand) startCommand {
	out := startCommand{source: c.source, mayFail: c.mayFail}
	if c.invalid {
		out.program, out.problem = c.program, "systemd cannot read the command line"
		return out
	}
	program, known := expandSpecifiers(c.program, unit)
	out.program = u.findProgram(program)
	out.argv0 = program
	switch {
	case !known:
		out.problem = "the path of the program is not known"
	case c.shell:
		out.problem = "a shell runs the command line"
	}
	size := 0
	for _, word := range c.words {
		args := u.expandWord(s, unit, c, word)
		for _, a := range args {
			size += len(a.text) + 1
		}
		if size > maxCommandLine {
			out.args, out.problem = nil, "the command line is too long"
			return out
		}
		out.args = append(out.args, args...)
	}
	if c.argv0 && len(out.args) > 0 {
		if out.args[0].open >= 0 && out.problem == "" {
			out.problem = "the name that the program is given is not known"
		}
		out.argv0, out.args = out.args[0].text, out.args[1:]
	}
	return out
}

// findProgram returns the path of a program that a unit names without one.
func (u *unitFiles) findProgram(program string) string {
	if program == "" || strings.Contains(program, "/") {
		return program
	}
	return cmp.Or(u.placeOf(program), path.Join("/usr/bin", program))
}

// placeOf returns the path of the program with a name, "" when there is none.
func (u *unitFiles) placeOf(name string) string {
	place, known := u.places[name]
	if known {
		return place
	}
	for _, dir := range []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		if p := path.Join(dir, name); isFile(u.fsys, p) {
			place = p
			break
		}
	}
	if len(name) <= maxValue && len(u.places) < maxDaemonPrograms {
		u.places[name] = place
	}
	return place
}

// expandWord fills in the specifiers and variables of one word. A word that
// is $NAME becomes the words of the variable's value (none when it is not
// set); ${NAME} within a word becomes the value as it is.
func (u *unitFiles) expandWord(s *unitSettings, unit string, c unitCommand, word string) []commandArg {
	word, known := expandSpecifiers(word, unit)
	arg := commandArg{text: word, open: -1, source: c.source}
	if !known {
		arg.open = max(strings.IndexByte(word, '%'), 0)
		return []commandArg{arg}
	}
	if c.noEnv {
		return []commandArg{arg}
	}
	if strings.HasPrefix(word, "$") && !strings.HasPrefix(word, "${") && !strings.HasPrefix(word, "$$") {
		v, state := u.variable(s, unit, word[1:])
		switch state {
		case varUnset:
			return nil
		case varUnknown:
			arg.text, arg.open = "${"+word[1:]+"}", 0
			return []commandArg{arg}
		case varSet:
		}
		var out []commandArg
		for rest := strings.TrimLeft(v.value, systemdSpace); rest != ""; {
			var w string
			w, rest, _ = unitWord(rest, wordValue)
			out = append(out, commandArg{text: w, open: -1, source: v.source})
		}
		return out
	}
	var b strings.Builder
	for rest := word; b.Len() <= maxCommandLine; {
		before, after, found := strings.Cut(rest, "$")
		b.WriteString(before)
		if !found {
			break
		}
		name, more, closed := strings.Cut(strings.TrimPrefix(after, "{"), "}")
		switch {
		case strings.HasPrefix(after, "$"):
			b.WriteByte('$')
			rest = after[1:]
			continue
		case !strings.HasPrefix(after, "{") || !closed || strings.Contains(name, ":"):
			b.WriteByte('$') // not a variable
			rest = after
			continue
		}
		rest = more
		switch v, state := u.variable(s, unit, name); state {
		case varSet:
			b.WriteString(v.value)
			arg.source = v.source
		case varUnknown:
			if arg.open < 0 {
				arg.open = b.Len()
			}
			b.WriteString("${" + name + "}")
		case varUnset:
		}
	}
	arg.text = b.String()
	return []commandArg{arg}
}

// managerSettings reads DefaultEnvironment= from system.conf and its drop-ins
// (systemd-system.conf(5)).
func (u *unitFiles) managerSettings() *unitSettings {
	if u.manager == nil {
		u.manager = &unitSettings{}
		for _, f := range u.systemdConf(u.manager, "system.conf") {
			if problems := u.manager.problems; !u.parse(u.manager, f, false) {
				u.manager.problems = problems // what systemd has then is known: it reads no further file
				break
			}
		}
	}
	return u.manager
}

// systemdConf lists the configuration file of a name in /etc/systemd (or the one of the distribution where there is none) and its drop-ins, in the
// order in which they count. A directory that cannot be read is a problem of s.
func (u *unitFiles) systemdConf(s *unitSettings, name string) (files []string) {
	var dirs []string
	for _, dir := range []string{"/etc/systemd", "/run/systemd", "/usr/local/lib/systemd", "/usr/lib/systemd", "/lib/systemd"} {
		dirs = append(dirs, dir+"/"+name+".d")
		if _, err := u.fsys.Lstat(dir + "/" + name); len(files) == 0 && err == nil {
			files = append(files, dir+"/"+name)
		}
	}
	for _, f := range u.confFiles(s, dirs) {
		if path.Base(f)[0] != '.' { // systemd passes over hidden files
			files = append(files, f)
		}
	}
	return files
}

// expandSpecifiers fills in the specifiers of a unit's setting (%i, %%, ...).
// It reports false, and the text unchanged, when one is not known from the
// unit's name and systemd's fixed directories.
func expandSpecifiers(text, unit string) (string, bool) {
	if !strings.Contains(text, "%") {
		return text, true
	}
	prefix, instance, suffix, template := unitNameParts(unit)
	last := prefix[strings.LastIndex(prefix, "-")+1:]
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] != '%' {
			b.WriteByte(text[i])
			continue
		}
		if i++; i == len(text) {
			return text, false
		}
		if template && instance == "" && strings.IndexByte("nNiI", text[i]) >= 0 {
			return text, false // each instance has its own
		}
		switch text[i] {
		case '%':
			b.WriteByte('%')
		case 'n':
			b.WriteString(unit)
		case 'N':
			b.WriteString(strings.TrimSuffix(unit, suffix))
		case 'p':
			b.WriteString(prefix)
		case 'P':
			b.WriteString(unescapeUnitName(prefix))
		case 'j':
			b.WriteString(last)
		case 'J':
			b.WriteString(unescapeUnitName(last))
		case 'i':
			b.WriteString(instance)
		case 'I':
			b.WriteString(unescapeUnitName(instance))
		case 'E':
			b.WriteString("/etc")
		case 't':
			b.WriteString("/run")
		case 'S':
			b.WriteString("/var/lib")
		default:
			return text, false
		}
	}
	return b.String(), true
}

// unescapeUnitName undoes systemd-escape: "-" is a slash, and \x2d a byte.
func unescapeUnitName(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '-':
			b.WriteByte('/')
		case strings.HasPrefix(s[i:], `\x`) && len(s) >= i+4:
			if n, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
			b.WriteByte(s[i])
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

type varState int

const (
	varUnset varState = iota
	varSet
	varUnknown
)

// serviceManagerVariables are set by systemd for the services it starts, to
// values the unit files do not tell ("$..._DIRECTORY" too).
var serviceManagerVariables = []string{
	"PATH", "LANG", "USER", "LOGNAME", "HOME", "SHELL", "TERM", "INVOCATION_ID", "MAINPID", "MANAGERPID",
	"LISTEN_FDS", "LISTEN_PID", "LISTEN_FDNAMES", "NOTIFY_SOCKET", "WATCHDOG_PID", "WATCHDOG_USEC", "JOURNAL_STREAM",
	"REMOTE_ADDR", "REMOTE_PORT", "SYSTEMD_EXEC_PID", "PIDFILE",
}

// variable finds a variable in the environment that systemd gives a unit's
// commands: DefaultEnvironment= of system.conf, what systemd sets itself,
// Environment= and the environment files, each over the ones before it.
// (Variables that "systemctl set-environment" or the kernel command line give
// the manager are not seen: one that no file sets counts as not set.)
func (u *unitFiles) variable(s *unitSettings, unit, name string) (envEntry, varState) {
	v, ok := s.vars[name]
	if !ok {
		v.envEntry, v.state = u.lookUp(s, unit, name)
		if s.vars == nil {
			s.vars = map[string]unitVariable{}
		}
		s.vars[name] = v
	}
	return v.envEntry, v.state
}

func (u *unitFiles) lookUp(s *unitSettings, unit, name string) (envEntry, varState) {
	var found envEntry
	state := varUnset
	set := func(e envEntry, known bool) {
		if found, state = e, varSet; !known || e.unsure {
			state = varUnknown
		}
	}
	setAll := func(entries []envEntry) {
		for _, e := range entries {
			if e.name == name {
				var known bool
				e.value, known = expandSpecifiers(e.value, unit)
				set(e, known)
			}
		}
	}
	def := u.managerSettings()
	setAll(def.env)
	if len(def.problems) > 0 {
		state = varUnknown
	}
	if slices.Contains(s.passEnv, name) || slices.Contains(serviceManagerVariables, name) || strings.HasSuffix(name, "_DIRECTORY") {
		state = varUnknown
	}
	setAll(s.env)
	for _, file := range s.envFiles {
		file, known := expandSpecifiers(strings.TrimPrefix(file, "-"), unit)
		if !known || !path.IsAbs(file) {
			state = varUnknown
			continue
		}
		file = path.Clean(file)
		files, problems := []string{file}, []string(nil)
		if hostfs.HasMeta(file) {
			var err error
			if files, problems, err = hostfs.Glob(u.fsys, file); err != nil || len(problems) > 0 {
				state = varUnknown
			}
		}
		for _, f := range files {
			data, err := u.fsys.ReadFile(f)
			switch {
			case err == nil:
				for _, e := range envFileEntries(data, f, name) {
					set(e, true) // no specifiers in an environment file
				}
			case hostfs.IsMissing(err):
				if !u.live && (strings.HasPrefix(f, "/run/") || strings.HasPrefix(f, "/var/run/")) {
					state = varUnknown // only the running system has it
				}
			default:
				state = varUnknown
			}
		}
	}
	for _, unset := range s.unsetEnv {
		if n, v, assigned := strings.Cut(unset, "="); n == name && (!assigned || state == varSet && v == found.value) {
			state = varUnset
		}
	}
	return found, state
}
