package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Samba is the `samba` facts: the shares of the smb.conf that smbd is started with (a unit with its drop-ins and environment
// files, an init script), and those that users made (net usershare). When several are started, the shares of all are listed.
type Samba struct {
	// Present is false when there is no smb.conf where smbd looks for it.
	Present bool `json:"present"`
	// Started is true when something is seen that starts smbd, by any name.
	Started bool `json:"started"`
	// Shares are the shares ([global], [printers] and [IPC$] are not
	// shares) and whether they allow guests.
	Shares []SambaShare `json:"shares"`
}

// SambaShare is one share.
type SambaShare struct {
	Name string `json:"name"`
	// Guest is true when the share is open to guests: "guest ok" (or "public") or "guest only" is yes, on the share, in
	// what it copies, or as the default of [global], and the share is available. Of a user share its file says it.
	Guest bool `json:"guest"`
	// Where is the line that opens the share to guests, the share's own line, or the file of a user share.
	Where string `json:"where"`
}

type sambaCollector struct{}

func (sambaCollector) Name() string          { return "samba" }
func (sambaCollector) Version() int          { return 2 }
func (sambaCollector) Access() engine.Access { return engine.AccessFilesystem }
func (sambaCollector) Type() reflect.Type    { return reflect.TypeFor[Samba]() }

const (
	sambaConfig     = "/etc/samba/smb.conf"
	sambaUsershares = "/var/lib/samba/usershares"
	// sambaConfigVariable names the configuration file in the environment.
	sambaConfigVariable = "SMB_CONF_PATH"
)

func (sambaCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	type server struct {
		file     string
		packaged bool // its built-in paths are those of a package
		ports    string
	}
	started := sambaDaemon.starts(ctx, h)
	s := &Samba{Started: started.found, Shares: []SambaShare{}}
	var problems []string
	servers := []server{{file: sambaConfig, packaged: true}} // nothing starts smbd: the file says how it would be configured
	named := slices.ContainsFunc(started.services.Started, func(st StartedService) bool { return slices.Contains(sambaDaemon.services, st.Service) })
	if started.found || named || installed(h.FS, sambaDaemon.programs) { // a unit with its name may start it in a way that is not seen
		problems = started.problems
	}
	if started.found {
		servers = nil
		s.Present = len(problems) > 0 // a configuration that is not known is one
	}
	for _, d := range started.servers {
		one := server{file: d.options.file, ports: d.options.ports}
		if one.file == "" || one.file == sambaConfig { // smbd cannot tell the usual file from none
			if d.unit != "" {
				switch v, state := started.units.variable(started.units.load(d.unit), d.unit, sambaConfigVariable); {
				case state == varUnset || state == varSet && v.value == "":
				case state == varSet && sambaPath(v.value):
					one.file = path.Clean(v.value)
				default:
					s.Present, problems = true, append(problems, "which configuration file the smbd of "+d.name+" reads is not known ("+sambaConfigVariable+")")
					continue
				}
			}
		}
		prefixes, known := installPrefixes(h.FS, d.program)
		one.packaged = known && len(prefixes) == 0
		if one.file == "" {
			if !one.packaged {
				s.Present, problems = true, append(problems, "which configuration file the smbd of "+d.name+" reads was decided when it was built")
				continue
			}
			one.file = sambaConfig
		}
		if !slices.Contains(servers, one) {
			servers = append(servers, one)
		}
	}
	seen := map[SambaShare]bool{}
	var ports []string // "smb ports" of all
	for _, one := range servers {
		p, err := readSamba(h.FS, one.file)
		switch {
		case hostfs.IsMissing(err) && one.file == sambaConfig:
			continue
		case errors.Is(err, fs.ErrPermission):
			return engine.Facts{}, errors.New("smb.conf cannot be read (run vmsctl as root)")
		case err != nil && !started.found:
			return engine.Facts{}, err
		case err != nil:
			s.Present, problems = true, append(problems, "a configuration file that smbd is started with cannot be read: "+err.Error())
			continue
		}
		for _, sh := range p.shares(ctx, one.packaged) {
			if !seen[sh] {
				seen[sh], s.Shares = true, append(s.Shares, sh)
			}
		}
		s.Present, problems, ports = true, append(problems, p.problems...), append(ports, cmp.Or(one.ports, p.ports()))
	}
	if h.Live && s.Present && len(problems) == 0 {
		why := "which is not in the configuration that was read, so another one may be in use"
		if !started.found {
			ports, why = nil, "but nothing is seen that starts it, so its configuration is not known"
		}
		if port, listens := otherSmbd(ctx, h, ports); listens {
			s.Started, problems = true, append(problems, fmt.Sprintf("an smbd listens on tcp port %d, %s", port, why))
		}
	}
	f := engine.Facts{Value: s, Complete: true, Skipped: problems}
	if len(problems) > 0 {
		f.Partial = []string{"shares"}
	}
	return f, nil
}

// readSamba reads the configuration of a smbd that is started with a file: that file, or the one that its "config file" names.
func readSamba(fsys hostfs.FS, file string) (*sambaParser, error) {
	var problems []string
	for read := map[string]bool{}; ; {
		data, err := fsys.ReadFile(file)
		if err != nil && len(read) > 0 {
			return &sambaParser{problems: append(problems, "the config file of smb.conf cannot be read"+errorReason(err))}, nil
		}
		if err != nil {
			return nil, err
		}
		read[file] = true
		p := &sambaParser{fsys: fsys, current: -1, index: map[string]int{}, globals: map[string]envEntry{}, reading: map[string]bool{file: true}, problems: problems}
		p.defaults[sambaAvailable].on, p.defaults[sambaValid].on = true, true
		p.feed(file, data, 0)
		other := p.globals["configfile"]
		next := path.Clean(other.value)
		switch {
		case other.value == "" || next == file || p.inRegistry(): // a config file beside the registry has no say
			return p, nil
		case !sambaPath(other.value):
			p.problem(other.source + ": a config file with a macro, or without a full path, is not followed")
			return p, nil
		case !isFile(fsys, next): // Samba stays with this file, unless it cannot be told
			if _, err := fsys.Stat(next); err != nil && !hostfs.IsMissing(err) {
				p.problem(other.source + ": the config file cannot be read" + errorReason(err))
			}
			return p, nil
		case read[next]:
			return &sambaParser{problems: append(p.problems, other.source+": the config files name each other")}, nil
		}
		file, problems = next, p.problems
	}
}

// otherSmbd looks for a smbd that listens on a port that no configuration has that was read ("smb ports"): one that rc.local or
// a user starts. Only root sees the program of a port. When one of the values is not known, neither is what belongs to them.
func otherSmbd(ctx context.Context, h *hostfs.Host, configured []string) (port int64, found bool) {
	known := map[int64]bool{}
	for _, v := range configured {
		list := strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(" \t,;", r) })
		if len(list) == 0 {
			return 0, false
		}
		for _, f := range list {
			n, err := strconv.ParseUint(f, 10, 16)
			if err != nil {
				return 0, false
			}
			known[int64(n)] = true
		}
	}
	f, err := socketsCollector{}.Collect(ctx, h)
	if err != nil {
		return 0, false // readServices said it
	}
	var sockets []Socket
	owners := map[string][]string{}
	for _, s := range f.Value.(*Sockets).Listening {
		if s.Protocol == "tcp" && !known[s.Port] {
			sockets, owners[s.inode] = append(sockets, s), nil
		}
	}
	if len(sockets) == 0 {
		return 0, false
	}
	socketOwners(ctx, h.FS, owners)
	for _, s := range sockets {
		if (!found || s.Port < port) && slices.ContainsFunc(owners[s.inode], func(program string) bool {
			program = sambaDaemon.program(h.FS, program)
			return program != "" && path.Base(program) != "samba" // which has the ports of a domain controller
		}) {
			port, found = s.Port, true
		}
	}
	return port, found
}

// sambaDaemon is the file server of Samba. The samba of a domain controller starts smbd with its own configuration file.
var sambaDaemon = daemon[sambaOptions]{
	name: "smbd", what: "smbd", services: []string{"smbd", "smb", "samba", "samba-ad-dc"}, builds: []string{"samba"},
	programs: []string{"/usr/sbin/smbd", "/usr/sbin/samba", "/usr/local/sbin/smbd", "/usr/local/samba/sbin/smbd"},
	parse:    parseSambaOptions, script: sambaScriptArgs,
	// Without a path, "samba" can also be the name of a user.
	seems: func(c startCommand) bool {
		words := []string{c.program}
		for _, a := range c.args {
			words = append(words, a.text)
		}
		return runsSamba(words, 0)
	},
}

// sambaUserOption is an option of a program that runs another one whose value is a user or a group.
var sambaUserOption = regexp.MustCompile(`^--(user|group|groups|supp-group|other-user|(r|e|re)?[ug]id|userspec)$`)

// runsSamba reports whether a command runs "samba", found by its name, through a shell or another program of wrappers.
func runsSamba(words []string, depth int) bool {
	for len(words) > 0 && (strings.Contains(words[0], "=") || slices.Contains([]string{"if", "then", "else", "elif", "do", "while", "until", "!", "{"}, words[0])) {
		words = words[1:]
	}
	if len(words) == 0 || depth > 8 {
		return depth > 8
	}
	program, args := path.Base(words[0]), words[1:]
	script := func(text string) bool {
		return slices.ContainsFunc(shellCommands(text), func(c []string) bool { return runsSamba(c, depth+1) })
	}
	shell := func(program string) bool {
		return slices.Contains([]string{"sh", "bash", "dash", "ash", "ksh", "zsh", "busybox"}, program)
	}
	userOf := func(a string) bool { // the next word is a user or a group
		short := len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.IndexByte("ugUG", a[len(a)-1]) >= 0
		return sambaUserOption.MatchString(a) || short && slices.Contains([]string{"sudo", "runuser", "env", "strace", "systemd-run", "ionice"}, program)
	}
	switch {
	case words[0] == "samba":
		return true
	case shell(program) || program == "su" || program == "runuser" && !slices.ContainsFunc(args, func(a string) bool { return a == "-u" || a == "--user" || strings.HasPrefix(a, "--user=") }):
		// What they run is the value of -c. The other words are options, a user, and the arguments of the script.
		for i, a := range args {
			if text, ok := strings.CutPrefix(a, "--command="); ok && script(text) {
				return true
			}
			isC := a == "--command" || a == "--session-command" || len(a) > 1 && a[0] == '-' && a[1] != '-' && a[len(a)-1] == 'c'
			if isC && i+1 < len(args) && script(args[i+1]) {
				return true
			}
		}
		return program == "busybox" && runsSamba(args, depth+1)
	case !slices.Contains(wrappers, program):
		return false
	}
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--":
			return runsSamba(args[i+1:], depth+1)
		case userOf(a):
			i++
		case a == "samba", slices.Contains(wrappers, path.Base(a)), shell(path.Base(a)):
			return runsSamba(args[i:], depth+1)
		}
	}
	return false
}

// shellCommands splits the text of a script into its commands and their words, without quotes.
func shellCommands(text string) (commands [][]string) {
	var words []string
	var word []byte
	open, quote := false, byte(0)
	endWord := func() {
		if open {
			words, word, open = append(words, string(word)), nil, false
		}
	}
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case quote != 0 && c == quote:
			quote = 0
		case c == '\\' && quote != '\'' && i+1 < len(text):
			i++
			if text[i] != '\n' {
				word, open = append(word, text[i]), true
			}
		case quote != 0:
			word = append(word, c)
		case c == '\'' || c == '"':
			quote, open = c, true
		case c == ' ' || c == '\t':
			endWord()
		case strings.IndexByte("\n;&|()`", c) >= 0:
			endWord()
			commands, words = append(commands, words), nil
		default:
			word, open = append(word, c), true
		}
	}
	endWord()
	return append(commands, words)
}

// sambaOptions are the options of smbd that decide its configuration.
type sambaOptions struct {
	file string // "" when no option names it
	// ports replaces "smb ports", "" when no option does. It is not a list of numbers when it is not known.
	ports string
}

// parseSambaOptions reads the arguments of smbd and samba as popt does (smbd(8), samba(8)): those of Samba 4.10 to 4.24.
func parseSambaOptions(args []commandArg) (o sambaOptions, server bool, problem string) {
	at := func(what string, a commandArg) string { return what + " at " + a.source }
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a.open == 0 || len(a.text) < 2 || a.text[0] != '-' || a.text == "--" {
			return o, true, at("an argument that is not known", a)
		}
		// next is the argument of an option: the rest of the word from a position, or the next word.
		next := func(from int, rest bool) (v commandArg, problem string) {
			if rest {
				v = commandArg{text: a.text[from:], open: a.open - from, source: a.source}
				if a.open < 0 {
					v.open = -1
				}
				return v, ""
			}
			if i++; i == len(args) {
				return v, at("an option without its argument", a)
			}
			if v = args[i]; v.open == 0 { // a variable that is a word of its own can hold more words
				return v, at("an option with a value that is not known", v)
			}
			return v, ""
		}
		file := func(v commandArg) (problem string) {
			switch {
			case v.open >= 0:
				return at("a path that is not known", v)
			case !sambaPath(v.text):
				return at("a path that vmsctl does not follow", v)
			}
			o.file = path.Clean(v.text)
			return ""
		}
		if name, long := strings.CutPrefix(a.text, "--"); long {
			name, _, has := strings.Cut(name, "=")
			if a.open >= 0 && (!has || a.open < len(name)+3) {
				return o, true, at("an option that is not known", a)
			}
			switch {
			case !has && slices.Contains([]string{"daemon", "foreground", "interactive", "no-process-group", "debug-stdout", "log-stdout", "leak-report", "leak-report-full"}, name):
			case !has && slices.Contains([]string{"help", "usage", "version", "build-options", "show-build"}, name):
				return o, false, ""
			case slices.Contains([]string{"configfile", "debuglevel", "log-basename", "port", "profiling-level", "model", "maximum-runtime"}, name):
				v, problem := next(len(name)+3, has)
				switch {
				case problem == "" && name == "configfile":
					problem = file(v)
				case name == "port":
					o.ports = portList(v)
				}
				if problem != "" {
					return o, true, problem
				}
			default: // also --option, which sets a parameter
				return o, true, at("an option that vmsctl does not follow", a)
			}
			continue
		}
	word:
		for j := 1; j < len(a.text); j++ {
			if a.open >= 0 && a.open <= j {
				return o, true, at("an option that is not known", a)
			}
			switch flag := a.text[j]; {
			case strings.IndexByte("DFiS", flag) >= 0:
			case strings.IndexByte("?Vb", flag) >= 0:
				return o, false, ""
			case strings.IndexByte("sdlpPM", flag) >= 0:
				v, problem := next(j+1, j+1 < len(a.text))
				switch {
				case problem == "" && flag == 's':
					problem = file(v)
				case flag == 'p':
					o.ports = portList(v)
				}
				if problem != "" {
					return o, true, problem
				}
				break word
			default:
				return o, true, at("an option that vmsctl does not know", a)
			}
		}
	}
	return o, true, ""
}

// portList is the value of the option -p.
func portList(v commandArg) string {
	if v.open >= 0 || v.text == "" {
		return "unknown"
	}
	return v.text
}

// sambaPath reports whether vmsctl can follow a path of Samba's configuration as Samba does: a relative one depends on the
// directory that smbd is in, and Samba replaces macros (%h).
func sambaPath(p string) bool {
	return path.IsAbs(p) && !strings.ContainsAny(p, "%\x00") && !slices.Contains(strings.Split(p, "/"), "..")
}

// sambaDefaults are the settings of /etc/default/samba that do not change how smbd is configured.
var sambaDefaults = regexp.MustCompile(`^(SMBD|NMBD|WINBIND|SAMBA)OPTIONS=("[^"$\\` + "`" + `]*"|'[^']*'|\w*)$`)

// sambaScriptArgs reads the options that the init scripts of Debian and Ubuntu pass to smbd and samba.
func sambaScriptArgs(fsys hostfs.FS, script string, text []byte) (args []commandArg, unknown string) {
	switch {
	case packagedScript(text, "0a1196d0abcf978c59869f9fa19b8eb65eaeb9035895bd7388d3244a707a688a", "2d41286a0fd021b2d30372e906ffbbeaf614b3b762291a9f708b9f79e906147c"):
		return defaultsArgs(fsys, "/etc/default/samba", "SMBDOPTIONS", sambaDefaults)
	case packagedScript(text, "acf585d5b309af2b9041ad5f89dfda0d5e6bd00b5fde491eea114a640fc0add5", "c8fe22b7a665ff883206d2aeb7406ed32c9258332c91e537baf262c5cb9e502a"):
		return defaultsArgs(fsys, "/etc/default/samba", "SAMBAOPTIONS", sambaDefaults)
	}
	return nil, script + " is not the packaged one"
}

// The parameters of a share that decide whether guests can use it.
const (
	sambaGuestOK = iota
	sambaGuestOnly
	sambaAvailable
	sambaValid
	sambaFlagCount
)

var sambaFlagNames = map[string]int{
	"guestok": sambaGuestOK, "public": sambaGuestOK, "guestonly": sambaGuestOnly, "onlyguest": sambaGuestOnly,
	"available": sambaAvailable, "-valid": sambaValid,
}

// sambaFlag is a yes or no parameter.
type sambaFlag struct {
	on    bool
	where string // the line that sets it, "" when none does
	own   bool   // the share sets it itself, so a "copy" does not
}

type sambaFlags [sambaFlagCount]sambaFlag

// guest reports whether guests can use a share, and which line says so. "guest only" does not need "guest ok": it makes
// everybody a guest.
func (f sambaFlags) guest() (open bool, where string) {
	for _, i := range []int{sambaAvailable, sambaValid} {
		if !f[i].on {
			return false, f[i].where
		}
	}
	if f[sambaGuestOnly].on {
		return true, f[sambaGuestOnly].where
	}
	return f[sambaGuestOK].on, f[sambaGuestOK].where
}

type sambaService struct {
	name, where string
	flags       sambaFlags
}

// sambaParser reads smb.conf and the files it includes, as Samba's lib/util/tini.c and source3/param/loadparm.c do.
type sambaParser struct {
	fsys     hostfs.FS
	services []sambaService
	index    map[string]int // by sambaName
	current  int            // the service of the section, -1 in [global] and before the first section
	// defaults are what [global] gives the shares that begin after it
	defaults sambaFlags
	globals  map[string]envEntry // the other parameters of [global] that are read
	reading  map[string]bool     // the files being read: an include of one of them is a cycle
	files    int
	problems []string
	// stopped is true after a line with which Samba stops reading: smbd does not start with it, and one that
	// reads it again when it runs keeps what came before.
	stopped bool
}

const (
	sambaMaxFiles    = 50
	sambaMaxProblems = 20 // of one configuration
	// sambaMaxUsershares is how many files of the directory of user shares are read.
	sambaMaxUsershares = 5000
	// sambaUsershareSize is the largest file of a user share that smbd takes.
	sambaUsershareSize = 10 * 1024
)

const sambaSpace = " \t\n\v\f\r"

// sambaWord is a name or value as Samba compares it: without case and white space. Only ASCII letters lose their case: when
// Samba takes two other names as the same one, they are two shares here, and the open one counts.
func sambaWord(s string) string {
	return sambaName(strings.Map(func(r rune) rune {
		if strings.ContainsRune(sambaSpace, r) {
			return -1
		}
		return r
	}, s))
}

// sambaName is the name of a share as Samba compares it: without case.
func sambaName(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// sambaBool reads a Samba boolean (yes, true, 1, on or no, false, 0, off).
func sambaBool(v string) (value, ok bool) {
	switch sambaWord(v) {
	case "yes", "true", "1", "on":
		return true, true
	case "no", "false", "0", "off":
		return false, true
	}
	return false, false
}

// feed reads a file: lines that a backslash at the end continues, with white space made one character. A line that begins with
// ; or # is a comment, which a backslash does not continue.
func (p *sambaParser) feed(name string, data []byte, depth int) {
	space := func(c byte) bool { return strings.IndexByte(sambaSpace, c) >= 0 }
	line := 1
	for i := 0; i < len(data) && !p.stopped; i++ {
		switch {
		case data[i] == '\n':
			line++
			continue
		case space(data[i]):
			continue
		case data[i] == '#' || data[i] == ';':
			for i < len(data) && data[i] != '\n' {
				i++
			}
			line++
			continue
		}
		start := line
		var text []byte
		for ; i < len(data); i++ {
			c, n := data[i], len(text)
			if c == '\n' {
				line++
				if n > 0 && text[n-1] == '\\' {
					text = text[:n-1]
					continue
				}
				if n > 1 && text[n-2] == '\\' && space(text[n-1]) {
					text = text[:n-2]
					continue
				}
				break
			}
			if n == 0 || !space(text[n-1]) || !space(c) {
				text = append(text, c)
			}
		}
		one, _, _ := strings.Cut(string(text), "\x00") // a string of C ends there
		p.handle(one, fmt.Sprintf("%s:%d", name, start), depth)
	}
}

// problem records why the shares are not all known.
func (p *sambaParser) problem(why string) {
	switch n := len(p.problems); {
	case n < sambaMaxProblems:
		p.problems = append(p.problems, why)
	case n == sambaMaxProblems: // a file can have any number of them
		p.problems = append(p.problems, "there is more that is not read")
	}
}

// inRegistry reports whether Samba takes its configuration from the registry instead of this file.
func (p *sambaParser) inRegistry() bool {
	return sambaName(p.globals["configbackend"].value) == "registry"
}

// ports is the value of "smb ports". It is not a list of numbers when it is not known which ports smbd has.
func (p *sambaParser) ports() string {
	if p.globals["otherports"].value != "" {
		return "unknown"
	}
	if v, ok := p.globals["smbports"]; ok {
		return cmp.Or(v.value, "unknown")
	}
	return "445 139"
}

// stop records a line that Samba does not take.
func (p *sambaParser) stop(where, why string) {
	p.stopped = true
	p.problem(where + ": " + why + ", and Samba stops reading there")
}

func (p *sambaParser) handle(text, where string, depth int) {
	if text == "" {
		return
	}
	if text[0] == '[' {
		name, _, ok := strings.Cut(text[1:], "]")
		switch word := sambaWord(name); {
		case !ok:
			p.stop(where, "a section without a closing bracket")
		case word == "global" || word == "globals":
			p.current = -1
		case name == "":
			p.stop(where, "a section without a name")
		default:
			p.current = p.service(name, where)
		}
		return
	}
	name, value, ok := strings.Cut(text, "=")
	switch {
	case !ok:
		return
	case name == "":
		p.stop(where, "a value without a name")
		return
	}
	trim := func(s string) string { // one white space character: there are no two in a row
		if s != "" && strings.IndexByte(sambaSpace, s[0]) >= 0 {
			s = s[1:]
		}
		if s != "" && strings.IndexByte(sambaSpace, s[len(s)-1]) >= 0 {
			s = s[:len(s)-1]
		}
		return s
	}
	key := sambaWord(name)
	value = trim(value)
	if i, ok := sambaFlagNames[key]; ok {
		v, ok := sambaBool(value)
		switch {
		case !ok:
			p.stop(where, key+" is not a yes or no value")
		case p.current < 0:
			p.defaults[i] = sambaFlag{on: v, where: where}
		default:
			p.services[p.current].flags[i] = sambaFlag{on: v, where: where, own: true}
		}
		return
	}
	if p.current < 0 && (strings.HasPrefix(key, "rpc_server:") || strings.HasPrefix(key, "rpc_daemon:") || key == "serversmbtransports") {
		key = "otherports" // smbd of Samba 4.15 and older can listen for RPC itself
	}
	switch key {
	case "include":
		p.include(value, where, depth)
	case "copy":
		p.copy(value, where)
	case "configfile", "configbackend", "registryshares", "usersharepath", "usersharemaxshares", "usershareallowguests", "usershareowneronly", "usersharetemplateshare", "smbports", "otherports":
		if p.current >= 0 {
			return // Samba ignores a parameter of [global] in a share
		}
		_, isBool := sambaBool(value)
		switch {
		case slices.Contains([]string{"registryshares", "usershareallowguests", "usershareowneronly"}, key) && !isBool:
			p.stop(where, key+" is not a yes or no value")
		case key == "configbackend" && sambaName(value) != "file" && sambaName(value) != "registry":
			p.stop(where, "a config backend that Samba does not have")
		default:
			p.globals[key] = envEntry{value: value, source: where}
		}
	}
}

// service returns the service of a section. A section named twice is one service.
func (p *sambaParser) service(name, where string) int {
	key := sambaName(name)
	i, ok := p.index[key]
	if !ok {
		i = len(p.services)
		p.index[key] = i
		p.services = append(p.services, sambaService{name: name, where: where, flags: p.defaults})
	}
	return i
}

// copy gives the share what it does not set itself, from a share that came before.
func (p *sambaParser) copy(from, where string) {
	i, ok := p.index[sambaName(from)]
	if !ok || p.current < 0 || i == p.current {
		p.stop(where, "copy does not name another share that came before")
		return
	}
	to := &p.services[p.current].flags
	for k, f := range p.services[i].flags {
		if !to[k].own {
			f.own = false
			to[k] = f
		}
	}
}

// include reads a file in place: it continues the current section. One that does not exist is ignored, as Samba does.
func (p *sambaParser) include(file, where string, depth int) {
	switch {
	case file == "":
		return
	case sambaName(file) == "registry":
		p.problem(where + ": include = registry is not followed")
		return
	case !sambaPath(file):
		p.problem(where + ": an include with a macro, or without a full path, is not followed")
		return
	}
	file = path.Clean(file)
	switch {
	case p.reading[file]:
		p.stop(where, "the file includes itself")
		return
	case depth >= 8 || p.files >= sambaMaxFiles:
		p.problem(where + ": too many included files")
		return
	}
	data, err := p.fsys.ReadFile(file)
	switch {
	case hostfs.IsMissing(err):
		return
	case err != nil:
		p.problem(where + ": the included file cannot be read" + errorReason(err))
		return
	}
	p.files++
	p.reading[file] = true
	p.feed(file, data, depth+1)
	delete(p.reading, file)
}

// errorReason is what an error of hostfs says, without the path.
func errorReason(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return " (" + pe.Err.Error() + ")"
	}
	return ""
}

// shares returns the shares of the configuration that was read, and those of users.
func (p *sambaParser) shares(ctx context.Context, packaged bool) []SambaShare {
	if p.inRegistry() {
		p.problem(p.globals["configbackend"].source + ": Samba takes its configuration from the registry, which is not read, and none from this file")
		return nil
	}
	if registry := p.globals["registryshares"]; registry.value != "" {
		if on, _ := sambaBool(registry.value); on {
			p.problem(registry.source + ": the shares of the registry are not read")
		}
	}
	shares := make([]SambaShare, 0, len(p.services))
	for _, s := range p.services {
		if name := sambaName(s.name); name == "printers" || name == "ipc$" {
			continue // neither has files
		}
		open, where := s.flags.guest()
		shares = append(shares, SambaShare{Name: s.name, Guest: open, Where: cmp.Or(where, s.where)})
	}
	return append(shares, p.userShares(ctx, packaged)...)
}

// sambaNumber begins as a number that is not 0 for C's strtol. Samba takes an empty value as -1, and other text as 0.
var sambaNumber = regexp.MustCompile(`^([+-]?(0[xX]0*[1-9a-fA-F]|0*[1-9])|$)`)

// userShares reads the shares that users made with "net usershare" (smb.conf(5), USERSHARES), when they can be open to guests.
// smbd loads the file of one when a client asks for it. These differences are on purpose, a share counts then: smbd also refuses
// one whose directory is missing (it may come back), and one with an ACL that it cannot read, or outside "usershare prefix allow
// list"; "usershare max shares" is 0 when nothing sets it, except on Debian and Ubuntu.
func (p *sambaParser) userShares(ctx context.Context, packaged bool) (shares []SambaShare) {
	base := p.defaults
	if t := p.globals["usersharetemplateshare"].value; t != "" {
		i, ok := p.index[sambaName(t)]
		if !ok {
			if strings.ContainsFunc(t, func(r rune) bool { return r >= 0x80 }) { // Samba may know it in another case
				p.problem(p.globals["usersharetemplateshare"].source + ": a usershare template share that was not found")
			}
			return nil // smbd loads none then
		}
		base = p.services[i].flags
	}
	base[sambaValid].on = true
	allowed, _ := sambaBool(p.globals["usershareallowguests"].value)
	if !allowed || !base[sambaAvailable].on {
		// The files do not say who may use the shares, or nobody can use them.
		if open, _ := base.guest(); !open {
			return nil
		}
	}
	dir, set := p.globals["usersharepath"]
	switch {
	case !sambaNumber.MatchString(p.globals["usersharemaxshares"].value) || set && dir.value == "":
		return nil
	case !set && !packaged:
		p.problem("where smbd looks for the shares of users was decided when it was built")
		return nil
	case !set:
		dir.value = sambaUsershares
	case !sambaPath(dir.value):
		p.problem(dir.source + ": a usershare path that vmsctl does not follow")
		return nil
	}
	root := path.Clean(dir.value)
	fi, err := p.fsys.Stat(root)
	switch {
	case hostfs.IsMissing(err):
		return nil
	case err != nil:
		p.problem("the directory of the shares of users cannot be read: " + err.Error())
		return nil
	case !fi.IsDir() || fi.UID != 0 || fi.Mode&fs.ModeSticky == 0 || fi.Perm()&0o002 != 0:
		return nil // smbd does not trust it
	}
	// Its members can write to the directory, so there may be any number of files.
	opts := hostfs.WalkOptions{MaxEntries: sambaMaxUsershares + 1, MaxDirEntries: sambaMaxUsershares, MaxDepth: 1, Timeout: 20 * time.Second, Prune: func(hostfs.FileInfo) bool { return true }}
	unread := ""
	seen, err := hostfs.Walk(ctx, p.fsys, root, opts, func(fi hostfs.FileInfo) error {
		if fi.Path == root || !sambaUsershareFile(fi) {
			return nil
		}
		data, err := hostfs.ReadLargeFile(p.fsys, fi.Path, sambaUsershareSize)
		switch {
		case hostfs.IsMissing(err) || errors.Is(err, hostfs.ErrTooLarge) || errors.Is(err, hostfs.ErrNotRegular):
			return nil // it changed since
		case err != nil:
			unread = errorReason(err)
			return nil
		}
		open, ok := p.userShare(ctx, fi, data)
		if !ok {
			return nil
		}
		flags := base
		if allowed {
			flags[sambaGuestOK] = sambaFlag{on: open}
		}
		sh := SambaShare{Name: fi.Name(), Where: fi.Path}
		var where string
		if sh.Guest, where = flags.guest(); sh.Guest && where != "" {
			sh.Where += " and " + where
		}
		shares = append(shares, sh)
		return nil
	})
	if err != nil || !seen.Complete || len(seen.NotEntered) > 0 {
		p.problem(root + ": not all of the shares of users were read")
	}
	if unread != "" {
		p.problem(root + ": a user share cannot be read" + unread)
	}
	return shares
}

// sambaUsershareFile reports whether smbd takes a file as that of a user share.
func sambaUsershareFile(fi hostfs.FileInfo) bool {
	name := fi.Name()
	return fi.IsRegular() && fi.Perm()&0o002 == 0 && fi.Size <= sambaUsershareSize && !strings.ContainsAny(name, `<>*?|/\+=;:",`)
}

// userShare reads the file of a user share. open is what it says about guests; ok is false when smbd does not take it.
func (p *sambaParser) userShare(ctx context.Context, fi hostfs.FileInfo, data []byte) (open, ok bool) {
	lines := strings.Split(string(data), "\n")
	for i, l := range lines {
		if end := strings.IndexAny(l, "\r\x00"); end >= 0 {
			lines[i] = l[:end]
		}
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	starts := []string{"#VERSION ", "path=", "comment=", "usershare_acl="}
	if len(lines) > 0 && lines[0] == "#VERSION 2" {
		if starts = append(starts, "guest_ok="); len(lines) > len(starts) {
			starts = append(starts, "sharename=")
		}
	} else if len(lines) > 0 && lines[0] != "#VERSION 1" {
		return false, false
	}
	if len(lines) < len(starts) {
		return false, false
	}
	for i, start := range starts {
		if !strings.HasPrefix(lines[i], start) {
			return false, false
		}
	}
	dir := strings.Trim(strings.TrimPrefix(lines[1], "path="), " ")
	if !path.IsAbs(dir) || len(starts) > 5 && !strings.EqualFold(strings.TrimPrefix(lines[5], "sharename="), fi.Name()) {
		return false, false
	}
	onlyOwner := true
	if v := p.globals["usershareowneronly"].value; v != "" {
		onlyOwner, _ = sambaBool(v)
	}
	if sambaPath(dir) {
		switch at, err := p.fsys.Stat(path.Clean(dir)); {
		case err != nil:
		case !at.IsDir():
			return false, false
		case onlyOwner && fi.UID != 0 && at.UID != fi.UID && (at.UID != 0 || !mayMount(ctx, p.fsys, at.Path)):
			return false, false
		}
	}
	return len(starts) > 4 && strings.HasPrefix(lines[4], "guest_ok=y"), true
}

// mayMount reports whether a directory may be a mount point where nothing is mounted now: an automount, or an empty directory.
func mayMount(ctx context.Context, fsys hostfs.FS, dir string) bool {
	entries := 0
	opts := hostfs.WalkOptions{MaxEntries: 3, MaxDirEntries: 1, MaxDepth: 1, Timeout: 5 * time.Second, Prune: func(hostfs.FileInfo) bool { return true }}
	_, err := hostfs.Walk(ctx, fsys, dir, opts, func(hostfs.FileInfo) error {
		entries++
		return nil
	})
	return err != nil || entries < 2 // the directory itself is one
}
