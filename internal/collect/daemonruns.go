package collect

import (
	"cmp"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file finds the servers whose configuration is read (daemon) in what a
// command runs, also when a shell or a script puts their path together:
//
//	PREFIX=/opt/samba
//	DAEMON=$PREFIX/sbin/smbd
//	start-stop-daemon --start --exec "$DAEMON" -- $OPTIONS
//
// commandReader follows the command, and tells daemonRuns about it. Only which
// server it is counts. Its options are not kept, because a shell can put them
// together in any way.

// watchedDaemon is what has to be known of a server to find it.
type watchedDaemon struct {
	name  string
	names []string // of the program: name and the other builds
	// program returns the path of the server when a program is it, "" when it is another one.
	program func(fsys hostfs.FS, program string) string
	// startedAs reports whether a full path is that of the server.
	startedAs func(fsys hostfs.FS, name string) bool
	// serves reports whether arguments start a server, and do not only test its configuration.
	serves func(args []commandArg) bool
}

func (d *daemon[O]) watched() watchedDaemon {
	return watchedDaemon{
		name: d.name, names: append([]string{d.name}, d.builds...), program: d.program, startedAs: d.startedAs,
		serves: func(args []commandArg) bool {
			if d.parse == nil {
				return true
			}
			_, server, problem := d.parse(args)
			return server || problem != ""
		},
	}
}

var watchedDaemons = func() []watchedDaemon {
	all := []watchedDaemon{sshdDaemon.watched(), snmpdDaemon.watched(), vsftpdDaemon.watched(), namedDaemon.watched(), sambaDaemon.watched()}
	for i := range otherSSHDaemons {
		all = append(all, otherSSHDaemons[i].watched())
	}
	return all
}()

// daemonStems are the names of the servers without the d that a script can add: "$D/${1}d".
var daemonStems = func() (stems []string) {
	for _, d := range watchedDaemons {
		for _, n := range d.names {
			if stem := strings.TrimSuffix(n, "d"); stem != "name" {
				n = stem
			}
			if !slices.ContainsFunc(stems, func(has string) bool { return strings.Contains(n, has) }) {
				stems = append(stems, n)
			}
		}
	}
	return stems
}()

func hasDaemonStem(text string) bool {
	return slices.ContainsFunc(daemonStems, func(n string) bool { return strings.Contains(text, n) })
}

const (
	// The servers that have no fact of their own that says whether they are started.
	snmpdName, vsftpdName = "snmpd", "vsftpd"
	// daemonLookup is the work of finding out which server a program is, in bytes read.
	daemonLookup = 64
	// maxDaemonPrograms is how many programs unitFiles keeps that of, and where they are.
	maxDaemonPrograms = 10000
	// maxDaemonWork is the work of finding the daemons of one script, which follows each function where it is called.
	maxDaemonWork = 2 * maxCommandWork
)

// daemonRuns are the watched servers that a command runs. The keys are their
// names, so that it stays small whatever a script has.
type daemonRuns struct {
	units *unitFiles
	work  int
	// seen are the scripts and functions that are followed for the daemons only, see commandReader.aside.
	seen map[string]bool
	// started are the programs, by server: no more than two, because one that is not alone is not known.
	started map[string][]string
	// open are the servers that a program whose name is not known can be, and named those whose name is where that of
	// such a program can come from: a variable, a list, or the name of the init script.
	open, named map[string]bool
	// mentioned are those that a text has anywhere but in a comment. They count when broken is true: a text was not read to its end.
	mentioned map[string]bool
	broken    bool
	// signs is true when a text has a name of a server, or most of one, anywhere. Most scripts have none, and their functions
	// and what comes after an unterminated quote are not followed again.
	signs bool
	// unread is true when a file with settings cannot be read, and hidden when a script cannot.
	unread, hidden bool
	// given are the words of a command from variables that have options, see withOptions.
	given map[string]bool
}

func newDaemonRuns(units *unitFiles) *daemonRuns {
	return &daemonRuns{units: units, work: maxDaemonWork, seen: map[string]bool{}, started: map[string][]string{}, named: map[string]bool{}, open: map[string]bool{}, mentioned: map[string]bool{}}
}

// runs reports whether a server is run.
func (s *daemonRuns) runs(name string) bool { return s != nil && len(s.started[name]) > 0 }

// mayRun reports whether a program is run whose name is not known, and there is a sign that it is the server.
func (s *daemonRuns) mayRun(name string) bool {
	return s != nil && (s.open[name] && s.named[name] || s.broken && s.mentioned[name])
}

// starts reports whether an init script is for a server.
func (s *daemonRuns) starts(name string) bool { return s.runs(name) || s.mayRun(name) }

// program returns the path of the program of a server, "" when it is not seen. several is true when there is more than one.
func (s *daemonRuns) program(name string) (program string, several bool) {
	if s == nil || len(s.started[name]) == 0 {
		return "", false
	}
	if program = s.started[name][0]; !path.IsAbs(program) || strings.Contains(program, notKnown) {
		program = ""
	}
	return program, len(s.started[name]) > 1
}

// unknown reports whether any server can be run without a sign of it.
func (s *daemonRuns) unknown() bool {
	return s != nil && (s.hidden || s.unread && len(s.open) == len(watchedDaemons))
}

// programs returns the paths of all servers that are run.
func (s *daemonRuns) programs() []string {
	var out []string
	for _, d := range watchedDaemons {
		for _, p := range s.started[d.name] {
			if !slices.Contains(d.names, path.Base(p)) {
				p = cmp.Or(d.program(s.units.fsys, p), d.name) // of a link or a copy
			}
			if !programPath.MatchString(p) {
				p = s.units.findProgram(path.Base(p)) // the rest is not known
			}
			if programPath.MatchString(p) && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// unsure returns a server of which a check asks services.started and that may be among what is run.
func (s *daemonRuns) unsure() string {
	for _, name := range []string{snmpdName, vsftpdName} {
		if s.mayRun(name) && !s.runs(name) {
			return name
		}
	}
	return ""
}

func (s *daemonRuns) spend(n int) bool {
	if s.work -= n; s.work < 0 {
		s.breaks()
	}
	return s.work >= 0
}

// serverOf returns the server that a program is, "" for another one.
func (s *daemonRuns) serverOf(program string) *watchedDaemon {
	at, known := s.units.daemonPrograms[program]
	if !known {
		if !s.spend(daemonLookup + len(program)) {
			return nil
		}
		at = slices.IndexFunc(watchedDaemons, func(d watchedDaemon) bool { return d.program(s.units.fsys, program) != "" })
		if len(s.units.daemonPrograms) < maxDaemonPrograms {
			s.units.daemonPrograms[program] = at
		}
	}
	if at < 0 {
		return nil
	}
	return &watchedDaemons[at]
}

// run is told of each command that is run.
func (s *daemonRuns) run(words []string) {
	if s == nil {
		return
	}
	program := words[0]
	name := path.Base(program)
	switch {
	case path.Base(path.Dir(program)) == "init.d": // an init script can have the name of a server, and is read when it is known
		if strings.Contains(name, notKnown) && (len(words) == 1 || !slices.Contains(keepsStopped, words[1])) {
			s.opens(name)
		}
	case strings.Contains(name, notKnown):
		s.opens(name)
	default:
		if !strings.Contains(program, "/") && program != "" {
			program = cmp.Or(s.units.placeOf(program), program)
		}
		if d := s.serverOf(program); d != nil {
			s.add(d, program, words[1:])
			return
		}
	}
	if launched(words) != nil {
		return // commandReader follows that
	}
	for i, a := range words[1:] {
		if !s.spend(len(a) + 1) {
			return
		}
		for p := range pathsIn(a) {
			d := s.path(p)
			if d == nil {
				continue
			}
			var args []string // of the server, when its path is a word
			if p == a {
				args = words[i+2:]
			}
			s.add(d, p, args)
		}
	}
}

// serviceCommands take the names of services, which start with the options that their own scripts or units have. Those of
// OpenRC's depend() are among them.
var serviceCommands = []string{
	"service", "rc-service", "invoke-rc.d", "update-rc.d", "chkconfig", "rc-update", "initctl", "start", "stop", "restart",
	"need", "use", "want", "after", "before", "provide",
}

func startsService(program string) bool {
	return slices.Contains(serviceCommands, path.Base(program)) && (!strings.Contains(program, "/") || systemProgram(program))
}

// programName is what a program is called in a list of several.
var programName = regexp.MustCompile(`^[a-z0-9/][\w./+@:-]*[\w-]$`)

// names is told of words that a program whose name is not known can come from.
func (s *daemonRuns) names(words []string) {
	if s == nil {
		return
	}
	for _, w := range words {
		if !s.spend(len(w) + 1) {
			return
		}
		for _, d := range watchedDaemons {
			if s.hasName(d, w) {
				s.named[d.name] = true
			}
		}
	}
}

// hasName reports whether a word has the name of the program of a server, and is not the path of something else. Samba is
// also what its directories are called: /srv/samba.
func (s *daemonRuns) hasName(d watchedDaemon, word string) bool {
	base := path.Base(word)
	if !slices.Contains(d.names, base) || notPrograms.MatchString(word) {
		return false
	}
	return base != "samba" || !path.IsAbs(word) || strings.ContainsAny(word, notKnown+"$") || looksRunnable(s.units.fsys, word)
}

// startStop is what the arguments of start-stop-daemon, or of OpenRC's supervise-daemon, say.
type startStop struct {
	stops    bool     // it stops a program, or says whether it runs
	programs []string // of --exec and --startas
	args     []string // of the program: what comes after "--"
	others   []string // words before that are no options: more arguments, or the value of an option that is not known here
}

// The options of start-stop-daemon that take a value, in Debian's, OpenRC's or busybox's.
const startStopValues = "acdegIkNnOpPRrsuwx12"

var startStopLongValues = []string{
	"--chdir", "--chroot", "--chuid", "--env", "--exec", "--group", "--iosched", "--ionice", "--name", "--nicelevel", "--notify-await-timeout",
	"--notify-timeout", "--output", "--pidfile", "--ppid", "--procsched", "--retry", "--signal", "--startas", "--stderr", "--stderr-logger", "--stdout",
	"--stdout-logger", "--umask", "--user", "--wait",
}

// isStartStop reports whether a program is start-stop-daemon.
func isStartStop(program string) bool {
	name := path.Base(program)
	return name == "start-stop-daemon" || name == "supervise-daemon"
}

// startStopOf reads the arguments of start-stop-daemon. What comes after "--" is for the program. A variable that is not
// known here can leave an option without its value, so that a word like an option is never one. It stops nothing with --start.
func startStopOf(args []string) (s startStop) {
	starts, stops := false, false
	defer func() { s.stops = stops && !starts }()
	for i := 0; i < len(args); i++ {
		w := args[i]
		next := func() string {
			if i+1 == len(args) || strings.HasPrefix(args[i+1], "-") {
				return ""
			}
			i++
			return args[i]
		}
		switch {
		case w == "--":
			s.args = args[i+1:]
			return s
		case strings.HasPrefix(w, "--"):
			name, value, has := strings.Cut(w, "=")
			if !has && slices.Contains(startStopLongValues, name) {
				value = next()
			}
			starts, stops = starts || name == "--start", stops || name == "--stop" || name == "--status"
			if name == "--exec" || name == "--startas" {
				s.programs = append(s.programs, value)
			}
		case len(w) > 1 && w[0] == '-':
			for at := 1; at < len(w); at++ {
				option := w[at]
				starts, stops = starts || option == 'S', stops || option == 'K' || option == 'T'
				if strings.IndexByte(startStopValues, option) < 0 {
					continue
				}
				value := w[at+1:]
				if value == "" {
					value = next()
				}
				if option == 'x' || option == 'a' {
					s.programs = append(s.programs, value)
				}
				break
			}
		default:
			s.others = append(s.others, w)
		}
	}
	return s
}

// stopsDaemon reports whether a command is a start-stop-daemon that starts nothing.
func stopsDaemon(words []string) bool { return isStartStop(words[0]) && startStopOf(words[1:]).stops }

// launched returns the commands that start-stop-daemon starts. The program of --startas is what starts, and that of --exec
// what it is known by: a wrapper can start it.
func launched(words []string) (commands [][]string) {
	if !isStartStop(words[0]) {
		return nil
	}
	of := startStopOf(words[1:])
	if path.Base(words[0]) == "supervise-daemon" {
		of.others = of.others[min(1, len(of.others)):] // the name of the service
	}
	for _, p := range of.programs[:min(2, len(of.programs))] {
		if p != "" {
			commands = append(commands, append([]string{p}, of.args...))
			if len(of.others) > 0 {
				commands = append(commands, slices.Concat([]string{p}, of.others, of.args))
			}
		}
	}
	return commands
}

// withOptions calls f for a command. words are those of it from variables and arrays that have options. They do not say that a
// server only tests something: another branch, or a function that is not called, can have set the variable.
func (s *daemonRuns) withOptions(words []string, f func()) {
	if s != nil && len(words) > 0 && s.spend(len(s.given)+len(words)) {
		defer func(before map[string]bool) { s.given = before }(s.given)
		given := make(map[string]bool, len(s.given)+len(words))
		maps.Copy(given, s.given)
		for _, w := range words {
			given[w] = true
		}
		s.given = given
	}
	f()
}

// add adds a server, unless its arguments only make it test something.
func (s *daemonRuns) add(d *watchedDaemon, program string, words []string) {
	args := make([]commandArg, 0, min(len(words), 100))
	for _, w := range words {
		if !s.spend(len(w) + 1) {
			return
		}
		if !s.given[w] {
			args = append(args, commandArg{text: w, open: strings.Index(w, notKnown)})
		}
	}
	if has := s.started[d.name]; len(has) < 2 && !slices.Contains(has, program) && d.serves(args) {
		s.started[d.name] = append(has, program)
	}
}

// path returns the server whose program a path is, nil for any other. A path
// whose directory is not known, or depends on the working directory, has to be
// one of programs.
func (s *daemonRuns) path(p string) *watchedDaemon {
	if len(p) > maxValue || !strings.Contains(p, "/") || strings.Contains(path.Base(p), notKnown) {
		return nil
	}
	if notPrograms.MatchString(p) {
		return nil
	}
	if path.IsAbs(p) && !strings.Contains(p, notKnown) {
		if d := s.serverOf(p); d != nil && d.startedAs(s.units.fsys, p) {
			return d
		}
		return nil
	}
	if dir := path.Base(path.Dir(p)); dir != "." && dir != "bin" && dir != "sbin" && dir != "libexec" {
		return nil
	}
	return s.serverOf(p)
}

// opensAny is told of words of which any can be the program.
func (s *daemonRuns) opensAny(words string) {
	if s == nil || !s.spend(len(words)) {
		return
	}
	for w := range strings.FieldsSeq(words) {
		if strings.Contains(path.Base(w), notKnown) {
			s.opens(path.Base(w))
		}
		for _, d := range watchedDaemons {
			if s.hasName(d, w) {
				s.open[d.name], s.named[d.name] = true, true
			}
		}
	}
}

// opens is told of the name of a program that has a part which is not known.
func (s *daemonRuns) opens(name string) {
	first, _, _ := strings.Cut(name, notKnown)
	last := name[strings.LastIndex(name, notKnown)+len(notKnown):]
	for _, d := range watchedDaemons {
		if slices.ContainsFunc(d.names, func(n string) bool {
			return len(first)+len(last) <= len(n) && strings.HasPrefix(n, first) && strings.HasSuffix(n, last)
		}) {
			s.open[d.name] = true
		}
	}
}

// sets is told of the value that a variable gets, and of the one that it may have kept.
func (s *daemonRuns) sets(old, value string) {
	if s == nil || !s.spend(len(value)+1) {
		return
	}
	if words := strings.Fields(value); len(words) == 1 || !slices.ContainsFunc(words, func(w string) bool { return !programName.MatchString(w) }) {
		s.names(words) // and not a message with the word "named"
	}
	if old = firstWord(old); old == "" || old == firstWord(value) {
		return
	}
	for _, d := range watchedDaemons {
		if slices.Contains(d.names, path.Base(old)) {
			s.open[d.name], s.named[d.name] = true, true
		}
	}
}

// reads is told of the text of each script and command line of a shell.
func (s *daemonRuns) reads(text string) {
	if s == nil || !s.spend(len(text)) {
		return
	}
	s.signs = s.signs || hasDaemonStem(text)
	for line := range strings.Lines(text) {
		if first := firstWord(strings.TrimSpace(line)); strings.HasPrefix(first, "#") || first == "echo" || first == "printf" || strings.HasPrefix(first, "log_") {
			continue // a message, which can have the word "named"
		}
		before := ""
		for w := range strings.FieldsFuncSeq(withoutMessages(line), func(c rune) bool { return strings.ContainsRune(" \t\r\n\"'=:;,&|(){}<>`", c) }) {
			after := before
			if before = w; startsService(after) || slices.Contains(bystanders, after) {
				continue
			}
			for _, d := range watchedDaemons {
				if s.hasName(d, w) {
					s.mentioned[d.name] = true
				}
			}
		}
	}
}

// message is a sentence with the word "named" in the middle of it: "no directory named $APP".
var message = regexp.MustCompile(`^[A-Za-z']+([ \t]+[\w'$]+)*[ \t]+[A-Za-z]+[ \t]+named[ \t]+[^;&|/-]+$`)

// withoutMessages returns a line of a script without its quoted messages. A variable is not set to one.
func withoutMessages(line string) string {
	if !strings.Contains(line, "named") || strings.Count(line, `"`)%2 != 0 {
		return line
	}
	parts := strings.Split(line, `"`)
	for i := 1; i < len(parts); i += 2 {
		if !strings.HasSuffix(parts[i-1], "=") && message.MatchString(parts[i]) {
			parts[i] = ""
		}
	}
	return strings.Join(parts, `"`)
}

// breaks is told of a text that is not read to its end.
func (s *daemonRuns) breaks() {
	if s != nil {
		s.broken = true
	}
}

// loses is told of a file with settings that a shell reads and that cannot be read.
func (s *daemonRuns) loses() {
	if s != nil {
		s.unread = true
	}
}

// hides is told of a script that cannot be read.
func (s *daemonRuns) hides() {
	if s != nil {
		s.hidden = true
	}
}

// holds is told of the variable that says which program the init-d-script of Debian starts.
func (s *daemonRuns) holds(program string) {
	if d := s.path(program); d != nil {
		s.add(d, program, nil)
	}
}

// calls is told of the name of an init script, which can say what it starts.
func (s *daemonRuns) calls(script string) {
	for _, d := range watchedDaemons {
		if slices.Contains(strings.FieldsFunc(script, func(c rune) bool { return strings.ContainsRune("-_.0123456789", c) }), d.name) {
			s.named[d.name] = true
		}
	}
}
