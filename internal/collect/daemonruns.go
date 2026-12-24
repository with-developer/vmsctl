package collect

import (
	"cmp"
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
	// maxDaemonPrograms is how many programs unitFiles keeps that of.
	maxDaemonPrograms = 10000
	// maxDaemonWork is the work of finding the daemons of one script, which follows each function where it is called.
	maxDaemonWork = 4 * maxCommandWork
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
	if name := path.Base(program); strings.Contains(name, notKnown) {
		s.opens(name)
	} else if path.Base(path.Dir(program)) != "init.d" { // an init script has the name of its server, and is read
		if found := s.units.findProgram(program); isFile(s.units.fsys, found) {
			program = found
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
			if slices.Contains(d.names, path.Base(w)) && !notPrograms.MatchString(w) {
				s.named[d.name] = true
			}
		}
	}
}

// startStopValues are the short options of start-stop-daemon that take a value, in Debian's and in OpenRC's.
const startStopValues = "acdegIkNnOpPRrsuwx12"

// startStopOption returns the first letter among letters that is a short option in a word of start-stop-daemon, 0 for none.
// alone is true when its value is the next word.
func startStopOption(word, letters string) (option byte, alone bool) {
	if len(word) < 2 || word[0] != '-' || word[1] == '-' {
		return 0, false
	}
	for i := 1; i < len(word); i++ {
		if strings.IndexByte(letters, word[i]) >= 0 {
			return word[i], i == len(word)-1
		}
		if strings.IndexByte(startStopValues, word[i]) >= 0 {
			break // the rest is its value
		}
	}
	return 0, false
}

// stopsDaemon reports whether a word tells start-stop-daemon to stop a program, or to say whether it runs.
func stopsDaemon(word string) bool {
	option, _ := startStopOption(word, "KT")
	return option != 0 || word == "--stop" || word == "--status"
}

// launched returns the commands that the options of start-stop-daemon name. The one of --startas is what starts, and that of
// --exec what it is known by: a wrapper can start it.
func launched(words []string) (commands [][]string) {
	if name := path.Base(words[0]); name != "start-stop-daemon" && name != "supervise-daemon" {
		return nil
	}
	var programs, args []string
	for i := 1; i < len(words); i++ {
		w := words[i]
		if w == "--" {
			args = words[i+1:]
			break
		}
		option, alone := startStopOption(w, "xa")
		long, value, has := strings.Cut(w, "=")
		switch {
		case alone || !has && (w == "--exec" || w == "--startas"):
			if i++; i < len(words) {
				programs = append(programs, words[i])
			}
		case option != 0:
			programs = append(programs, w[strings.IndexByte(w, option)+1:])
		case has && (long == "--exec" || long == "--startas"):
			programs = append(programs, value)
		}
	}
	for _, p := range programs[:min(2, len(programs))] {
		commands = append(commands, append([]string{p}, args...))
	}
	return commands
}

// add adds a server, unless its arguments only make it test something.
func (s *daemonRuns) add(d *watchedDaemon, program string, words []string) {
	args := make([]commandArg, 0, min(len(words), 100))
	for _, w := range words {
		if !s.spend(len(w) + 1) {
			return
		}
		args = append(args, commandArg{text: w, open: strings.Index(w, notKnown)})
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
		for w := range strings.FieldsFuncSeq(line, func(c rune) bool { return strings.ContainsRune(" \t\r\n\"'=:;,&|(){}<>`", c) }) {
			after := before
			if before = w; startsService(after) || slices.Contains(bystanders, after) {
				continue
			}
			for _, d := range watchedDaemons {
				if slices.Contains(d.names, path.Base(w)) && !notPrograms.MatchString(w) {
					s.mentioned[d.name] = true
				}
			}
		}
	}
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
