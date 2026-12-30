package collect

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"iter"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file finds the servers that a command line of a unit runs, also through
// a shell, a script or a program that runs another one:
//
//	/bin/sh -c 'exec /usr/sbin/in.telnetd -debug 23'
//
// It looks for the servers that a check wants off (unwantedServer) only, and
// never keeps other text of the command line, which can hold a secret.

const (
	// maxCommandWork bounds the work on one command line, in bytes read. The longest known is that of kdump in Rocky Linux 9, whose
	// scripts run dracut, lsinitrd and grubby in many ways: 4.6 MiB with the packages of a server, and 13 MiB of maxDaemonWork.
	maxCommandWork = 12 << 20
	// maxUnitWork bounds that on all command lines of a unit.
	maxUnitWork = 2 * (maxCommandWork + maxDaemonWork)
	// maxCommandDepth is how many programs may run each other.
	maxCommandDepth = 32
	// scriptLookup is the work of finding out whether a program can be a script, in bytes read. One that turns out to be none is read
	// once, which is quick: a byte of it is a part of one.
	scriptLookup, noScriptBytes = 64, 16
)

// runner is how to find the program that the arguments of another one name.
type runner struct {
	values string   // the short options that have a value
	long   []string // the long options that have one as the next argument
	skip   int      // how many arguments come before the program
}

// runners are programs that run the program their arguments name.
var runners = map[string]runner{
	"chpst":        {values: "ugpnbdorstcmef/U"},
	"chroot":       {skip: 1},
	"chrt":         {values: "TPD", skip: 1},
	"command":      {},
	"daemon":       {values: "nuUFPeoOlLrMDX", long: []string{"--name", "--user", "--pidfile", "--chdir", "--output"}},
	"daemonize":    {values: "acoepuEl"},
	"dumb-init":    {values: "r"},
	"env":          {values: "uC", long: []string{"--unset", "--chdir"}},
	"exec":         {values: "a"},
	"flock":        {values: "wE", long: []string{"--wait", "--timeout", "--conflict-exit-code"}, skip: 1},
	"gosu":         {skip: 1},
	"ionice":       {values: "cnpPu", long: []string{"--class", "--classdata"}},
	"nice":         {values: "n", long: []string{"--adjustment"}},
	"nohup":        {},
	"nsenter":      {values: "tSG", long: []string{"--target", "--setuid", "--setgid"}},
	"prlimit":      {},
	"runuser":      {values: "ugGsw", long: []string{"--user", "--group", "--supp-group", "--shell"}},
	"s6-setuidgid": {skip: 1},
	"setarch":      {},
	"setpriv":      {long: []string{"--ruid", "--euid", "--rgid", "--egid", "--reuid", "--regid", "--groups", "--inh-caps", "--ambient-caps", "--bounding-set", "--securebits", "--pdeathsig", "--selinux-label", "--apparmor-profile", "--ptracer"}},
	"setsid":       {},
	"setuidgid":    {skip: 1},
	"softlimit":    {values: "acdflmnoprst"},
	"start_daemon": {values: "np"}, // of the LSB
	"startproc":    {values: "gilnpstTu"},
	"stdbuf":       {values: "ioe", long: []string{"--input", "--output", "--error"}},
	"strace":       {values: "aeopsuEbIOPSXU"},
	"su-exec":      {skip: 1},
	"sudo":         {values: "ughpCrtTUDR", long: []string{"--user", "--group", "--host", "--prompt", "--chdir", "--chroot", "--role", "--type"}},
	"systemd-run":  {values: "upEMHt", long: []string{"--unit", "--property", "--setenv", "--machine", "--host", "--description", "--slice", "--uid", "--gid", "--working-directory", "--service-type"}},
	"taskset":      {skip: 1},
	"time":         {values: "fo"},
	"timeout":      {values: "ks", long: []string{"--kill-after", "--signal"}, skip: 1},
	"tini":         {values: "pe"},
	"unshare":      {values: "SGRw", long: []string{"--setuid", "--setgid", "--root", "--wd", "--map-user", "--map-group"}},
	"catatonit":    {},
	"fakeroot":     {},
}

// shells run the command of -c, or a script.
var shells = []string{"sh", "bash", "dash", "ash", "ksh", "mksh", "zsh", "rbash"}

// bystanders are programs that may name a server without starting it.
var bystanders = []string{
	"[", "[[", "test", "true", "false", ":", "echo", "printf", "logger", "trap", "type", "which", "hash", "cd",
	"kill", "killall", "pkill", "pgrep", "pidof", "pidofproc", "killproc", "status", "checkproc",
	"ls", "stat", "rm", "cp", "mv", "ln", "cat", "grep", "chmod", "chown", "chgrp", "touch", "mkdir", "install",
	"setcap", "getcap", "restorecon", "chcon", "apparmor_parser", "dpkg", "dpkg-query", "rpm", "systemctl",
}

// fileTools are more of them. They count only where the system has them: another program can have such a name.
var fileTools = []string{"file", "ldd", "md5sum", "sha1sum", "sha256sum", "sha512sum", "cksum", "cmp", "diff", "wc", "strings"}

// commandWords are the words of the shell that come before a command.
var commandWords = []string{"if", "then", "elif", "else", "fi", "while", "until", "do", "done", "{", "}", "!", "esac"}

var (
	shellSets    = regexp.MustCompile(`(?s)^([A-Za-z_]\w*)\+?=(.*)$`)
	shellName    = regexp.MustCompile(`[A-Za-z_]\w*`)
	variableName = regexp.MustCompile(`^\$[A-Za-z_]\w*`)
	// systemdVariable is one that systemd fills in, with a value that is not known.
	systemdVariable  = regexp.MustCompile(`\$\{\w+\}`)
	systemdSpecifier = regexp.MustCompile(`%.`)
	// whichProgram is a command that prints the path of a program.
	whichProgram = regexp.MustCompile(`^\s*(?:command\s+-v|which|type\s+-p)\s+([\w./-]+)\s*(?:2>\s*/dev/null\s*)?$`)
)

// commandReader follows what a command line runs.
type commandReader struct {
	units *unitFiles
	// env looks up a variable of the environment.
	env func(name string) (string, varState)
	// vars are the variables that the shell has set, lost those that it set to
	// something that is not known. One can have a part that is notKnown.
	vars map[string]string
	lost map[string]bool
	// sourced is true after the shell read a file that may set any variable.
	sourced bool
	// params are $0, $1 and so on.
	params []string
	// paramsSet is true when "set" gave them, which can be in another branch.
	paramsSet bool
	// branch is true for a command that may not run: a part of an if, a loop
	// or a case, or one behind && or ||.
	branch bool
	// dir is the working directory, "" when it is not known.
	dir  string
	work int
	// reading are the files that are being read, which can run themselves again,
	// and seen the scripts that were read, with what they were run with.
	reading []string
	seen    map[string]bool
	// depends gets each command instead when it is set, to read what a script
	// of OpenRC says of other services. See openrcReader. With every, a variable
	// keeps all values that it gets, because the functions of a script can run
	// in any order, or not at all.
	depends func(words []string, branch bool)
	every   bool
	// loops are the words that the loops of the text go over, for depends.
	loops []string
	// daemons is told of what runs, when it is set. functions are those of the script and of the files that it reads.
	daemons   *daemonRuns
	functions map[string]shellFunction
	words     []string // see array
	// strict is true when a program of the command line in a folder that is not known is not known either. In a script this
	// is common, and says little.
	strict bool
	// unread is true after a file that the script reads was not read then.
	unread bool

	// servers are the servers it runs, with their paths. unknown is true when
	// it runs a program that is not known.
	servers []string
	unknown bool
}

// serversOf returns the servers that the start commands of a unit run which a
// check wants off. of is the command that runs each. unknown are the lines of
// commands whose program is not known.
//
// It keeps which daemons each command runs, for runsOf.
func (u *unitFiles) serversOf(unit string) (servers []string, of []int, unknown []string) {
	s, unit := u.load(unit), u.canonical(unit)
	runs := make([]*daemonRuns, 0, len(s.pre)+len(s.exec)+len(s.post))
	defer func() { u.daemonRuns[unit] = runs }()
	dir, known := expandSpecifiers(cmp.Or(s.dir, "/"), unit)
	if !known || !path.IsAbs(dir) { // ~ is the home of the user
		dir = ""
	}
	left := maxUnitWork
	for i, c := range slices.Concat(s.pre, s.exec, s.post) {
		if runs = append(runs, newDaemonRuns(u)); c.invalid {
			continue // systemd does not run it
		}
		runs[i].work = min(maxDaemonWork, left)
		r := &commandReader{units: u, vars: map[string]string{}, lost: map[string]bool{}, dir: dir, work: min(maxCommandWork, left), daemons: runs[i]}
		before := r.work + runs[i].work
		r.env = func(name string) (string, varState) {
			e, state := u.variable(s, unit, name)
			return e.value, state
		}
		start := u.startCommand(s, unit, c)
		words := []string{start.program}
		if program, known := expandSpecifiers(c.program, unit); !known {
			words[0] = systemdSpecifier.ReplaceAllLiteralString(program, notKnown)
		}
		for _, a := range start.args {
			if a.open >= 0 {
				a.text = systemdVariable.ReplaceAllLiteralString(a.text, notKnown)
				if strings.HasPrefix(a.text[min(a.open, len(a.text)):], "%") {
					a.text = systemdSpecifier.ReplaceAllLiteralString(a.text, notKnown)
				}
			}
			words = append(words, a.text)
		}
		switch {
		case start.args == nil && start.problem != "" && len(c.words) > 0:
			r.unknown = true // too long
			r.daemons.breaks()
		case c.shell:
			r.shell(strings.Join(words, " "), nil, 0)
		default:
			r.run(words, 0)
		}
		if runs[i].broken && left < maxCommandWork+maxDaemonWork {
			runs[i].hides() // the commands before it took what it needs
		}
		left = max(left-before+r.work+runs[i].work, 0)
		for _, p := range r.servers {
			if !slices.Contains(servers, p) {
				servers, of = append(servers, p), append(of, i-len(s.pre))
			}
		}
		if r.unknown {
			unknown = append(unknown, c.source)
		}
	}
	return servers, of, unknown
}

// runsOf returns which daemons each command of a unit runs, in the order of commands.
func (u *unitFiles) runsOf(unit string) []*daemonRuns {
	unit = u.canonical(unit)
	if _, ok := u.daemonRuns[unit]; !ok {
		u.serversOf(unit)
	}
	return u.daemonRuns[unit]
}

// spend counts work, and reports whether there may be more.
func (r *commandReader) spend(n, depth int) bool {
	if r.units.ctx.Err() != nil {
		r.work = -1
		r.daemons.hides()
	}
	if r.work -= n + 1; r.work < 0 || depth > maxCommandDepth {
		r.unknown = true
		r.daemons.breaks()
		return false
	}
	return true
}

// add adds a server by the path or the name that a command has.
func (r *commandReader) add(program string) {
	if !path.IsAbs(program) && slices.ContainsFunc(r.servers, func(s string) bool { return path.Base(s) == path.Base(program) }) {
		return
	}
	program = r.units.findProgram(program)
	if !programPath.MatchString(program) {
		program = r.units.findProgram(path.Base(program))
	}
	if server := r.linked(program); server != "" {
		program = server
	}
	if !slices.Contains(r.servers, program) {
		r.servers = append(r.servers, program)
	}
}

// mentions adds the servers that the arguments of another program name with
// their full path, as "socat TCP-LISTEN:23 EXEC:/usr/sbin/in.telnetd" does.
func (r *commandReader) mentions(args []string) {
	for _, a := range args {
		if !r.spend(len(a), 0) {
			return
		}
		for p := range pathsIn(a) {
			if path.IsAbs(p) && unwantedServer.MatchString(path.Base(p)) && !notPrograms.MatchString(p) && looksRunnable(r.units.fsys, p) {
				r.add(p)
			}
		}
	}
}

// pathsIn returns the parts of an argument that can be a path. A URL has none: it can have a password or a token.
func pathsIn(arg string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for word := range strings.FieldsFuncSeq(arg, func(c rune) bool { return strings.ContainsRune(" \t\r\n\"'`;|<>()", c) }) {
			if strings.Contains(word, "://") {
				continue
			}
			for p := range strings.FieldsFuncSeq(word, func(c rune) bool { return strings.ContainsRune("=:,&", c) }) {
				if !yield(p) {
					return
				}
			}
		}
	}
}

// looksRunnable reports whether a path is that of a program, and not of a
// directory or a file with the same name. One that is missing is judged by its
// directory.
func looksRunnable(fsys hostfs.FS, name string) bool {
	if fi, err := fsys.Stat(name); err == nil {
		return fi.IsRegular() && fi.Mode&0o111 != 0
	}
	return slices.Contains([]string{"sbin", "bin", "libexec"}, path.Base(path.Dir(name)))
}

// run follows a command: a program and its arguments. The words are as the
// program gets them, except that they can have notKnown.
func (r *commandReader) run(words []string, depth int) {
	if len(words) == 0 || !r.spend(len(words), depth) {
		return
	}
	if r.depends != nil {
		r.depends(words, r.branch)
		return
	}
	name, args := path.Base(words[0]), words[1:]
	known, runs := runners[name]
	elsewhere := strings.Contains(words[0], "/") && !systemProgram(words[0]) // where a program with the name of a tool can be a script
	stands := slices.Contains(bystanders, name) || slices.Contains(fileTools, name) && (!elsewhere || strings.Contains(words[0], notKnown)) ||
		stopsDaemon(words) || looksUp(words)
	if f, ok := r.functions[words[0]]; ok {
		r.call(f, words, depth)
	} else if startsService(words[0]) || path.Base(path.Dir(words[0])) == "init.d" && len(args) > 0 && slices.Contains(keepsStopped, args[0]) {
		defer func(d *daemonRuns) { r.daemons = d }(r.daemons)
		r.daemons = nil // /sbin/service is a script
	} else if !stands {
		r.daemons.run(words)
	}
	if !stands {
		for _, of := range launched(words) {
			r.run(of, depth+1)
		}
	}
	if server := r.linked(words[0]); server != "" {
		r.add(server)
		return
	}
	if (stands || runs) && elsewhere {
		r.script(words[0], args, false, depth+1)
	}
	switch {
	case strings.Contains(name, notKnown):
		r.unknown = true
		r.mentions(args)
	case unwantedServer.MatchString(name):
		r.add(words[0])
	case slices.Contains(shells, name):
		r.runShell(args, depth)
	case strings.HasPrefix(name, "busybox"), name == "toybox":
		r.run(args, depth+1)
		r.script(words[0], args, false, depth+1) // busybox.sh is none
	case stands:
		if elsewhere && slices.Contains(fileTools, name) {
			r.mentions(args) // the directory is not known
		}
	case name == "su", name == "runuser" && !slices.ContainsFunc(args, func(a string) bool { return a == "-u" || strings.HasPrefix(a, "--user") }):
		commands, params := suCommands(args)
		for _, c := range commands {
			r.shell(c, params, depth+1)
		}
		if len(commands) == 0 {
			r.mentions(args)
			r.runShell(params, depth)
		}
	case name == "ip":
		if i := slices.Index(args, "exec"); i >= 0 && i+2 < len(args) {
			r.run(args[i+2:], depth+1)
		}
	case runs:
		r.runNamed(name, known, args, depth)
	default:
		r.mentions(args)
		program := words[0]
		if r.strict && len(r.reading) == 0 && strings.Contains(program, "/") {
			_, known := r.file(program)
			r.unknown = r.unknown || !known
		}
		if !strings.Contains(program, "/") {
			program = r.units.findProgram(program)
		}
		r.script(program, args, false, depth+1)
	}
}

// keepsStopped are what an init script is told to do with a server without starting it.
var keepsStopped = []string{"stop", "force-stop", "status", "reload", "try-restart", "condrestart", "rotate"}

// saysStop reports whether a value has such a word, or tells start-stop-daemon to stop.
func saysStop(value string) bool {
	words := strings.Fields(value)
	return slices.ContainsFunc(words, func(w string) bool { return slices.Contains(keepsStopped, w) }) || startStopOf(words).stops
}

var (
	stopAction = regexp.MustCompile(`(^|[ \t\r\n])(?:` + strings.Join(keepsStopped, "|") + `)($|[ \t\r\n;&|])`)
	stopOption = regexp.MustCompile(`(^|[ \t\r\n])(?:--stop|--status|-[A-Za-z]*[KT][A-Za-z]*)($|[ \t\r\n])`)
)

// withoutStop returns the value of a variable for a command without what tells a script or start-stop-daemon to stop a server.
// Another branch, or a function that is not called, can have set the variable: "A=start; [ $1 = stop ] && A=stop; $SCRIPT $A".
// words are those before it in the command, and begins is false when it is in the middle of a word.
func withoutStop(value string, words []string, begins bool) string {
	first := words[:min(len(words), 16)]
	if strings.Contains(value, "start-stop-daemon") || slices.ContainsFunc(first, isStartStop) {
		value = stopOption.ReplaceAllString(value, "${1}"+notKnown+"${2}")
	}
	program := 0 // which can be a function called stop
	if !begins || !slices.ContainsFunc(first, func(w string) bool { return !slices.Contains(commandWords, w) && !shellSets.MatchString(w) }) {
		if program = strings.IndexAny(value, " \t\r\n"); program < 0 {
			return value
		}
	}
	return value[:program] + stopAction.ReplaceAllString(value[program:], "${1}"+notKnown+"${2}")
}

// suCommands returns the commands that su and runuser give to a shell, as getopt reads their options: "-c X", "-cX", "-lc X",
// "--command X" and "--command=X", also with a shorter name. params are the words after the user, which the shell gets too.
func suCommands(args []string) (commands, params []string) {
	begins := func(long string, names ...string) bool {
		return slices.ContainsFunc(names, func(name string) bool { return len(long) > 1 && strings.HasPrefix(name, long) })
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		value, has, is := "", false, false
		if a == "--" {
			params = append(params, args[i+1:]...)
			break
		}
		if long, ok := strings.CutPrefix(a, "--"); ok {
			long, value, has = strings.Cut(long, "=")
			if is = long == "c" || begins(long, "command", "session-command"); !is && !has && begins(long, "group", "supp-group", "shell", "whitelist-environment") {
				i++
			}
		} else if a == "-" || !strings.HasPrefix(a, "-") {
			if a != "-" || len(params) > 0 {
				params = append(params, a)
			}
		} else if at := strings.IndexAny(a, "cgGsuw"); at > 0 { // the first option with a value
			is, value = a[at] == 'c', a[at+1:]
			if has = value != ""; !is && !has {
				i++
			}
		}
		if is && !has && i+1 < len(args) {
			i++
			value, has = args[i], true
		}
		if is && has && value != "" {
			commands = append(commands, value)
		}
	}
	return commands, params[min(1, len(params)):]
}

// looksUp reports whether words are "command -v X", which runs nothing.
func looksUp(words []string) bool {
	return words[0] == "command" && len(words) > 1 && strings.HasPrefix(words[1], "-") && strings.ContainsAny(words[1], "vV")
}

// linked returns the server that a program is a link to under another name, ""
// for any other program. A link called cmsd is followed too: XRootD has a cmsd,
// which services.no-rpc allows, and the link can be to the rpc.cmsd of CDE.
func (r *commandReader) linked(program string) string {
	if name := path.Base(program); name != "cmsd" && unwantedServer.MatchString(name) || strings.Contains(program, notKnown) {
		return ""
	}
	p, ok := r.file(r.units.findProgram(program))
	if !ok {
		return ""
	}
	server, known := r.units.links[p]
	if !known {
		server = linkedServer(r.units.fsys, p)
		if len(p) <= maxValue && len(r.units.links) < maxDaemonPrograms {
			r.units.links[p] = server
		}
	}
	return server
}

func linkedServer(fsys hostfs.FS, p string) (server string) {
	for range 8 { // links to links
		target, err := fsys.ReadLink(p)
		if err != nil {
			break
		}
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(p), target)
		}
		if p = path.Clean(target); unwantedServer.MatchString(path.Base(p)) {
			server = p
			if path.Base(p) != "cmsd" {
				break
			}
		}
	}
	return server
}

// runNamed follows the program that the arguments of a runner name.
func (r *commandReader) runNamed(name string, of runner, args []string, depth int) {
	var sets []string
	i := 0
	for ; i < len(args); i++ {
		a := args[i]
		switch {
		case name == "env" && (a == "-S" || a == "--split-string") && i+1 < len(args):
			r.shell(strings.Join(args[i+1:], " "), nil, depth+1)
			return
		case name == "env" && (strings.HasPrefix(a, "-S") || strings.HasPrefix(a, "--split-string=")):
			r.shell(strings.TrimPrefix(strings.TrimPrefix(a, "--split-string="), "-S")+" "+strings.Join(args[i+1:], " "), nil, depth+1)
			return
		case a == "--":
			i++
		case strings.HasPrefix(a, "--"):
			if slices.Contains(of.long, a) {
				i++
			}
			continue
		case strings.HasPrefix(a, "-") && a != "-":
			// The first option with a value takes the rest of the word, or the next one.
			if at := strings.IndexAny(a[1:], of.values); of.values != "" && at >= 0 && at == len(a)-2 {
				i++
			}
			continue
		case name == "env" && shellSets.MatchString(a):
			sets = append(sets, a)
			continue
		}
		break
	}
	if i += of.skip; i < len(args) {
		if name == "flock" && (args[i] == "-c" || args[i] == "--command") && i+1 < len(args) {
			r.shell(args[i+1], nil, depth+1)
			return
		}
		r.with(sets, func() { r.run(args[i:], depth+1) })
	}
	r.mentions(args) // also behind an option that is not known here
}

// runShell follows the command of a shell's -c, or its script.
func (r *commandReader) runShell(args []string, depth int) {
	command := false
	i := 0
	for ; i < len(args) && len(args[i]) > 1 && (args[i][0] == '-' || args[i][0] == '+'); i++ {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if a == "--rcfile" || a == "--init-file" {
			i++
		}
		if a[1] == '-' {
			continue
		}
		command = command || strings.Contains(a, "c")
		i += strings.Count(strings.ToLower(a), "o") // -o pipefail
	}
	switch {
	case i >= len(args):
	case command:
		r.shell(args[i], args[i+1:], depth+1)
	default:
		r.mentions(args[i+1:])
		file := args[i]
		if p, ok := r.file(file); ok && !strings.Contains(file, "/") && !isFile(r.units.fsys, p) {
			file = r.units.findProgram(file) // as bash does
		}
		r.script(file, args[i+1:], true, depth+1)
	}
}

// file returns the full path of a file, if it is known.
func (r *commandReader) file(name string) (string, bool) {
	if !path.IsAbs(name) {
		if r.dir == "" {
			return "", false
		}
		name = path.Join(r.dir, name)
	}
	return path.Clean(name), !strings.Contains(name, notKnown)
}

// script looks for servers in a script, with these arguments. Whether it runs
// something that is not known is not told: only what it names. shell is true for
// the file that a shell is told to run.
func (r *commandReader) script(file string, args []string, shell bool, depth int) {
	place, ok, lost := r.scriptFile(file, shell)
	if !r.spend(scriptLookup, depth) {
		return
	}
	text := ""
	if ok {
		// What it is run with is put together for a script only: that is all variables, and most programs are none.
		key := ""
		if slices.Contains(r.reading, file) {
			// "$0 stop" in a script: what matters is the first argument, and the others can grow.
			key = fmt.Sprint(r.daemons == nil, file, args[:min(1, len(args))])
		} else {
			key = fmt.Sprint(r.daemons == nil, file, args, r.dir, r.vars, r.lost)
		}
		if !r.spend(len(key), depth) || r.seen[key] {
			return
		}
		if text, ok, lost = r.readScript(place, shell); ok {
			if r.seen == nil {
				r.seen = map[string]bool{}
			}
			r.seen[key] = true
		}
	}
	if !ok {
		switch {
		case lost && (shell || !systemProgram(file)), shell && !path.IsAbs(file) && r.dir == "" && len(r.reading) == 0:
			r.daemons.hides()
		case shell && strings.Contains(file, notKnown):
			r.daemons.breaks()
		}
		return
	}
	of := &commandReader{units: r.units, vars: map[string]string{}, lost: map[string]bool{}, dir: r.dir, work: r.work, servers: r.servers, seen: r.seen, reading: append(slices.Clip(r.reading), file), daemons: r.daemons, functions: functionsOf(file, text)}
	of.env = func(name string) (string, varState) {
		if v, ok := r.vars[name]; ok {
			return v, varSet
		}
		if r.lost[name] {
			return "", varUnknown
		}
		return r.env(name)
	}
	of.read(text, append([]string{file}, args...), depth)
	r.work, r.servers = of.work, of.servers
	r.unknown = r.unknown || r.work < 0
}

// scriptText reads a script. lost is true for a file that is there and cannot be read, or is too long for a script.
func (r *commandReader) scriptText(file string, shell bool) (text string, ok, lost bool) {
	if file, ok, lost = r.scriptFile(file, shell); !ok {
		return "", false, lost
	}
	return r.readScript(file, shell)
}

// scriptFile returns the full path of a file that can be a script. lost is as in scriptText.
func (r *commandReader) scriptFile(file string, shell bool) (place string, ok, lost bool) {
	file, ok = r.file(file)
	if !ok {
		r.unknown = r.unknown || shell
		return "", false, false
	}
	if !shell && r.units.noScripts[file] {
		return "", false, false
	}
	fi, err := r.units.fsys.Stat(file)
	switch {
	case err != nil:
		lost = !hostfs.IsMissing(err)
		r.unknown = r.unknown || shell && lost
		return "", false, lost
	case !fi.IsRegular():
		return "", false, false
	case fi.Size > maxScript:
		r.unknown = r.unknown || shell // or else it is no script
		return "", false, shell
	}
	return file, true, false
}

// readScript returns the text of a file from scriptFile. lost is as in scriptText.
func (r *commandReader) readScript(file string, shell bool) (text string, ok, lost bool) {
	data, err := r.units.fsys.ReadFile(file)
	if err != nil {
		r.unknown = r.unknown || shell
		return "", false, true
	}
	if !shell && !isShellScript(string(data)) {
		r.units.noScripts[file] = true // to read each program once only
		r.spend(len(data)/noScriptBytes, 0)
		return "", false, false
	}
	return string(data), r.spend(len(data), 0), false
}

// isShellScript reports whether the first line of a file names a shell.
func isShellScript(text string) bool {
	if !strings.HasPrefix(text, "#!") {
		return false
	}
	first, _, _ := strings.Cut(text, "\n")
	words := strings.FieldsFunc(first, func(c rune) bool { return strings.ContainsRune("#!/ \t\r", c) })
	return slices.ContainsFunc(words, func(w string) bool { return slices.Contains(shells, w) })
}

// shellFunction is a function of a shell: its text from the body on, and where that is.
type shellFunction struct {
	text, place string
	body        *functionBody
}

// functionBody is what call reads of a function each time it is called, found once: a script can call one thousands of times.
type functionBody struct {
	text  string // up to the end of the function
	names []string
	found bool // names has all of them
}

// keptNames is how many names functionBody keeps. The body of a function that does not end is the rest of the script, so that the names of
// many of them would take far more memory than the script: those of a longer body are looked for each time.
const keptNames = 256

// bodyOf returns the text of the function up to its end.
func (f shellFunction) bodyOf() string {
	if f.body.text == "" {
		f.body.text = f.text
		if end := closing(f.text, '{', '}'); end >= 0 {
			f.body.text = f.text[:end]
		}
	}
	return f.body.text
}

// names returns what can be the name of a variable in the body, each as often as it is there.
func (f shellFunction) names() []string {
	if f.body.found {
		return f.body.names
	}
	names := shellName.FindAllString(f.bodyOf(), -1)
	if len(names) <= keptNames {
		f.body.names, f.body.found = names, true
	}
	return names
}

// functionStart is the beginning of a function of a shell.
var functionStart = regexp.MustCompile(`(?m)^[ \t]*(?:function[ \t]+([\w.-]+)|([\w.-]+)[ \t]*\([ \t]*\))`)

// functionsOf returns the functions of a script by name.
func functionsOf(file, text string) map[string]shellFunction {
	all := map[string]shellFunction{}
	for _, m := range functionStart.FindAllStringSubmatchIndex(text, 1000) {
		name := max(m[2], m[4]) // -1 for the other form
		all[text[name:max(m[3], m[5])]] = shellFunction{text: text[m[1]:], place: file + ":" + strconv.Itoa(m[1]), body: &functionBody{}}
	}
	return all
}

// call follows a function where it is called, for the daemons that it runs with its arguments and the variables that are set
// by then:
//
//	launch() { "$DIR/sbin/$1" -D; }
//	DIR=/opt/samba
//	launch smbd
//
// read follows the text of each function where it is, for the other servers.
func (r *commandReader) call(f shellFunction, words []string, depth int) {
	if r.daemons == nil || !r.daemons.signs || r.daemons.work < 0 {
		return
	}
	text := f.bodyOf()
	key := strings.Builder{}
	key.WriteString(f.place + " " + strings.Join(words, " "))
	if !r.daemons.spend(len(text) + key.Len()) {
		return
	}
	for _, name := range f.names() {
		if v, ok := r.vars[name]; ok {
			if !r.daemons.spend(len(name) + len(v) + 2) {
				return
			}
			key.WriteString("\x00" + name + "=" + v)
		}
	}
	if r.daemons.seen[key.String()] {
		return
	}
	r.daemons.seen[key.String()] = true
	for name, v := range r.aside(text, words, depth+1) {
		if old, ok := r.vars[name]; (!ok || old != v) && hasDaemonStem(v) {
			r.setInBranch(name, v)
		}
	}
}

// aside follows a text for the daemons that it runs only: nothing else changes, and the work is that of the daemons. What is
// read here is not seen: it is read again where the script runs it, for the other servers. vars are the variables after it.
func (r *commandReader) aside(text string, params []string, depth int) (vars map[string]string) {
	if r.daemons == nil || !r.daemons.signs || !r.daemons.spend(len(r.vars)+len(r.lost)) {
		return nil
	}
	of := &commandReader{units: r.units, env: r.env, vars: maps.Clone(r.vars), lost: maps.Clone(r.lost), sourced: r.sourced, dir: r.dir, work: r.daemons.work, seen: r.daemons.seen,
		reading: r.reading, daemons: r.daemons, functions: r.functions}
	of.shell(text, params, depth)
	r.daemons.work = min(of.work, r.daemons.work)
	return of.vars
}

// lostIn is told where a shell's text has something without an end, which can be something that is not known here. What
// comes after the line is followed on its own.
func (r *commandReader) lostIn(rest string, depth int) {
	r.unknown = true
	if _, rest, ok := strings.Cut(rest, "\n"); ok {
		r.aside(rest, r.params, depth+1)
	}
}

// read looks for servers in the text of a script: as a shell reads it, and line
// by line, because a construct that is not known here can hide what follows it.
func (r *commandReader) read(text string, params []string, depth int) {
	vars := map[string]string{}
	for _, m := range shellName.FindAllString(text, 1000) {
		if value, state := r.env(m); state == varSet {
			vars[m] = value
		}
	}
	for _, p := range scanScript(text, vars).servers {
		r.add(p)
	}
	r.shell(text, params, depth)
}

// ifsWord is the value of IFS, when it has one.
var ifsWord = regexp.MustCompile(`^\$(?:IFS|\{IFS(?::?-(?s:.*))?\})$`)

// value fills in the variables of $NAME or ${...}.
func (r *commandReader) value(word string) string {
	if ifs := r.vars["IFS"]; ifs != "" && ifsWord.MatchString(word) {
		return ifs // "exec${IFS}/x" is two words; expandShell takes spaces off the ends
	}
	vars := map[string]string{}
	for _, name := range shellName.FindAllString(word, -1) {
		if v, ok := r.vars[name]; ok {
			vars[name] = v
		} else if !r.lost[name] {
			if v, state := r.env(name); state == varSet || state == varUnset && !r.sourced {
				vars[name] = v
			}
		}
	}
	return expandShell(word, vars, 0)
}

// shellDefault is a variable that gets a value when it has none.
var shellDefault = regexp.MustCompile(`^\$\{(\w+):?=((?s:.*))\}$`)

// valueOr is value for ${...}, which can set the variable.
func (r *commandReader) valueOr(word string) string {
	m := shellDefault.FindStringSubmatch(word)
	if m == nil {
		return r.value(word)
	}
	value := r.value("${" + m[1] + ":-" + m[2] + "}")
	r.assign(m[1], value)
	return value
}

func (r *commandReader) set(name, value string) {
	delete(r.lost, name)
	r.vars[name] = value
}

func (r *commandReader) lose(name string) {
	delete(r.vars, name)
	delete(r.vars, name+arrayKey)
	r.lost[name] = true
}

// assign follows an assignment of the shell.
func (r *commandReader) assign(name, value string) {
	if r.branch || r.every {
		r.daemons.sets(r.vars[name], value)
		r.setInBranch(name, value)
	} else {
		r.daemons.sets("", value)
		r.set(name, value)
	}
}

// setInBranch sets a variable that may also keep the value it has: of the two,
// it gets the one that says more about a server.
func (r *commandReader) setInBranch(name, value string) {
	old := r.value("${" + name + "}")
	server := func(v string) bool { return unwantedServer.MatchString(path.Base(firstWord(v))) }
	open := func(v string) bool { return strings.Contains(firstWord(v), notKnown) }
	switch {
	case r.depends != nil: // it can be a list of services
		if old == "" || value == old || !r.spend(len(old)+len(value), 0) {
			break
		}
		has := strings.Fields(old)
		for _, w := range strings.Fields(value) {
			if !slices.Contains(has, w) {
				has = append(has, w)
			}
		}
		if value = strings.Join(has, " "); len(value) > maxValue {
			value = notKnown
		}
	case server(old) && !server(value):
		r.unknown = r.unknown || open(value)
		value = old
	case server(value):
		r.unknown = r.unknown || open(old) || server(old) && path.Base(firstWord(old)) != path.Base(firstWord(value))
	case open(old), old != "" && saysStop(value) && !saysStop(old) && (hasDaemonStem(old) || !hasDaemonStem(value)):
		value = old
	}
	r.set(name, value)
}

// shell follows the commands of a shell's text. params are $0, $1 and so on.
func (r *commandReader) shell(text string, params []string, depth int) {
	if !r.spend(len(text), depth) {
		return
	}
	r.daemons.reads(text)
	defer func(params []string, branch, set bool) { r.params, r.branch, r.paramsSet = params, branch, set }(r.params, r.branch, r.paramsSet)
	r.params = params
	var words []string
	lead := true           // only words of the shell came before in the command
	behind := false        // the command is behind && or ||
	levels := 0            // of if and loops
	var documents []string // the ends of the here-documents that follow the line
	document := false      // the next word is one
	fed := false           // a shell can get such a document
	var word strings.Builder
	in := false        // a word
	var given []string // words of the command from variables that have options
	numbers := 0       // where ((...)) ends
	target := false    // the next word is the file of a redirection
	parens, cases := 0, 0
	endWord := func() {
		if in && !target {
			w := word.String()
			if lead {
				switch w {
				case "case":
					cases++
				case "esac":
					cases = max(cases-1, 0)
				case "if", "while", "until", "for", "select":
					levels++
				case "fi", "done":
					levels = max(levels-1, 0)
				}
				lead = slices.Contains(commandWords, w)
			}
			words = append(words, w)
		}
		if in {
			if document {
				documents = append(documents, word.String())
			}
			target, document = false, false
		}
		in = false
		word.Reset()
	}
	endCommand := func() {
		endWord()
		fed = fed || len(documents) > 0 && slices.ContainsFunc(words, func(w string) bool {
			return slices.Contains(shells, path.Base(w)) || path.Base(w) == "su" || path.Base(w) == "runuser"
		})
		if len(words) > 0 {
			r.branch = behind || levels > 0 || cases > 0
			r.daemons.withOptions(given, func() { r.simple(words, depth) })
		}
		words, target, document, lead, behind, given = nil, false, false, true, false, nil
	}
	put := func(value string, quoted bool) {
		if !r.spend(len(value), depth) {
			return
		}
		if quoted {
			in = true
			word.WriteString(value)
			return
		}
		for i, f := range strings.FieldsFunc(value, isBlank) {
			if i > 0 || isBlank(rune(value[0])) {
				endWord()
			}
			in = true
			word.WriteString(f)
		}
		if value != "" && isBlank(rune(value[len(value)-1])) {
			endWord()
		}
	}
	variable := func(value string, quoted bool) {
		if fields := strings.Fields(value); r.daemons != nil && slices.ContainsFunc(fields, func(w string) bool { return w[0] == '-' }) {
			given = append(append(given, fields...), value) // which is one word in quotes
		}
		if r.depends == nil {
			before := word.String()
			value = withoutStop(value, words, before == "" || strings.IndexByte(" \t\r\n'\"", before[len(before)-1]) >= 0)
		}
		put(value, quoted)
	}
	// dollar expands what a $ or a ` starts, and returns where it ends.
	dollar := func(i int, quoted bool) int {
		of := put // of a parameter
		if r.paramsSet {
			of = variable
		}
		rest := text[i:]
		var inner string
		var end int
		switch {
		case rest[0] == '`':
			if end = strings.IndexByte(rest[1:], '`'); end >= 0 {
				inner, end = rest[1:1+end], end+1
			}
		case strings.HasPrefix(rest, "$("):
			end = r.closing(rest[1:], '(', ')', depth)
			if strings.HasPrefix(rest, "$((") {
				at := end
				if end < 0 {
					at = strings.Index(rest, "))")
				} else if rest[end] != ')' { // $((a); b)
					at = -1
				}
				if at >= 0 {
					put(notKnown, true)
					return i + at + 1
				}
			}
			if end >= 0 {
				inner, end = rest[2:1+end], end+1
			}
		case strings.HasPrefix(rest, "$["): // $((...)) of old
			if end = r.closing(rest[1:], '[', ']', depth); end >= 0 {
				put(notKnown, true)
				return i + end + 1
			}
			put("$", true)
			return i
		case strings.HasPrefix(rest, "${"):
			if end = closing(rest[1:], '{', '}'); end >= 0 {
				if m := arrayWords.FindStringSubmatch(rest[:end+2]); m != nil && r.vars[m[1]+arrayKey] != "" {
					value := r.vars[m[1]+arrayKey]
					if r.lost[m[1]+arrayKey] && (len(words) == 0 || words[0] != "for" && !slices.Contains(bystanders, words[0])) {
						r.daemons.opensAny(value)
					}
					before := word.String()
					variable(value, quoted && (strings.HasSuffix(m[0], "[*]}") || shellSets.MatchString(before[:min(len(before), 100)])))
				} else if v, ok := parameter(rest[2:1+end], r.params); ok {
					of(v, quoted && v != "")
				} else {
					variable(r.valueOr(rest[:end+2]), quoted)
				}
				return i + end + 1
			}
		case len(rest) == 1:
			put("$", true)
			return i
		default:
			if v, ok := parameter(rest[1:2], r.params); ok {
				of(v, quoted && rest[1] != '@')
				return i + 1
			}
			if name := variableName.FindString(rest); name != "" {
				variable(r.value(name), quoted)
				return i + len(name) - 1
			}
			if strings.IndexByte("?!$-", rest[1]) >= 0 {
				put(notKnown, true)
				return i + 1
			}
			put("$", true)
			return i
		}
		if end < 0 {
			r.lostIn(rest, depth)
			return len(text)
		}
		if m := whichProgram.FindStringSubmatch(inner); m != nil {
			put(m[1], true)
			return i + end
		}
		if r.depends != nil {
			if words, ok := openrcOutputs[fmt.Sprintf("%x", sha256.Sum256([]byte(inner)))]; ok {
				put(words, true)
				return i + end
			}
		}
		r.shell(inner, r.params, depth+1)
		put(notKnown, true)
		return i + end
	}
	for i := 0; i < len(text) && r.work >= 0; i++ {
		switch c := text[i]; c {
		case ' ', '\t', '\r':
			endWord()
		case '\n':
			endCommand()
			ends, follow := documents, fed
			documents, fed = nil, false
			for _, end := range ends {
				from, to := min(i+1, len(text)), len(text)
				for i+1 < len(text) {
					line, _, _ := strings.Cut(text[i+1:], "\n")
					if strings.TrimSpace(line) == end {
						to = i + 1
						i = min(i+1+len(line), len(text))
						break
					}
					i = min(i+1+len(line), len(text))
				}
				if document := text[from:to]; follow {
					r.shell(document, nil, depth+1)
				} else {
					r.daemons.sets("", document)
				}
			}
		case ';', '&', '|':
			endCommand()
			if c != ';' && i+1 < len(text) && text[i+1] == c {
				i++
				behind = true
			}
		case '(':
			if array := arrayBegin.FindString(word.String()); in && !target && array != "" {
				if end := r.closing(text[i:], '(', ')', depth); end >= 0 {
					r.branch = behind || levels > 0 || cases > 0
					value := r.array(array[:strings.IndexAny(array, "+=")], text[i+1:i+end], strings.HasSuffix(array, "+="), depth)
					word.Reset()
					word.WriteString(array[:strings.IndexAny(array, "+=")] + "=" + value)
					endCommand() // "X=(a) Y=(b)" and what is no array
					i += end
					continue
				}
			}
			if i >= numbers && strings.HasPrefix(text[i:], "((") {
				switch end := r.closing(text[i:], '(', ')', depth); {
				case end < 0:
					line, _, _ := strings.Cut(text[i:], "\n")
					numbers = i + max(strings.Index(line, "))"), 0)
				case text[i+end-1] == ')':
					numbers = i + end
				default: // ((a); b), where the next bracket is looked at too
					r.spend(end, depth)
				}
			}
			parens++
			endCommand()
		case ')':
			if parens == 0 && cases > 0 { // the pattern of a case
				endWord()
				words, lead = nil, true
				continue
			}
			parens = max(parens-1, 0)
			endCommand()
		case '<', '>':
			if i < numbers { // a shift, or a comparison
				continue
			}
			if _, err := strconv.Atoi(word.String()); err == nil {
				in = false
				word.Reset()
			}
			endWord()
			start := i
			for i+1 < len(text) && strings.IndexByte("<>|", text[i+1]) >= 0 {
				i++
			}
			target, document = true, text[start:i+1] == "<<"
			if document && i+1 < len(text) && text[i+1] == '-' {
				i++
			}
			if i+1 < len(text) && text[i+1] == '&' { // of another descriptor
				i++
			}
		case '#':
			if !in {
				if end := strings.IndexByte(text[i:], '\n'); end >= 0 {
					i += end - 1
				} else {
					i = len(text)
				}
				continue
			}
			word.WriteByte(c)
		case '\'':
			end := strings.IndexByte(text[i+1:], '\'')
			if end < 0 {
				r.lostIn(text[i:], depth)
				end = len(text) - i - 1
			}
			put(text[i+1:i+1+end], true)
			i += end + 1
		case '"':
			in = true
			start := i
			for i++; i < len(text) && text[i] != '"'; i++ {
				switch {
				case text[i] == '\\' && i+1 < len(text):
					if i++; strings.IndexByte("$`\"\\\n", text[i]) < 0 {
						word.WriteByte('\\')
					}
					if text[i] != '\n' {
						word.WriteByte(text[i])
					}
				case text[i] == '$' || text[i] == '`':
					i = dollar(i, true)
				default:
					word.WriteByte(text[i])
				}
			}
			if i >= len(text) {
				r.lostIn(text[start:], depth)
			}
		case '\\':
			if i++; i < len(text) && text[i] != '\n' {
				in = true
				word.WriteByte(text[i])
			}
		case '$', '`':
			i = dollar(i, false)
		default:
			in = true
			word.WriteByte(c)
		}
	}
	endCommand()
}

// arrayBegin is a word of a shell that "(" makes an array.
var arrayBegin = regexp.MustCompile(`^[A-Za-z_]\w*\+?=$`)

// arrayElement is a word that sets one element of an array, and arrayWords all of its words: ${NAME[@]}.
var (
	arrayElement = regexp.MustCompile(`(?s)^([A-Za-z_]\w*)\[([^]]*)\]\+?=(.*)$`)
	arrayWords   = regexp.MustCompile(`^\$\{([A-Za-z_]\w*)\[[@*]\]\}$`)
	arrayIndex   = regexp.MustCompile(`^\[([^]]*)\]=`)
	comment      = regexp.MustCompile(`(?m)(?:^|[ \t])#.*$`)
)

// arrayWord is the command that array gives the words of an array to, and arrayKey where vars has them.
const (
	arrayWord = "\x01array"
	arrayKey  = "[@]"
)

// array follows the words of an array, and returns the value of $NAME, which is the first. They are names that a program can
// come from. A server that a check wants off is also looked for as if each line was a command, which "${NAME[1]}" can run.
func (r *commandReader) array(name, text string, more bool, depth int) string {
	r.words = nil
	r.shell(arrayWord+" "+strings.ReplaceAll(comment.ReplaceAllString(text, ""), "\n", " "), r.params, depth+1)
	words := r.words
	for i, w := range words {
		if m := arrayIndex.FindStringSubmatch(w); m != nil {
			r.daemons.names(m[1:]) // "${!NAME[@]}"
			words[i] = w[len(m[0]):]
		}
	}
	r.daemons.names(strings.Fields(strings.Join(words, " ")))
	r.addToArray(name, words)
	func(d *daemonRuns) {
		defer func() { r.daemons = d }()
		r.daemons = nil
		r.shell(text, r.params, depth+1)
	}(r.daemons)
	if old, ok := r.vars[name]; more && (ok && old != "" || r.lost[name]) {
		return r.value("${" + name + "}")
	}
	if len(words) == 0 {
		return ""
	}
	return words[0]
}

// addToArray keeps the words of an array, behind those that it has. One that gets words twice is lost as well: it may have only
// some of them, because the others are of a branch or of a function.
func (r *commandReader) addToArray(name string, words []string) {
	value, old := strings.Join(words, " "), r.vars[name+arrayKey]
	if old != "" && old != value {
		value, r.lost[name+arrayKey] = old+" "+value, true
	}
	if len(value) > maxValue || !r.spend(len(value), 0) {
		value, r.lost[name+arrayKey] = notKnown, true
	}
	r.vars[name+arrayKey] = value
}

func isBlank(c rune) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

// closing is that of below as work: a text can have many brackets that nothing closes, and each is looked for up to the end.
func (r *commandReader) closing(s string, open, end byte, depth int) int {
	at := closing(s, open, end)
	if at < 0 {
		r.spend(len(s), depth)
	}
	return at
}

// closing returns where the bracket that s starts with is closed, -1 when it
// is not.
func closing(s string, open, end byte) int {
	level := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '\'':
			if open == '{' {
				continue
			}
			n := strings.IndexByte(s[i+1:], '\'')
			if n < 0 {
				return -1
			}
			i += n + 1
		case open:
			level++
		case end:
			if level--; level == 0 {
				return i
			}
		}
	}
	return -1
}

// parameter returns the value of $0, $1, $@ or $*.
func parameter(name string, params []string) (string, bool) {
	switch n, err := strconv.Atoi(name); {
	case name == "@" || name == "*":
		if len(params) < 2 {
			return "", true
		}
		return strings.Join(params[1:], " "), true
	case err != nil || n < 0:
		return "", false
	case n < len(params):
		return params[n], true
	}
	return "", true
}

// simple follows a simple command of a shell.
func (r *commandReader) simple(words []string, depth int) {
	for len(words) > 0 && slices.Contains(commandWords, words[0]) {
		words = words[1:]
	}
	for len(words) > 0 {
		m := arrayElement.FindStringSubmatch(words[0])
		if m == nil {
			break
		}
		r.daemons.names(append(strings.Fields(m[3]), m[2]))
		r.mentions(m[3:])
		r.addToArray(m[1], m[3:])
		words = words[1:]
	}
	i := 0
	for i < len(words) && shellSets.MatchString(words[i]) {
		i++
	}
	set, words := words[:i], words[i:]
	if len(words) > 0 && slices.Contains([]string{"export", "readonly", "local", "declare", "typeset"}, words[0]) {
		set, words = words[1:], nil
	}
	if len(words) == 0 {
		for _, w := range set {
			m := shellSets.FindStringSubmatch(w)
			if m == nil {
				continue
			}
			value := m[2]
			if strings.HasPrefix(w[len(m[1]):], "+") {
				value = r.value("${"+m[1]+"}") + value
			}
			r.assign(m[1], value)
		}
		return
	}
	switch words[0] {
	case arrayWord:
		r.words = slices.Clone(words[1:])
	case "for", "select":
		if len(words) > 1 {
			r.lose(words[1])
			if r.depends != nil {
				r.loops = append(r.loops, words[min(3, len(words)):]...)
			}
			r.daemons.names(words[2:])
			r.mentions(words[2:])
		}
	case "read":
		for _, w := range words[1:] {
			r.lose(w)
		}
	case "unset":
		for _, w := range words[1:] {
			if !r.every {
				r.set(w, "")
			}
		}
	case "cd":
		dir := ""
		if len(words) == 2 {
			dir, _ = r.file(words[1])
		}
		r.dir = dir
	case "set":
		r.daemons.names(words[1:])
		r.setParams(words[1:])
	case "shift":
		n := 1
		if len(words) > 1 {
			var err error
			if n, err = strconv.Atoi(words[1]); err != nil {
				r.params = []string{"", notKnown}
				return
			}
		}
		if n > 0 && len(r.params) > 1 {
			r.params = slices.Concat(r.params[:1], r.params[min(1+n, len(r.params)):])
		}
	case "case", "function", "exit", "return", "wait", "umask", "ulimit":
	case ".", "source":
		r.source(words[1:], depth)
	case "eval":
		r.shell(strings.Join(words[1:], " "), r.params, depth+1)
	default:
		r.with(set, func() { r.run(words, depth+1) })
	}
}

// with calls f with the variables that are set for one command only.
func (r *commandReader) with(sets []string, f func()) {
	if len(sets) > 0 {
		defer func(vars map[string]string, lost map[string]bool) { r.vars, r.lost = vars, lost }(maps.Clone(r.vars), maps.Clone(r.lost))
	}
	for _, w := range sets {
		if m := shellSets.FindStringSubmatch(w); m != nil && r.spend(len(r.vars), 0) {
			r.set(m[1], m[2])
		}
	}
	f()
}

// setParams follows "set": what comes after the options is $1 and so on.
func (r *commandReader) setParams(args []string) {
	i := 0
	for ; i < len(args) && len(args[i]) > 1 && (args[i][0] == '-' || args[i][0] == '+'); i++ {
		if args[i] == "--" {
			r.params, r.paramsSet = append([]string{""}, args[i+1:]...), true
			return
		}
		if strings.HasSuffix(args[i], "o") {
			i++ // -o pipefail
		}
	}
	if i < len(args) {
		r.params, r.paramsSet = append([]string{""}, args[i:]...), true
	}
}

// source follows a file that the shell reads: the servers that it names, and the
// variables that it sets. A file that does more than set variables, or that is
// not there, may set any other.
func (r *commandReader) source(args []string, depth int) {
	if len(args) == 0 {
		return
	}
	if r.depends != nil {
		r.sourceDepends(args[0], depth)
		return
	}
	before := r.sourced
	r.sourced = true
	if slices.Contains(r.reading, args[0]) {
		return
	}
	r.reading = append(r.reading, args[0])
	defer func() { r.reading = r.reading[:len(r.reading)-1] }()
	text, ok, lost := r.scriptText(args[0], true)
	if !ok {
		if lost {
			r.daemons.loses()
		}
		return
	}
	only := true
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		if m := rcAssignment.FindStringSubmatch(line); m != nil {
			r.set(m[1], m[2]+m[3]+m[4])
		} else {
			only = false
		}
	}
	if functions := functionsOf(args[0], text); r.daemons != nil && len(functions) > 0 && r.daemons.spend(len(r.functions)+len(functions)) {
		maps.DeleteFunc(functions, func(name string, _ shellFunction) bool {
			_, runs := runners[name]
			return runs || slices.Contains(bystanders, name) // what they do is known
		})
		maps.Copy(functions, r.functions)
		r.functions = functions
	}
	if only {
		r.daemons.reads(text)
		r.sourced = before
		return
	}
	unknown := r.unknown
	r.read(text, r.params, depth+1)
	r.unknown = unknown || r.work < 0
}
