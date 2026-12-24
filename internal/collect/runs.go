package collect

import (
	"cmp"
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
	// maxCommandWork bounds the work on one command line, in bytes read.
	maxCommandWork = 8 << 20
	// maxCommandDepth is how many programs may run each other.
	maxCommandDepth = 32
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

// commandWords are the words of the shell that come before a command.
var commandWords = []string{"if", "then", "elif", "else", "fi", "while", "until", "do", "done", "{", "}", "!", "esac"}

var (
	shellSets = regexp.MustCompile(`(?s)^([A-Za-z_]\w*)\+?=(.*)$`)
	shellName = regexp.MustCompile(`[A-Za-z_]\w*`)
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
	// dir is the working directory, "" when it is not known.
	dir  string
	work int

	// servers are the servers it runs, with their paths. unknown is true when
	// it runs a program that is not known.
	servers []string
	unknown bool
}

// serversOf returns the servers that the start commands of a unit run which a
// check wants off. of is the command that runs each. unknown are the lines of
// commands whose program is not known.
func (u *unitFiles) serversOf(unit string) (servers []string, of []int, unknown []string) {
	s, unit := u.load(unit), u.canonical(unit)
	dir, known := expandSpecifiers(cmp.Or(s.dir, "/"), unit)
	if !known || !path.IsAbs(dir) { // ~ is the home of the user
		dir = ""
	}
	for i, c := range slices.Concat(s.pre, s.exec, s.post) {
		if c.invalid {
			continue // systemd does not run it
		}
		r := &commandReader{units: u, vars: map[string]string{}, lost: map[string]bool{}, dir: dir, work: maxCommandWork}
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
			}
			words = append(words, a.text)
		}
		switch {
		case start.args == nil && start.problem != "" && len(c.words) > 0:
			r.unknown = true // too long
		case c.shell:
			r.shell(strings.Join(words, " "), nil, 0)
		default:
			r.run(words, 0)
		}
		for _, p := range r.servers {
			if !slices.Contains(servers, p) {
				servers, of = append(servers, p), append(of, i-len(s.pre))
			}
		}
		if r.unknown && len(r.servers) == 0 {
			unknown = append(unknown, c.source)
		}
	}
	return servers, of, unknown
}

// spend counts work, and reports whether there may be more.
func (r *commandReader) spend(n, depth int) bool {
	if r.work -= n + 1; r.work < 0 || depth > maxCommandDepth {
		r.unknown = true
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
		for p := range strings.FieldsFuncSeq(a, func(c rune) bool { return strings.ContainsRune(" \t\r\n\"'`=:;,&|<>()", c) }) {
			if path.IsAbs(p) && unwantedServer.MatchString(path.Base(p)) && !notPrograms.MatchString(p) && looksRunnable(r.units.fsys, p) {
				r.add(p)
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
	name, args := path.Base(words[0]), words[1:]
	known, runs := runners[name]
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
	case name == "command" && len(args) > 0 && strings.HasPrefix(args[0], "-") && strings.ContainsAny(args[0], "vV"):
	case slices.Contains(bystanders, name):
	case name == "su", name == "runuser" && !slices.ContainsFunc(args, func(a string) bool { return a == "-u" || strings.HasPrefix(a, "--user") }):
		if i := slices.IndexFunc(args, func(a string) bool { return a == "-c" || a == "--command" || a == "--session-command" }); i >= 0 && i+1 < len(args) {
			r.shell(args[i+1], nil, depth+1)
		} else {
			r.mentions(args)
		}
	case name == "ip":
		if i := slices.Index(args, "exec"); i >= 0 && i+2 < len(args) {
			r.run(args[i+2:], depth+1)
		}
	case runs:
		r.runNamed(name, known, args, depth)
	default:
		r.mentions(args)
		r.script(words[0], false)
	}
}

// runNamed follows the program that the arguments of a runner name.
func (r *commandReader) runNamed(name string, of runner, args []string, depth int) {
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
			continue
		}
		break
	}
	if i += of.skip; i < len(args) {
		if name == "flock" && (args[i] == "-c" || args[i] == "--command") && i+1 < len(args) {
			r.shell(args[i+1], nil, depth+1)
			return
		}
		r.run(args[i:], depth+1)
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
		r.script(args[i], true)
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

// script looks for servers in a script. Whether it runs something that is not
// known is not told: only what it names.
func (r *commandReader) script(file string, shell bool) {
	file, ok := r.file(file)
	if !ok {
		r.unknown = r.unknown || shell
		return
	}
	fi, err := r.units.fsys.Stat(file)
	if err != nil || !fi.IsRegular() || fi.Size > maxScript {
		return
	}
	text, err := r.units.fsys.ReadFile(file)
	if err != nil {
		r.unknown = r.unknown || shell
		return
	}
	first, _, _ := strings.Cut(string(text), "\n")
	if !shell && (!strings.HasPrefix(first, "#!") || !slices.ContainsFunc(strings.FieldsFunc(first, func(c rune) bool { return strings.ContainsRune("#!/ \t\r", c) }), func(w string) bool { return slices.Contains(shells, w) })) {
		return
	}
	vars := map[string]string{}
	for _, m := range shellName.FindAllString(string(text), 1000) {
		if value, state := r.env(m); state == varSet {
			vars[m] = value
		}
	}
	for _, p := range scanScript(string(text), vars).servers {
		r.add(p)
	}
}

// value fills in the variables of $NAME or ${...}.
func (r *commandReader) value(word string) string {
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

func (r *commandReader) set(name, value string) {
	delete(r.lost, name)
	r.vars[name] = value
}

func (r *commandReader) lose(name string) {
	delete(r.vars, name)
	r.lost[name] = true
}

// shell follows the commands of a shell's text. params are $0, $1 and so on.
func (r *commandReader) shell(text string, params []string, depth int) {
	if !r.spend(len(text), depth) {
		return
	}
	var words []string
	var word strings.Builder
	in := false     // a word
	target := false // the next word is the file of a redirection
	parens, cases := 0, 0
	endWord := func() {
		if in && !target {
			w := word.String()
			if !slices.ContainsFunc(words, func(w string) bool { return !slices.Contains(commandWords, w) }) {
				switch w {
				case "case":
					cases++
				case "esac":
					cases = max(cases-1, 0)
				}
			}
			words = append(words, w)
		}
		if in {
			target = false
		}
		in = false
		word.Reset()
	}
	endCommand := func() {
		endWord()
		r.simple(words, depth)
		words, target = nil, false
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
	// dollar expands what a $ or a ` starts, and returns where it ends.
	dollar := func(i int, quoted bool) int {
		rest := text[i:]
		var inner string
		var end int
		switch {
		case rest[0] == '`':
			if end = strings.IndexByte(rest[1:], '`'); end >= 0 {
				inner, end = rest[1:1+end], end+1
			}
		case strings.HasPrefix(rest, "$(("):
			if end = strings.Index(rest, "))"); end >= 0 {
				put(notKnown, true)
				return i + end + 1
			}
		case strings.HasPrefix(rest, "$("):
			if end = closing(rest[1:], '(', ')'); end >= 0 {
				inner, end = rest[2:1+end], end+1
			}
		case strings.HasPrefix(rest, "${"):
			if end = closing(rest[1:], '{', '}'); end >= 0 {
				if v, ok := parameter(rest[2:1+end], params); ok {
					put(v, quoted && v != "")
				} else {
					put(r.value(rest[:end+2]), quoted)
				}
				return i + end + 1
			}
		case len(rest) == 1:
			put("$", true)
			return i
		default:
			if v, ok := parameter(rest[1:2], params); ok {
				put(v, quoted && rest[1] != '@')
				return i + 1
			}
			if m := shellName.FindStringIndex(rest[1:]); m != nil && m[0] == 0 {
				put(r.value(rest[:1+m[1]]), quoted)
				return i + m[1]
			}
			if strings.IndexByte("?!$-", rest[1]) >= 0 {
				put(notKnown, true)
				return i + 1
			}
			put("$", true)
			return i
		}
		if end < 0 {
			r.unknown = true // it never ends
			return len(text)
		}
		if m := whichProgram.FindStringSubmatch(inner); m != nil {
			put(m[1], true)
			return i + end
		}
		r.shell(inner, params, depth+1)
		put(notKnown, true)
		return i + end
	}
	for i := 0; i < len(text) && r.work >= 0; i++ {
		switch c := text[i]; c {
		case ' ', '\t', '\r':
			endWord()
		case '\n', ';', '&', '|':
			endCommand()
		case '(':
			parens++
			endCommand()
		case ')':
			if parens == 0 && cases > 0 { // the pattern of a case
				endWord()
				words = nil
				continue
			}
			parens = max(parens-1, 0)
			endCommand()
		case '<', '>':
			if _, err := strconv.Atoi(word.String()); err == nil {
				in = false
				word.Reset()
			}
			endWord()
			for i+1 < len(text) && strings.IndexByte("<>|", text[i+1]) >= 0 {
				i++
			}
			target = true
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
				r.unknown = true
				end = len(text) - i - 1
			}
			put(text[i+1:i+1+end], true)
			i += end + 1
		case '"':
			in = true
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
			r.unknown = r.unknown || i >= len(text)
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

func isBlank(c rune) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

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
			if m := shellSets.FindStringSubmatch(w); m != nil {
				r.set(m[1], m[2])
			}
		}
		return
	}
	switch words[0] {
	case "for", "select":
		if len(words) > 1 {
			r.lose(words[1])
			r.mentions(words[2:])
		}
	case "read":
		for _, w := range words[1:] {
			r.lose(w)
		}
	case "unset":
		for _, w := range words[1:] {
			r.set(w, "")
		}
	case "cd":
		dir := ""
		if len(words) == 2 {
			dir, _ = r.file(words[1])
		}
		r.dir = dir
	case "case", "function", "set", "shift", "exit", "return", "wait", "umask", "ulimit":
	case ".", "source":
		r.source(words[1:])
	case "eval":
		r.shell(strings.Join(words[1:], " "), nil, depth+1)
	default:
		r.run(words, depth+1)
	}
}

// source reads the variables that a file sets for the shell. A file that does
// more, or that is not there, may set any other.
func (r *commandReader) source(args []string) {
	if len(args) == 0 {
		return
	}
	r.sourced = true
	file, ok := r.file(args[0])
	if !ok {
		return
	}
	if fi, err := r.units.fsys.Stat(file); err != nil || !fi.IsRegular() || fi.Size > maxScript {
		return
	}
	data, err := r.units.fsys.ReadFile(file)
	if err != nil {
		return
	}
	only := true
	for line := range strings.Lines(string(data)) {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		if m := rcAssignment.FindStringSubmatch(line); m != nil {
			r.set(m[1], m[2]+m[3]+m[4])
		} else {
			only = false
		}
	}
	r.sourced = !only
}
