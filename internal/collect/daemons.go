package collect

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file finds how the target starts a server whose configuration depends
// on its command line: sshd, snmpd, vsftpd and named.

// daemon is a server program. O is what its command line says.
type daemon[O any] struct {
	name     string   // of the program
	builds   []string // other names of the program, as packages have it
	what     string   // what it is, after "an" or "the"
	services []string // the names of the services that start it
	programs []string // where the program usually is
	// parse reads the arguments of the program. server is false when they do
	// not start a server (they test the configuration, or print a version).
	// problem says why the configuration is not known. Its text never has an
	// argument, which may be a secret.
	parse func(args []commandArg) (o O, server bool, problem string)
	// seems reports whether another program looks like a build of this one.
	seems func(fsys hostfs.FS, c startCommand) bool
	// script reads the arguments that an init script passes to the program.
	// unknown says where it does something else.
	script func(fsys hostfs.FS, script string, text []byte) (args []commandArg, unknown string)
	// changed is true when script also knows the arguments of one that is not as its package has it.
	changed bool
}

// daemonStart is one way the target starts a server.
type daemonStart[O any] struct {
	name    string // the unit, script or inetd entry
	program string // where the program is
	argv0   string // the name it is started by
	unit    string // the unit, "" when no unit starts it
	// scriptUnit is the unit that runs the init script, which the server has the environment of.
	scriptUnit string
	options    O
}

// daemonStarts are all the ways that are seen.
type daemonStarts[O any] struct {
	servers []daemonStart[O]
	// found is true when something starts a server, even one whose
	// configuration is not known.
	found bool
	// listens is true when that is only one that listens.
	listens bool
	// problems say that a server's configuration is not known, or that there
	// may be a server that was not seen.
	problems []string
	// unread are the problems of reading the services themselves.
	unread []string
	// unsure are units that may start and have no file, see serviceReader.unsureUnits.
	unsure   map[string]string
	services *Services
	units    *unitFiles
	// openrc are the services of OpenRC, initLines the lines of /etc/inittab.
	openrc    map[string]openrcService
	initLines []inittabLine
	// runs are the daemons that init scripts and the lines of the inittab run, see serviceReader.daemonRuns.
	runs map[string]*daemonRuns
}

func (s *daemonStarts[O]) masked(unit string) bool {
	prefix, _, suffix, template := unitNameParts(unit)
	return s.services.Units[unit].Masked || template && s.services.Units[prefix+"@"+suffix].Masked
}

// starts finds the servers that the target starts, and with which options: the
// units that are enabled or active (or that a socket starts), init scripts, the
// lines of /etc/inittab, and inetd and xinetd entries.
//
// With which options a server was started in another way is not seen:
// /proc/<pid>/cmdline is on the denylist, because command lines hold secrets.
// One that listens on its port is found, with a problem that says so.
func (d *daemon[O]) starts(ctx context.Context, h *hostfs.Host) *daemonStarts[O] {
	services, r, err := readServices(ctx, h)
	out := &daemonStarts[O]{services: services, units: r.unitFiles, openrc: r.openrc, initLines: r.initLines, runs: r.daemonRuns, unread: slices.Clone(r.skipped)}
	if err != nil {
		out.unread = append(out.unread, err.Error())
	}
	out.problems, out.unsure = slices.Clone(out.unread), r.unsureUnits
	for name, why := range r.unsureUnits {
		if d.named(name) {
			out.problems = append(out.problems, why)
		}
	}
	seen := map[string]bool{}
	for _, st := range services.Started {
		switch st.Kind {
		case "unit", "active":
			unit := out.units.service(st.Name)
			out.problems = append(out.problems, out.units.load(st.Name).problems...)
			if r.madeUnits[st.Name] && len(out.units.load(unit).exec) == 0 {
				continue // its init script is there too
			}
			if seen[unit] || !strings.HasSuffix(unit, ".service") || out.masked(unit) {
				continue
			}
			seen[unit] = true
			started, runs, trouble := d.ofUnit(out.units, unit)
			out.servers, out.found, out.problems = append(out.servers, started...), out.found || runs, append(out.problems, trouble...)
		case "sysv":
			script := initScript(h.FS, st.Service)
			if seen[script] {
				continue // it starts several servers
			}
			seen[script] = true
			text, _ := h.FS.ReadFile(script)
			if of := r.daemonRuns[script]; slices.Contains(d.services, st.Service) || d.namedIn(h.FS, text) || of.starts(d.name) {
				out.found = true
				s, problem := d.ofScript(h.FS, script, of)
				if problem != "" {
					out.problems = append(out.problems, problem)
					continue
				}
				if services.BySystemd {
					s.scriptUnit = st.Service + ".service"
				}
				out.servers = append(out.servers, s)
			} else if of.unknown() {
				out.problems = append(out.problems, "whether the init script "+script+" starts "+d.name+" is not known")
			}
		case "openrc":
			if seen[st.Name] {
				continue // it starts several servers
			}
			seen[st.Name] = true
			started, runs, problem := d.ofOpenRC(r, st)
			out.servers, out.found = append(out.servers, started...), out.found || runs
			if problem != "" {
				out.problems = append(out.problems, problem)
			}
		case "inetd", "xinetd":
			place := st.place()
			if seen[place] {
				continue // it starts several servers
			}
			seen[place] = true
			of := r.daemonRuns[place]
			for _, c := range r.inetdCommands[place] {
				program := d.program(h.FS, c.program)
				if program == "" {
					switch {
					case of.runs(d.name):
						out.found = true
						out.problems = append(out.problems, place+" starts "+d.name+" through another program, so its options are not known")
					case of.mayRun(d.name):
						out.found = true
						out.problems = append(out.problems, place+" runs a program that is not known and may be "+d.name)
					case of.unknown():
						out.problems = append(out.problems, "whether "+place+" starts "+d.name+" is not known")
					}
					continue
				}
				out.found = true
				var args []commandArg
				for _, w := range c.args {
					args = append(args, commandArg{text: w, open: -1, source: st.Source})
				}
				o, server, problem := d.parse(args)
				switch {
				case problem != "":
					out.problems = append(out.problems, fmt.Sprintf("%s starts %s with %s", st.Name, d.name, problem))
				case server:
					out.servers = append(out.servers, daemonStart[O]{name: st.Name + " (" + st.Kind + ")", program: program, argv0: cmp.Or(c.argv0, c.program), options: o})
				}
			}
		}
	}
	// Not those of services.Started: it has no line for a program that is not known.
	for _, l := range r.initLines {
		started, runs, problem := d.ofInittab(h.FS, l.command(out.units), r.daemonRuns[l.source])
		out.servers, out.found = append(out.servers, started...), out.found || runs
		if problem != "" {
			out.problems = append(out.problems, problem)
		}
	}
	if by := slices.IndexFunc(services.Started, func(st StartedService) bool {
		return (st.Kind == "listening" || st.Kind == "published") && (slices.Contains(d.services, st.Service) || d.program(h.FS, st.Program) != "")
	}); by >= 0 && !out.found {
		out.found, out.listens = true, true
		out.problems = append(out.problems, fmt.Sprintf("an %s listens (%s) but no unit, init script or inetd starts it, so its options are not known", d.what, services.Started[by].Name))
	}
	slices.Sort(out.problems)
	out.problems = slices.Compact(out.problems)
	return out
}

// named reports whether a unit has the name of this daemon.
func (d *daemon[O]) named(unit string) bool {
	service := serviceName(unit)
	return service == d.name || slices.Contains(d.services, service)
}

// program returns the path of the server when a program is this daemon, also
// under another name: a second server often has a link or a copy, because sshd
// takes the name of its PAM service from it. It is "" for another program.
func (d *daemon[O]) program(fsys hostfs.FS, program string) string {
	p := program
	for range 8 { // links to links
		if base := path.Base(p); base == d.name || slices.Contains(d.builds, base) {
			return p
		}
		target, err := fsys.ReadLink(p)
		if err != nil {
			break
		}
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(p), target)
		}
		p = target
	}
	fi, err := fsys.Stat(program)
	if err != nil || !fi.IsRegular() || fi.Size == 0 {
		return ""
	}
	for _, p := range d.programs {
		if known, err := fsys.Stat(p); err == nil && known.Size == fi.Size && sameFile(fsys, p, program) {
			return p
		}
	}
	return ""
}

// sameFile reports whether two files have the same content; files that cannot
// be read may have.
func sameFile(fsys hostfs.FS, a, b string) bool {
	one, err := fsys.ReadFile(a)
	if err != nil {
		return true
	}
	other, err := fsys.ReadFile(b)
	return err != nil || bytes.Equal(one, other)
}

// ofUnit returns the servers that a service unit starts. runs is true when it
// starts any, also one whose configuration is not known.
func (d *daemon[O]) ofUnit(units *unitFiles, unit string) (servers []daemonStart[O], runs bool, problems []string) {
	settings := units.load(unit)
	problems = slices.Clone(settings.problems)
	named := false // some command starts a server, or may
	runsOf := units.runsOf(unit)
	for i, c := range units.commands(unit) {
		var of *daemonRuns
		if i < len(runsOf) {
			of = runsOf[i]
		}
		if dir, base := path.Split(c.program); path.Base(dir) == "init.d" && slices.Contains(d.services, base) {
			// The unit that systemd-sysv-generator writes for an init script.
			named, runs = true, true
			s, problem := d.ofScript(units.fsys, c.program, of)
			if problem != "" {
				problems = append(problems, problem)
				continue
			}
			s.scriptUnit = unit
			servers = append(servers, s)
			continue
		}
		program := d.program(units.fsys, c.program)
		if program == "" {
			switch {
			case d.seems != nil && d.seems(units.fsys, c):
				named, runs = true, true
				problems = append(problems, fmt.Sprintf("%s starts %s, which may be an %s (%s)", unit, c.program, d.what, c.source))
			case d.mentionedIn(units.fsys, c) || of.runs(d.name):
				named, runs = true, true
				problems = append(problems, fmt.Sprintf("%s starts %s through another program (%s), so its options are not known", unit, d.name, c.source))
			case of.mayRun(d.name):
				named, runs = true, true
				problems = append(problems, fmt.Sprintf("%s runs a program that is not known and may be %s (%s)", unit, d.name, c.source))
			case of.unknown():
				problems = append(problems, fmt.Sprintf("whether %s starts %s is not known (%s)", unit, d.name, c.source))
			}
			continue
		}
		o, server, problem := d.parse(c.args)
		if !server && c.problem == "" {
			continue // as ExecStartPre=/usr/sbin/sshd -t of Debian
		}
		named, runs = true, true
		switch {
		case c.problem != "":
			problem = c.problem + " (" + c.source + ")"
		case problem != "":
			problem = "it has " + problem
		case len(settings.ownTree) > 0:
			problem = "it has a file tree of its own (" + settings.ownTree[slices.Min(slices.Collect(maps.Keys(settings.ownTree)))] + ")"
		}
		if problem != "" {
			problems = append(problems, fmt.Sprintf("how the %s of %s is configured is not known: %s", d.what, unit, problem))
			continue
		}
		servers = append(servers, daemonStart[O]{name: unit, program: program, argv0: c.argv0, unit: unit, options: o})
	}
	if !named && slices.Contains(d.services, serviceName(unit)) {
		problems = append(problems, unit+" does not start "+d.name+" itself, so the options of the "+d.what+" are not known")
	}
	return servers, runs, problems
}

// wrappers are programs that run the program their arguments name.
var wrappers = []string{
	"env", "nohup", "setsid", "nice", "ionice", "chroot", "unshare", "nsenter", "timeout", "stdbuf", "ip", "exec", "command",
	"time", "sudo", "su", "runuser", "setpriv", "taskset", "chrt", "systemd-run", "strace", "tini", "dumb-init",
}

// mentionedIn reports whether a command of another program starts the daemon,
// as "sh -c 'exec /usr/sbin/sshd -D'" and "env X=1 sshd -D" do.
func (d *daemon[O]) mentionedIn(fsys hostfs.FS, c startCommand) bool {
	if slices.Contains(wrappers, path.Base(c.program)) {
		return slices.ContainsFunc(c.args, func(a commandArg) bool { return a.text == d.name || d.startedAs(fsys, a.text) })
	}
	shell := slices.Contains([]string{"sh", "bash", "dash", "ash", "ksh", "zsh", "busybox"}, path.Base(c.program))
	for _, a := range c.args {
		text := strings.NewReplacer(`"`, "", "'", "", "\n", ";", "`", ";", "(", ";", ")", ";", "{", ";", "}", ";").Replace(a.text)
		for command := range strings.FieldsFuncSeq(text, func(r rune) bool { return strings.ContainsRune(";&|", r) }) {
			first := true // no program was named yet
			for _, w := range strings.Fields(command) {
				if d.startedAs(fsys, w) || shell && first && w == d.name {
					return true
				}
				// What may come before the program: assignments, options, the
				// words of the shell, and programs that run another.
				first = first && (strings.ContainsAny(w, "=-!") || slices.Contains(wrappers, path.Base(w)) ||
					slices.Contains([]string{"if", "then", "else", "elif", "do", "while", "until"}, w))
			}
		}
	}
	return false
}

// startedAs reports whether a full path is that of the daemon, and not of
// something else with its name, such as the directory /run/sshd or the PAM
// file /etc/pam.d/sshd.
func (d *daemon[O]) startedAs(fsys hostfs.FS, name string) bool {
	if !path.IsAbs(name) || d.program(fsys, name) == "" {
		return false
	}
	if fi, err := fsys.Stat(name); err == nil {
		return fi.IsRegular() && fi.Mode&0o111 != 0
	}
	return slices.Contains([]string{"sbin", "bin", "libexec"}, path.Base(path.Dir(name)))
}

// ofScript returns the server that an init script starts. of is what is known of what the script runs.
func (d *daemon[O]) ofScript(fsys hostfs.FS, script string, of *daemonRuns) (daemonStart[O], string) {
	s := daemonStart[O]{name: path.Base(script) + " (init script)", program: d.programs[0], argv0: d.programs[0]}
	program, several := of.program(d.name)
	if program != "" {
		s.program, s.argv0 = program, program
	}
	var args []commandArg
	unknown := ""
	if several {
		unknown = "it has several programs"
	} else if d.changed && of.mayRun(d.name) {
		unknown = "it also runs a program that is not known"
	} else if text, err := fsys.ReadFile(script); err != nil {
		unknown = err.Error()
	} else {
		args, unknown = d.script(fsys, script, text)
	}
	if unknown != "" {
		return s, "the options that the init script " + script + " starts " + d.name + " with are not known (" + unknown + ")"
	}
	o, _, problem := d.parse(args)
	if problem != "" {
		return s, "the init script " + script + " starts " + d.name + " with " + problem
	}
	s.options = o
	return s, ""
}

// initScript is the path of an init script.
func initScript(fsys hostfs.FS, name string) string {
	if p := "/etc/rc.d/init.d/" + name; !isFile(fsys, "/etc/init.d/"+name) && isFile(fsys, p) {
		return p
	}
	return "/etc/init.d/" + name
}

func isFile(fsys hostfs.FS, name string) bool {
	fi, err := fsys.Stat(name)
	return err == nil && fi.IsRegular()
}

// packagedScript reports whether an init script is one of those with these
// SHA-256 sums. What another script starts its daemon with cannot be told from
// its text: a shell can put it together in any way.
func packagedScript(text []byte, sums ...string) bool {
	return slices.Contains(sums, fmt.Sprintf("%x", sha256.Sum256(text)))
}

// defaultsArgs is sourcedArgs for a file whose other settings can change what the
// server does: only the harmless ones may be there.
func defaultsArgs(fsys hostfs.FS, file, variable string, harmless *regexp.Regexp) (args []commandArg, unknown string) {
	if data, err := fsys.ReadFile(file); err == nil {
		n := 0
		for line := range strings.Lines(string(data)) {
			n++
			if line = strings.TrimSpace(line); line != "" && line[0] != '#' && !strings.HasPrefix(line, variable+"=") && !harmless.MatchString(line) {
				return nil, file + ":" + strconv.Itoa(n)
			}
		}
	}
	return sourcedArgs(fsys, file, variable)
}

// sourcedArgs reads the arguments in a variable of a file that an init script
// sources; none when the file does not set it.
func sourcedArgs(fsys hostfs.FS, file, variable string) (args []commandArg, unknown string) {
	data, err := fsys.ReadFile(file)
	switch {
	case hostfs.IsMissing(err):
		return nil, ""
	case err != nil:
		return nil, err.Error()
	}
	e, problem := sourcedVariable(data, file, variable)
	if problem {
		return nil, e.source
	}
	return splitArgs(e.value, e.source), ""
}

// sourcedVariable reads the value of a variable from a file that a shell
// sources. problem is true unless it is a plain assignment, the only place that
// names the variable.
func sourcedVariable(data []byte, file, name string) (e envEntry, problem bool) {
	n, named := 0, 0
	for text := range strings.Lines(string(data)) {
		n++
		words := strings.Fields(text)
		if len(words) == 0 || strings.HasPrefix(words[0], "#") {
			continue
		}
		runs := slices.ContainsFunc(words, func(w string) bool { return w == "." || w == "source" || w == "eval" })
		if !runs && !strings.Contains(text, name) {
			continue
		}
		e.source = file + ":" + strconv.Itoa(n)
		if named += strings.Count(text, name); runs || named > 1 || !strings.HasPrefix(text, name+"=") {
			return e, true
		}
	}
	entries := envFileEntries(data, file, name)
	switch {
	case len(entries) != named:
		return e, true
	case named == 0:
		return envEntry{}, false
	}
	e = entries[0]
	return e, e.unsure || strings.ContainsAny(e.value, "$`;&|<>()\\\n")
}

// splitArgs splits a variable's value into arguments.
func splitArgs(value, source string) []commandArg {
	var args []commandArg
	for rest := strings.TrimLeft(value, systemdSpace); rest != ""; {
		var w string
		w, rest, _ = unitWord(rest, wordValue)
		args = append(args, commandArg{text: w, open: -1, source: source})
	}
	return args
}
