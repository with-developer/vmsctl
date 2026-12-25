package collect

import (
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file reads what /etc/inittab starts, as the init of BusyBox and that of
// sysvinit do. We compared it with BusyBox 1.37 of Alpine 3.22, and with
// sysvinit 3.14 of Debian 13.

const inittabFile = "/etc/inittab"

// inittabLine is a line of an inittab.
type inittabLine struct {
	runlevels, action, process string
	source                     string
}

// inittab returns the lines that init runs at boot: not those that are off, for
// another runlevel, or for a key, the power or the shutdown.
func (r *serviceReader) inittab(init string) []inittabLine {
	if name := path.Base(init); name == "systemd" || name == "openrc-init" {
		return nil // they do not read it
	}
	busybox := strings.HasPrefix(path.Base(init), "busybox")
	data, _ := r.readFile(inittabFile)
	lines := inittabLines(string(data), inittabFile)
	if !busybox {
		for _, e := range r.readDir("/etc/inittab.d") {
			if strings.HasSuffix(e.Path, ".tab") {
				data, _ := r.readFile(e.Path)
				of := inittabLines(string(data), e.Path)
				lines = append(lines, of[:min(1, len(of))]...) // sysvinit reads one line of each
			}
		}
	}
	return bootLines(lines, busybox)
}

// inittabLines splits an inittab into its lines: id:runlevels:action:process.
func inittabLines(text, file string) []inittabLine {
	var lines []inittabLine
	n := 0
	for line := range strings.Lines(text) {
		n++
		f := strings.SplitN(strings.TrimSpace(line), ":", 4)
		if len(f) < 4 || strings.HasPrefix(f[0], "#") {
			continue
		}
		lines = append(lines, inittabLine{runlevels: strings.ToUpper(f[1]), action: f[2], process: f[3], source: file + ":" + strconv.Itoa(n)})
	}
	return lines
}

// bootLines returns the lines that a boot runs. BusyBox ignores the runlevels of
// a line and initdefault; sysvinit takes an action in upper case too.
func bootLines(lines []inittabLine, busybox bool) []inittabLine {
	level := "" // any, when init asks for it
	if !busybox {
		for i := range lines {
			lines[i].action = strings.ToLower(lines[i].action)
		}
		if i := slices.IndexFunc(lines, func(l inittabLine) bool { return l.action == "initdefault" }); i >= 0 && lines[i].runlevels != "" {
			level = string(slices.Max([]byte(lines[i].runlevels))) // the highest
		}
	}
	return slices.DeleteFunc(lines, func(l inittabLine) bool {
		switch l.action {
		case "sysinit", "boot", "bootwait":
			return false
		case "wait", "once", "respawn", "askfirst":
			return level != "" && l.runlevels != "" && !strings.Contains(l.runlevels, level)
		}
		return true
	})
}

// inittabRunlevels returns the runlevels of OpenRC that lines enter.
func inittabRunlevels(lines []inittabLine) []string {
	var levels []string
	for _, l := range lines {
		words := strings.Fields(strings.NewReplacer(`"`, " ", "'", " ", ";", " ", "&", " ").Replace(l.process))
		for i, w := range words {
			// /sbin/rc is the old name. /etc/init.d/rc of Debian takes the runlevels of sysvinit.
			if w = strings.TrimLeft(w, "-+@"); path.Base(w) != "openrc" && w != "/sbin/rc" {
				continue
			}
			// The first word that is no option is the runlevel.
			next := slices.IndexFunc(words[i+1:], func(w string) bool { return !strings.HasPrefix(w, "-") })
			if next < 0 {
				continue
			}
			if level := words[i+1+next]; !strings.ContainsAny(level, "<>|") && !slices.Contains([]string{"shutdown", "reboot", "single", "off"}, level) {
				levels = append(levels, level)
			}
		}
	}
	return levels
}

// command returns the command that init runs for a line: a shell when the line
// has a character that is special to one. A "=" in an argument is that for init,
// but the shell leaves it as it is.
func (l inittabLine) command(units *unitFiles) startCommand {
	process := strings.TrimLeft(l.process, " \t+-@") // for a login shell, or for sysvinit
	c := startCommand{source: l.source}
	words := []string{"/bin/sh", "-c", process}
	if strings.ContainsAny(process, "~`!$^&*()|\\{}[];\"'<>?") || strings.Contains(firstWord(process), "=") {
		c.problem = "a shell runs the command line"
	} else {
		process, _, _ = strings.Cut(process, "#")
		words = strings.Fields(process)
	}
	if len(words) == 0 {
		return c
	}
	c.program, c.argv0 = units.findProgram(words[0]), words[0]
	for _, w := range words[1:] {
		c.args = append(c.args, commandArg{text: w, open: -1, source: l.source})
	}
	return c
}

// ofInit are programs that the lines of every inittab start, which are no
// services: the runlevels and the logins of the consoles.
var ofInit = []string{"openrc", "rc", "rcS", "getty", "agetty", "sulogin"}

// initEnv are the variables that init gives to what it starts. The command line
// of the kernel can add others.
var initEnv = map[string]string{"HOME": "/", "PATH": "/sbin:/usr/sbin:/bin:/usr/bin", "SHELL": "/bin/sh", "USER": "root"}

// ofInittab returns what the lines of the inittab start: the program of each, and
// the servers that it runs and that a check wants off, as r.programs does for a
// unit.
func (r *serviceReader) ofInittab() []StartedService {
	var out []StartedService
	work := maxCommandWork // for all lines
	for _, l := range r.initLines {
		c := l.command(r.unitFiles)
		if c.program == "" {
			continue
		}
		reader := &commandReader{units: r.unitFiles, vars: map[string]string{}, lost: map[string]bool{}, dir: "/", work: work, daemons: r.daemonsOf(l.source)}
		reader.env = func(name string) (string, varState) {
			if v, ok := initEnv[name]; ok {
				return v, varSet
			}
			return "", varUnknown
		}
		words := []string{c.argv0}
		for _, a := range c.args {
			words = append(words, a.text)
		}
		reader.run(words, 0)
		work = reader.work
		// The other programs: what a shell runs says more than the shell.
		var programs []string
		commands := *reader
		commands.daemons = nil
		commands.vars, commands.lost = map[string]string{}, map[string]bool{}
		commands.depends = func(command []string, _ bool) {
			if command[0] == "exec" && len(command) > 1 {
				command = command[1:]
			}
			p := r.unitFiles.findProgram(command[0])
			name := path.Base(p)
			if c := slices.Index(command, "-c"); slices.Contains(shells, name) && c > 0 && c+1 < len(command) {
				commands.shell(command[c+1], nil, 1)
				return
			}
			if programPath.MatchString(p) && !unwantedServer.MatchString(name) &&
				!slices.Contains(bystanders, name) && !slices.Contains(ofInit, name) && !slices.Contains(programs, p) &&
				(c.problem == "" || isFile(r.fsys, p)) { // or else the word can be anything
				programs = append(programs, p)
			}
		}
		commands.depends(words, false)
		work = min(work, commands.work)
		reader.unknown = reader.unknown || commands.unknown
		programs = r.withDaemons(append(programs, reader.servers...), reader.daemons, "init ("+l.source+")")
		for _, p := range programs {
			name := path.Base(p)
			out = append(out, StartedService{Service: name, Name: name, Kind: "inittab", Program: p, Source: l.source})
		}
		if reader.unknown {
			r.unknownPrograms = append(r.unknownPrograms, "which program init starts is not known ("+l.source+")")
		}
		if work < 0 {
			break // and the others are not known either
		}
	}
	return out
}

// ofInittab returns the server that a line of the inittab starts. runs is true
// also when its configuration is not known.
func (d *daemon[O]) ofInittab(fsys hostfs.FS, c startCommand, of *daemonRuns) (servers []daemonStart[O], runs bool, problem string) {
	program := d.program(fsys, c.program)
	if program == "" {
		switch {
		case d.seems != nil && d.seems(fsys, c), d.mentionedIn(fsys, c), of.runs(d.name):
			return nil, true, "init starts " + d.name + " through another program (" + c.source + "), so its options are not known"
		case of.mayRun(d.name):
			return nil, true, "init runs a program that is not known and may be " + d.name + " (" + c.source + ")"
		case of.unknown():
			return nil, false, "whether init starts " + d.name + " is not known (" + c.source + ")"
		}
		return nil, false, ""
	}
	o, server, problem := d.parse(c.args)
	switch {
	case problem != "":
		return nil, true, "init starts " + d.name + " with " + problem
	case !server:
		return nil, false, ""
	}
	return []daemonStart[O]{{name: d.name + " (inittab)", program: program, argv0: c.argv0, options: o}}, true, ""
}
