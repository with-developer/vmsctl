package collect

import (
	"cmp"
	"path"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file tells which program an entry of inetd or xinetd runs, also behind
// tcpd, a shell or another program that runs one:
//
//	rstatd/2-5 dgram rpc/udp wait root /usr/sbin/tcpd rpc.rstatd

// tcpdDir is where tcpd looks for a program that it is given by a name: the
// directory it was built with, the same one for Debian, Red Hat and SUSE.
const tcpdDir = "/usr/sbin"

const (
	// maxTcpd is how long a copy of tcpd may be; tcpd has less than 100 kilobytes.
	maxTcpd = 1 << 20
	// maxInetdWork is the work on all entries of inetd and xinetd together.
	maxInetdWork = 16 * maxCommandWork
)

// inetdCommand is a program that inetd or xinetd runs, or that tcpd runs for
// them. argv0 is the name that the entry gives it, "" when it gives none.
type inetdCommand struct {
	program, argv0 string
	args           []string
}

// commands are what an inetd line may run. The inetd of inetutils takes the
// quotes off the words, and the others leave them. Which one reads the file is
// not known, so a line with quotes has both.
func (e InetdService) commands(units *unitFiles) []inetdCommand {
	line := e.Server + " " + e.Args
	plain := strings.Fields(line)
	commands := []inetdCommand{newInetdCommand(units, plain[0], plain[1:], true)}
	if !strings.ContainsAny(line, "\"'\\") {
		return commands
	}
	var words []string
	for rest := line; rest != ""; {
		var w string
		w, rest, _ = unitWord(rest, wordValue)
		words = append(words, w)
	}
	if words[0] == "" || strings.ContainsAny(words[0], " \t") {
		return commands // a whole command in quotes is the name of no program
	}
	unquoted := newInetdCommand(units, words[0], words[1:], true)
	if strings.ContainsAny(commands[0].program, "\"'\\") {
		return []inetdCommand{unquoted} // no program has such a name
	}
	return []inetdCommand{unquoted, commands[0]}
}

// commands are what an xinetd service runs. Its arguments begin with argv[0]
// when it has the flag NAMEINARGS. tcpd does not work without the flag, but
// what the entry is meant to start is plain then too.
func (e XinetdService) commands(units *unitFiles) []inetdCommand {
	server := e.Settings["server"]
	named := strings.Contains(strings.ToUpper(e.Settings["flags"]), "NAMEINARGS") || path.Base(server) == "tcpd"
	return []inetdCommand{newInetdCommand(units, server, strings.Fields(e.Settings["server_args"]), named)}
}

func newInetdCommand(units *unitFiles, server string, args []string, named bool) inetdCommand {
	c := inetdCommand{program: server, args: args}
	if named && len(args) > 0 {
		c.argv0, c.args = args[0], args[1:]
	}
	switch {
	case server == "" || server == "internal":
	case units.isTcpd(server) && !strings.ContainsAny(c.argv0, " \t"):
		c.argv0 = cmp.Or(c.argv0, path.Base(server))     // tcpd can have taken the place of the server
		if c.program = c.argv0; !path.IsAbs(c.program) { // "../bin/x" too
			c.program = path.Join(tcpdDir, c.program)
		}
	case strings.Contains(server, "/") && !path.IsAbs(server):
		c.program = path.Join("/", server) // where these daemons run
	default:
		c.program = units.findProgram(server) // the inetd of BusyBox looks for a name in PATH
	}
	return c
}

// isTcpd reports whether a program is tcpd, or a link to it or a copy. With a
// name of its own it still runs what argv[0] says.
func (u *unitFiles) isTcpd(program string) bool {
	is, known := u.tcpds[program]
	if !known {
		is = isTcpd(u.fsys, program)
		if len(program) <= maxValue && len(u.tcpds) < maxDaemonPrograms {
			u.tcpds[program] = is
		}
	}
	return is
}

func isTcpd(fsys hostfs.FS, program string) bool {
	if linkTo(fsys, program, func(name string) bool { return name == "tcpd" }) != "" {
		return true
	}
	tcpd := path.Join(tcpdDir, "tcpd")
	is, err := fsys.Stat(program)
	if err != nil || !is.IsRegular() || is.Size == 0 || is.Size > maxTcpd {
		return false
	}
	known, err := fsys.Stat(tcpd)
	return err == nil && known.Size == is.Size && sameFile(fsys, tcpd, program)
}

// linkTo returns the first path with a name that is wanted: the program's, or
// one that it is a link to. It is "" when there is none.
func linkTo(fsys hostfs.FS, program string, wanted func(name string) bool) string {
	for range 8 { // links to links
		if wanted(path.Base(program)) {
			return program
		}
		target, err := fsys.ReadLink(program)
		if err != nil {
			break
		}
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(program), target)
		}
		program = target
	}
	return ""
}

func isBusybox(name string) bool { return strings.HasPrefix(name, "busybox") || name == "toybox" }

// words are the command as commandReader follows it: BusyBox runs what argv[0]
// says, "/bin/busybox sh -c X" in inetd.conf is sh.
func (c inetdCommand) words(fsys hostfs.FS) []string {
	if applet := strings.TrimPrefix(path.Base(c.argv0), "-"); c.argv0 != "" && applet != path.Base(c.program) && !isBusybox(applet) {
		if box := linkTo(fsys, c.program, isBusybox); box != "" {
			return append([]string{box, applet}, c.args...)
		}
	}
	return append([]string{c.program}, c.args...)
}

// serviceName is the service of an inetd line without the address to listen
// on and the versions of an RPC service: "127.0.0.1:telnet" is telnet and
// "rstatd/2-5" is rstatd.
func (e InetdService) serviceName() string {
	name := e.Name[strings.LastIndex(e.Name, ":")+1:]
	if strings.HasPrefix(e.Protocol, "rpc/") {
		name, _, _ = strings.Cut(name, "/")
	}
	if name == "" {
		return e.Name
	}
	return name
}

// place is the key of an entry in inetdCommands and daemonRuns.
func (st StartedService) place() string { return st.Kind + " " + st.Name + " (" + st.Source + ")" }

// ofInetd returns what an entry starts: st with the program that it runs, or
// with each server that this one runs, as for a unit. See programs.
func (r *serviceReader) ofInetd(st StartedService, commands []inetdCommand) []StartedService {
	place := st.place()
	r.inetdCommands[place] = commands
	var programs []string
	for i, c := range commands {
		for _, p := range r.inetdPrograms(place, c, i > 0) {
			if !slices.Contains(programs, p) {
				programs = append(programs, p)
			}
		}
	}
	var out []StartedService
	for _, st.Program = range programs {
		out = append(out, st)
	}
	return out
}

// inetdPrograms returns the programs of one reading of an entry. again is true
// when there was another one before. What only this one leaves open is not
// counted: it is most often a quote without an end, which no shell runs.
func (r *serviceReader) inetdPrograms(place string, c inetdCommand, again bool) []string {
	if c.program == "" || c.program == "internal" {
		return []string{c.program}
	}
	unknown := func(p string) {
		if !slices.Contains(r.unknownPrograms, p) {
			r.unknownPrograms = append(r.unknownPrograms, p)
		}
	}
	runs, told := r.daemonsOf(place), false
	reader := &commandReader{units: r.unitFiles, strict: true, vars: map[string]string{"IFS": " \t\n"}, lost: map[string]bool{}, dir: "/", work: min(maxCommandWork, r.inetdWork), daemons: runs}
	reader.env = func(name string) (string, varState) {
		if v, ok := initEnv[name]; ok {
			return v, varSet
		}
		return "", varUnknown
	}
	if r.inetdWork > 0 {
		runs.work = min(maxDaemonWork, r.inetdWork)
		before := reader.work + runs.work
		reader.run(c.words(r.fsys), 0)
		if name := path.Base(c.argv0); name != path.Base(c.program) && len(reader.servers) == 0 && len(runs.programs()) == 0 && isServerName(name) {
			told = true // a wrapper, which runs what it is called
			reader.run(append([]string{name}, c.args...), 0)
		}
		r.inetdWork -= before - reader.work - runs.work
	}
	switch {
	case r.inetdWork <= 0:
		unknown("which programs the last entries of inetd and xinetd start is not known: there is too much to read")
		runs.hides()
	case reader.unknown && !again:
		unknown(place + ": which program it starts is not known")
	case runs.hidden:
		unknown(place + ": which program it starts is not known, because a script cannot be read")
	}
	programs := reader.servers
	if again {
		return r.withDaemons(programs, runs, place) // the program is there
	}
	if len(programs) == 0 || !told && !reader.passesOn(c.program) && !slices.Contains(programs, c.program) {
		programs = append([]string{c.program}, programs...) // which can have the name of another server in its arguments
	}
	return r.withDaemons(programs, runs, place)
}

// isServerName reports whether a program is one that a check wants off or whose configuration is read, by its name.
func isServerName(name string) bool {
	return unwantedServer.MatchString(name) || slices.ContainsFunc(watchedDaemons, func(d watchedDaemon) bool { return slices.Contains(d.names, name) })
}

// passesOn reports whether what a program runs says more than the program: a shell, a script, a link, or a program that runs another one.
func (r *commandReader) passesOn(program string) bool {
	name := path.Base(program)
	_, runs := runners[name]
	return runs || len(r.seen) > 0 || slices.Contains(shells, name) || linkTo(r.units.fsys, program, isBusybox) != "" || name == "su" || name == "ip" || r.linked(program) != ""
}
