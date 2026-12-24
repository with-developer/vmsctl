package collect

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// SNMP is the `snmp` facts: how the net-snmp agent is configured to be reached,
// by the files it reads and by the options it is started with (a unit with its
// drop-ins and environment files, an init script, inetd). When several agents
// are started, the entries of all are listed.
// A community string is a password: the configuration files are on the denylist
// and hostfs.ReadSNMPConfig keeps only what can be said without the string
// (whether it is a well-known name or short, which source it answers).
type SNMP struct {
	// Present is false when the agent has no configuration: none of its files
	// exists, and no option sets one.
	Present bool `json:"present"`
	// Communities are the SNMPv1 and v2c access entries: rocommunity,
	// rwcommunity, authcommunity and com2sec lines.
	Communities []SNMPCommunity `json:"communities"`
	// Listen are the addresses the agent listens on, as written: those of its
	// command line and of agentAddress. Without any, the agent listens on every
	// interface.
	Listen []string `json:"listen"`
	// LoopbackOnly is true when an address is set and every one is a loopback
	// address.
	LoopbackOnly bool `json:"loopback_only"`
}

// SNMPCommunity is one v1 or v2c access entry, without its string.
type SNMPCommunity struct {
	// Directive is the configuration keyword (rocommunity, com2sec, ...).
	Directive string `json:"directive"`
	// Weak says why the string is easy to guess: "a well-known name" or "shorter
	// than 8 characters"; "" when it is neither.
	Weak string `json:"weak"`
	// Unrestricted is true when the entry answers every source address.
	Unrestricted bool `json:"unrestricted"`
	// Source is the address the entry is limited to, "" for none.
	Source string `json:"source"`
	// Where is file:line, of the command line for an option.
	Where string `json:"where"`
}

type snmpCollector struct{}

func (snmpCollector) Name() string          { return "snmp" }
func (snmpCollector) Version() int          { return 2 }
func (snmpCollector) Access() engine.Access { return engine.AccessFilesystem }
func (snmpCollector) Type() reflect.Type    { return reflect.TypeFor[SNMP]() }

func (snmpCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	agents := []hostfs.SNMPAgent{{}} // nothing starts an agent: the files say how it would be configured
	var problems []string
	hidden := false // there is an agent whose configuration is not known
	if installed(h.FS, append([]string{"/etc/snmp", "/usr/share/snmp"}, snmpdDaemon.programs...)) {
		started := snmpdDaemon.starts(ctx, h)
		problems = started.problems
		if hidden = len(problems) > 0; started.found {
			agents = agents[:0]
		}
		for _, s := range started.servers {
			agent, problem := s.options.agent(started.units, s.unit)
			if problem != "" {
				problems, hidden = append(problems, problem), true
				continue
			}
			agents = append(agents, agent)
		}
	}
	s := &SNMP{Communities: []SNMPCommunity{}, Listen: []string{}}
	loopback := 0 // agents that only the host itself can reach
	for _, agent := range agents {
		cfg, err := hostfs.ReadSNMPConfig(h.FS, agent)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				return engine.Facts{}, errors.New("the SNMP agent's configuration cannot be read (run vmsctl as root)")
			}
			return engine.Facts{}, err
		}
		s.Present = s.Present || cfg.Present
		for _, c := range cfg.Communities {
			if c := SNMPCommunity(c); !slices.Contains(s.Communities, c) {
				s.Communities = append(s.Communities, c)
			}
		}
		for _, a := range cfg.Listen {
			if !slices.Contains(s.Listen, a) {
				s.Listen = append(s.Listen, a)
			}
		}
		if cfg.LoopbackOnly {
			loopback++
		}
		problems = append(problems, cfg.Skipped...)
	}
	s.LoopbackOnly = len(agents) > 0 && loopback == len(agents)
	if hidden && !s.Present {
		// Whether an agent has a configuration is then said by the usual files.
		cfg, err := hostfs.ReadSNMPConfig(h.FS, hostfs.SNMPAgent{})
		s.Present = err != nil || cfg.Present
	}
	f := engine.Facts{Value: s, Complete: true}
	if len(problems) > 0 {
		f.Partial = []string{"communities", "listen"}
	}
	switch {
	case hidden || len(problems) > 0 && (s.LoopbackOnly || len(s.Listen) == 0):
		// What was not read may open an agent, or limit it to the host.
		f.Unknown = []string{"loopback_only"}
	case loopback > 0 && !s.LoopbackOnly:
		f.Unknown = []string{"loopback_only"}
		problems = append(problems, "several SNMP agents are started, and only some of them are limited to the host")
	}
	f.Skipped = problems
	return f, nil
}

// installed reports whether one of the paths is on the target, or may be.
func installed(fsys hostfs.FS, paths []string) bool {
	return slices.ContainsFunc(paths, func(p string) bool {
		_, err := fsys.Stat(p)
		return err == nil || !hostfs.IsMissing(err)
	})
}

// snmpdDaemon is the agent of net-snmp.
var snmpdDaemon = daemon[snmpdOptions]{
	name: "snmpd", what: "SNMP agent", services: []string{"snmpd"}, programs: []string{"/usr/sbin/snmpd", "/usr/local/sbin/snmpd"},
	parse: parseSNMPDOptions, script: snmpdScriptArgs,
}

// snmpdOptions are the options of snmpd that decide its configuration.
type snmpdOptions hostfs.SNMPAgent

// parseSNMPDOptions reads the arguments of snmpd as its getopt does (snmpd(8)):
// options may come after addresses. A setting (--rocommunity=...) can hold a
// community string, so no text of an argument is in a problem.
func parseSNMPDOptions(args []commandArg) (o snmpdOptions, server bool, problem string) {
	at := func(what string, a commandArg) string { return what + " at " + a.source }
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a.open == 0 || a.open == 1 && strings.HasPrefix(a.text, "-") {
			return o, true, at("an argument that is not known", a)
		}
		if a.text == "--" {
			for _, a := range args[i+1:] {
				if problem := o.address(a); problem != "" {
					return o, true, at(problem, a)
				}
			}
			return o, true, ""
		}
		if len(a.text) < 2 || a.text[0] != '-' {
			if problem := o.address(a); problem != "" {
				return o, true, at(problem, a)
			}
			continue
		}
		for j := 1; j < len(a.text); j++ {
			flag := a.text[j]
			if a.open >= 0 && a.open <= j {
				return o, true, at("an option that is not known", a)
			}
			if strings.IndexByte("aACdfqrsUVXDhHv", flag) >= 0 {
				switch flag {
				case 'C':
					o.NoDefaults = true
				case 'h', 'H', 'v':
					return o, false, ""
				}
				if flag == 'D' {
					break // the rest of the word is what to debug
				}
				continue
			}
			if strings.IndexByte("cgIlLmMnpPSuxY-", flag) < 0 {
				return o, true, at("an option that vmsctl does not know", a)
			}
			// The rest of the word is the option's argument, or the next word is.
			v := commandArg{text: a.text[j+1:], open: a.open - j - 1, source: a.source}
			if v.text == "" {
				if i++; i == len(args) {
					return o, true, at("an option without its argument", a)
				}
				v = args[i]
			}
			if v.open >= 0 && strings.IndexByte("cLnY-", flag) >= 0 {
				return o, true, at("an option with a value that is not known", v)
			}
			switch flag {
			case '-':
				if v.text == "help" || v.text == "version" {
					return o, false, ""
				}
				name, value, ok := strings.Cut(v.text, "=")
				if !ok {
					return o, true, at("a setting without its value", v)
				}
				o.Lines = append(o.Lines, hostfs.SNMPLine{Text: name + " " + value, Where: v.source})
			case 'Y':
				o.Lines = append(o.Lines, hostfs.SNMPLine{Text: strings.Replace(v.text, "=", " ", 1), Where: v.source})
			case 'c': // the last one counts
				o.Files = slices.DeleteFunc(strings.Split(v.text, ","), func(f string) bool { return f == "" })
			case 'n':
				o.Name = v.text
			case 'L':
				more, ok := snmpLogTakesNext(v.text)
				if !ok {
					return o, true, at("a log option that vmsctl does not know", v)
				}
				if more {
					i++
				}
			}
			break
		}
	}
	return o, true, ""
}

// snmpAddress is what a listening address looks like: an address, a port or a
// path, or any host after a transport.
var snmpAddress = regexp.MustCompile(`^((udp|tcp|dtls|tls)[a-z0-9]*:[A-Za-z0-9.-]*|([a-z0-9]+:)?([0-9.]*|\[[0-9A-Fa-f:.]+(%[a-z0-9.]+)?\]|localhost|/[^ ]*))(:?[0-9]+)?$`)

// address adds a listening address of the command line. Of one that does not
// look like it the text is not kept: it can be the value of another option.
func (o *snmpdOptions) address(a commandArg) (problem string) {
	if a.open >= 0 {
		return "a listening address that is not known"
	}
	for _, one := range strings.Split(a.text, ",") {
		if !snmpAddress.MatchString(one) {
			return "an argument that does not look like a listening address"
		}
		if one != "" {
			o.Listen = append(o.Listen, one)
		}
	}
	return ""
}

// snmpLogTakesNext reports whether the log option -L with this argument also
// takes the next word (snmpcmd(1)): "-Lf /var/log/snmpd.log", "-LS w daemon".
func snmpLogTakesNext(v string) (next, ok bool) {
	if v == "" {
		return false, false
	}
	kind, rest := v[0], strings.TrimLeft(strings.TrimPrefix(v[1:], "="), " ")
	switch kind {
	case 'e', 'o', 'n':
		return false, true
	case 'E', 'O', 'N', 'f', 's':
		return rest == "", true
	case 'F', 'S':
		// A priority, or two, before the file or the facility.
		token := strings.TrimLeft(snmpPriority.ReplaceAllString(rest, ""), " ")
		return token == "", rest != "" && token != rest
	}
	return false, false
}

var snmpPriority = regexp.MustCompile(`^[0-7!aAcCeEwWnNiIdD](-[0-7!aAcCeEwWnNiIdD])?`)

// agent adds to the options what the environment of a unit says.
func (o snmpdOptions) agent(units *unitFiles, unit string) (agent hostfs.SNMPAgent, problem string) {
	agent = hostfs.SNMPAgent(o)
	if unit == "" {
		return agent, ""
	}
	s := units.load(unit)
	for name, dirs := range map[string]*[]string{"SNMPCONFPATH": &agent.ConfDirs, "SNMP_PERSISTENT_DIR": &agent.PersistentDirs} {
		switch v, state := units.variable(s, unit, name); state {
		case varUnknown:
			return agent, "the directories that the SNMP agent of " + unit + " reads are not known (" + name + ")"
		case varSet:
			*dirs = slices.DeleteFunc(strings.Split(v.value, ":"), func(d string) bool { return d == "" })
		case varUnset:
		}
	}
	// systemd sets HOME only for a unit with a user.
	if v, state := units.variable(s, unit, "HOME"); state == varSet {
		agent.Home = v.value
	} else if s.user != "" {
		agent.Home = homeOf(units.fsys, s.user)
	}
	if !path.IsAbs(agent.Home) {
		agent.Home = ""
	}
	return agent, ""
}

// homeOf is the home directory of a user of /etc/passwd, by name or number.
func homeOf(fsys hostfs.FS, user string) string {
	data, err := fsys.ReadFile("/etc/passwd")
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(data)) {
		if f := strings.Split(strings.TrimSpace(line), ":"); len(f) >= 7 && (f[0] == user || f[2] == user) {
			return f[5]
		}
	}
	return ""
}

var (
	// snmpdScriptOption is a word of an init script that gives the agent
	// another configuration: an option, an address or a variable.
	snmpdScriptOption = regexp.MustCompile(`^([A-Za-z_]+=)?(-[cCnY]|--[A-Za-z0-9:]+=|(udp|tcp|unix|dtls|tls)[a-z0-9]*:|[0-9]+\.[0-9]|\[[0-9A-Fa-f:]+\]|SNMPCONFPATH|SNMP_PERSISTENT)`)
	// Other files that the scripts of the distributions source.
	initFunctions = []string{"/lib/init/init-d-script", "/lib/lsb/init-functions", "/etc/rc.d/init.d/functions", "/etc/init.d/functions", "/etc/sysconfig/network"}
)

// snmpdScriptArgs reads the options that an init script passes to snmpd: those
// of the variable that the script of Debian, or of Red Hat, takes from a file.
func snmpdScriptArgs(fsys hostfs.FS, script string, text []byte) (args []commandArg, unknown string) {
	file, variable := "/etc/default/snmpd", "SNMPDOPTS"
	if !strings.Contains(string(text), "$"+variable) {
		file, variable = "/etc/sysconfig/snmpd", "OPTIONS"
	}
	used := false
	for n, line := range scriptLines(text) {
		previous := ""
		for _, w := range strings.Fields(line) {
			w = strings.TrimRight(w, ";")
			switch {
			case (previous == "." || previous == "source") && w != file && !slices.Contains(initFunctions, w),
				w == "eval", strings.ContainsAny(w, "`") || strings.Contains(w, "$("),
				snmpdScriptOption.MatchString(w) && (w != "-n" || !slices.Contains([]string{"[", "[[", "test", "echo"}, previous)):
				return nil, script + ":" + strconv.Itoa(n)
			}
			used = used || strings.Contains(w, "$"+variable) || strings.Contains(w, "${"+variable+"}")
			previous = w
		}
	}
	if !used {
		return nil, script + ":1"
	}
	if data, err := fsys.ReadFile(file); err == nil {
		for n, line := range scriptLines(data) {
			if strings.Contains(line, "SNMPCONFPATH") || strings.Contains(line, "SNMP_PERSISTENT") {
				return nil, file + ":" + strconv.Itoa(n)
			}
		}
	}
	return sourcedArgs(fsys, file, variable)
}
