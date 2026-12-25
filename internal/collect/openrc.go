package collect

import (
	"cmp"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file reads what OpenRC (Alpine, Gentoo) starts: the services of the
// runlevels of the boot, and on a running system those that it has started. We
// compared it with OpenRC 0.62.

const (
	openrcRunlevels = "/etc/runlevels"
	openrcState     = "/run/openrc"
)

// openrcScriptDirs are where OpenRC looks for a service's script: the last two
// in Debian.
var openrcScriptDirs = []string{"/usr/local/etc/init.d", "/etc/init.d", "/etc/rc/init.d", "/usr/lib/rc/init.d"}

// openrcService is a service that OpenRC starts.
type openrcService struct {
	script string
	// source is the entry of a runlevel, or of the services that are started now,
	// or the file that says that another service needs or wants it.
	source string
	// enabled is true for a service of a runlevel, and rank says of which: the
	// first of a boot is 0.
	enabled bool
	rank    int
}

// openrcServices finds the services that OpenRC starts at boot, in a runlevel or
// because one of these needs or wants them, and on a live target those that it has started, also by hand or because another needs them.
// There are none when systemd starts the target.
func (r *serviceReader) openrcServices(live bool) map[string]openrcService {
	services := map[string]openrcService{}
	init := r.initProgram(live)
	if path.Base(init) == "systemd" {
		return services
	}
	r.initLines = r.inittab(init)
	rank := 0 // of the runlevel that the boot is in
	visit := func(string) {}
	visit = func(level string) {
		if slices.Contains(r.runlevels, level) {
			return
		}
		r.runlevels = append(r.runlevels, level)
		for _, e := range r.readDir(path.Join(openrcRunlevels, level)) {
			// The name of an entry says what it starts, not what it links to.
			// OpenRC skips a link to nothing.
			name := e.Name()
			fi, err := r.fsys.Stat(e.Path)
			switch {
			case strings.HasPrefix(name, "."), hostfs.IsMissing(err):
			case err == nil && fi.IsDir():
				visit(name) // a runlevel stacked on this one
			case strings.HasSuffix(name, ".sh"):
			default:
				if script := r.openrcEntryScript(e); script != "" && services[name].script == "" {
					services[name] = openrcService{script: script, source: e.Path, enabled: true, rank: rank}
				}
			}
		}
	}
	for i, level := range r.bootRunlevels(init) {
		rank = i
		visit(level)
	}
	r.openrcPulled(services)
	if live {
		for _, state := range []string{"started", "starting", "inactive"} {
			for _, e := range r.readDir(path.Join(openrcState, state)) {
				if name := e.Name(); services[name].script == "" && !strings.HasPrefix(name, ".") {
					script, err := r.fsys.ReadLink(e.Path)
					if err != nil || !path.IsAbs(script) {
						script = path.Join("/etc/init.d", name)
					}
					services[name] = openrcService{script: script, source: e.Path}
				}
			}
		}
	}
	return services
}

// initProgram returns the program that starts the target: what /sbin/init is a
// link to, unless the running system says that it is another. It is /sbin/init
// itself when that is no link, or is missing.
func (r *serviceReader) initProgram(live bool) string {
	if live {
		if _, err := r.fsys.Stat("/run/systemd/system"); err == nil {
			return "systemd"
		}
	}
	name := "/sbin/init"
	for range 8 { // links to links
		target, err := r.fsys.ReadLink(name)
		if err != nil {
			break
		}
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(name), target)
		}
		name = target
	}
	if live && path.Base(name) == "systemd" {
		if _, err := r.fsys.Stat(openrcState + "/softlevel"); err == nil {
			return "openrc" // the boot loader named another init
		}
	}
	return name
}

// bootRunlevels returns the runlevels that a boot goes through: sysinit, boot,
// and those that /etc/inittab (or for openrc-init, /etc/rc.conf) names, or
// default. One that the kernel's command line names is not seen.
func (r *serviceReader) bootRunlevels(init string) []string {
	levels := []string{"sysinit", "boot"}
	if path.Base(init) == "openrc-init" {
		level := "default"
		for _, file := range r.rcConfFiles() {
			if data, ok := r.readFile(file); ok {
				for _, e := range envFileEntries(data, file, "rc_default_runlevel") {
					level = e.value
				}
			}
		}
		if fi, err := r.fsys.Stat(path.Join(openrcRunlevels, level)); !plainName(level) || err == nil && !fi.IsDir() || hostfs.IsMissing(err) {
			level = "default" // as openrc-init does
		}
		return append(levels, level)
	}
	for _, level := range inittabRunlevels(r.initLines) {
		switch {
		case !plainName(level):
			r.skipped = append(r.skipped, inittabFile+": which runlevel OpenRC enters is not known")
		case !slices.Contains(levels, level):
			levels = append(levels, level)
		}
	}
	if len(levels) == 2 {
		levels = append(levels, "default")
	}
	return levels
}

// plainName reports whether a name can be that of a runlevel's directory.
func plainName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/$`<>|(){}")
}

// openrcEntryScript returns the script of an entry of a runlevel, "" when there
// is none that OpenRC would run.
func (r *serviceReader) openrcEntryScript(entry hostfs.FileInfo) string {
	// OpenRC can be built with other directories.
	if target, err := r.fsys.ReadLink(entry.Path); err == nil && path.IsAbs(target) && path.Base(target) == entry.Name() {
		return r.openrcScript(entry.Name(), path.Clean(target))
	}
	return r.openrcScript(entry.Name())
}

// openrcScript returns the script of a service, "" when there is none that
// OpenRC would run. others are where it can be besides openrcScriptDirs.
func (r *serviceReader) openrcScript(name string, others ...string) string {
	scripts := make([]string, 0, len(openrcScriptDirs)+1)
	for _, dir := range openrcScriptDirs {
		scripts = append(scripts, path.Join(dir, name))
	}
	for _, script := range append(scripts, others...) {
		fi, err := r.fsys.Stat(script)
		if hostfs.IsMissing(err) {
			continue
		}
		if err == nil && (!fi.IsRegular() || fi.Mode&0o111 == 0) {
			return ""
		}
		return script
	}
	return ""
}

// rcConfFiles are the files with the settings for all services.
func (r *serviceReader) rcConfFiles() []string {
	if r.rcFiles == nil {
		r.rcFiles = []string{"/etc/rc.conf"}
		for _, e := range r.readDir("/etc/rc.conf.d") {
			if strings.HasSuffix(e.Path, ".conf") {
				r.rcFiles = append(r.rcFiles, e.Path)
			}
		}
	}
	return r.rcFiles
}

// rcServiceFiles are the files with the settings of a service.
func rcServiceFiles(name, script string) []string {
	dir := path.Join(path.Dir(path.Dir(script)), "conf.d")
	files := []string{path.Join(dir, name)}
	if base, _, ok := strings.Cut(name, "."); ok && base != "" {
		return append([]string{path.Join(dir, base)}, files...) // net.eth0 has the settings of net too
	}
	return files
}

// rcSettings are the variables that openrc-run has set when it runs a script.
type rcSettings struct {
	vars map[string]envEntry
	// unsure is the first place that may do more than set a variable, "" for
	// none.
	unsure string
}

// rcAssignment is a line that sets a variable to a value which is all there.
var rcAssignment = regexp.MustCompile("^\\s*(?:export\\s+)?([A-Za-z_]\\w*)=(?:\"([^\"$\\\\`]*)\"|'([^']*)'|([^\\s\"'$\\\\`;&|<>()~]*))(?:\\s+#.*|\\s*)$")

// rcSettings reads the files that openrc-run sources before the script of a
// service.
func (r *serviceReader) rcSettings(name, script string) rcSettings {
	s := rcSettings{vars: map[string]envEntry{}}
	own := rcServiceFiles(name, script)
	for _, file := range own {
		// A file for the runlevel (sshd.default) is read instead.
		for _, level := range r.runlevels {
			if of := file + "." + level; s.unsure == "" && isFile(r.fsys, of) {
				s.unsure = of
			}
		}
	}
	s.read(r.fsys, slices.Concat(r.rcConfFiles(), own)...)
	return s
}

// read reads files that a shell sources one after another.
func (s *rcSettings) read(fsys hostfs.FS, files ...string) {
	for _, file := range files {
		data, err := fsys.ReadFile(file)
		if err != nil {
			if !hostfs.IsMissing(err) && s.unsure == "" {
				s.unsure = err.Error()
			}
			continue
		}
		n := 0
		for line := range strings.Lines(string(data)) {
			n++
			if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
				continue
			}
			where := file + ":" + strconv.Itoa(n)
			if m := rcAssignment.FindStringSubmatch(line); m != nil {
				s.vars[m[1]] = envEntry{name: m[1], value: m[2] + m[3] + m[4], source: where}
			} else if s.unsure == "" {
				s.unsure = where
			}
		}
	}
}

// first returns the first of some variables that is not empty.
func (s rcSettings) first(names ...string) envEntry {
	for _, name := range names {
		if e := s.vars[name]; e.value != "" {
			return e
		}
	}
	return envEntry{}
}

// unwantedServer matches the programs that a check wants off, wherever they are
// (rules/services/no-*.yaml). That a cmsd can be the one of XRootD is for
// services.no-rpc to tell: here it is one of them, to be found behind a shell.
var unwantedServer = regexp.MustCompile(`^(in\.|rpc\.)?(telnetd|c?fingerd|r(sh|login|exec)d|a?tftpd|n?talkd|snmpd|nfsd|unfsd|ganesha\.nfsd|automountd?|ypserv|ypbind|yppasswdd|ypxfrd|` +
	`rusersd|rwalld|sprayd|rstatd|rexd|cmsd|ttdbserverd|sadmind|pcnfsd|ypupdated|rquotad|nisd)$`)

// notPrograms matches the paths of what has the name of a server and is none, such
// as /proc/fs/nfsd.
var notPrograms = regexp.MustCompile(`^/(proc|sys|run|var|etc|dev|tmp)/`)

// programPath is what the path of a program looks like. Anything else may be
// more than that, such as an argument that is a secret.
var programPath = regexp.MustCompile(`^/[\w./+@:-]+$`)

// maxScript is how long a script may be. Those of distributions have a few
// kilobytes.
const maxScript = 256 << 10

// openrcPrograms returns the programs that a script starts, only "" when that
// cannot be told: those that a check wants off, wherever the script names them,
// or else the variable command, the program that start-stop-daemon starts, or
// the only one that the script runs by its full path.
func (r *serviceReader) openrcPrograms(name string, service openrcService) (programs []string, problem string) {
	unknown := []string{""}
	text, err := r.fsys.ReadFile(service.script)
	switch {
	case hostfs.IsMissing(err):
		return unknown, "" // of a service that runs
	case err != nil:
		r.daemonsOf(service.script).hides()
		return unknown, "which program the service " + name + " starts is not known: " + err.Error()
	case len(text) > maxScript:
		r.daemonsOf(service.script).hides()
		return unknown, "which program the service " + name + " starts is not known: " + service.script + " is too long"
	}
	vars := map[string]string{"SVCNAME": name, "RC_SVCNAME": name}
	for k, e := range r.rcSettings(name, service.script).vars {
		vars[k] = e.value
	}
	servers, set := r.namedServers(service.script, string(text), maps.Clone(vars), "start")
	found := scanScript(string(text), vars)
	command := firstWord(vars["command"])
	if command != "" { // openrc-run starts it, unless the script does
		c := &commandReader{units: r.unitFiles, vars: map[string]string{}, lost: map[string]bool{}, dir: "/", work: maxCommandWork, daemons: r.daemonsOf(service.script), servers: servers}
		c.env = func(string) (string, varState) { return "", varUnset }
		c.shell(vars["command"]+" "+cmp.Or(set["command_args"], vars["command_args"]), nil, 0)
		servers = c.servers
	}
	program := ""
	switch {
	case unwantedServer.MatchString(path.Base(command)):
		c := &commandReader{units: r.unitFiles, servers: servers}
		c.add(command)
		return c.servers, ""
	case len(servers) > 0:
		return servers, ""
	case command != "":
		program = r.unitFiles.findProgram(command)
	case found.daemon != "":
		program = found.daemon
	case len(found.named) == 1:
		program = found.named[0]
	}
	switch {
	case programPath.MatchString(program):
		return []string{program}, ""
	case strings.Contains(path.Base(program), notKnown):
		return unknown, "which program the service " + name + " starts is not known: the variable command of " + service.script
	}
	return unknown, ""
}

// scriptPrograms are the programs that the text of a script names.
type scriptPrograms struct {
	servers []string // those that a check wants off, by path or name
	daemon  string   // the first that start-stop-daemon starts
	named   []string // those that are run by their full path
}

// scanScript reads a script line by line. vars are the variables it starts
// with, and get those that it sets.
func scanScript(text string, vars map[string]string) (found scriptPrograms) {
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\r\n")
		if m := rcDefault.FindStringSubmatch(line); m != nil {
			if vars[m[1]] == "" {
				vars[m[1]] = expandShell(m[2], vars, 0)
			}
			continue
		}
		if m := rcVariable.FindStringSubmatch(line); m != nil {
			vars[m[1]] = expandShell(m[2], vars, 0)
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		short := strings.Contains(line, "start-stop-daemon") // -x is also a test of the shell
		stopped := strings.Contains(line, "--stop")
		for command := range strings.FieldsFuncSeq(line, func(c rune) bool { return strings.ContainsRune(";&|()`", c) }) {
			words := strings.Fields(strings.TrimPrefix(strings.TrimSpace(command), "{ "))
			stops := stopped
			if at := slices.IndexFunc(words, isStartStop); at >= 0 {
				if stops = false; stopsDaemon(words[at:]) {
					continue
				}
			}
			for i, w := range words {
				p := firstWord(expandShell(w, vars, 0))
				if i == 0 && (slices.Contains(bystanders, p) || slices.Contains(fileTools, p) || looksUp(words)) {
					break
				}
				if unwantedServer.MatchString(path.Base(p)) && !stops && (i == 0 || path.IsAbs(p) && !notPrograms.MatchString(p)) && !slices.Contains(found.servers, p) {
					found.servers = append(found.servers, p)
				}
				if !programPath.MatchString(p) {
					continue
				}
				if before := words[max(i-1, 0)]; found.daemon == "" && !stops && (before == "--exec" || before == "--startas" || short && (before == "-x" || before == "-a")) {
					found.daemon = p
				}
				if dir := path.Base(path.Dir(w)); i == 0 && path.IsAbs(w) && (dir == "sbin" || dir == "bin" || dir == "libexec") && !slices.Contains(found.named, p) {
					found.named = append(found.named, p)
				}
			}
		}
	}
	return found
}

func firstWord(s string) string {
	s, _, _ = strings.Cut(strings.TrimLeft(s, " \t"), " ")
	s, _, _ = strings.Cut(s, "\t")
	return s
}

var (
	rcName = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	// rcVariable is a line of a script that sets a variable, and rcDefault one
	// that does unless it is set: ": ${NAME:=value}".
	rcVariable = regexp.MustCompile(`^(?:export\s+)?([A-Za-z_]\w*)=(.*)$`)
	rcDefault  = regexp.MustCompile(`^:\s+"?\$\{([A-Za-z_]\w*):?=(.*)\}"?\s*$`)
)

const (
	// notKnown stands for the part of a value that is not known.
	notKnown = "\x00"
	// maxValue is how long the value of a variable may get.
	maxValue = 4096
)

// expandShell fills in the variables of a word of a shell: $NAME, ${NAME} and
// ${NAME:-default}, ${NAME:+value} and ${NAME%%.*}. For anything else that is not a plain character, and for a
// variable that is not set, it puts notKnown.
func expandShell(word string, vars map[string]string, depth int) string {
	var b strings.Builder
	for i := 0; i < len(word); i++ {
		if b.Len() > maxValue || depth > 8 {
			return notKnown
		}
		switch c := word[i]; {
		case c == '`' || c == '\\' || strings.HasPrefix(word[i:], "$("):
			return b.String() + notKnown // the output of a command, or an escape
		case c == '"' || c == '\'':
		case c == '#' && i > 0 && strings.IndexByte(" \t", word[i-1]) >= 0:
			return strings.TrimSpace(b.String())
		case c != '$':
			b.WriteByte(c)
		case i+1 < len(word) && word[i+1] == '{':
			level, end := 0, -1
			for j := i + 1; j < len(word) && end < 0; j++ {
				switch word[j] {
				case '{':
					level++
				case '}':
					if level--; level == 0 {
						end = j
					}
				}
			}
			if end < 0 {
				return b.String() + notKnown
			}
			name, def, hasDefault := strings.Cut(word[i+2:end], ":-")
			if set, then, ok := strings.Cut(name, ":+"); ok && rcName.MatchString(set) {
				if i = end; vars[set] != "" {
					b.WriteString(expandShell(then, vars, depth+1))
				}
				continue
			}
			name, ofInstance := strings.CutSuffix(name, "%%.*") // net.eth0 is net
			if i = end; !rcName.MatchString(name) {
				b.WriteString(notKnown)
				continue
			}
			v, set := vars[name]
			switch {
			case v == "" && hasDefault:
				v = expandShell(def, vars, depth+1)
			case !set:
				v = notKnown
			case ofInstance:
				v, _, _ = strings.Cut(v, ".")
			}
			b.WriteString(v)
		default:
			name := word[i+1:]
			if end := strings.IndexFunc(name, func(c rune) bool { return c != '_' && (c < '0' || c > '9') && (c|0x20 < 'a' || c|0x20 > 'z') }); end >= 0 {
				name = name[:end]
			}
			v, set := vars[name]
			if !set {
				v = notKnown
			}
			b.WriteString(v)
			i += len(name)
		}
	}
	return strings.TrimSpace(b.String())
}

// openrcScript is what is known of the packaged OpenRC script of a server.
type openrcScript struct {
	service string   // its name, when it is not that of the server. A link to it can be "name.program", for one of its programs
	sums    []string // SHA-256
	// vars are the variables that its settings may have, besides those of
	// openrc (rc_...). Another one may be for openrc-run (chroot, start_pre), or
	// for the server's environment.
	vars []string
	// args are the arguments that the server gets. unknown says where they are
	// not known.
	args func(s rcSettings, script string) (args []commandArg, unknown string)
	// variants are other builds of the server that the script may start
	// instead, by the configuration.
	variants []string
}

// startsNone is said of a script whose settings start other programs than the server.
const startsNone = "none"

// openrcScripts are the scripts of Alpine 3.18 to 3.23, by the name of the
// server.
var openrcScripts = map[string]openrcScript{
	"snmpd": {
		sums: []string{"5a5ad2155a00611945531ea5690ff04b2d72613fe239c97ebbb249f81becb4ff"},
		vars: []string{"OPTS"},
		args: func(s rcSettings, script string) ([]commandArg, string) {
			opts := s.first("OPTS")
			if opts.value == "" {
				opts = envEntry{value: "-LSwd -Lf /dev/null", source: script}
			}
			return evalArgs(opts)
		},
	},
	"vsftpd": {
		sums: []string{"b20a6d20494589524e52b80f5d69425e9c865f5749085ab937ed0ad5e41c29ac"},
		vars: []string{"OPTS", "USER", "GROUP"},
		args: func(s rcSettings, script string) ([]commandArg, string) {
			opts := s.first("OPTS")
			if opts.value == "" {
				return nil, script + " without OPTS: vsftpd then reads a file whose name is built in"
			}
			if strings.ContainsAny(opts.value, `"'`) {
				return nil, opts.source // the script does not take quotes off
			}
			return evalArgs(opts)
		},
	},
	"named": {
		sums: []string{
			"87cd7fac086b02ea230bf7d536701b4e4f6dcea144816eaa20e40052f5918f99",
			"0b5809754dbcd7dc1c509bfd7f09c34da87908dc3a3213606234426c618ad12f", // edge
		},
		// The script tests the file of NAMED_CONF, and does not pass it to named.
		vars: []string{"OPTS", "CPU", "NICELEVEL", "NAMED_CONF", "PIDFILE"},
		args: func(s rcSettings, _ string) ([]commandArg, string) {
			for _, name := range []string{"CPU", "NICELEVEL", "PIDFILE"} { // each is a word of the command, or more
				if e := s.vars[name]; strings.ContainsFunc(e.value, func(c rune) bool { return c == ' ' || c == '\t' }) || name == "CPU" && strings.Trim(e.value, "0123456789") != "" {
					return nil, e.source
				}
			}
			return evalArgs(s.first("OPTS"))
		},
	},
	"smbd": {
		service: "samba",
		sums: []string{
			"f22012a47575ef18cca484c12db5ac0785295cacdb984399d17a8f2a98a2a7f3", // 3.18 to 3.20
			"64383d96f9bb8ad895ba69e76ac61322ac0ff7000b79f3403b3e718476b08601",
		},
		vars: []string{"daemon_list", "piddir", "smbd_options", "samba_options", "nmbd_options", "winbindd_options", "bgqd_options"},
		args: func(s rcSettings, script string) ([]commandArg, string) {
			list := s.first("daemon_list")
			if _, one, ok := strings.Cut(path.Base(script), "."); ok {
				list.value = one
			}
			programs := strings.Fields(list.value)
			smbd, samba := slices.Contains(programs, "smbd"), slices.Contains(programs, "samba")
			switch {
			case smbd && samba:
				return nil, list.source
			case !smbd && !samba:
				return nil, startsNone
			}
			opts := s.first("samba_options")
			if smbd {
				opts = s.first("smbd_options")
			}
			if strings.ContainsAny(opts.value, `"'`) {
				return nil, opts.source // the script does not take quotes off
			}
			return evalArgs(opts)
		},
	},
	"sshd": {
		sums: []string{
			"9636f6af28e0b1ea569aa2328f7fdd9d346e7e0971d72b76500ef8d55a6f94f5", // 3.19 to 3.21
			"2ebfef6d3674c2af5db3d1f01715f8b58c1e33faac33740bfe6594cfee0a9db8", // 3.22
			"f8a44c910422f471ec21318c51e42f6f804f4fa569e8fa174690a1a0d8500760", // 3.23
		},
		vars: []string{
			"cfgfile", "command_args", "key_types_to_generate", "ecdsa_bit_size", "rsa_bit_size", "sshd_disable_keygen",
			"SSHD_CONFDIR", "SSHD_CONFIG", "SSHD_DISABLE_KEYGEN", "SSHD_OPTS", "SSHD_PIDFILE",
		},
		args: func(s rcSettings, _ string) ([]commandArg, string) {
			args, unknown := evalArgs(s.first("command_args", "SSHD_OPTS"))
			file := s.first("cfgfile", "SSHD_CONFIG")
			if dir := s.first("SSHD_CONFDIR"); file.value == "" && dir.value != "" {
				file = envEntry{value: dir.value + "/sshd_config", source: dir.source}
			}
			if file.value != "" && file.value != sshdConfig {
				words, trouble := evalArgs(file)
				args = append(append(args, commandArg{text: "-f", open: -1, source: file.source}), words...)
				if unknown == "" {
					unknown = trouble
				}
			}
			return args, unknown
		},
		variants: []string{"/usr/sbin/sshd.krb5", "/usr/sbin/sshd.pam"},
	},
}

// evalArgs splits a variable into arguments, as a shell that evaluates it does.
func evalArgs(e envEntry) (args []commandArg, unknown string) {
	if strings.ContainsAny(e.value, "$`;&|<>()\\\n*?[]~#{}!") {
		return nil, e.source
	}
	return splitArgs(e.value, e.source), ""
}

// ofOpenRC returns the servers that a service of OpenRC starts. runs is true
// when it starts any, also one whose configuration is not known.
func (d *daemon[O]) ofOpenRC(r *serviceReader, st StartedService) (servers []daemonStart[O], runs bool, problem string) {
	service := r.openrc[st.Name]
	text, err := r.fsys.ReadFile(service.script)
	of := r.daemonRuns[service.script]
	if !slices.Contains(d.services, st.Service) && (st.Program == "" || d.program(r.fsys, st.Program) == "") && !d.namedIn(r.fsys, text) && !of.starts(d.name) {
		if of.unknown() {
			problem = "whether the init script " + service.script + " starts " + d.name + " is not known"
		}
		return nil, false, problem
	}
	unknown := func(why string) string {
		return "the options that the init script " + service.script + " starts " + d.name + " with are not known (" + why + ")"
	}
	if err != nil {
		return nil, true, unknown(err.Error())
	}
	if first, _, _ := strings.Cut(string(text), "\n"); !strings.HasSuffix(strings.TrimSpace(first), "/openrc-run") && !strings.HasSuffix(strings.TrimSpace(first), "/runscript") {
		// OpenRC of Debian starts the scripts of sysvinit.
		s, problem := d.ofScript(r.fsys, service.script, of)
		if problem != "" {
			return nil, true, problem
		}
		return []daemonStart[O]{s}, true, ""
	}
	known := openrcScripts[d.name]
	name := st.Name
	if known.service != "" {
		name, _, _ = strings.Cut(name, ".")
	}
	if name != cmp.Or(known.service, d.name) || !packagedScript(text, known.sums...) {
		return nil, true, unknown(service.script + " is not the packaged one")
	}
	settings := r.rcSettings(st.Name, service.script)
	for _, name := range slices.Sorted(mapsKeys(settings.vars)) {
		if settings.unsure == "" && !strings.HasPrefix(name, "rc_") && !strings.HasPrefix(name, "respawn_") && name != "unicode" && !slices.Contains(known.vars, name) {
			settings.unsure = settings.vars[name].source
		}
	}
	if settings.unsure != "" {
		return nil, true, unknown(settings.unsure)
	}
	args, where := known.args(settings, service.script)
	if where == startsNone {
		return nil, false, ""
	}
	if where != "" {
		return nil, true, unknown(where)
	}
	o, server, problem := d.parse(args)
	if problem != "" || !server {
		if problem == "" {
			problem = "an option that starts no server"
		}
		return nil, true, "the init script " + service.script + " starts " + d.name + " with " + problem
	}
	s := daemonStart[O]{name: st.Name + " (init script)", program: d.programs[0], argv0: d.programs[0], options: o}
	servers = append(servers, s)
	for _, variant := range known.variants {
		if installed(r.fsys, []string{variant}) {
			s.program, s.argv0 = variant, variant
			servers = append(servers, s)
		}
	}
	return servers, true, ""
}

// namedIn reports whether a script names the server with its full path.
func (d *daemon[O]) namedIn(fsys hostfs.FS, script []byte) bool {
	for line := range strings.Lines(string(script)) {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for word := range strings.FieldsFuncSeq(line, func(c rune) bool { return strings.ContainsRune(" \t\r\n\"'=;&|(){}`", c) }) {
			if path.IsAbs(word) && path.Clean(word) == word && d.startedAs(fsys, word) {
				return true
			}
		}
	}
	return false
}
