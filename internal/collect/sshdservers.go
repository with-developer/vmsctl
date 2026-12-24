package collect

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// sshdServer is one way the target starts the OpenSSH server.
type sshdServer struct {
	name    string // the unit, script or inetd entry; "" when nothing starts it
	program string // "" when nothing starts it
	argv0   string // the name it is started by, "" when nothing starts it
	options sshdOptions
}

// sshdOptions are the options sshd is started with, as far as they decide its
// configuration (sshd(8)). They come before the configuration file, so they
// win over its global settings; the Match blocks win over them.
type sshdOptions struct {
	file string // -f; "" for the default file
	// set are the settings of -o and of the options that stand for one,
	// keyed as SSHD.Config is.
	set map[string]facts.Setting
	// unknown are the keywords that are set to a value that is not known,
	// with the place of the option.
	unknown map[string]string
	// ports is true with -p, which makes the ports of the file not count.
	ports bool
	// kbd and challenge are the two keywords that OpenSSH 8.7 made one
	// (sshdAliases), as set.
	kbd, challenge *facts.Setting
}

// sshdPerServer are keywords whose values tell one server from another, and
// not how it is hardened. When the target starts several servers, the values
// of all are listed.
var sshdPerServer = map[string]bool{
	"acceptenv": true, "addressfamily": true, "authorizedkeysfile": true, "hostcertificate": true, "hostkey": true,
	"listenaddress": true, "pamservicename": true, "pidfile": true, "port": true, "setenv": true,
	"subsystem": true,
}

// sshdKeyword is what a keyword of sshd_config looks like.
var sshdKeyword = regexp.MustCompile(`^[a-z0-9]+$`)

// parseSSHDOptions reads the arguments of sshd as its getopt does. server is
// false when they only test the configuration. problem says why the
// configuration is not known.
func parseSSHDOptions(args []commandArg) (o sshdOptions, server bool, problem string) {
	o = sshdOptions{set: map[string]facts.Setting{}, unknown: map[string]string{}}
	at := func(what string, a commandArg) string { return what + " at " + a.source }
	debug := 0
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a.open == 0 || a.open == 1 {
			return o, true, at("an option that is not known", a)
		}
		if len(a.text) < 2 || a.text[0] != '-' || a.text == "--" {
			return o, true, at("an argument that sshd does not take", a)
		}
		for j := 1; j < len(a.text); j++ {
			flag := a.text[j]
			if a.open >= 0 && a.open <= j {
				return o, true, at("an option that is not known", a)
			}
			if strings.IndexByte("CEbcfghkopu", flag) < 0 {
				switch flag {
				case 't', 'T', 'G', 'V':
					return o, false, ""
				case 'D', 'Q', 'e', 'i', 'r':
				case '4':
					o.override("addressfamily", "inet", a.source)
				case '6':
					o.override("addressfamily", "inet6", a.source)
				case 'q':
					o.override("loglevel", "QUIET", a.source)
				case 'd':
					if debug++; debug == 1 {
						o.override("loglevel", "DEBUG", a.source)
					} else {
						o.override("loglevel", "DEBUG"+strconv.Itoa(min(debug, 3)), a.source)
					}
				default:
					return o, true, at("an option that vmsctl does not know", a)
				}
				continue
			}
			// The rest of the word is the option's argument, or the next word is.
			v := commandArg{text: a.text[j+1:], open: a.open - j - 1, source: a.source}
			if v.text == "" {
				if i++; i == len(args) {
					return o, true, at("an option without its argument", a)
				}
				v = args[i]
			}
			switch {
			case flag == 'o':
				if problem := o.setting(v); problem != "" {
					return o, true, at(problem, v)
				}
			case v.open >= 0 && flag == 'f':
				return o, true, at("a configuration file (-f) that is not known", v)
			case flag == 'f':
				o.file = v.text
			case v.open >= 0 && flag == 'g':
				delete(o.set, "logingracetime")
				o.unknown["logingracetime"] = v.source
			case flag == 'g':
				o.override("logingracetime", sshdSeconds(v.text), v.source)
			case flag == 'p':
				if !o.ports {
					delete(o.set, "port")
				}
				o.ports = true
				o.add("port", v.text, v.source)
			case flag == 'h':
				o.add("hostkey", v.text, v.source)
			}
			break
		}
	}
	return o, true, ""
}

// override sets what an option of its own sets, over an earlier -o.
func (o *sshdOptions) override(key, value, source string) {
	delete(o.unknown, key)
	o.set[key] = facts.Setting{Value: value, Explicit: true, Source: source}
}

// add sets a keyword the way a line of the configuration file does: the
// first value wins, or the values add up.
func (o *sshdOptions) add(key, value, source string) {
	prev, ok := o.set[key]
	switch {
	case ok && sshdCumulative[key]:
		prev.Value += " " + value
		o.set[key] = prev
	case !ok && o.unknown[key] == "":
		o.set[key] = facts.Setting{Value: value, Explicit: true, Source: source}
	}
}

// setting reads the "Keyword=value" of -o. The problem never shows its text.
func (o *sshdOptions) setting(v commandArg) (problem string) {
	text := strings.TrimLeft(v.text, " \t")
	v.open -= len(v.text) - len(text)
	raw, value := splitSSHDLine(text)
	raw = strings.ToLower(raw)
	switch {
	case v.open >= 0 && v.open <= len(raw):
		return "an -o option that is not known"
	case !sshdKeyword.MatchString(raw) || value == "" || raw == "match" || raw == "include":
		return "an -o option that sshd does not take"
	}
	key := raw
	if canonical, ok := sshdAliases[key]; ok {
		key = canonical
	}
	value = normalizeSSHDValue(value)
	switch key {
	case "port":
		if o.ports {
			return "" // -p wins
		}
	case "logingracetime", "clientaliveinterval":
		value = sshdSeconds(value)
	}
	if v.open >= 0 && (!sshdPerServer[key] || key == sshdPAMService) {
		if _, set := o.set[key]; !set || sshdCumulative[key] {
			delete(o.set, key)
			o.unknown[key] = v.source
		}
		return ""
	}
	set := facts.Setting{Value: value, Explicit: true, Source: v.source}
	switch {
	case key != sshdKbd:
	case raw == sshdKbd && o.kbd == nil:
		o.kbd = &set
	case raw != sshdKbd && o.challenge == nil:
		o.challenge = &set
	}
	o.add(key, value, v.source)
	return ""
}

// sshdSeconds turns a time of sshd_config(5) ("5m", "1h30m") into seconds, as
// `sshd -T` prints it; anything else stays as it is.
func sshdSeconds(value string) string {
	total, digits := 0, ""
	for i := range len(value) {
		c := value[i]
		if c >= '0' && c <= '9' {
			digits += string(c)
			continue
		}
		unit := map[byte]int{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}[c|0x20]
		n, err := strconv.Atoi(digits)
		if unit == 0 || err != nil || n > 1<<24 {
			return value
		}
		total, digits = total+n*unit, ""
	}
	if digits != "" {
		n, err := strconv.Atoi(digits)
		if err != nil {
			return value
		}
		total += n
	}
	return strconv.Itoa(total)
}

// isSSHName reports whether a service goes by the server's name.
func isSSHName(service string) bool { return service == "ssh" || service == "sshd" }

// sshdServers finds the servers that the target starts, and with which
// options: the units that are enabled or active (or that a socket starts),
// init scripts, and inetd and xinetd entries. found is true when something
// starts a server, even one whose configuration is not known. A problem says that a server's
// configuration is not known, or that there may be a server that was not
// seen. When nothing starts a server, it is taken to be the distribution's
// unit, if there is one.
//
// How a server was started in another way is not seen: /proc/<pid>/cmdline
// is on the denylist, because command lines hold secrets.
func sshdServers(ctx context.Context, h *hostfs.Host) (servers []sshdServer, found bool, problems []string) {
	services, r, err := readServices(ctx, h)
	problems = slices.Clone(r.skipped)
	if err != nil {
		problems = append(problems, err.Error())
	}
	masked := func(unit string) bool {
		prefix, _, suffix, template := unitNameParts(unit)
		return services.Units[unit].Masked || template && services.Units[prefix+"@"+suffix].Masked
	}
	seen := map[string]bool{}
	for _, st := range services.Started {
		switch st.Kind {
		case "unit", "active":
			unit := r.unitFiles.service(st.Name)
			problems = append(problems, r.unitFiles.load(st.Name).problems...)
			if seen[unit] || !strings.HasSuffix(unit, ".service") || masked(unit) {
				continue
			}
			seen[unit] = true
			started, runs, trouble := sshdOfUnit(r.unitFiles, unit)
			servers, found, problems = append(servers, started...), found || runs, append(problems, trouble...)
		case "sysv":
			if isSSHName(st.Service) {
				found = true
				s, problem := sshdOfScript(h.FS, initScript(h.FS, st.Service))
				if problem != "" {
					problems = append(problems, problem)
					continue
				}
				servers = append(servers, s)
			}
		case "inetd", "xinetd":
			program := sshdProgram(h.FS, st.Program)
			if program == "" {
				continue
			}
			found = true
			argv0, args := inetdArgs(services, st)
			o, server, problem := parseSSHDOptions(args)
			switch {
			case problem != "":
				problems = append(problems, fmt.Sprintf("%s starts sshd with %s", st.Name, problem))
			case server:
				servers = append(servers, sshdServer{name: st.Name + " (" + st.Kind + ")", program: program, argv0: cmp.Or(argv0, st.Program), options: o})
			}
		}
	}
	if len(servers) == 0 && len(problems) == 0 {
		for _, unit := range []string{"ssh.service", "sshd.service"} {
			unit = r.unitFiles.canonical(unit)
			if stock, _, trouble := sshdOfUnit(r.unitFiles, unit); !masked(unit) && len(stock) > 0 && len(trouble) == 0 {
				return stock, true, nil
			}
		}
	}
	slices.Sort(problems)
	return servers, found, slices.Compact(problems)
}

// sshdProgram returns the path of the server when a program is sshd, also
// under another name: a second server often has a link or a copy, because sshd
// takes the name of its PAM service from it. It is "" for another program.
func sshdProgram(fsys hostfs.FS, program string) string {
	p := program
	for range 8 { // links to links
		if path.Base(p) == "sshd" {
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
	for _, p := range sshdPrograms {
		if sshd, err := fsys.Stat(p); err == nil && sshd.Size == fi.Size {
			return p
		}
	}
	return ""
}

// seemsSSHD reports whether another program looks like a build of sshd by its
// name and options, as /usr/sbin/sshd-old -D does and sshd-keygen does not.
func seemsSSHD(c startCommand) bool {
	return strings.HasPrefix(path.Base(c.program), "sshd") && slices.ContainsFunc(c.args, func(a commandArg) bool {
		return a.text == "-D" || strings.HasPrefix(a.text, "-o")
	})
}

// sshdOfUnit returns the servers that a service unit starts. runs is true
// when it starts any, also one whose configuration is not known.
func sshdOfUnit(units *unitFiles, unit string) (servers []sshdServer, runs bool, problems []string) {
	settings := units.load(unit)
	problems = slices.Clone(settings.problems)
	named := false // some command starts a server, or may
	for _, c := range units.commands(unit) {
		if dir, base := path.Split(c.program); path.Base(dir) == "init.d" && isSSHName(base) {
			// The unit that systemd-sysv-generator writes for an init script.
			named, runs = true, true
			s, problem := sshdOfScript(units.fsys, c.program)
			if problem != "" {
				problems = append(problems, problem)
				continue
			}
			servers = append(servers, s)
			continue
		}
		program := sshdProgram(units.fsys, c.program)
		if program == "" {
			switch {
			case seemsSSHD(c):
				named, runs = true, true
				problems = append(problems, fmt.Sprintf("%s starts %s, which may be an SSH server (%s)", unit, c.program, c.source))
			case mentionsSSHD(units.fsys, c):
				named, runs = true, true
				problems = append(problems, fmt.Sprintf("%s starts sshd through another program (%s), so its options are not known", unit, c.source))
			}
			continue
		}
		o, server, problem := parseSSHDOptions(c.args)
		if !server && c.problem == "" {
			continue // it only tests the configuration, as ExecStartPre= of Debian does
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
			problems = append(problems, fmt.Sprintf("how the SSH server of %s is configured is not known: %s", unit, problem))
			continue
		}
		servers = append(servers, sshdServer{name: unit, program: program, argv0: c.argv0, options: o})
	}
	if !named && isSSHName(serviceName(unit)) {
		problems = append(problems, unit+" does not start sshd itself, so the options of the SSH server are not known")
	}
	return servers, runs, problems
}

// wrappers are programs that run the program their arguments name.
var wrappers = []string{
	"env", "nohup", "setsid", "nice", "ionice", "chroot", "unshare", "nsenter", "timeout", "stdbuf", "ip", "exec", "command",
	"time", "sudo", "su", "runuser", "setpriv", "taskset", "chrt", "systemd-run", "strace", "tini", "dumb-init",
}

// mentionsSSHD reports whether a command of another program starts sshd, as
// "sh -c 'exec /usr/sbin/sshd -D'" and "env X=1 sshd -D" do.
func mentionsSSHD(fsys hostfs.FS, c startCommand) bool {
	if slices.Contains(wrappers, path.Base(c.program)) {
		return slices.ContainsFunc(c.args, func(a commandArg) bool { return a.text == "sshd" || startsSSHD(fsys, a.text) })
	}
	shell := slices.Contains([]string{"sh", "bash", "dash", "ash", "ksh", "zsh", "busybox"}, path.Base(c.program))
	for _, a := range c.args {
		text := strings.NewReplacer(`"`, "", "'", "", "\n", ";", "`", ";", "(", ";", ")", ";", "{", ";", "}", ";").Replace(a.text)
		for command := range strings.FieldsFuncSeq(text, func(r rune) bool { return strings.ContainsRune(";&|", r) }) {
			first := true // no program was named yet
			for _, w := range strings.Fields(command) {
				if startsSSHD(fsys, w) || shell && first && w == "sshd" {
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

// startsSSHD reports whether a full path is that of the server, and not of
// something else with its name, such as the directory /run/sshd or the PAM
// file /etc/pam.d/sshd.
func startsSSHD(fsys hostfs.FS, name string) bool {
	if !path.IsAbs(name) || sshdProgram(fsys, name) == "" {
		return false
	}
	if fi, err := fsys.Stat(name); err == nil {
		return fi.IsRegular() && fi.Mode&0o111 != 0
	}
	return slices.Contains([]string{"sbin", "bin", "libexec"}, path.Base(path.Dir(name)))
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

// sshdOfScript reads the options that an init script passes to sshd: those of
// the variable that the script of Debian, or of Red Hat, takes from a file.
func sshdOfScript(fsys hostfs.FS, script string) (sshdServer, string) {
	name := path.Base(script)
	s := sshdServer{name: name + " (init script)", program: sshdPrograms[0], argv0: sshdPrograms[0]}
	unknown := func(source string) (sshdServer, string) {
		return s, "the options that the init script " + script + " starts sshd with are not known (" + source + ")"
	}
	file, variable := "/etc/default/ssh", "SSHD_OPTS"
	if name == "sshd" {
		file, variable = "/etc/sysconfig/sshd", "OPTIONS"
	}
	text, err := fsys.ReadFile(script)
	if err != nil {
		return unknown(err.Error())
	}
	if line := ownOptions(text, variable); line > 0 {
		return unknown(script + ":" + strconv.Itoa(line))
	}
	data, err := fsys.ReadFile(file)
	switch {
	case hostfs.IsMissing(err):
		return s, ""
	case err != nil:
		return unknown(err.Error())
	}
	e, problem := sourcedVariable(data, file, variable)
	if problem {
		return unknown(e.source)
	}
	o, _, trouble := parseSSHDOptions(splitArgs(e.value, e.source))
	if trouble != "" {
		return s, "the init script " + script + " starts sshd with " + trouble
	}
	s.options = o
	return s, ""
}

// ownOptions returns the first line of an init script that gives sshd another
// option than those of the variable, or 0. A script that does not use the
// variable starts sshd in a way of its own, which counts as its first line.
func ownOptions(script []byte, variable string) int {
	uses := func(word string) bool { return word == "$"+variable || word == "${"+variable+"}" }
	n, start, used, joined := 0, 0, false, ""
	for text := range strings.Lines(string(script)) {
		if n++; joined == "" {
			start = n
		}
		text = strings.TrimRight(text, "\r\n")
		if strings.HasPrefix(strings.TrimSpace(text), "#") {
			continue
		}
		if more, ok := strings.CutSuffix(text, `\`); ok && len(joined) < 4096 {
			joined += more + " "
			continue
		}
		text, joined = joined+text, ""
		text = strings.NewReplacer(`"`, "", "'", "").Replace(text)
		if strings.Contains(text, variable+"=") || strings.Contains(text, variable+"+=") {
			// Debian's adds its second argument, which systemd and init do not give.
			if strings.TrimSpace(text) != variable+"=$"+variable+" $2" {
				return start
			}
			continue
		}
		for command := range strings.FieldsFuncSeq(text, func(r rune) bool { return strings.ContainsRune(";&|()`", r) }) {
			server := false // the words are arguments of sshd
			for _, w := range strings.Fields(command) {
				switch {
				case path.Base(w) == "sshd" || w == "$SSHD" || w == "${SSHD}":
					server = true
				case !server || w == "--" || w == "-t" || w == `-\?`:
				case uses(w):
					used = true
				case strings.HasPrefix(w, "-") || strings.HasPrefix(w, "$"):
					return start
				}
			}
		}
	}
	if !used {
		return 1
	}
	return 0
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

// inetdArgs are the arguments of an inetd or xinetd entry; name is argv[0]
// when the entry has it.
func inetdArgs(s *Services, st StartedService) (name string, args []commandArg) {
	line, argv0 := "", false
	for _, e := range s.Inetd {
		if st.Kind == "inetd" && e.Source == st.Source {
			line, argv0 = e.Args, true
		}
	}
	for _, e := range s.Xinetd {
		if st.Kind == "xinetd" && e.Source == st.Source {
			line = e.Settings["server_args"]
			argv0 = path.Base(e.Settings["server"]) == "tcpd" || strings.Contains(strings.ToUpper(e.Settings["flags"]), "NAMEINARGS")
		}
	}
	for _, w := range strings.Fields(line) {
		args = append(args, commandArg{text: w, open: -1, source: st.Source})
	}
	if argv0 && len(args) > 0 {
		name, args = args[0].text, args[1:]
	}
	return name, args
}

// pamService is the PAM service of a server that does not set PAMServiceName:
// sshd, or in OpenSSH before 9.8, which has no such keyword, the name that the
// server is started by. old is true when sshd -T says that it has none.
func (s sshdServer) pamService(fsys hostfs.FS, old bool) (facts.Setting, error) {
	const usual = "sshd"
	name := path.Base(cmp.Or(s.argv0, usual))
	set := facts.Setting{Value: usual, Source: "default (sshd_config(5))"}
	if name == usual {
		return set, nil
	}
	if !old {
		data, err := fsys.ReadFile(s.program)
		if err != nil {
			return set, err
		}
		old = !bytes.Contains(data, []byte(sshdPAMService))
	}
	if old {
		set = facts.Setting{Value: name, Source: "the name that " + s.name + " starts the server by"}
	}
	return set, nil
}

// systemProgram reports whether a path is in the directories of the
// distribution's own programs, which may be links to each other.
func systemProgram(program string) bool {
	return slices.Contains([]string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}, path.Dir(program))
}

// testedProgram reports whether `sshd -T`, which runs the first of
// sshdPrograms, runs the program of this server: only then its defaults are
// the server's.
func (s sshdServer) testedProgram(fsys hostfs.FS) bool {
	if s.program == "" {
		return true
	}
	for _, p := range sshdPrograms {
		if _, err := fsys.Stat(p); err == nil {
			return p == s.program || systemProgram(p) && systemProgram(s.program)
		}
	}
	return true // sshd -T does not run
}

// configFile is the configuration file of a server, "" for none (-f none). A
// server built outside the distribution's directories may have been built
// with another default than /etc/ssh/sshd_config.
func (s sshdServer) configFile(fsys hostfs.FS) (file, problem string) {
	switch f := s.options.file; {
	case f == "none" || f == "/dev/null":
		return "", ""
	case path.IsAbs(f):
		return path.Clean(f), ""
	case f != "":
		return "", s.name + " names its configuration file without a full path"
	}
	unknown := s.name + " starts " + s.program + ", and which configuration file that reads is not known"
	switch path.Dir(s.program) {
	case ".", "/usr/sbin", "/usr/bin", "/sbin", "/bin":
		return sshdConfig, ""
	case "/usr/local/sbin", "/usr/local/bin":
		for _, own := range []string{"/usr/local/etc/sshd_config", "/usr/local/etc/ssh/sshd_config"} {
			if _, err := fsys.Lstat(own); err == nil {
				return "", unknown
			}
		}
		return sshdConfig, ""
	}
	return "", unknown
}

// withOptions returns a server's configuration: that of its file, with its
// options over it. file has what the file itself sets; separate is true for a
// version of OpenSSH before 8.7, where ChallengeResponseAuthentication and
// KbdInteractiveAuthentication are two keywords and the first turns on the
// second.
func (o sshdOptions) withOptions(config map[string]facts.Setting, file *sshdParser, separate bool) map[string]facts.Setting {
	out := maps.Clone(config)
	for key, set := range o.set {
		if prev, ok := config[key]; ok && prev.Explicit && sshdCumulative[key] && (key != "port" || !o.ports) {
			set.Value += " " + prev.Value
		}
		out[key] = set
	}
	if separate {
		first := func(def string, sets ...*facts.Setting) facts.Setting {
			for _, s := range sets {
				if s != nil {
					return *s
				}
			}
			return facts.Setting{Value: def, Source: "default (OpenSSH before 8.7)"}
		}
		challenge := first("yes", o.challenge, file.challenge)
		kbd := first("no", o.kbd, file.kbd)
		if challenge.Value == "yes" {
			kbd = challenge
		}
		out[sshdChallenge], out[sshdKbd] = challenge, kbd
	}
	for key := range o.unknown {
		delete(out, key)
	}
	return out
}
