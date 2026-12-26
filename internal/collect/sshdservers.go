package collect

import (
	"bytes"
	"cmp"
	"context"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// sshdServer is one way the target starts the OpenSSH server; the zero value
// when nothing starts it.
type sshdServer daemonStart[sshdOptions]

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
	// sockets are the ports of the socket units that start the server, which listen instead of it.
	sockets []string
	// generated is true when one of them listens on the ports of sshd_config, see sshdSocketGenerator.
	generated bool
}

// sshdSocketGenerator is the program of Ubuntu that gives ssh.socket the ports of sshd_config at boot. It leaves what it makes in /run, which a
// mounted root does not have.
const sshdSocketGenerator = "systemd/system-generators/sshd-socket-generator"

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
	raw, rest := sshdLine(v.text)
	args, closed := sshdArgs(rest)
	raw, value := strings.ToLower(raw), strings.Join(args, " ")
	switch {
	case v.open >= 0 && v.open < len(v.text)-len(rest):
		return "an -o option that is not known"
	case !closed || !sshdKeyword.MatchString(raw) || value == "" || raw == "match" || raw == "include":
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
// `sshd -T` prints it; anything else stays as it is, also a number without a
// unit behind one with a unit ("1m30"), which OpenSSH 8.0 takes for minutes.
func sshdSeconds(value string) string {
	if value == "" {
		return value
	}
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
	if digits == "" {
		return strconv.Itoa(total)
	}
	n, err := strconv.Atoi(digits)
	if err != nil || len(digits) < len(value) {
		return value
	}
	return strconv.Itoa(n)
}

// sshdDaemon is the OpenSSH server.
var sshdDaemon = daemon[sshdOptions]{
	name: "sshd", what: "SSH server", services: []string{"ssh", "sshd"}, programs: sshdPrograms,
	parse: parseSSHDOptions,
	// Another build by its name and options, as /usr/sbin/sshd-old -D is and
	// sshd-keygen is not.
	seems: func(_ hostfs.FS, c startCommand) bool {
		return strings.HasPrefix(path.Base(c.program), "sshd") && slices.ContainsFunc(c.args, func(a commandArg) bool {
			return a.text == "-D" || strings.HasPrefix(a.text, "-o")
		})
	},
	script: sshdScriptArgs, changed: true,
}

// sshdServers finds the servers that the target starts, and with which
// options (daemon.starts). When nothing starts a server, it is taken to be the
// distribution's unit, if there is one.
func sshdServers(ctx context.Context, h *hostfs.Host) (servers []sshdServer, found bool, problems []string) {
	d := &sshdDaemon
	s := d.starts(ctx, h)
	if len(s.servers) == 0 && len(s.problems) == 0 {
		for _, unit := range []string{"ssh.service", "sshd.service"} {
			unit = s.units.canonical(unit)
			if stock, _, trouble := d.ofUnit(s.units, unit); !s.masked(unit) && len(stock) > 0 && len(trouble) == 0 {
				s.servers, s.found = stock, true
				break
			}
		}
	}
	_, err := h.FS.Lstat("/usr/lib/" + sshdSocketGenerator)
	_, masked := h.FS.Lstat("/etc/" + sshdSocketGenerator)
	generator := !h.Live && err == nil && hostfs.IsMissing(masked)
	for _, server := range s.servers {
		for _, st := range s.services.Started {
			if strings.HasSuffix(st.Name, ".socket") && server.unit != "" && s.units.service(st.Name) == server.unit {
				socket := s.units.load(st.Name)
				if generator && st.Name == "ssh.socket" && !socket.ownPorts && server.options.file == "" {
					server.options.generated = true
					continue
				}
				for _, listens := range socket.listens {
					server.options.sockets = append(server.options.sockets, listens[strings.LastIndexByte(listens, ':')+1:])
				}
			}
		}
		servers = append(servers, sshdServer(server))
	}
	return servers, s.found, s.problems
}

// sshdScriptArgs reads the options that an init script passes to sshd: those of
// the variable that the script of Debian, or of Red Hat, takes from a file.
func sshdScriptArgs(fsys hostfs.FS, script string, text []byte) (args []commandArg, unknown string) {
	file, variable := "/etc/default/ssh", "SSHD_OPTS"
	switch path.Base(script) {
	case "ssh":
	case "sshd":
		file, variable = "/etc/sysconfig/sshd", "OPTIONS"
	default:
		return nil, script + " is not the packaged one"
	}
	if line := ownOptions(text, variable); line > 0 {
		return nil, script + ":" + strconv.Itoa(line)
	}
	return sourcedArgs(fsys, file, variable)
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

// sshdPorts returns the ports that the server listens on by its configuration. Those of the sockets that start it may count instead.
func sshdPorts(config map[string]facts.Setting) (ports []string) {
	usual := strings.Fields(cmp.Or(config["port"].Value, "22"))
	words := strings.Fields(config["listenaddress"].Value)
	for i, address := range words {
		if address == "rdomain" || i > 0 && words[i-1] == "rdomain" {
			continue
		}
		_, port, ok := strings.Cut(address, "]:")
		if !ok && strings.Count(address, ":") == 1 {
			_, port, ok = strings.Cut(address, ":")
		}
		if ok {
			ports = append(ports, port) // and not those of Port
		} else {
			ports = append(ports, usual...)
		}
	}
	if len(words) == 0 {
		ports = usual
	}
	return ports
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
