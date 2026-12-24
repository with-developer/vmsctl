package collect

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"reflect"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// SSHD are the `sshd` facts: the OpenSSH server configuration, with the
// options that the server is started with. These come from the systemd units
// (with their drop-ins and environment files, such as /etc/default/ssh and
// /etc/sysconfig/sshd), init scripts, and inetd and xinetd entries that start
// it. A server that is started in another way, such as the command of a
// container or a user's own script, is not seen, and its options are not
// (command lines of processes are not read, because they can hold secrets).
// Nor are variables that "systemctl set-environment" gives to systemd itself.
type SSHD struct {
	// Present is true when an sshd program or its configuration exists.
	Present bool `json:"present"`
	// Config holds the effective global settings, keyed by lowercase keyword.
	// On a live host the values come from `sshd -T`, so defaults of the
	// installed version are included (explicit=false); otherwise only values
	// set in the files are known. An option of the server's command line
	// (-o, -q, ...) wins over the files, and its source is the file and line
	// that has the option. With -f, the values are those of that file. When
	// several servers are started, a keyword that they do not agree on is not
	// determined (for the ports, addresses, keys and other keywords that tell
	// one server from another, the values of all are listed). pamservicename
	// is always there, unless it is not known: OpenSSH before 9.8 takes the
	// name that it is started by.
	Config map[string]facts.Setting `json:"config"`
	// Match lists the Match blocks, whose settings override the global ones,
	// and the options of the command line, for matching connections.
	Match []SSHDMatch `json:"match"`
}

// SSHDMatch is one Match block.
type SSHDMatch struct {
	Criteria string                   `json:"criteria"`
	Settings map[string]facts.Setting `json:"settings"`
	Source   string                   `json:"source"`
}

const sshdConfig = "/etc/ssh/sshd_config"

// sshdPrograms are where the server is looked for when deciding presence.
var sshdPrograms = []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd", "/sbin/sshd"}

// sshdCumulative keywords accumulate values instead of keeping the first.
var sshdCumulative = map[string]bool{
	"acceptenv": true, "allowgroups": true, "allowusers": true, "denygroups": true,
	"denyusers": true, "hostkey": true, "listenaddress": true, "port": true, "setenv": true,
	"subsystem": true,
}

type sshdCollector struct{}

func (sshdCollector) Name() string          { return "sshd" }
func (sshdCollector) Version() int          { return 2 }
func (sshdCollector) Access() engine.Access { return engine.AccessFilesystem }
func (sshdCollector) Type() reflect.Type    { return reflect.TypeFor[SSHD]() }

func (sshdCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	s := &SSHD{Config: map[string]facts.Setting{}, Match: []SSHDMatch{}}
	servers, found, problems := sshdServers(ctx, h)
	s.Present = found
	for _, p := range append([]string{sshdConfig}, sshdPrograms...) {
		if _, err := h.FS.Stat(p); err == nil {
			s.Present = true
			break
		}
	}
	if !s.Present {
		return engine.Facts{Value: s, Complete: true}, nil
	}

	r := &sshdReader{h: h, files: map[string]*sshdParser{}}
	var configs []sshdServerConfig
	for _, server := range servers {
		c, problem := r.config(ctx, server)
		if problem != "" {
			problems = append(problems, problem)
			continue
		}
		configs = append(configs, c)
	}
	if len(configs) == 0 && found {
		// The usual file may not be the one that the server reads.
		return engine.Facts{Value: s, Skipped: append(r.skipped, problems...), Unknown: []string{"config", "match"}}, nil
	}
	if len(configs) == 0 {
		// Nothing starts a server: the files say how it would be configured.
		c, _ := r.config(ctx, sshdServer{})
		configs = append(configs, c)
	}
	if r.err != nil {
		return engine.Facts{}, r.err
	}

	f := engine.Facts{Value: s, Complete: len(r.skipped) == 0, Skipped: r.skipped}
	var reason string
	if s.Config, reason, f.Unknown = mergeSSHDConfigs(configs); reason != "" {
		f.Skipped = append(f.Skipped, reason)
	}
	for _, file := range r.order {
		s.Match = append(s.Match, r.files[file].matches...)
	}
	if len(problems) > 0 {
		// Another server, or other options, can hide: what is known can fail
		// a check but not make one pass.
		f.Partial, f.Skipped = []string{"config", "match"}, append(f.Skipped, problems...)
	}
	return f, nil
}

// sshdServerConfig is the configuration of one server.
type sshdServerConfig struct {
	name    string
	config  map[string]facts.Setting
	unknown map[string]string // see sshdOptions
}

// sshdReader reads the configuration of the servers.
type sshdReader struct {
	h     *hostfs.Host
	files map[string]*sshdParser // by configuration file
	order []string               // of the files, as they were read
	// effective is what sshd -T prints, nil when only the files are known.
	effective    map[string]string
	effectiveErr error // why sshd -T, which was to print it, did not
	asked        bool
	skipped      []string
	err          error // the facts cannot be collected
}

// file parses a server's configuration file once; "" is an empty one.
func (r *sshdReader) file(name string) (*sshdParser, error) {
	if p, ok := r.files[name]; ok {
		return p, nil
	}
	p := &sshdParser{fsys: r.h.FS, global: map[string]facts.Setting{}}
	if name != "" {
		if err := p.parseFile(name, 0); err != nil && (name != sshdConfig || !errors.Is(err, fs.ErrNotExist)) {
			return nil, err
		}
	}
	r.files[name], r.order, r.skipped = p, append(r.order, name), append(r.skipped, p.skipped...)
	return p, nil
}

// config returns the configuration of a server. The problem says why it is
// not known; an error that leaves no server's known is in r.err.
func (r *sshdReader) config(ctx context.Context, server sshdServer) (c sshdServerConfig, problem string) {
	name, problem := server.configFile(r.h.FS)
	if problem != "" {
		return c, problem
	}
	p, err := r.file(name)
	if err != nil {
		if name == sshdConfig {
			r.err = err
			return c, ""
		}
		return c, fmt.Sprintf("the configuration file of %s cannot be read: %v", server.name, err)
	}
	if !r.asked {
		r.asked = true
		r.effective, err = sshdEffective(ctx, r.h)
		if !errors.Is(err, hostfs.ErrUnavailable) && !errors.Is(err, hostfs.ErrNotInstalled) && !errors.Is(err, errSSHDNeverStarted) {
			r.effectiveErr = err
		}
		// Otherwise a mounted root, no server program, or a server that has
		// not run yet: only explicit values are known.
	}
	tested := server.testedProgram(r.h.FS)
	if r.effectiveErr != nil && tested && name == sshdConfig {
		r.err = r.effectiveErr
		return c, ""
	}

	// The running server's view, with defaults and distribution patches, is
	// authoritative for the file sshd -T reads; the files only tell where a
	// value was set. For another file, it tells the defaults.
	config := p.global
	_, separate := r.effective[sshdChallenge]
	switch {
	case r.effective == nil || !tested:
	case name == sshdConfig:
		config = map[string]facts.Setting{}
		for key, value := range r.effective {
			set := facts.Setting{Value: value, Source: "sshd -T (default)"}
			if file, ok := p.global[key]; ok {
				set.Explicit, set.Source = true, file.Source
			}
			config[key] = set
		}
	default:
		read, err := r.testedFile()
		if err != nil {
			break // the defaults are not known
		}
		config = maps.Clone(p.global)
		for key, value := range r.effective {
			_, set := read.global[key]
			if _, own := p.global[key]; !set && !own {
				config[key] = facts.Setting{Value: value, Source: "sshd -T (default)"}
			}
		}
	}
	o := server.options
	separate = separate && (name != sshdConfig || o.kbd != nil || o.challenge != nil)
	c = sshdServerConfig{name: server.name, config: o.withOptions(config, p, separate), unknown: maps.Clone(o.unknown)}
	if _, set := c.config[sshdPAMService]; !set && c.unknown[sshdPAMService] == "" {
		_, has := r.effective[sshdPAMService]
		if service, err := server.pamService(r.h.FS, r.effective != nil && tested && !has); err == nil {
			c.config[sshdPAMService] = service
		} else {
			if c.unknown == nil {
				c.unknown = map[string]string{}
			}
			c.unknown[sshdPAMService] = err.Error()
		}
	}
	return c, ""
}

// testedFile parses the file that sshd -T reads, for a server with another
// one: what it does not set, sshd -T prints the default of.
func (r *sshdReader) testedFile() (*sshdParser, error) {
	if p, ok := r.files[sshdConfig]; ok {
		return p, nil
	}
	p := &sshdParser{fsys: r.h.FS, global: map[string]facts.Setting{}}
	if err := p.parseFile(sshdConfig, 0); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if len(p.skipped) > 0 {
		return nil, errors.New(p.skipped[0])
	}
	return p, nil
}

// sshdPlain are the keywords whose values a reason may show: they are one of
// a few words or a number. Others can hold a secret, such as an argument of
// AuthorizedKeysCommand or ForceCommand.
var sshdPlain = map[string]bool{
	"allowagentforwarding": true, "allowtcpforwarding": true, "clientalivecountmax": true, "clientaliveinterval": true,
	"gatewayports": true, "gssapiauthentication": true, "hostbasedauthentication": true, "ignorerhosts": true,
	sshdKbd: true, sshdChallenge: true, "logingracetime": true, "loglevel": true, "maxauthtries": true,
	"passwordauthentication": true, "permitemptypasswords": true, "permitrootlogin": true, "permittunnel": true,
	"permituserenvironment": true, "printmotd": true, "pubkeyauthentication": true, "strictmodes": true, "usepam": true,
	"x11forwarding": true,
}

// mergeSSHDConfigs makes one configuration out of those of all servers. A
// check reads one value for a keyword, so one that the servers do not agree
// on is not known: it is left out and named in unknown (as a field of the
// facts), and reason says where it is set, and to
// what if that cannot be a secret (sshdPlain).
func mergeSSHDConfigs(servers []sshdServerConfig) (config map[string]facts.Setting, reason string, unknown []string) {
	config = map[string]facts.Setting{}
	keys := map[string]bool{}
	var names []string
	for _, s := range servers {
		names = append(names, s.name)
		for key := range s.config {
			keys[key] = true
		}
		for key := range s.unknown {
			keys[key] = true
		}
	}
	var differ, unsure []string
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		var values, says []string
		var first facts.Setting
		known := 0
		open := "" // the option with a value that is not known
		for _, s := range servers {
			if source, ok := s.unknown[key]; ok {
				open = source
				continue
			}
			set, ok := s.config[key]
			if !ok {
				continue // a default that is not known
			}
			if known++; known == 1 {
				first = set
			}
			if !slices.Contains(values, set.Value) {
				values = append(values, set.Value)
				switch {
				case sshdPlain[key]:
					says = append(says, set.Value+" at "+set.Source)
				case set.Explicit:
					says = append(says, "set at "+set.Source)
				default:
					says = append(says, "the default")
				}
			}
		}
		switch {
		case known == len(servers) && len(values) == 1:
			config[key] = first
			continue
		case known == len(servers) && sshdPerServer[key]:
			first.Value = strings.Join(values, " ")
			config[key] = first
			continue
		case open == "" && sshdPerServer[key]:
			continue // left out, as a default that is not known is
		case open != "":
			unsure = append(unsure, key+" (set at "+open+" to a value that is not known)")
		case len(values) > 1:
			differ = append(differ, key+" ("+strings.Join(says, ", ")+")")
		default:
			unsure = append(unsure, key+" ("+says[0]+", and a default that is not known)")
		}
		unknown = append(unknown, "config."+key)
	}
	if len(unknown) == 0 {
		return config, "", nil
	}
	return config, fmt.Sprintf("the SSH server of %s has %s", strings.Join(names, " and of "), strings.Join(append(differ, unsure...), ", ")), unknown
}

const (
	sshdKbd       = "kbdinteractiveauthentication"
	sshdChallenge = "challengeresponseauthentication"
	// sshdPAMService names the PAM service, from OpenSSH 9.8 on.
	sshdPAMService = "pamservicename"
)

// sshdAliases are keywords with two names; sshd -T prints the one here.
var sshdAliases = map[string]string{
	sshdChallenge:               sshdKbd,
	"skeyauthentication":        sshdKbd,
	"pubkeyacceptedkeytypes":    "pubkeyacceptedalgorithms",
	"hostbasedacceptedkeytypes": "hostbasedacceptedalgorithms",
	"dsaauthentication":         "pubkeyauthentication",
	"keepalive":                 "tcpkeepalive",
	"hostdsakey":                "hostkey",
}

// errSSHDNeverStarted marks an installed server that has not run yet, so the
// things it creates at its first start are missing and sshd -T refuses to
// print: no host keys (RHEL family) or no privilege separation directory
// (Debian and Ubuntu). It says nothing about the configuration files, so
// their explicit values still count; defaults stay unknown.
var errSSHDNeverStarted = errors.New("sshd has not started yet")

var sshdNeverStartedMessages = []string{"no hostkeys available", "missing privilege separation directory"}

// sshdEffective runs `sshd -T` and parses its "keyword value" lines.
func sshdEffective(ctx context.Context, h *hostfs.Host) (map[string]string, error) {
	out, err := h.Runner.Run(ctx, hostfs.SSHDConfigTest)
	if err != nil {
		return nil, err
	}
	if out.ExitCode != 0 {
		msg := strings.TrimSpace(string(out.Stderr))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		for _, notReady := range sshdNeverStartedMessages {
			if strings.Contains(strings.ToLower(msg), notReady) {
				return nil, fmt.Errorf("%w: sshd -T exited with %d: %s", errSSHDNeverStarted, out.ExitCode, msg)
			}
		}
		return nil, fmt.Errorf("sshd -T exited with %d: %s", out.ExitCode, msg)
	}
	cfg := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out.Stdout))
	for sc.Scan() {
		key, value, _ := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		if key == "" {
			continue
		}
		key = strings.ToLower(key)
		value = normalizeSSHDValue(strings.TrimSpace(value))
		if prev, ok := cfg[key]; ok && sshdCumulative[key] {
			value = prev + " " + value
		}
		cfg[key] = value
	}
	return cfg, sc.Err()
}

// sshdParser reads sshd_config(5) files: Include (globs, relative to
// /etc/ssh), Match blocks, "Keyword value" or "Keyword=value", and the
// first-value-wins rule.
type sshdParser struct {
	fsys    hostfs.FS
	global  map[string]facts.Setting
	matches []SSHDMatch
	current *SSHDMatch // nil outside a Match block
	reads   int
	skipped []string
	// kbd and challenge are the global values of the two keywords that
	// OpenSSH 8.7 made one (sshdAliases), as set.
	kbd, challenge *facts.Setting
}

const (
	maxIncludeDepth = 16
	maxSSHDReads    = 200 // included files, counting repeats
)

func (p *sshdParser) parseFile(name string, depth int) error {
	switch {
	case depth > maxIncludeDepth:
		p.skipped = append(p.skipped, name+": Include nested too deeply")
		return nil
	case p.reads >= maxSSHDReads:
		if len(p.skipped) == 0 || p.skipped[len(p.skipped)-1] != "too many included files" {
			p.skipped = append(p.skipped, "too many included files")
		}
		return nil
	}
	p.reads++
	data, err := p.fsys.ReadFile(name)
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		key, value := splitSSHDLine(text)
		key = strings.ToLower(key)
		raw := key
		if canonical, ok := sshdAliases[key]; ok {
			key = canonical // sshd -T prints the current name
		}
		src := fmt.Sprintf("%s:%d", name, line)
		switch key {
		case "include":
			for _, pattern := range strings.Fields(value) {
				p.include(pattern, depth)
			}
		case "match":
			p.matches = append(p.matches, SSHDMatch{Criteria: value, Settings: map[string]facts.Setting{}, Source: src})
			p.current = &p.matches[len(p.matches)-1]
		default:
			target := p.global
			if p.current != nil {
				target = p.current.Settings
			}
			value = normalizeSSHDValue(value)
			if key == sshdKbd && p.current == nil {
				set := &p.challenge
				if raw == sshdKbd {
					set = &p.kbd
				}
				if *set == nil {
					*set = &facts.Setting{Value: value, Explicit: true, Source: src}
				}
			}
			if prev, ok := target[key]; ok {
				if sshdCumulative[key] {
					prev.Value += " " + value
					target[key] = prev
				}
				continue // the first value wins
			}
			target[key] = facts.Setting{Value: value, Explicit: true, Source: src}
		}
	}
	return sc.Err()
}

func (p *sshdParser) include(pattern string, depth int) {
	if !path.IsAbs(pattern) {
		pattern = path.Join("/etc/ssh", pattern)
	}
	matches, problems, err := hostfs.Glob(p.fsys, path.Clean(pattern))
	if err != nil {
		p.skipped = append(p.skipped, fmt.Sprintf("Include %s: %v", pattern, err))
		return
	}
	p.skipped = append(p.skipped, problems...)
	for _, m := range matches { // hidden files only if the pattern names them, as sshd's glob(3) does
		// sshd restores the Match state after each included file: a Match
		// block opened in a drop-in ends with it.
		saved := p.current
		if err := p.parseFile(m, depth+1); err != nil {
			p.skipped = append(p.skipped, err.Error())
		}
		p.current = saved
	}
}

// splitSSHDLine splits "Keyword value" or "Keyword=value".
func splitSSHDLine(text string) (string, string) {
	i := strings.IndexAny(text, " \t=")
	if i < 0 {
		return text, ""
	}
	key, rest := text[:i], strings.TrimLeft(text[i:], " \t")
	rest = strings.TrimPrefix(rest, "=")
	return key, strings.Join(sshdArgs(rest), " ")
}

// sshdArgs splits a value as OpenSSH's argv_split does (8.7 and later):
// single or double quotes group words, a backslash escapes a quote, a
// backslash or (unquoted) a space, and a word starting with # begins a
// comment. Older versions reject a trailing comment, so sshd does not start
// with it at all.
func sshdArgs(s string) []string {
	var args []string
	for i := 0; i < len(s); {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i == len(s) || s[i] == '#' {
			break
		}
		var arg strings.Builder
		var quote byte
		for ; i < len(s); i++ {
			c := s[i]
			switch {
			case c == '\\' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '"' || s[i+1] == '\\' || quote == 0 && s[i+1] == ' '):
				i++
				arg.WriteByte(s[i])
				continue
			case quote == 0 && (c == ' ' || c == '\t'):
			case quote == 0 && (c == '"' || c == '\''):
				quote = c
				continue
			case quote != 0 && c == quote:
				quote = 0
				continue
			default:
				arg.WriteByte(c)
				continue
			}
			break
		}
		args = append(args, arg.String())
	}
	return args
}

// normalizeSSHDValue lowercases the yes/no style values sshd compares
// case-insensitively, as `sshd -T` prints them.
func normalizeSSHDValue(v string) string {
	switch l := strings.ToLower(v); l {
	case "yes", "no", "prohibit-password", "without-password", "forced-commands-only",
		"any", "inet", "inet6", "none", "delayed", "sandbox", "local", "remote", "all":
		if l == "without-password" {
			return "prohibit-password" // the deprecated alias
		}
		return l
	}
	return v
}
