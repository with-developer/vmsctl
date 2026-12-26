package collect

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// SSHD are the `sshd` facts: the OpenSSH server configuration, with the
// options that the server is started with. These come from the systemd units
// (with their drop-ins and environment files, such as /etc/default/ssh and
// /etc/sysconfig/sshd), init scripts, and inetd and xinetd entries that start
// it. A server that is started in another way, such as a start script of a
// container or a user's own script, is not seen, and its options are not
// (command lines of processes are not read, because they can hold secrets).
// When the ENTRYPOINT or CMD of an image itself gives sshd options that can
// change its configuration, or names sshd_config or /etc/ssh to do something
// else with it, the settings are not known well enough to pass.
// Nor are variables that "systemctl set-environment" gives to systemd itself.
type SSHD struct {
	// Present is true when an sshd program or its configuration exists.
	Present bool `json:"present"`
	// Config holds the effective global settings, keyed by lowercase keyword.
	// On a live host the values come from `sshd -T`, so defaults of the
	// installed version are included (explicit=false); for a server that has
	// not started, as one with a socket before the first login, from `sshd -G`
	// (OpenSSH 9.3 and later). Otherwise, as on a mounted root and in an image,
	// they are the values set in the files (times in seconds, as sshd -T prints
	// them), and the defaults of the keywords that the built-in checks read, for the sshd package of a distribution
	// whose defaults vmsctl knows. An option of the server's command line
	// (-o, -q, ...) wins over the files, and its source is the file and line
	// that has the option. With -f, the values are those of that file. When
	// several servers are started, a keyword that they do not agree on is not
	// determined (for the ports, addresses, keys and other keywords that tell
	// one server from another, the values of all are listed). Nor is one that a
	// Match block for all connections sets to another value. pamservicename
	// is always there, unless it is not known: OpenSSH before 9.8 takes the
	// name that it is started by.
	Config map[string]facts.Setting `json:"config"`
	// Match lists the Match blocks, whose settings override the global ones,
	// and the options of the command line, for matching connections.
	Match []SSHDMatch `json:"match"`
	// Overridden lists the global lines of the files that set a keyword to
	// another value than an earlier line, which is the one that the server uses.
	// They change nothing, and the standards that ask for no conflicting lines
	// count them. A line that says the same as the first is not in it, nor are
	// keywords whose values add up (Port, HostKey, ...).
	Overridden []SSHDOverridden `json:"overridden"`
	// AlgorithmChanges are the algorithm lists that add to the defaults of the
	// installed version (+), put names before them (^) or take names from
	// them (-), as set ("+aes128-cbc"), keyed by lowercase keyword, when these
	// defaults are not known. Such a keyword is not in config: what the
	// server offers is not known. The lists of several servers have a blank
	// between them.
	AlgorithmChanges map[string]facts.Setting `json:"algorithm_changes"`
}

// SSHDMatch is one Match block.
type SSHDMatch struct {
	Criteria string                   `json:"criteria"`
	Settings map[string]facts.Setting `json:"settings"`
	Source   string                   `json:"source"`
}

// SSHDOverridden is a line that the server does not use.
type SSHDOverridden struct {
	Keyword string `json:"keyword"` // in lower case
	Value   string `json:"value"`
	Source  string `json:"source"`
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

// sshdLists are the keywords with a list of algorithms that can change the
// defaults instead of replacing them.
var sshdLists = []string{
	"casignaturealgorithms", "ciphers", "hostbasedacceptedalgorithms", "hostkeyalgorithms", "kexalgorithms", "macs",
	"pubkeyacceptedalgorithms",
}

type sshdCollector struct{}

func (sshdCollector) Name() string          { return "sshd" }
func (sshdCollector) Version() int          { return 6 }
func (sshdCollector) Access() engine.Access { return engine.AccessFilesystem }
func (sshdCollector) Type() reflect.Type    { return reflect.TypeFor[SSHD]() }

func (sshdCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	s := &SSHD{Config: map[string]facts.Setting{}, Match: []SSHDMatch{}, Overridden: []SSHDOverridden{}, AlgorithmChanges: map[string]facts.Setting{}}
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

	ofCommand, variant, problem := sshdOfCommand(ctx, h.FS, h.Command)
	if problem != "" {
		problems = append(problems, problem)
	}
	r := &sshdReader{h: h, files: map[string]*sshdParser{}}
	r.effective, r.printed, r.effectiveErr = sshdEffective(ctx, h)
	r.notReady, _ = errors.AsType[sshdNotReadyError](r.effectiveErr)
	if err := r.effectiveErr; r.notReady != "" || errors.Is(err, hostfs.ErrUnavailable) || errors.Is(err, hostfs.ErrNotInstalled) {
		// A server that has not started, a mounted root, or no server
		// program: the explicit values are known, and the defaults of a
		// distribution's own server.
		r.effectiveErr = nil
		own := servers
		if len(own) == 0 {
			own = []sshdServer{{}}
		}
		if !variant && !slices.ContainsFunc(own, func(s sshdServer) bool { return !s.packaged(h.FS) }) {
			r.defaults, r.splits = sshdDefaultsOf(h.FS)
		}
		if r.splits == splitsUnknown && !variant {
			r.splits = sshdSplitsOf(ctx, h.FS, own)
		}
	}
	if r.effective != nil && !slices.ContainsFunc(servers, func(s sshdServer) bool { return !s.testedProgram(h.FS) }) {
		r.splits = splitsNew
		if _, separate := r.effective[sshdChallenge]; separate {
			r.splits = splitsOld
		}
	}
	if r.effective != nil && r.printed.String() == hostfs.SSHDConfigTestPort.String() {
		if err := r.withoutTestPort(); err != nil {
			r.effective, r.effectiveErr = nil, err
		}
	}
	var configs []sshdServerConfig
	for _, server := range servers {
		c, problem := r.config(server)
		if problem != "" {
			problems = append(problems, problem)
			continue
		}
		configs = append(configs, c)
	}
	if len(configs) == 0 && found {
		// The usual file may not be the one that the server reads.
		return engine.Facts{Value: s, Skipped: append(r.skipped, problems...), Unknown: []string{"config", "match", "overridden", "algorithm_changes"}}, nil
	}
	if len(configs) == 0 {
		// Nothing starts a server: the files say how it would be configured.
		c, _ := r.config(sshdServer{})
		configs = append(configs, c)
	}
	if r.err != nil {
		return engine.Facts{}, r.err
	}

	f := engine.Facts{Value: s, Complete: len(r.skipped) == 0, Skipped: r.skipped, Absent: r.absent}
	var reason string
	if s.Config, reason, f.Unknown = mergeSSHDConfigs(configs, r.absent); reason != "" {
		f.Skipped = append(f.Skipped, reason)
	}
	for _, key := range ofCommand {
		delete(s.Config, key)
		f.Unknown, f.Skipped = append(f.Unknown, "config."+key), append(f.Skipped, "the command of the image sets "+key)
	}
	for _, c := range configs {
		for _, key := range sshdLists {
			set, ok := c.changes[key]
			if !ok {
				continue
			}
			prev, ok := s.AlgorithmChanges[key]
			switch {
			case !ok:
				f.Unknown = append(f.Unknown, "config."+key)
			case slices.Contains(strings.Fields(prev.Value), set.Value):
				continue
			default:
				set.Value, set.Source = prev.Value+" "+set.Value, prev.Source+" and "+set.Source
			}
			s.AlgorithmChanges[key] = set
			f.Skipped = append(f.Skipped, c.changes[key].Source+" only changes the default of "+key+", which is not known")
		}
	}
	for _, file := range r.order {
		s.Match = append(s.Match, r.files[file].matches...)
		s.Overridden = append(s.Overridden, r.files[file].overridden...)
	}
	if len(problems) > 0 {
		// Another server, or other options, can hide: what is known can fail
		// a check but not make one pass.
		f.Partial, f.Skipped = []string{"config", "match", "overridden", "algorithm_changes"}, append(f.Skipped, problems...)
	}
	return f, nil
}

// sshdServerConfig is the configuration of one server.
type sshdServerConfig struct {
	name    string
	config  map[string]facts.Setting
	unknown map[string]string        // why a keyword has a value that is not known
	changes map[string]facts.Setting // see SSHD.AlgorithmChanges
}

// notKnown takes keywords out of the configuration, and says why.
func (c *sshdServerConfig) notKnown(why string, keys ...string) {
	for _, key := range keys {
		delete(c.config, key)
		c.unknown[key] = why
	}
}

const everyone = "all connections"

// matchReach says for whom a Match block counts when that is all connections, in any way to write it, or all that have an IPv4 or IPv6 address or
// a user that exists: for them the global value says nothing. It is "" for a block that picks some of them, as a list that leaves somebody out (!) does.
// ports are those that the server listens on: a block for the only one is for all connections.
func matchReach(criteria string, ports []string) string {
	if strings.EqualFold(criteria, "all") {
		return everyone
	}
	words := strings.FieldsFunc(criteria, func(c rune) bool { return strings.ContainsRune(sshdSpace+`="`, c) })
	if len(words) == 0 || len(words)%2 != 0 {
		return ""
	}
	who := everyone
	for i := 0; i < len(words); i += 2 {
		keyword, list := strings.ToLower(words[i]), strings.Split(words[i+1], ",")
		has := func(f func(p string) bool) bool { return slices.ContainsFunc(list, f) }
		address := keyword == "address" || keyword == "localaddress"
		anyone := has(func(p string) bool {
			return strings.Contains(p, "*") && strings.Trim(p, "*?") == "" && strings.Count(p, "?") < 2
		})
		// sshd refuses a /0 behind an address that is not all zeros.
		ipv4 := address && has(func(p string) bool { return strings.HasSuffix(p, "/0") && !strings.Contains(p, ":") })
		ipv6 := address && has(func(p string) bool { return strings.HasSuffix(p, "/0") && strings.Contains(p, ":") })
		switch {
		case has(func(p string) bool { return strings.HasPrefix(p, "!") }):
			return ""
		case keyword == "localport" && !slices.ContainsFunc(ports, func(p string) bool { return !samePort(p, words[i+1]) }):
		case anyone && (address || keyword == "user" || keyword == "host" || keyword == "version"), ipv4 && ipv6:
		case anyone && keyword == "group":
			who = "all users that exist"
		case ipv4:
			who = "all IPv4 connections"
		case ipv6:
			who = "all IPv6 connections"
		default:
			return ""
		}
	}
	return who
}

// samePort reports whether two ports are the same one: sshd reads 022 and +22 as 22.
func samePort(a, b string) bool {
	n, err := strconv.Atoi(a)
	m, other := strconv.Atoi(b)
	return err == nil && other == nil && n == m
}

// sshdReader reads the configuration of the servers.
type sshdReader struct {
	h     *hostfs.Host
	files map[string]*sshdParser // by configuration file
	order []string               // of the files, as they were read
	// effective is what sshd -T prints, nil when only the files are known;
	// printed is the command that did.
	effective    map[string]string
	printed      hostfs.Command
	effectiveErr error // why sshd -T, which was to print it, did not
	// defaults are those of the distribution's own server, when nothing
	// printed them; nil when they are not known.
	defaults map[string]facts.Setting
	notReady sshdNotReadyError
	absent   string // why the defaults of a server are not known, if notReady is the cause
	splits   sshdSplits
	skipped  []string
	err      error // the facts cannot be collected
}

// file parses a server's configuration file once; "" is an empty one.
func (r *sshdReader) file(name string) (*sshdParser, error) {
	if p, ok := r.files[name]; ok {
		return p, nil
	}
	p := &sshdParser{fsys: r.h.FS, splits: r.splits, global: map[string]facts.Setting{}}
	if name != "" {
		if err := p.parseFile(name, 0); err != nil {
			if name != sshdConfig || !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
			p.missing = true
		}
	}
	r.files[name], r.order, r.skipped = p, append(r.order, name), append(r.skipped, p.skipped...)
	return p, nil
}

// config returns the configuration of a server. The problem says why it is
// not known; an error that leaves no server's known is in r.err.
func (r *sshdReader) config(server sshdServer) (c sshdServerConfig, problem string) {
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
	tested := server.testedProgram(r.h.FS)
	if tested && r.notReady != "" {
		r.absent = r.notReady.Error()
	}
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
	case r.defaults != nil && len(p.skipped) == 0 && !p.missing:
		// What was not read could set any keyword.
		config = maps.Clone(r.defaults)
		maps.Copy(config, p.global)
		_, separate = r.defaults[sshdChallenge]
	case r.effective == nil:
		separate = r.splits == splitsOld && len(p.skipped) == 0 && !p.missing
	case !tested:
	case name == sshdConfig:
		config = map[string]facts.Setting{}
		for key, value := range r.effective {
			set := facts.Setting{Value: value, Source: r.printed.String() + " (default)"}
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
				config[key] = facts.Setting{Value: value, Source: r.printed.String() + " (default)"}
			}
		}
	}
	o := server.options
	separate = separate && (r.effective == nil || name != sshdConfig || o.kbd != nil || o.challenge != nil)
	c = sshdServerConfig{name: server.name, config: o.withOptions(config, p, separate), unknown: map[string]string{}}
	const notKnownAt = "set at %s to a value that is not known"
	for key, source := range o.unknown {
		c.unknown[key] = fmt.Sprintf(notKnownAt, source)
	}
	settled := map[string]bool{}                     // by the first block for everyone that has the keyword
	ports, sockets := sshdPorts(c.config), o.sockets // of these two, which one counts is not certain
	if o.generated {
		sockets = slices.Concat(sockets, sshdPorts(config)) // without the options of the server
	} else if len(sockets) == 0 {
		sockets = ports
	}
	for _, m := range p.matches {
		who, bySocket := matchReach(m.Criteria, ports), matchReach(m.Criteria, sockets)
		certain := who == bySocket
		who = cmp.Or(who, bySocket)
		if who == "" {
			continue
		}
		for key, set := range m.Settings { // which the server uses, and not the global value or that of an option
			if settled[key] {
				continue
			}
			settled[key] = who == everyone && certain && !sshdCumulative[key]
			if _, option := o.set[key]; strings.EqualFold(m.Criteria, "all") && !option && r.effective != nil && tested && name == sshdConfig && r.splits == splitsNew {
				continue // sshd -T has it, but for that of OpenSSH 7.4
			}
			have, why := c.config[key].Value, "set for "+who+" at "+m.Source
			if separate && key == sshdKbd {
				c.notKnown(why, sshdKbd, sshdChallenge)
			} else if have != set.Value && (!sshdPlain[key] || !strings.EqualFold(have, set.Value)) {
				c.notKnown(why, key)
			}
		}
	}
	if kbd, set := c.config[sshdKbd]; set && r.effective == nil && r.splits == splitsUnknown && kbd.Value != o.withOptions(config, p, true)[sshdKbd].Value {
		c.notKnown("which the version of the server decides, and that is not known", sshdKbd)
	}
	c.changes = r.changeLists(c.config, tested)
	if _, set := c.config[sshdPAMService]; !set && c.unknown[sshdPAMService] == "" {
		_, has := r.effective[sshdPAMService]
		if service, err := server.pamService(r.h.FS, r.effective != nil && tested && !has); err == nil {
			c.config[sshdPAMService] = service
		} else {
			c.unknown[sshdPAMService] = fmt.Sprintf(notKnownAt, err)
		}
	}
	return c, ""
}

// changeLists replaces each list of a server's configuration that changes the
// defaults with the one that comes out of it. When the defaults are not known,
// it takes the list out, and returns it by its keyword.
func (r *sshdReader) changeLists(config map[string]facts.Setting, tested bool) map[string]facts.Setting {
	changes := map[string]facts.Setting{}
	for _, key := range sshdLists {
		set, ok := config[key]
		if !ok || !strings.ContainsAny(set.Value[:min(1, len(set.Value))], "+-^") {
			continue
		}
		if tested && r.effective != nil {
			// sshd -T prints the default of what its file does not set.
			if read, err := r.testedFile(); err == nil && len(read.skipped) == 0 && !read.global[key].Explicit {
				if value, ok := changeSSHDList(r.effective[key], set.Value); ok {
					set.Value = value
					config[key] = set
					continue
				}
			}
		}
		delete(config, key)
		changes[key] = set
	}
	return changes
}

// changeSSHDList changes a list of algorithms as sshd does. ok is false when
// the list is not known, or a name is a pattern, which can stand for any
// algorithm of the installed version (or, to take away, be written in a way
// that is not followed here).
func changeSSHDList(list, change string) (changed string, ok bool) {
	if list == "" || strings.ContainsAny(change, "*?!") {
		return "", false
	}
	names, given := strings.Split(list, ","), strings.Split(change[1:], ",")
	switch change[0] {
	case '+':
		names = append(names, given...)
	case '^':
		names = append(given, names...)
	case '-':
		names = slices.DeleteFunc(names, func(n string) bool { return slices.Contains(given, n) })
	}
	var out []string
	for _, n := range names {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return strings.Join(out, ","), true
}

// testedFile parses the file that sshd -T reads, for a server with another
// one: what it does not set, sshd -T prints the default of.
func (r *sshdReader) testedFile() (*sshdParser, error) {
	if p, ok := r.files[sshdConfig]; ok {
		return p, nil
	}
	p := &sshdParser{fsys: r.h.FS, splits: r.splits, global: map[string]facts.Setting{}}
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
// what if that cannot be a secret (sshdPlain). absent says why defaults are not
// known.
func mergeSSHDConfigs(servers []sshdServerConfig, absent string) (config map[string]facts.Setting, reason string, unknown []string) {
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
	note := ""
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		var values, says []string
		var first facts.Setting
		known := 0
		open := "" // why the value is not known
		for _, s := range servers {
			if why, ok := s.unknown[key]; ok {
				open = why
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
			unsure = append(unsure, key+" ("+open+")")
		case len(values) > 1:
			differ = append(differ, key+" ("+strings.Join(says, ", ")+")")
		default:
			unsure = append(unsure, key+" ("+says[0]+", and a default that is not known)")
			if absent != "" {
				note = "; " + absent
			}
		}
		unknown = append(unknown, "config."+key)
	}
	if len(unknown) == 0 {
		return config, "", nil
	}
	server := "the SSH server"
	if of := strings.Join(names, " and of "); of != "" { // nothing starts it otherwise
		server += " of " + of
	}
	return config, fmt.Sprintf("%s has %s", server, strings.Join(append(differ, unsure...), ", ")) + note, unknown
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

// sshdNotReadyError says why sshd -T refuses to print the configuration when
// something else than the configuration files is missing: what the start of the
// server makes, or the right to read the host keys. The explicit values of the
// files still count, and the defaults of sshdDefaults where they are the
// server's; the others stay unknown.
type sshdNotReadyError string

func (why sshdNotReadyError) Error() string {
	return "sshd -T does not tell the defaults, because " + string(why)
}

const (
	// Of a service that systemd makes the directory for (Debian and Ubuntu):
	// one with a socket has none until somebody connects.
	sshdNoDirectory sshdNotReadyError = "the SSH server is not started and its directory /run/sshd is not there: start the server and scan again, or set the value in its configuration"
	// Of the RHEL family, which makes the keys at the first start.
	sshdNoKeys      sshdNotReadyError = "the SSH server has no host keys, which its first start makes: start the server and scan again, or set the value in its configuration"
	sshdKeysNotRead sshdNotReadyError = "it cannot read the host keys: run vmsctl as root, or set the value in the configuration of the server"
)

// sshdNotReady returns the reason that the message of a refusal stands for, or
// "" when it is about something else.
func sshdNotReady(fsys hostfs.FS, message string) sshdNotReadyError {
	message = strings.ToLower(message)
	switch {
	case strings.Contains(message, "missing privilege separation directory"):
		return sshdNoDirectory
	case !strings.Contains(message, "no hostkeys available"):
		return ""
	}
	if keys, _, _ := hostfs.Glob(fsys, "/etc/ssh/ssh_host_*_key"); len(keys) > 0 {
		return sshdKeysNotRead
	}
	return sshdNoKeys
}

// sshdEffective returns the effective configuration, and the command that
// printed it: sshd -T, sshd -T -C lport=1 for a configuration with Match
// LocalPort, or sshd -G for a server that is not started.
func sshdEffective(ctx context.Context, h *hostfs.Host) (map[string]string, hostfs.Command, error) {
	cfg, err := sshdPrint(ctx, h, hostfs.SSHDConfigTest)
	if errors.Is(err, errSSHDLocalPort) {
		cfg, err = sshdPrint(ctx, h, hostfs.SSHDConfigTestPort)
		return cfg, hostfs.SSHDConfigTestPort, err
	}
	if notReady, ok := errors.AsType[sshdNotReadyError](err); ok {
		cfg, err = sshdPrint(ctx, h, hostfs.SSHDConfigPrint)
		if errors.Is(err, errSSHDUsage) || errors.Is(err, hostfs.ErrUnavailable) || errors.Is(err, errSSHDLocalPort) {
			err = notReady // -G takes no port
		}
		return cfg, hostfs.SSHDConfigPrint, err
	}
	return cfg, hostfs.SSHDConfigTest, err
}

// withoutTestPort makes sure that what sshd -T printed for a connection to
// port 1 are the global values: that no Match block is for this port. Of a
// connection without a user, address and so on, every other criterion says
// the same with a port as without one.
func (r *sshdReader) withoutTestPort() error {
	p, err := r.testedFile()
	if err != nil {
		return fmt.Errorf("%s needs a port that no Match block is for, and not every block is known: %w", hostfs.SSHDConfigTest, err)
	}
	for _, m := range p.matches {
		if !otherLocalPort(m.Criteria) {
			return fmt.Errorf("%s does not tell the global settings, because the Match block at %s can be for the port that vmsctl asks about (1)", hostfs.SSHDConfigTest, m.Source)
		}
	}
	return nil
}

// otherLocalPort reports whether the criteria of a Match block have no
// LocalPort, or one that is not 1. A name is one of /etc/services, which can
// stand for any port.
func otherLocalPort(criteria string) bool {
	words := strings.FieldsFunc(criteria, func(c rune) bool { return strings.ContainsRune(sshdSpace+`="`, c) })
	for i, word := range words {
		if !strings.Contains(strings.ToLower(word), "localport") {
			continue
		}
		if i+1 == len(words) {
			return false
		}
		if port, err := strconv.Atoi(words[i+1]); err != nil || port == 1 {
			return false
		}
	}
	return true
}

// errSSHDLocalPort means that the configuration has a Match block for a port,
// and sshd -T does not print it without one (OpenSSH 8.0 and later).
var errSSHDLocalPort = errors.New("sshd wants a port to print the configuration")

// errSSHDUsage means that the server has no such option.
var errSSHDUsage = errors.New("sshd does not know the option")

// sshdPrint runs a command that prints "keyword value" lines, and parses them.
func sshdPrint(ctx context.Context, h *hostfs.Host, c hostfs.Command) (map[string]string, error) {
	out, err := h.Runner.Run(ctx, c)
	if err != nil {
		return nil, err
	}
	if out.ExitCode != 0 {
		msg := strings.TrimSpace(string(out.Stderr))
		if why := sshdNotReady(h.FS, msg); why != "" {
			return nil, why
		}
		if strings.Contains(msg, "usage: sshd") {
			return nil, errSSHDUsage
		}
		if strings.Contains(msg, "'lport' not in connection test specification") {
			return nil, errSSHDLocalPort
		}
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, fmt.Errorf("%s exited with %d: %s", c, out.ExitCode, msg)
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
	splits  sshdSplits
	global  map[string]facts.Setting
	matches []SSHDMatch
	current *SSHDMatch // nil outside a Match block
	// overridden are the global lines with another value than the first of their keyword.
	overridden []SSHDOverridden
	reads      int
	skipped    []string
	missing    bool // the file is not there, and sshd refuses to start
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
		text := sc.Text()
		if p.splits == splitsOld {
			text, _, _ = strings.Cut(text, "#")
		}
		key, rest := sshdLine(text)
		if key == "" || key[0] == '#' {
			continue
		}
		args, closed := sshdArgs(rest)
		key, value := strings.ToLower(key), strings.Join(args, " ")
		raw := key
		if canonical, ok := sshdAliases[key]; ok {
			key = canonical // sshd -T prints the current name
		}
		src := fmt.Sprintf("%s:%d", name, line)
		switch {
		case p.splits == splitsOld || key == "include": // which looks itself
		case !closed:
			p.skipped = append(p.skipped, src+": a quote that is not closed")
		case p.splits == splitsUnknown && strings.Contains(value, "#"):
			p.skipped = append(p.skipped, src+": a value with a #, which begins a comment in OpenSSH before 8.7, and the version is not known")
		}
		switch key {
		case "include":
			p.include(src, rest, args, closed, depth)
		case "match":
			p.matches = append(p.matches, SSHDMatch{Criteria: value, Settings: map[string]facts.Setting{}, Source: src})
			p.current = &p.matches[len(p.matches)-1]
		default:
			target := p.global
			if p.current != nil {
				target = p.current.Settings
			}
			written := normalizeSSHDValue(value)
			value = sshdSame(key, written)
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
				switch {
				case sshdCumulative[key]:
					prev.Value += " " + value
					target[key] = prev
				case p.current == nil && value != prev.Value:
					p.overridden = append(p.overridden, SSHDOverridden{Keyword: key, Value: written, Source: src})
				}
				continue // the first value wins
			}
			target[key] = facts.Setting{Value: value, Explicit: true, Source: src}
		}
	}
	return sc.Err()
}

// sshdSame is the value in a form that is equal for two that mean the same, as sshd -T prints it: 10m and 600 are the same time.
func sshdSame(key, value string) string {
	if key == "clientaliveinterval" || key == "logingracetime" {
		return sshdSeconds(value)
	}
	return value
}

// include reads the files that an Include line at src names. rest is the line
// after the keyword, args how OpenSSH 8.7 and later splits it.
func (p *sshdParser) include(src, rest string, args []string, closed bool, depth int) {
	if p.splits == splitsOld {
		args, closed = sshdOldArgs(rest)
	}
	files := p.included(src, args)
	switch old, _ := sshdOldArgs(rest); {
	case !closed:
		p.skipped = append(p.skipped, src+": Include with a quote that is not closed")
	case len(args) == 0 || slices.Contains(args, ""):
		p.skipped = append(p.skipped, src+": Include without a file name")
	case p.splits == splitsUnknown && !slices.Equal(old, args) && !slices.Equal(files, p.included(src, old)):
		p.skipped = append(p.skipped, src+": Include names other files in OpenSSH before 8.7, and the version is not known")
	}
	for _, file := range files {
		// sshd restores the Match state after each included file: a Match
		// block opened in a drop-in ends with it.
		saved := p.current
		if err := p.parseFile(file, depth+1); err != nil {
			p.skipped = append(p.skipped, err.Error())
		}
		p.current = saved
	}
}

// included returns the files that patterns of an Include line match, in the
// order in which sshd reads them. What cannot be told is in p.skipped.
func (p *sshdParser) included(src string, patterns []string) (files []string) {
	for _, pattern := range patterns {
		if pattern == "" {
			continue // sshd refuses it
		}
		name, err := sshdGlob(p.fsys, pattern)
		var matches, problems []string
		if err == nil && name != "" {
			// Hidden files only if the pattern names them, as glob(3) does.
			matches, problems, err = hostfs.Glob(p.fsys, name)
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: Include %s: %v", src, pattern, err))
		}
		for _, problem := range problems {
			if !slices.Contains(p.skipped, problem) {
				p.skipped = append(p.skipped, problem)
			}
		}
		for _, file := range matches {
			// sshd reads nothing from a directory.
			if fi, err := p.fsys.Stat(file); err != nil || !fi.IsDir() {
				files = append(files, file)
			}
		}
	}
	return files
}

// sshdGlob turns a pattern of Include, which sshd gives to its own glob(3),
// into one of hostfs.Glob; "" when it cannot match a file.
func sshdGlob(fsys hostfs.FS, pattern string) (string, error) {
	switch pattern[0] {
	case '/':
	case '~': // not a home directory: sshd takes it as it is, from its working directory
		pattern = "/" + pattern
	default:
		pattern = "/etc/ssh/" + pattern
	}
	for _, class := range []string{"[:", "[.", "[="} {
		if strings.Contains(pattern, class) {
			return "", errors.New("character classes are not supported")
		}
	}
	if strings.HasSuffix(pattern, "/") {
		return "", nil // only a directory
	}
	name := "/"
	for elem := range strings.SplitSeq(pattern, "/") {
		if elem == ".." && name != "/" {
			// Taking the name before it out is right only for a directory.
			switch fi, err := fsys.Lstat(name); {
			case errors.Is(err, fs.ErrNotExist) && !hostfs.HasMeta(name):
				return "", nil
			case err != nil || !fi.IsDir():
				return "", errors.New(".. after a link or a pattern is not supported")
			}
		}
		name = path.Join(name, sshdBrackets(elem))
	}
	return name, nil
}

// sshdBrackets writes [!x] as the [^x] of path.Match, and [^x], which is not
// a negation for sshd, as [\^x].
func sshdBrackets(elem string) string {
	var b strings.Builder
	in := false // a bracket expression
	for i := 0; i < len(elem); i++ {
		b.WriteByte(elem[i])
		switch {
		case elem[i] == '\\' && i+1 < len(elem):
			i++
			b.WriteByte(elem[i])
		case in:
			in = elem[i] != ']'
		case elem[i] == '[':
			in = true
			switch next := elem[i+1:]; {
			case strings.HasPrefix(next, "!"):
				i++
				b.WriteByte('^')
			case strings.HasPrefix(next, "^"):
				i++
				b.WriteString(`\^`)
			}
		}
	}
	return b.String()
}

const sshdSpace = " \t\r\n"

// sshdLine splits a line of sshd_config, or an -o option, into its keyword and
// the rest, as sshd does. The keyword is "" for an empty line and one that sshd
// passes over.
func sshdLine(line string) (keyword, rest string) {
	line = strings.TrimRight(line, sshdSpace+"\f")
	keyword, rest, _ = sshdDelim(line)
	if keyword == "" { // leading white space, or =
		keyword, rest, _ = sshdDelim(rest)
	}
	return keyword, rest
}

// sshdDelim takes the next word from a line, as OpenSSH's strdelim does: it
// ends at white space, which may have one = in it, or at the end of a part in
// double quotes. ok is false when a quote is not closed.
func sshdDelim(s string) (word, rest string, ok bool) {
	i := strings.IndexAny(s, sshdSpace+`"=`)
	if i < 0 {
		return s, "", true
	}
	word, rest = s[:i], s[i+1:]
	if s[i] == '"' {
		quoted, after, closed := strings.Cut(rest, `"`)
		if !closed {
			return "", "", false
		}
		return word + quoted, strings.TrimLeft(after, sshdSpace), true
	}
	rest = strings.TrimLeft(rest, sshdSpace)
	if s[i] != '=' && strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], sshdSpace)
	}
	return word, rest, true
}

// sshdSplits is how the server splits the arguments of a line.
type sshdSplits int

const (
	splitsUnknown sshdSplits = iota
	splitsOld                // OpenSSH before 8.7: sshdOldArgs
	splitsNew                // sshdArgs
)

// sshdOldArgs splits the arguments of Include as OpenSSH before 8.7 does:
// single quotes and backslashes are ordinary characters, and a # anywhere
// begins a comment.
func sshdOldArgs(s string) (args []string, closed bool) {
	s, _, _ = strings.Cut(s, "#")
	for {
		word, rest, ok := sshdDelim(s)
		if !ok || word == "" {
			return args, ok
		}
		args, s = append(args, word), rest
	}
}

// sshdArgs splits a value as OpenSSH's argv_split does (8.7 and later):
// single or double quotes group words, a backslash escapes a quote, a
// backslash or (unquoted) a space, and a word starting with # begins a
// comment. closed is false when a quote is not closed, which sshd
// refuses.
func sshdArgs(s string) (args []string, closed bool) {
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
		if quote != 0 {
			return args, false
		}
	}
	return args, true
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
