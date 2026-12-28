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
	"net"
	"net/netip"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Postfix is the `postfix` facts: /etc/postfix/main.cf, the options of the
// smtpd services in /etc/postfix/master.cf, and both files of the other
// instances of Postfix that main.cf names.
type Postfix struct {
	// Present is false when /etc/postfix/main.cf does not exist.
	Present bool `json:"present"`
	// Settings are the parameters set in main.cf (the last assignment wins,
	// as in Postfix) and the defaults of the ones the checks read.
	// disable_vrfy_command is that of a service of master.cf that answers VRFY,
	// when an option there decides it, or that of another instance that is started
	// and answers it, when the first one does not. It is yes or no; any other value
	// is not shown, only that it is neither. It is yes also when
	// master_service_disable turns off every smtpd service.
	Settings map[string]facts.Setting `json:"settings"`
	// RelayProblems say why the configuration lets anyone relay mail
	// through the server, one sentence each; empty when it does not.
	RelayProblems []string `json:"relay_problems"`
	// RelayReview says what a person has to look at to know whether anyone can
	// relay mail through the server, when nothing else decides it: tables that
	// are not followed, every domain in relay_domains, mydestination or
	// virtual_mailbox_domains with recipients that are listed or a transport that
	// may send the mail on, and other instances of Postfix whose configuration
	// cannot be read, or that have a problem and may not be started, one sentence
	// each; and the services of any instance on the network that are not judged
	// (qmqpd).
	RelayReview []string `json:"relay_review"`
	// ClientProblems say why smtpd_client_restrictions of main.cf, or of an smtpd service, lets others connect than the hosts of mynetworks, one sentence each: it is not set, it has an entry
	// besides permit_mynetworks and reject, or no reject, or mynetworks has every address. Other instances that are started count too.
	ClientProblems []string `json:"client_problems"`
}

const (
	postfixDir    = "/etc/postfix" // of the first instance
	postfixMainCF = postfixDir + "/main.cf"
)

// postfixParams are the only parameters kept: main.cf can hold credentials
// (smtp_sasl_password_maps = static:user:secret), so nothing else leaves the
// parser.
var postfixParams = []string{"disable_vrfy_command", "mynetworks", "smtpd_relay_restrictions", "smtpd_recipient_restrictions"}

// postfixRelayParams decide, with relay_domains, whether smtpd relays mail: the
// names of smtpd_restriction_classes decide what the restriction lists do, and
// smtpd refuses the recipients that are not in the last ones.
var postfixRelayParams = []string{"mynetworks", "smtpd_relay_restrictions", "smtpd_recipient_restrictions", "smtpd_restriction_classes", "compatibility_level",
	"relay_recipient_maps", "virtual_mailbox_maps", "local_recipient_maps", "smtpd_reject_unlisted_recipient", "receive_override_options"}

// postfixDefaults are the defaults of the parameters the checks read
// (postconf(5)): VRFY is allowed unless disabled.
var postfixDefaults = map[string]string{"disable_vrfy_command": "no"}

const (
	postfixMasterCF  = postfixDir + "/master.cf"
	postfixMaxExpand = 16 << 10 // bytes of a macro-expanded value
	postfixMaxPath   = 4096     // PATH_MAX
)

type postfixCollector struct{}

func (postfixCollector) Name() string { return "postfix" }

// Version 6 reads the other instances of Postfix (#746), and does not show a disable_vrfy_command that is neither yes nor no. Version 7 adds client_problems.
func (postfixCollector) Version() int          { return 7 }
func (postfixCollector) Access() engine.Access { return engine.AccessFilesystem }
func (postfixCollector) Type() reflect.Type    { return reflect.TypeFor[Postfix]() }

func (postfixCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	p := &Postfix{Settings: map[string]facts.Setting{}, RelayProblems: []string{}, RelayReview: []string{}, ClientProblems: []string{}}
	data, err := h.FS.ReadFile(postfixMainCF)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return engine.Facts{Value: p, Complete: true}, nil
	case err != nil:
		return engine.Facts{}, err
	}
	p.Present = true
	conf := parsePostfix(postfixDir, data, p.Settings)
	for name, def := range postfixDefaults {
		if _, ok := p.Settings[name]; !ok {
			p.Settings[name] = facts.Setting{Value: def, Source: "default (postconf(5))"}
		}
	}
	out := engine.Facts{Value: p, Complete: true}
	services, masterErr := []postfixService(nil), error(nil)
	if master, err := h.FS.ReadFile(postfixMasterCF); err == nil {
		services = conf.services(h.FS, master)
	} else if !errors.Is(err, fs.ErrNotExist) {
		masterErr = err
	}
	off := false // master_service_disable turns off every smtpd, as MULTI_INSTANCE_README has it for the first instance
	if _, set := conf.raw["master_service_disable"]; set {
		running, _ := conf.enabled(h.FS, services)
		off = hasSMTPD(services) && !hasSMTPD(running)
		services = running
	}
	var relay *postfixRelay
	if off { // what main.cf has decides nothing
		relay = &postfixRelay{fsys: h.FS, main: conf, read: map[string]*postfixMatchList{}}
	} else {
		relay = newPostfixRelay(h.FS, conf, services)
	}
	relay.otherServices(services)
	relay.clients(services)
	elsewhere := postfixElsewhere(ctx, h)
	switch {
	case off:
		_, source, _ := conf.get("master_service_disable")
		p.Settings["disable_vrfy_command"] = facts.Setting{Value: "yes", Source: fmt.Sprintf("no smtpd service runs (master_service_disable, %s)", source)}
	case masterErr != nil:
		relay.unknown = append(relay.unknown, fmt.Sprintf("%s: %v", postfixMasterCF, masterErr))
		out.Unknown = []string{"settings.disable_vrfy_command"}
	default: // a "-o name=value" in master.cf overrides main.cf for one service
		vrfy, known := relay.services(services, p.Settings["disable_vrfy_command"])
		p.Settings["disable_vrfy_command"] = vrfy
		if !known {
			out.Unknown = []string{"settings.disable_vrfy_command"}
		}
	}
	vrfy, open, err := relay.others(ctx, p.Settings["disable_vrfy_command"])
	if err != nil {
		return engine.Facts{}, err
	}
	if vrfy != p.Settings["disable_vrfy_command"] { // another instance answers it, whatever the first one does
		out.Unknown = nil
	}
	p.Settings["disable_vrfy_command"] = vrfy
	p.RelayProblems = append(p.RelayProblems, relay.problems...)
	if out.Skipped = relay.unknown; len(relay.problems)+len(relay.unknown) == 0 {
		p.RelayReview = append(p.RelayReview, relay.review...)
	} else {
		out.Skipped = append(out.Skipped, relay.review...)
	}
	if len(out.Skipped) > 0 {
		out.Partial = []string{"relay_problems"} // the other facts do not depend on it
	}
	if elsewhere != "" { // these are not the settings that count
		relay.client, relay.clientUnknown = nil, elsewhere
	}
	p.ClientProblems = append(p.ClientProblems, relay.client...)
	if relay.clientUnknown != "" || masterErr != nil {
		out.Partial = append(out.Partial, "client_problems")
		if relay.clientUnknown != "" && !slices.Contains(out.Skipped, relay.clientUnknown) {
			out.Skipped = append(out.Skipped, relay.clientUnknown)
		}
	}
	switch {
	case answersVRFY(vrfy) == 1:
		out.Unknown = []string{"settings.disable_vrfy_command"}
		out.Skipped = append(out.Skipped, fmt.Sprintf("disable_vrfy_command has a value that cannot be followed (%s)", vrfy.Source))
	case answersVRFY(vrfy) == 0 && open != "": // another instance may answer it
		out.Unknown = []string{"settings.disable_vrfy_command"}
		if !slices.Contains(out.Skipped, open) {
			out.Skipped = append(out.Skipped, open)
		}
	}
	return out, nil
}

// others judges the other instances of Postfix that main.cf names (MULTI_INSTANCE_README), each by a main.cf and a master.cf of its own, and
// adds what they do to r. It returns the disable_vrfy_command of the first instance that answers VRFY, first otherwise, and why another one may answer
// it, "" when none does. An instance is started with the first one when multi_instance_directories has it, its multi_instance_enable is
// yes and there is a multi_instance_wrapper. What another one has wrong is for a person: it may be started by itself, or not at all.
// So is what one has wrong whose services cannot be told.
func (r *postfixRelay) others(ctx context.Context, first facts.Setting) (vrfy facts.Setting, open string, err error) {
	vrfy = first
	wrapper, _, _ := r.main.get("multi_instance_wrapper")
	seen := map[string]bool{postfixDir: true}
	for _, param := range []string{"multi_instance_directories", "alternate_config_directories"} {
		value, source, _ := r.main.get(param)
		notRead := func(why string) {
			// Without the name, which can be anything until there is a file.
			said := fmt.Sprintf("%s names other instances of Postfix, and %s (%s)", param, why, source)
			open = cmp.Or(open, said)
			if param == "multi_instance_directories" && wrapper != "" {
				r.clientUnknown = cmp.Or(r.clientUnknown, said)
			}
			if !slices.Contains(r.review, said) {
				r.review = append(r.review, said)
			}
		}
		for _, dir := range postfixFields(value) {
			if err := ctx.Err(); err != nil {
				return vrfy, open, err
			}
			// Behind a link ".." is the directory above what the link leads to, not above the link.
			if !path.IsAbs(dir) || strings.Contains(dir, "$") || slices.Contains(strings.Split(dir, "/"), "..") {
				notRead("one has a value that cannot be followed")
				continue
			}
			if dir = path.Clean(dir); seen[dir] {
				continue
			}
			if seen[dir] = true; len(seen) > postfixMaxInstances {
				notRead("there are too many to read them all")
				return vrfy, open, nil
			}
			main, err := r.fsys.ReadFile(path.Join(dir, "main.cf"))
			master, masterErr := r.fsys.ReadFile(path.Join(dir, "master.cf"))
			if err := cmp.Or(err, masterErr); err != nil {
				notRead(fmt.Sprintf("main.cf or master.cf of one cannot be read: %v", readFailure(err)))
				continue
			}
			settings := map[string]facts.Setting{}
			conf := parsePostfix(dir, main, settings)
			if _, set := conf.raw["config_directory"]; !set {
				conf.raw["config_directory"] = dir
			}
			services, sure := conf.enabled(r.fsys, conf.services(r.fsys, master))
			if !hasSMTPD(services) {
				relay := &postfixRelay{main: conf}
				relay.otherServices(services)
				r.review = appendPrefixed(r.review, "the instance in "+dir+": ", relay.review)
				continue
			}
			own, set := settings["disable_vrfy_command"]
			if !set {
				own = facts.Setting{Value: postfixDefaults["disable_vrfy_command"], Source: fmt.Sprintf("default (postconf(5)), which %s does not change", conf.mainCF())}
			}
			relay := newPostfixRelay(r.fsys, conf, services)
			relay.otherServices(services)
			own, known := relay.services(services, own)
			enabled, _, _ := conf.get("multi_instance_enable")
			started := sure && param == "multi_instance_directories" && wrapper != "" && strings.EqualFold(enabled, "yes")
			name := "the instance in " + dir + ": "
			if started {
				r.problems = appendPrefixed(r.problems, name, relay.problems)
				r.unknown = appendPrefixed(r.unknown, name, relay.unknown)
				relay.clients(services)
				r.client = appendPrefixed(r.client, name, relay.client)
				if relay.clientUnknown != "" {
					r.clientUnknown = cmp.Or(r.clientUnknown, name+relay.clientUnknown)
				}
			} else {
				if !sure && param == "multi_instance_directories" && wrapper != "" && strings.EqualFold(enabled, "yes") {
					r.clientUnknown = cmp.Or(r.clientUnknown, name+"which of its services run cannot be told")
				}
				name = "the instance in " + dir + ", whose smtpd may not be started: "
				r.review = appendPrefixed(r.review, name, append(relay.problems, relay.unknown...))
			}
			r.review = appendPrefixed(r.review, name, relay.review)
			switch {
			case started && answersVRFY(own) > answersVRFY(vrfy):
				vrfy = own
			case !known || answersVRFY(own) > 0:
				open = cmp.Or(open, fmt.Sprintf("%sits disable_vrfy_command may let it answer VRFY (%s)", name, own.Source))
			}
		}
	}
	return vrfy, open, nil
}

func appendPrefixed(to []string, prefix string, sentences []string) []string {
	for _, s := range sentences {
		to = append(to, prefix+s)
	}
	return to
}

// enabled leaves out the services that master_service_disable turns off: the first of its patterns that matches decides, "inet" (a type),
// "smtp/inet" or "smtp.inet", or one of these after a "!", which keeps them. Postfix 2.10 (Enterprise Linux 7) does not know the
// "/". sure is false when a macro that is not followed, or a "/" for a Postfix that may not know it, may turn off one that is left.
func (c postfixMain) enabled(fsys hostfs.FS, services []postfixService) (left []postfixService, sure bool) {
	value, _, _ := c.get("master_service_disable")
	os, err := hostfs.DetectOS(fsys)
	knowsSlash := err == nil && os.Supported && (os.Family != hostfs.FamilyRHEL || os.VersionMajor != 7)
	sure = true
	left = slices.DeleteFunc(slices.Clone(services), func(s postfixService) bool {
		for _, pattern := range postfixFields(value) {
			if strings.Contains(pattern, "$") {
				sure = false
				return false
			}
			bare := strings.TrimLeft(pattern, "!")
			if slices.ContainsFunc([]string{s.kind, s.name + "/" + s.kind, s.name + "." + s.kind}, func(name string) bool { return strings.EqualFold(name, bare) }) {
				if strings.Contains(bare, "/") && !knowsSlash {
					sure = false
					return false
				}
				return (len(pattern)-len(bare))%2 == 0
			}
		}
		return false
	})
	if !slices.ContainsFunc(left, func(s postfixService) bool { return s.kind == "inet" }) {
		// postscreen is what hands the connections to these.
		left = slices.DeleteFunc(left, func(s postfixService) bool { return s.kind == "pass" })
	}
	return left, sure
}

func hasSMTPD(services []postfixService) bool {
	return slices.ContainsFunc(services, func(s postfixService) bool { return s.program == "smtpd" })
}

// postfixNoMail are the programs that take no mail when they listen on the network, and smtpd and postscreen, which are judged. Any other one may, such
// as qmqpd.
var postfixNoMail = []string{"smtpd", "postscreen", "anvil", "dnsblog", "proxymap", "scache", "showq", "tlsmgr", "tlsproxy", "trivial-rewrite", "verify"}

// otherServices leaves the network services to a person that may take mail and are not judged. One that only this host can reach,
// as a content filter has it (127.0.0.1:10025), is not one of them.
func (r *postfixRelay) otherServices(services []postfixService) {
	for _, s := range services {
		// services says it of an smtpd that is elsewhere.
		judged := slices.Contains(postfixNoMail, s.program) && (!s.elsewhere || s.program == "smtpd")
		if s.kind == "inet" && !judged && !s.loopback() {
			r.review = append(r.review, fmt.Sprintf("the %s service is not smtpd: whether it takes mail from anyone, as qmqpd can, is not followed (%s:%d)", s.name, r.main.masterCF(), s.line))
		}
	}
}

// loopback reports whether an inet service names an address of this host only: without a host it has those of inet_interfaces.
func (s postfixService) loopback() bool {
	host, _, err := net.SplitHostPort(s.name)
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	return strings.EqualFold(host, "localhost") || err == nil && addr.Unmap().IsLoopback()
}

// What a transport (virtual_transport, local_transport) does with the mail for the domains that it is for.
const (
	postfixKeeps   = iota // it stays here, unless transport_maps says otherwise
	postfixSendsOn        // the SMTP client takes it to another server
	postfixMaySend        // cannot be followed
)

// transport follows a parameter that names a transport, which trivial-rewrite reads.
func (c postfixMain) transport(param string, services []postfixService) int {
	value, _, _ := c.get(param)
	transport, _, _ := strings.Cut(value, ":")
	program, elsewhere := transport, false // what a service of that name runs in the packaged master.cf
	if transport == "relay" {
		program = "smtp"
	}
	for i := range services {
		s := &services[i]
		if s.name == transport && s.kind == "unix" {
			program, elsewhere = s.program, s.elsewhere
		}
		if _, ok := s.overrides(c.with(param)); s.program == "trivial-rewrite" && (ok || s.elsewhere) {
			return postfixMaySend
		}
	}
	switch {
	case strings.Contains(transport, "$"), elsewhere:
		return postfixMaySend
	case program == "smtp":
		return postfixSendsOn
	}
	return postfixKeeps
}

// virtualDomains is the parameter that has the virtual mailbox domains: the default of virtual_mailbox_domains is $virtual_mailbox_maps.
func (c postfixMain) virtualDomains() string {
	if _, ok := c.raw["virtual_mailbox_domains"]; ok {
		return "virtual_mailbox_domains"
	}
	return "virtual_mailbox_maps"
}

// What smtpd does with a recipient that a parameter with tables of the valid ones (relay_recipient_maps) does not have.
const (
	postfixAnyone = iota // takes it: the tables are empty or have everyone, or it does not look
	postfixTables        // refuses it, but a table that is not followed may have everyone
	postfixListed        // refuses it
)

// recipients follows a parameter with tables of the valid recipients.
func (r *postfixRelay) recipients(conf postfixMain, param string) int {
	value, source, set := conf.get(param)
	if !set && param == "local_recipient_maps" { // the default
		value = expandPostfix("proxy:unix:passwd.byname $alias_maps", conf.raw)
	}
	some, tables := false, []string{}
	for _, tok := range postfixFields(value) {
		if m := postfixMacro.FindString(tok); m == tok {
			name := strings.Trim(m, "${}()")
			if _, set := conf.raw[name]; !set {
				some = some || name == "alias_maps" // the other ones are empty when they are not set
				continue
			}
		}
		some = true
		if postfixTable(tok) != "unix:passwd.byname" { // the accounts of the host
			tables = append(tables, tok)
		}
	}
	key := param + " " + strings.Join(tables, " ")
	l := r.read[key]
	if l == nil {
		l = &postfixMatchList{fsys: r.fsys, param: param, raw: conf.raw, files: &r.otherFiles}
		l.read(strings.Join(tables, " "), source, false, 0)
		r.read[key] = l
	}
	switch {
	case !some, l.everything != "", !conf.asksRecipients():
		return postfixAnyone
	case len(l.review)+len(l.unknown) > 0:
		return postfixTables
	}
	return postfixListed
}

// asksRecipients reports whether smtpd looks a recipient up in those tables: always, unless smtpd_reject_unlisted_recipient is no. Then a
// restriction can ask for it. receive_override_options turns both off.
func (c postfixMain) asksRecipients() bool {
	options, _, _ := c.get("receive_override_options")
	if slices.ContainsFunc(postfixFields(options), func(o string) bool { return strings.EqualFold(o, "no_unknown_recipient_checks") }) {
		return false
	}
	if reject, _, _ := c.get("smtpd_reject_unlisted_recipient"); !strings.EqualFold(reject, "no") {
		return true
	}
	for _, param := range []string{"smtpd_relay_restrictions", "smtpd_recipient_restrictions"} {
		list, _, _ := c.get(param)
		last := ""
		for _, tok := range postfixFields(strings.ToLower(list)) {
			if tok == "reject_unlisted_recipient" && last != "warn_if_reject" { // which only logs
				return true
			}
			if tok == "permit" || tok == "permit_auth_destination" {
				break // the rest does not see mail for these domains
			}
			last = tok
		}
	}
	return false
}

// postfixOption is the option of a service in master.cf that sets a parameter:
// "-o", with flags that take no value before it, and the assignment after it or
// as the next argument.
var postfixOption = regexp.MustCompile(`^-[cdDlSuvVz]*o(.*)$`)

// postfixReference is a parameter that a value names: $name, ${name}, $(name),
// and ${name?value} and the like.
var postfixReference = regexp.MustCompile(`\$[{(]?\s*([A-Za-z_0-9]+)`)

// with returns the parameters and those that their values name, directly or
// through others.
func (c postfixMain) with(params ...string) map[string]bool {
	all := map[string]bool{}
	queue := slices.Clone(params)
	for i := 0; i < len(queue); i++ {
		if all[queue[i]] {
			continue
		}
		all[queue[i]] = true
		for _, m := range postfixReference.FindAllStringSubmatch(c.raw[queue[i]], -1) {
			queue = append(queue, m[1])
		}
	}
	return all
}

// postfixService is an entry of master.cf.
type postfixService struct {
	name, kind string // kind is inet, unix, fifo or pass
	program    string // the name of the program that it runs, see postfixProgram
	elsewhere  bool   // that program may be another one than Postfix's of this name
	line       int
	options    map[string]string // "-o name=value"; the last one of a name wins
}

// postfixProgram is what a command of master.cf runs: its name, and whether it is, or may be, outside daemon_directory, where a program can be another one than
// Postfix's of that name. Postfix puts "$daemon_directory/" before any command, so ./smtpd and /smtpd are smtpd, and ../postfix/smtpd is when the
// directory is /usr/libexec/postfix. Every comparison with the name of a program goes through it.
// directory is daemon_directory, as directory has it.
func postfixProgram(directory func() string, command string) (name string, elsewhere bool) {
	name = path.Base(command)
	rel := strings.TrimLeft(command, "/")
	if path.Clean(rel) == name && !strings.Contains(rel, "..") {
		return name, false
	}
	down := rel
	for strings.HasPrefix(down, "../") {
		down = strings.TrimLeft(down[len("../"):], "/")
	}
	dir := directory()
	return name, dir == "" || strings.Contains(down, "..") || path.Join(dir, path.Dir(rel)) != dir
}

// daemonDirectory is daemon_directory when ".." from it can be followed, "" otherwise: when it is not set, as the default depends on the build, or when
// it is, or may be, behind a link, as ".." is then the directory above what the link leads to.
func (c postfixMain) daemonDirectory(fsys hostfs.FS) string {
	dir, _, _ := c.get("daemon_directory")
	if !path.IsAbs(dir) || len(dir) > postfixMaxPath || strings.Contains(dir, "$") || strings.Contains(dir, "..") {
		return ""
	}
	dir = path.Clean(dir)
	for at := dir; at != "/"; at = path.Dir(at) {
		if info, err := fsys.Lstat(at); err != nil && !hostfs.IsMissing(err) || err == nil && info.Mode&fs.ModeSymlink != 0 {
			return ""
		}
	}
	return dir
}

// services reads master.cf. An option is also written as
// "-o { name = value }" (Postfix 3.0). Of the entries with the same name and type,
// Postfix uses the last.
func (c postfixMain) services(fsys hostfs.FS, data []byte) []postfixService {
	var out []postfixService
	var lines [][]string // with the lines that continue them
	var first []int
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), hostfs.MaxReadSize+1) // any line of a file that was read
	for n := 1; sc.Scan(); n++ {
		text := sc.Text()
		trimmed := strings.TrimSpace(text)
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
			continue
		case (text[0] == ' ' || text[0] == '\t') && len(lines) > 0:
			lines[len(lines)-1] = append(lines[len(lines)-1], trimmed)
		default:
			lines = append(lines, []string{trimmed})
			first = append(first, n)
		}
	}
	last := map[[2]string]int{}
	directory := sync.OnceValue(func() string { return c.daemonDirectory(fsys) })
	for i, l := range lines {
		f := postfixSplit(strings.Join(l, " "), " \t\r\n")
		if len(f) < 8 {
			continue // Postfix does not start with such a line
		}
		s := postfixService{name: f[0], kind: f[1], line: first[i], options: map[string]string{}}
		s.program, s.elsewhere = postfixProgram(directory, f[7])
		for j := 8; j < len(f); j++ {
			m := postfixOption.FindStringSubmatch(f[j])
			if m == nil {
				continue
			}
			assignment := m[1]
			if assignment == "" && j+1 < len(f) {
				j++
				assignment = f[j]
			}
			if strings.HasPrefix(assignment, "{") {
				assignment = strings.TrimSuffix(assignment[1:], "}")
			}
			if name, value, ok := strings.Cut(assignment, "="); ok {
				s.options[strings.TrimSpace(name)] = strings.TrimSpace(value)
			}
		}
		if at, ok := last[[2]string{f[0], f[1]}]; ok {
			out[at] = s
			continue
		}
		last[[2]string{f[0], f[1]}] = len(out)
		out = append(out, s)
	}
	return out
}

// overrides returns the first of the parameters, in order of name, that an option
// of the service sets.
func (s postfixService) overrides(params map[string]bool) (string, bool) {
	for _, name := range slices.Sorted(maps.Keys(s.options)) {
		if params[name] {
			return name, true
		}
	}
	return "", false
}

// postfixMain is what main.cf sets: the values as written, and their lines. For a
// service of master.cf, its options are laid over them.
type postfixMain struct {
	dir     string // the directory of main.cf and master.cf
	raw     map[string]string
	line    map[string]int
	service *postfixService
}

// of returns the parameters as a service has them.
func (c postfixMain) of(s *postfixService) postfixMain {
	raw := maps.Clone(c.raw)
	maps.Copy(raw, s.options)
	return postfixMain{dir: c.dir, raw: raw, line: c.line, service: s}
}

func (c postfixMain) mainCF() string   { return c.dir + "/main.cf" }
func (c postfixMain) masterCF() string { return c.dir + "/master.cf" }

// get returns the value of a parameter with its macros expanded, and its source.
func (c postfixMain) get(name string) (value, source string, set bool) {
	v, set := c.raw[name]
	source = fmt.Sprintf("%s:%d", c.mainCF(), c.line[name])
	if c.service != nil {
		if _, ok := c.service.overrides(c.with(name)); ok { // also one that the value names
			source = fmt.Sprintf("%s:%d", c.masterCF(), c.service.line)
		}
	}
	return expandPostfix(v, c.raw), source, set
}

// parsePostfix reads main.cf: "name = value" lines, a line starting with
// white space continues the one before, a line whose first non-blank character
// is "#" is a comment. It records the parameters the checks read (the last
// assignment wins). dir is where the file is.
func parsePostfix(dir string, data []byte, settings map[string]facts.Setting) postfixMain {
	conf := postfixMain{dir: dir, raw: map[string]string{}, line: map[string]int{}}
	type entry struct {
		name  string
		value []string // with the lines that continue it
		line  int
	}
	var entries []entry
	continues := false // the line before was an assignment
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), hostfs.MaxReadSize+1) // any line of a file that was read
	for line := 1; sc.Scan(); line++ {
		text := sc.Text()
		trimmed := strings.TrimSpace(text)
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
			continue // blank, or a comment line
		case (text[0] == ' ' || text[0] == '\t') && continues:
			e := &entries[len(entries)-1]
			e.value = append(e.value, trimmed)
			continue
		}
		name, value, ok := strings.Cut(text, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			continues = false // a line that is no assignment ends the one before
			continue
		}
		entries = append(entries, entry{name, []string{strings.TrimSpace(value)}, line})
		continues = true
	}
	for _, e := range entries {
		value := strings.TrimSpace(strings.Join(e.value, " "))
		conf.raw[e.name], conf.line[e.name] = value, e.line
		if slices.Contains(postfixParams, e.name) {
			settings[e.name] = facts.Setting{Value: value, Explicit: true, Source: fmt.Sprintf("%s:%d", conf.mainCF(), e.line)}
		}
	}
	if v, ok := settings["disable_vrfy_command"]; ok {
		v.Value = postfixBool(expandPostfix(v.Value, conf.raw))
		settings["disable_vrfy_command"] = v
	}
	return conf
}

// What postfixBool gives for a value that is neither yes nor no. It does not say the value, whose macros may have been expanded to a password.
const (
	postfixNoBool     = "(not yes or no)"
	postfixMacroValue = "(not yes or no, with a $ macro that is not followed)" // the $ tells answersVRFY
)

// postfixBool normalizes a Postfix boolean (yes, no, on, off, true, false, 1, 0,
// in any case) to yes or no.
func postfixBool(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "on", "true", "1":
		return "yes"
	case "no", "off", "false", "0":
		return "no"
	}
	if strings.Contains(v, "$") {
		return postfixMacroValue
	}
	return postfixNoBool
}

var postfixMacro = regexp.MustCompile(`\$(?:\{([A-Za-z_0-9]+)\}|\(([A-Za-z_0-9]+)\)|([A-Za-z_0-9]+))`)

// postfixMacroDefaults are the defaults of the parameters that name a file or a
// table in the values the checks read ("$config_directory/networks").
var postfixMacroDefaults = map[string]string{"config_directory": "/etc/postfix", "default_database_type": "hash"}

// expandPostfix replaces $name, ${name} and $(name) by the value of a parameter
// set in main.cf; a reference to one that is not set stays as written. The result is
// bounded: a value that refers to itself stops growing at postfixMaxExpand.
func expandPostfix(v string, raw map[string]string) string {
	budget := postfixMaxExpand
	var expand func(string, int) string
	expand = func(v string, depth int) string {
		if depth == 0 || budget <= 0 {
			return v
		}
		return postfixMacro.ReplaceAllStringFunc(v, func(m string) string {
			name := strings.Trim(m, "${}()")
			val, ok := raw[name]
			if !ok {
				val, ok = postfixMacroDefaults[name]
			}
			if !ok || budget <= 0 {
				return m
			}
			budget -= len(val)
			return expand(val, depth-1)
		})
	}
	return expand(v, 5)
}

// postfixFields splits a list of main.cf at white space and commas.
func postfixFields(v string) []string { return postfixSplit(v, " ,\t\r\n") }

// postfixSplit splits at the separators; "{ ... }" is one field, with what is in
// it.
func postfixSplit(v, separators string) []string {
	var out []string
	start, depth := -1, 0
	for i := range len(v) {
		if depth == 0 && strings.IndexByte(separators, v[i]) >= 0 {
			if start >= 0 {
				out, start = append(out, v[start:i]), -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
		switch {
		case v[i] == '{':
			depth++
		case v[i] == '}' && depth > 0:
			depth--
		}
	}
	if start >= 0 {
		out = append(out, v[start:])
	}
	return out
}

// postfixWideNetwork reports whether a pattern of mynetworks, or of a cidr
// table, matches every address or so many that the server is as open
// (0.0.0.0/1, 2000::/3).
func postfixWideNetwork(pattern string) bool {
	return hostfs.WideNetwork(strings.NewReplacer("[", "", "]", "").Replace(pattern))
}

// postfixLargeNetwork reports whether a pattern is a network of more addresses than 10.0.0.0/8, or fc00::/7 for IPv6.
func postfixLargeNetwork(pattern string) bool {
	address, size, ok := strings.Cut(strings.NewReplacer("[", "", "]", "").Replace(pattern), "/")
	bits, err := strconv.Atoi(size)
	return ok && err == nil && (bits < 7 || bits < 8 && !strings.Contains(address, ":"))
}

const (
	postfixMaxFiles    = 100 // files that the match lists may name
	postfixMaxNesting  = 5   // of files that name other files
	postfixMaxProblems = 20  // what is said about one parameter
	postfixMaxServices = 50  // services of master.cf that override what the checks read

	postfixMaxInstances = 50 // of Postfix on the host
)

// postfixMatchList looks for what makes a list of patterns match everything:
// mynetworks (addresses) or relay_domains (domains). A pattern is a network or a
// domain, "/file" with more patterns, or a "type:name" table (postconf(5)).
type postfixMatchList struct {
	fsys      hostfs.FS
	param     string
	addresses bool // the list is of addresses, not of domains
	raw       map[string]string
	files     *int // of all lists
	// everything is the first line that matches everything, or with part a large
	// part of all addresses; unknown says what could not be judged, and review what a person can: a table that is not followed. None
	// quotes a file: main.cf may name one that is no list of patterns, with a secret in it.
	everything      string
	part            bool
	large           string // the first line with a network larger than /8
	unknown, review []string
}

// matchesEverything notes a line that matches everything, or a large part of it.
func (l *postfixMatchList) matchesEverything(source string, part bool) {
	if l.everything == "" || l.part && !part {
		l.everything, l.part = source, part
	}
}

// matchesNetwork notes a line with a wide network.
func (l *postfixMatchList) matchesNetwork(network, source string) {
	l.matchesEverything(source, !strings.HasSuffix(strings.TrimRight(network, "0"), "/"))
}

// cannotJudge says why; what it says must not hold a part of a pattern.
func (l *postfixMatchList) cannotJudge(format string, args ...any) {
	l.unknown = l.say(l.unknown, format, args...)
}

func (l *postfixMatchList) say(said []string, format string, args ...any) []string {
	if len(said) > postfixMaxProblems {
		return said // a file can have any number of them
	}
	msg := l.param + " " + fmt.Sprintf(format, args...)
	if slices.Contains(said, msg) {
		return said
	}
	if len(said) == postfixMaxProblems {
		msg = l.param + " has more that cannot be followed"
	}
	return append(said, msg)
}

// read looks at one line of patterns. "!" before a pattern excludes what it
// matches, before a file what all of it matches.
func (l *postfixMatchList) read(list, source string, excluded bool, nesting int) {
	for _, tok := range postfixFields(list) {
		if tok[0] == '#' {
			return // Postfix warns, and ignores the rest of the line
		}
		not := excluded
		for strings.HasPrefix(tok, "!") {
			tok, not = tok[1:], !not
		}
		switch {
		case unknownPostfixMacro(tok, l.raw), strings.HasPrefix(tok, "{"):
			l.cannotJudge("has a value that cannot be followed (%s)", source)
		case strings.HasPrefix(tok, "/"):
			l.readFile(tok, source, not, nesting)
		case not: // what is excluded makes the list match less
		case !strings.HasPrefix(tok, "[") && strings.Contains(tok, ":"):
			l.table(tok, source)
		case l.addresses && postfixWideNetwork(tok):
			l.matchesNetwork(tok, source)
		case l.addresses && postfixLargeNetwork(tok):
			l.large = cmp.Or(l.large, source)
		}
	}
}

// unknownPostfixMacro reports whether a macro is left in a pattern or in a
// restriction that decides what it does. One that stands for a parameter main.cf
// does not set, or a part of a domain ("localhost.$mydomain"), does not: no
// default matches everything.
func unknownPostfixMacro(tok string, raw map[string]string) bool {
	if !strings.Contains(tok, "$") {
		return false
	}
	for _, m := range postfixMacro.FindAllString(tok, -1) {
		if _, set := raw[strings.Trim(m, "${}()")]; set {
			return true // the expansion ended before it
		}
	}
	return strings.ContainsAny(postfixMacro.ReplaceAllString(tok, ""), "$/:{(")
}

// readFailure is why a file could not be read, without its name.
func readFailure(err error) error {
	if pe, ok := errors.AsType[*fs.PathError](err); ok {
		return pe.Err
	}
	return errors.New("read error")
}

// readPostfixFile reads a file that main.cf names, and returns its clean path. ".." behind a link is the directory above what the link
// leads to, so the links of such a path are followed.
func readPostfixFile(fsys hostfs.FS, name string) (string, []byte, error) {
	at := path.Clean(name)
	if slices.Contains(strings.Split(name, "/"), "..") {
		if at = hostfs.RealPath(fsys, name, nil); at == "" {
			return "", nil, &fs.PathError{Op: "open", Path: name, Err: errors.New("its path leads to nothing that can be read")}
		}
	}
	data, err := fsys.ReadFile(at)
	return at, data, err
}

func (l *postfixMatchList) readFile(name, source string, excluded bool, nesting int) {
	if *l.files++; nesting >= postfixMaxNesting || *l.files > postfixMaxFiles {
		l.cannotJudge("names too many files (%s)", source)
		return
	}
	name, data, err := readPostfixFile(l.fsys, name)
	if err != nil {
		l.cannotJudge("names a file that cannot be read (%s): %v", source, readFailure(err))
		return
	}
	n := 0
	for line := range strings.Lines(string(data)) {
		if n++; !strings.HasPrefix(line, "#") {
			l.read(line, fmt.Sprintf("%s:%d", name, n), excluded, nesting+1)
		}
	}
}

// postfixTable returns a "type:name" table without the "proxy:" before it: the
// same table, read by another process.
func postfixTable(tok string) string {
	for strings.HasPrefix(tok, "proxy:") {
		tok = strings.TrimPrefix(tok, "proxy:")
	}
	return tok
}

// table judges a "type:name" table: an address or a domain that the table has
// matches, whatever value it has there.
func (l *postfixMatchList) table(tok, source string) {
	kind, name, _ := strings.Cut(postfixTable(tok), ":")
	switch {
	case kind == "static":
		l.matchesEverything(source, false)
	case slices.Contains([]string{"hash", "btree", "lmdb", "cdb", "dbm", "sdbm", "texthash", "inline"}, kind):
		// Exact keys: a list of addresses or domains, however long.
	case kind == "cidr" && l.addresses && strings.HasPrefix(name, "/"):
		l.cidrTable(name, source)
	case slices.Contains(postfixTableTypes, kind):
		l.review = l.say(l.review, "has a %s table, which is not followed (%s)", kind, source)
	default:
		l.cannotJudge("has a table that is not followed (%s)", source)
	}
}

// postfixTableTypes are the other types of tables (DATABASE_README), whose names
// may be shown.
var postfixTableTypes = []string{
	"cidr", "environ", "fail", "internal", "ldap", "memcache", "mongodb", "mysql", "netinfo", "nis", "nisplus", "pcre", "pgsql",
	"pipemap", "randmap", "regexp", "socketmap", "sqlite", "tcp", "unionmap", "unix",
}

// cidrTable looks for a pattern that matches everything in a cidr_table(5).
func (l *postfixMatchList) cidrTable(name, source string) {
	name, data, err := readPostfixFile(l.fsys, name)
	if err != nil {
		l.cannotJudge("has a cidr table that cannot be read (%s): %v", source, readFailure(err))
		return
	}
	n, conditions := 0, 0
	for line := range strings.Lines(string(data)) {
		n++
		f := strings.Fields(line)
		if len(f) == 0 || f[0][0] == '#' || line[0] == ' ' || line[0] == '\t' {
			continue // blank, a comment, or the rest of the value before it
		}
		switch at := fmt.Sprintf("%s:%d", name, n); {
		case strings.EqualFold(f[0], "if"):
			conditions++
		case strings.EqualFold(f[0], "endif"):
			conditions = max(0, conditions-1)
		case strings.HasPrefix(f[0], "!"):
			l.cannotJudge("has a cidr table with a pattern that is not followed (%s)", at)
		case !postfixWideNetwork(f[0]):
			if postfixLargeNetwork(f[0]) {
				l.large = cmp.Or(l.large, at)
			}
		case conditions > 0:
			l.cannotJudge("has a cidr table with a condition that is not followed (%s)", at)
		default:
			l.matchesNetwork(f[0], at)
		}
	}
}

// postfixDecision is what a restriction list does with mail for any destination.
type postfixDecision int

const (
	postfixRefuses postfixDecision = iota
	postfixUndecided
	postfixReviewed // a table decides that a person can look at
	postfixPermits
)

// postfixDecides follows a restriction list. Restrictions are tried in order; a list that reaches its
// end without a decision permits (the implicit default), so only a refusal of
// unauthorized destinations (reject_unauth_destination, defer_unauth_destination)
// or a bare reject or defer first makes it safe, and a bare permit first opens it.
// With anyDestination, every destination is authorized: those refusals refuse
// nothing, and permit_auth_destination permits. A restriction class is not followed.
func postfixDecides(list string, raw map[string]string, anyDestination bool) postfixDecision {
	// Also the names in a macro that is not followed: ${x?name}.
	classes := strings.FieldsFunc(expandPostfix(raw["smtpd_restriction_classes"], raw), func(r rune) bool {
		return strings.ContainsRune(" ,\t\r\n${}()?:<>=!", r)
	})
	warn := false  // after warn_if_reject a refusal is only logged
	table := false // one that can let everyone in, before anything refuses
	refuses := func() postfixDecision {
		if table {
			return postfixReviewed
		}
		return postfixRefuses
	}
	for _, tok := range postfixFields(list) {
		if strings.Contains(tok, "$") {
			// What is left may stand for a restriction, unless it is the name
			// of a table or of a service ("hash:$data_directory/clients").
			rest := postfixMacro.ReplaceAllString(tok, "")
			before, _, _ := strings.Cut(rest, "$")
			if unknownPostfixMacro(tok, raw) && !strings.ContainsAny(before, ":/") {
				return postfixUndecided
			}
			tok = rest // a parameter that is not set, mostly
		}
		warned := warn
		switch warn = false; strings.ToLower(tok) {
		case "warn_if_reject":
			warn = true
		case "reject_unauth_destination", "defer_unauth_destination":
			if !anyDestination && !warned {
				return refuses()
			}
		case "permit_auth_destination":
			if anyDestination {
				return postfixPermits
			}
		case "reject", "defer", "reject_all", "defer_all", "defer_if_permit":
			if !warned {
				return refuses()
			}
		case "permit":
			return postfixPermits
		default:
			kind, _, isTable := strings.Cut(postfixTable(tok), ":")
			// A static: table has the same answer for everyone (check_client_access static:OK).
			if slices.Contains(classes, tok) || isTable && kind == "static" {
				return postfixUndecided
			}
			// One line of these can match everyone (0.0.0.0/0 OK).
			table = table || isTable && slices.Contains([]string{"cidr", "regexp", "pcre"}, kind)
		}
	}
	return postfixPermits
}

// postfixRelay collects why mail can be relayed by anyone, what could not be
// judged, and what a person has to judge, of main.cf and of the services of
// master.cf.
type postfixRelay struct {
	fsys                      hostfs.FS
	main                      postfixMain
	read                      map[string]*postfixMatchList // read before, by source and value
	files, otherFiles         int
	virtual, local            int // what virtual_transport and local_transport do, see transport
	problems, unknown, review []string
	client                    []string // see clients
	clientUnknown             string   // why client may not have all
}

// clients judges who may connect: smtpd_client_restrictions of main.cf, and that of the smtpd services that set it or mynetworks themselves. Its entries are not
// shown, as one can have a password (a static: table).
func (r *postfixRelay) clients(services []postfixService) {
	judge := func(conf postfixMain, service string) {
		say := func(format string, args ...any) {
			said := fmt.Sprintf(format, args...)
			if !slices.Contains(r.client, said) {
				r.client = append(r.client, service+said)
			}
		}
		value, source, _ := conf.get("smtpd_client_restrictions")
		entries := postfixFields(strings.ToLower(value))
		if len(entries) == 0 {
			say("smtpd_client_restrictions is not set, so every host may connect (%s)", conf.mainCF())
			return
		}
		if slices.ContainsFunc(entries, func(e string) bool { return e != "permit_mynetworks" && e != "reject" }) {
			say("smtpd_client_restrictions has other entries than permit_mynetworks and reject (%s)", source)
		}
		if !slices.Contains(entries, "reject") {
			say("smtpd_client_restrictions has no reject, so every host may connect (%s)", source)
		}
		if entries[0] == "reject" {
			return
		}
		networks := r.matches(conf, "mynetworks", true)
		if networks.everything != "" {
			say("permit_mynetworks lets every host, or a large part of all, connect: see mynetworks (%s)", networks.everything)
		}
		for _, why := range slices.Concat(networks.unknown, networks.review) { // it may have every address
			r.clientUnknown = cmp.Or(r.clientUnknown, service+why)
		}
		if networks.large != "" && networks.everything == "" { // several of them can be all
			r.clientUnknown = cmp.Or(r.clientUnknown, service+"mynetworks has a network larger than /8, and whether these are your own is not known ("+networks.large+")")
		}
	}
	judge(r.main, "")
	watched, own := r.main.with("smtpd_client_restrictions", "mynetworks"), 0
	for i := range services {
		s := &services[i]
		if s.program != "smtpd" {
			continue
		}
		if s.elsewhere {
			r.clientUnknown = cmp.Or(r.clientUnknown, r.main.notPostfix(s))
		}
		if _, ok := s.overrides(watched); !ok {
			continue
		}
		if own++; own > postfixMaxServices {
			r.clientUnknown = r.main.masterCF() + ": more services override parameters"
			return
		}
		judge(r.main.of(s), fmt.Sprintf("the %s service: ", s.name))
	}
}

// notPostfix says that a service may run another smtpd or trivial-rewrite than that of Postfix. It is judged as if it were that one, as a copy of it
// is: what is wrong with its options is a problem, but nothing passes.
func (c postfixMain) notPostfix(s *postfixService) string {
	return fmt.Sprintf("%s:%d: the %s of the %s service may not be that of daemon_directory, so what it does is not known", c.masterCF(), s.line, s.program, s.name)
}

// postfixElsewhere says why the Postfix that systemd starts may read other files than those of /etc/postfix.
func postfixElsewhere(ctx context.Context, h *hostfs.Host) string {
	if h.Image {
		return ""
	}
	const unit = "postfix.service"
	units := newServiceReader(ctx, h)
	units.units()
	s := units.unitFiles.load(unit)
	if len(s.exec) > 0 && !slices.ContainsFunc(s.exec, func(c unitCommand) bool { return path.Base(c.program) != "true" }) {
		return "" // Debian starts postfix@-.service with it
	}
	if v, state := units.unitFiles.variable(s, unit, "MAIL_CONFIG"); state == varUnknown || state == varSet && path.Clean(v.value) != postfixDir {
		return unit + " may give Postfix another directory than " + postfixDir + " (MAIL_CONFIG)"
	}
	if len(s.exec) > 0 && path.Base(s.exec[0].program) == "postmulti" { // "-" is the instance of /etc/postfix
		return units.unitFiles.onlyOptions(unit, "postmulti", postfixMainCF, "-i", "-", "-p", "start")
	}
	return units.unitFiles.onlyOptions(unit, "postfix", postfixMainCF, "start", "start-fg")
}

// newPostfixRelay judges what main.cf has, of an instance with these services.
func newPostfixRelay(fsys hostfs.FS, conf postfixMain, services []postfixService) *postfixRelay {
	r := &postfixRelay{fsys: fsys, main: conf, read: map[string]*postfixMatchList{}}
	r.virtual = conf.transport("virtual_transport", services)
	r.local = conf.transport("local_transport", services)
	r.judge(conf, "")
	return r
}

// services judges the services with their options, and returns the
// disable_vrfy_command of the first that answers VRFY, or of the first; it is
// that of main.cf when there is none. known is false when a service that was not
// looked at, or whose program is not known, may answer it.
func (r *postfixRelay) services(services []postfixService, main facts.Setting) (vrfy facts.Setting, known bool) {
	domains := r.main.with("relay_domains", "virtual_mailbox_domains", r.main.virtualDomains())
	if r.local != postfixKeeps {
		maps.Copy(domains, r.main.with("mydestination"))
	}
	relay := r.main.with(postfixRelayParams...)
	watched := r.main.with("disable_vrfy_command")
	maps.Copy(watched, relay)
	vrfy = main
	known = true
	overriding, smtpd := 0, 0
	for i := range services {
		s := &services[i]
		reads := watched
		switch s.program {
		case "smtpd":
			known = known && !s.elsewhere
		case "trivial-rewrite": // smtpd asks it for the relay domains
			reads = domains
		default:
			continue // it does not decide what is relayed
		}
		if s.elsewhere {
			r.unknown = append(r.unknown, r.main.notPostfix(s))
		}
		own := main
		if name, ok := s.overrides(reads); ok {
			if overriding++; overriding > postfixMaxServices {
				r.unknown = append(r.unknown, r.main.masterCF()+": more services override parameters")
				return vrfy, answersVRFY(vrfy) == 2
			}
			if s.program != "smtpd" {
				r.unknown = append(r.unknown, fmt.Sprintf("%s:%d: the %s service overrides %s", r.main.masterCF(), s.line, s.name, name))
				continue
			}
			conf := r.main.of(s)
			if value, source, set := conf.get("disable_vrfy_command"); set {
				own = facts.Setting{Value: postfixBool(value), Explicit: true, Source: source}
			}
			if _, ok := s.overrides(relay); ok {
				r.judge(conf, fmt.Sprintf("the %s service: ", s.name))
			}
		}
		if s.program != "smtpd" {
			continue
		}
		if smtpd++; smtpd == 1 || answersVRFY(own) > answersVRFY(vrfy) {
			vrfy = own
		}
	}
	return vrfy, known || answersVRFY(vrfy) == 2
}

// answersVRFY is 0 when disable_vrfy_command is yes, 1 when it has a macro that is
// not followed, and 2 otherwise.
func answersVRFY(disabled facts.Setting) int {
	switch {
	case disabled.Value == "yes":
		return 0
	case strings.Contains(disabled.Value, "$"):
		return 1
	}
	return 2
}

// matches reads a list of patterns; services share what they have from main.cf.
func (r *postfixRelay) matches(conf postfixMain, param string, addresses bool) *postfixMatchList {
	list, source, set := conf.get(param)
	key := source + " " + list
	if conf.service != nil && strings.Contains(list, "$") { // what is left may be an option
		key += fmt.Sprintf(" %d", conf.service.line)
	}
	l := r.read[key]
	if l == nil {
		l = &postfixMatchList{fsys: r.fsys, param: param, addresses: addresses, raw: conf.raw, files: &r.files}
		if param != "mynetworks" && param != "relay_domains" {
			l.files = &r.otherFiles // its files do not use up the limit of the others
		}
		if set {
			l.read(list, source, false, 0)
		}
		r.read[key] = l
	}
	return l
}

// judge looks at the parameters of main.cf, or of a service, which the sentences
// then name; what main.cf already has is not said again. The defaults are safe
// (Postfix 2.10 and later: smtpd_relay_restrictions ends with
// defer_unauth_destination, mynetworks is the host or its subnet, and
// relay_domains is empty), so only what is set can make the server an open relay.
func (r *postfixRelay) judge(conf postfixMain, service string) {
	say := func(said *[]string, sentences ...string) {
		for _, s := range sentences {
			if !slices.Contains(*said, s) && !slices.Contains(*said, service+s) {
				*said = append(*said, service+s)
			}
		}
	}
	networks := r.matches(conf, "mynetworks", true)
	say(&r.unknown, networks.unknown...)
	say(&r.review, networks.review...)
	switch {
	case networks.everything == "":
	case networks.part:
		say(&r.problems, fmt.Sprintf("mynetworks trusts a large part of all addresses (%s)", networks.everything))
	default:
		say(&r.problems, fmt.Sprintf("mynetworks trusts every address (%s)", networks.everything))
	}
	// Both lists apply to a recipient, the relay list first: a recipient is
	// relayed for anyone when neither refuses it. Without its own relay list
	// Postfix uses the safe default, which no recipient list can open, or none.
	relay, relaySource, hasRelay := conf.get("smtpd_relay_restrictions")
	rcpt, _, _ := conf.get("smtpd_recipient_restrictions")
	decision := func(anyDestination bool) postfixDecision {
		return min(postfixDecides(relay, conf.raw, anyDestination), postfixDecides(rcpt, conf.raw, anyDestination))
	}
	const undecided = "the restriction lists have a value that cannot be followed (smtpd_relay_restrictions, smtpd_recipient_restrictions)"
	const tables = "the restriction lists have a cidr, regexp or pcre table before they refuse mail for other destinations, which is not followed (smtpd_relay_restrictions, smtpd_recipient_restrictions)"
	d := decision(false)
	if !hasRelay {
		// The default refuses. Below compatibility_level 1, where Postfix 3 is
		// without a setting, the relay list is empty.
		if level, _, _ := conf.get("compatibility_level"); level != "" && level[0] != '0' || d == postfixPermits {
			d = postfixRefuses
		}
	}
	switch d {
	case postfixPermits:
		say(&r.problems, fmt.Sprintf("smtpd_relay_restrictions lets mail for any destination through (no reject_unauth_destination or defer_unauth_destination before a permit or the end of the list) (%s)", relaySource))
	case postfixUndecided:
		say(&r.unknown, undecided)
	case postfixReviewed:
		say(&r.review, tables)
	case postfixRefuses:
	}
	// Mail for relay_domains is relayed for anyone, unless a list refuses
	// everything that it did not permit (a bare reject or defer). The domains are
	// those of main.cf: trivial-rewrite decides, not smtpd.
	if d = decision(true); d != postfixRefuses {
		open := func(source, problem string) {
			switch {
			case source == "":
			case d == postfixPermits:
				say(&r.problems, fmt.Sprintf("%s (%s)", problem, source))
			case d == postfixReviewed:
				say(&r.review, tables)
			default:
				say(&r.unknown, undecided)
			}
		}
		domains := r.matches(r.main, "relay_domains", false)
		say(&r.unknown, domains.unknown...)
		say(&r.review, domains.review...)
		if domains.everything != "" && r.recipients(conf, "relay_recipient_maps") != postfixAnyone {
			say(&r.review, fmt.Sprintf("relay_domains has every domain: which recipients relay_recipient_maps has is not followed (%s)", domains.everything))
		} else {
			open(domains.everything, "relay_domains has every domain, so mail for any destination is relayed")
		}
		// Mail for the virtual mailbox domains and for the server's own (mydestination) is accepted from anyone too. They are domains to
		// relay for when their transport sends the mail on, and mailboxes of the server otherwise.
		for _, class := range []struct {
			param, transport, recipients string
			does                         int
		}{
			{r.main.virtualDomains(), "virtual_transport", "virtual_mailbox_maps", r.virtual},
			{"mydestination", "local_transport", "local_recipient_maps", r.local},
		} {
			accepted := r.matches(r.main, class.param, false)
			if class.does != postfixKeeps {
				say(&r.unknown, accepted.unknown...)
				say(&r.review, accepted.review...)
			}
			if accepted.everything == "" {
				continue
			}
			recipients := r.recipients(conf, class.recipients)
			switch {
			case class.does == postfixKeeps && recipients == postfixListed && class.param == "mydestination": // accounts of the server, at any domain
			case class.does != postfixSendsOn:
				say(&r.review, fmt.Sprintf("%s has every domain, so mail for any destination is accepted: where %s and transport_maps send it is not followed (%s)", class.param, class.transport, accepted.everything))
			case recipients != postfixAnyone:
				say(&r.review, fmt.Sprintf("%s has every domain and %s sends the mail on: which recipients %s has is not followed (%s)", class.param, class.transport, class.recipients, accepted.everything))
			default:
				open(accepted.everything, fmt.Sprintf("%s has every domain and %s sends the mail on, so mail for any destination is relayed", class.param, class.transport))
			}
		}
	}
}
