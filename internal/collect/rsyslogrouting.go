package collect

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"maps"
	"net/netip"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// RsyslogRouting is the `rsyslog_routing` facts: where the configuration of rsyslog sends the messages of the host, with the filters, the rulesets, what stops a
// message and the order of the lines taken into account. The names of hosts, the parameters of other modules and the text of expressions are in no fact and in no
// error: they can hold a password.
type RsyslogRouting struct {
	// Present is false when there is no /etc/rsyslog.conf.
	Present bool `json:"present"`
	// Logged says for the facilities auth, authpriv, cron and daemon "yes" when every message, whatever its priority, text or sender, gets into a file or to another host, or else "no".
	Logged map[string]facts.Setting `json:"logged"`
	// Forwarding is about the messages that audit records come in (the facilities user, auth and local0 to local7, with the priorities info and notice). "tcp" says "yes" when all of them go to another host over TCP, or else "no".
	// "driver", "mode" and "auth_mode" are the network stream driver, its mode and how it checks the server, for each connection that can carry them: what the compliant value is not (gtls, 1 and x509/name) comes first.
	// They are empty when nothing is sent to another host.
	Forwarding map[string]facts.Setting `json:"forwarding"`
}

type rsyslogRoutingCollector struct{}

func (rsyslogRoutingCollector) Name() string          { return "rsyslog_routing" }
func (rsyslogRoutingCollector) Version() int          { return 1 }
func (rsyslogRoutingCollector) Access() engine.Access { return engine.AccessFilesystem }
func (rsyslogRoutingCollector) Type() reflect.Type    { return reflect.TypeFor[RsyslogRouting]() }

func (rsyslogRoutingCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	out := &RsyslogRouting{Logged: map[string]facts.Setting{}, Forwarding: map[string]facts.Setting{}}
	f := engine.Facts{Value: out, Complete: true}
	_, err := h.FS.Lstat(rsyslogConf)
	out.Present = !errors.Is(err, fs.ErrNotExist)
	units, problems := rsyslogCommand(ctx, h)
	if !out.Present {
		if len(problems) > 0 {
			f.Unknown, f.Skipped = []string{"present"}, problems
		}
		return f, nil
	}
	r := newRsyslogReader(ctx, h.FS)
	families, confined := rsyslogUnit(units)
	r.families, problems = families, append(problems, confined...)
	if r.open(rsyslogConf, rsyslogConf); r.problem == "" {
		r.config()
		r.settings.limits(r)
	}
	flow := &rsyslogFlow{reader: r}
	if r.problem == "" {
		flow.all()
	}
	if r.problem != "" {
		problems = append(problems, r.problem)
	}
	if len(problems) > 0 {
		f.Unknown, f.Skipped = []string{"logged", "forwarding"}, problems
		return f, nil
	}
	flow.judge(out, &f)
	return f, nil
}

// rsyslogMask are messages: of every facility the priorities, a bit each.
type rsyslogMask [24]uint8

var rsyslogAll = rsyslogOf("*.*")

func rsyslogOf(selector string) rsyslogMask {
	m, _ := rsyslogMessages(selector)
	return m
}

func (m rsyslogMask) with(o rsyslogMask, f func(a, b uint8) uint8) rsyslogMask {
	for i := range m {
		m[i] = f(m[i], o[i])
	}
	return m
}

func (m rsyslogMask) and(o rsyslogMask) rsyslogMask {
	return m.with(o, func(a, b uint8) uint8 { return a & b })
}

func (m rsyslogMask) or(o rsyslogMask) rsyslogMask {
	return m.with(o, func(a, b uint8) uint8 { return a | b })
}

func (m rsyslogMask) without(o rsyslogMask) rsyslogMask {
	return m.with(o, func(a, b uint8) uint8 { return a &^ b })
}

func (m rsyslogMask) any() bool               { return m != rsyslogMask{} }
func (m rsyslogMask) has(o rsyslogMask) bool  { return !o.without(m).any() }
func (m rsyslogMask) hits(o rsyslogMask) bool { return m.and(o).any() }

var (
	rsyslogFacilities = map[string]int{
		"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "security": 4, "syslog": 5, "lpr": 6, "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11, "ntp": 12,
		"bsd_security": 13, "console": 14, "local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23,
	}
	rsyslogSeverities = map[string]int{
		"emerg": 0, "panic": 0, "alert": 1, "crit": 2, "err": 3, "error": 3, "warning": 4, "warn": 4, "notice": 5, "info": 6, "debug": 7,
		"0": 0, "1": 1, "2": 2, "3": 3, "4": 4, "5": 5, "6": 6, "7": 7,
	}
)

// rsyslogMessages reads a selector (auth,authpriv.*;mail.none) from left to right, where every part adds messages or takes some away.
func rsyslogMessages(selector string) (m rsyslogMask, ok bool) {
	// A comma after a priority ends the part as a semicolon does.
	for rest := strings.ToLower(selector); rest != ""; {
		names, priority, found := strings.Cut(rest, ".")
		if rest = ""; !found {
			return m, false
		}
		if i := strings.IndexAny(priority, ",;"); i >= 0 {
			priority, rest = priority[:i], strings.TrimLeft(priority[i:], ",;")
		}
		priority, not := strings.CutPrefix(priority, "!")
		priority, only := strings.CutPrefix(priority, "=")
		bits := uint8(0xff)
		switch n, known := rsyslogSeverities[priority]; {
		case known && only:
			bits = 1 << n
		case known:
			bits = uint8(1<<(n+1) - 1)
		case priority == "none":
			not = !not
		case priority != "*" || only:
			return m, false
		}
		for name := range strings.SplitSeq(names, ",") {
			at, known := rsyslogFacilities[name]
			if !known && name != "*" && name != "mark" {
				return m, false
			}
			for i := range m {
				switch {
				case name != "*" && (i != at || name == "mark"):
				case not:
					m[i] &^= bits
				default:
					m[i] |= bits
				}
			}
		}
	}
	return m, true
}

// rsyslogOutput is where an action sends messages, as far as it matters here. The zero value is for one that keeps them on the host, and in no file.
type rsyslogOutput struct {
	file bool // into a file
	host bool // to another host
	tcp  bool
	some bool // the action skips messages, or may do so
	none bool // rsyslogd may turn the action off: vmsctl does not look for its module
	// Of the connection to another host: what the action sets, or rsyslogDotted.
	driver, mode, auth string
	peers              bool     // it names the hosts that the certificate can be for
	ca                 bool     // it has a file with certificate authorities of its own
	tls                bool     // it has a setting that only drivers with TLS take
	files              []string // those of its certificates
	retries            bool     // when it fails, rsyslogd tries again before it does anything else
	opaque             string   // why vmsctl does not know where it sends messages, and how
}

// rsyslogDotted stands for a value that is only set by a name with a dot, which not every version of rsyslog uses.
const rsyslogDotted = "?"

// rsyslogSettings are what lines have set so far. Those of the old notation count for its actions that come after them.
type rsyslogSettings struct {
	journal, socket    bool              // rsyslogd reads the journal, or /dev/log
	others             bool              // it has inputs for other things, such as files
	noLocal            bool              // $OmitLocalLogging
	modules            map[string]string // the inputs for these that it has loaded, as their first line names them
	defaultRuleset     string
	templates          map[string]bool
	netDriver          string // for every connection without one of its own, wherever it is
	netDriverObject    bool   // set by global(), which counts more
	driver, mode, auth string
	peers, retries     bool
	// $ActionExecOnlyWhenPreviousIsSuspended, $ActionExecOnlyOnceEveryInterval and $ActionExecOnlyEveryNthTime; the last one counts for one action.
	standby, once, nth bool
	noDirs             bool     // $CreateDirs off
	ca                 bool     // there is a file with certificate authorities for every connection
	files              []string // those of the certificates for every connection
	workDirectory      string
	diskQueue          bool              // a queue is only on the disk
	numbers            map[string]string // those of rate limits and queues, by the name of the directive
}

func newRsyslogReader(ctx context.Context, fsys hostfs.FS) *rsyslogReader {
	r := &rsyslogReader{ctx: ctx, fsys: fsys, current: &rsyslogRuleset{}}
	r.rulesets = map[string]*rsyslogRuleset{rsyslogDefaultRuleset: r.current}
	r.settings = rsyslogSettings{defaultRuleset: rsyslogDefaultRuleset, templates: map[string]bool{}, modules: map[string]string{}, numbers: map[string]string{}}
	for _, name := range []string{"DebugFormat", "SyslogProtocol23Format", "SyslogRFC5424Format", "FileFormat", "TraditionalFileFormat", "ForwardFormat", "TraditionalForwardFormat", "SysklogdFileFormat"} {
		r.settings.templates["RSYSLOG_"+name] = true
	}
	return r
}

const rsyslogDefaultRuleset = "rsyslog_defaultruleset"

func (s *rsyslogSettings) template(r *rsyslogReader, where, name string) {
	if name != "" && (!s.templates[name] || strings.Contains(name, "\x7f")) {
		r.fail(where, "a template that is not defined before, or that rsyslogd refuses, so that it turns the action off")
	}
}

// directive reads a line of the old notation.
func (s *rsyslogSettings) directive(r *rsyslogReader, where, name, value string) {
	word, _, _ := strings.Cut(value, " ")
	if re := rsyslogDirectives[name]; re != nil {
		if !re.MatchString(word) {
			r.fail(where, rsyslogUnknownValue)
		}
		return
	}
	switch name {
	case "template":
		template, text, _ := strings.Cut(value, ",")
		m := rsyslogOldTemplate.FindStringSubmatch(strings.TrimSpace(text))
		s.templates[template] = m != nil && m[1] != "" && rsyslogTemplateText(m[1])
	case "actionfiledefaulttemplate", "actionforwarddefaulttemplate":
		s.template(r, where, word)
	case "modload":
		s.module(r, where, word, true)
	case "imjournalratelimitinterval", "imjournalratelimitburst", "systemlogratelimitinterval", "systemlogratelimitburst", "mainmsgqueuesize", "mainmsgqueuediscardmark", "mainmsgqueuediscardseverity",
		"actionqueuesize", "actionqueuediscardmark", "actionqueuediscardseverity":
		s.numbers[name] = word
	case "mainmsgqueuetype", "actionqueuetype":
		s.numbers[name] = word
		s.diskQueue = s.diskQueue || strings.EqualFold(word, "disk")
	case "createdirs":
		s.noDirs = word == "off" || s.noDirs && word != "on"
	case "workdirectory":
		s.workDirectory = word
	case "defaultnetstreamdrivercafile", "defaultnetstreamdrivercertfile", "defaultnetstreamdriverkeyfile", "defaultnetstreamdrivercrlfile":
		s.ca = s.ca || name == "defaultnetstreamdrivercafile"
		s.files = append(s.files, word)
	case "addunixlistensocket":
		s.input(r, where, word)
	case "omitlocallogging":
		s.noLocal = word == "on" || s.noLocal && word != "off"
	case "defaultnetstreamdriver":
		if s.netDriverObject && s.netDriver != word {
			r.fail(where, "a second default for the network stream driver")
		}
		s.netDriver = word
	case "actionsendstreamdriver":
		s.driver = word
	case "actionsendstreamdrivermode":
		// The number ends at anything else than a digit, with a point or a comma passed over.
		if s.mode = word; strings.IndexFunc(word, unicode.IsDigit) == 0 {
			s.mode = rsyslogInteger(strings.NewReplacer(".", "", ",", "").Replace(word))
		}
	case "actionsendstreamdriverauthmode":
		s.auth = word
	case "actionsendstreamdriverpermittedpeer":
		if s.peers = true; rsyslogAnyPeer(word) {
			r.fail(where, rsyslogEveryPeer)
		}
	case "actionresumeretrycount":
		s.retries = strings.Trim(word, "0") != ""
	case "actionexeconlywhenpreviousissuspended":
		s.standby = word == "on" || s.standby && word != "off"
	case "actionexeconlyonceeveryinterval":
		s.once = strings.Trim(word, "0") != ""
	case "actionexeconlyeverynthtime":
		s.nth = word != "0" && word != "1"
	case "rulesetcreatemainqueue":
		// A ruleset keeps a queue. That of the type direct is none.
		r.current.queue = r.current.queue || word != "off" && !strings.EqualFold(s.numbers["mainmsgqueuetype"], "direct")
	case "defaultruleset":
		if s.defaultRuleset = strings.ToLower(word); r.rulesets[s.defaultRuleset] == nil {
			r.fail(where, "a default ruleset that is not defined before")
		}
	case "fileowner", "dirowner":
		r.owner(where, "/etc/passwd", word)
	case "filegroup", "dirgroup":
		r.owner(where, "/etc/group", word)
	case "netstreamdrivercaextrafiles": // rsyslogd goes on without them
	case "ruleset", "includeconfig", "resetconfigvariables":
		r.fail(where, "a directive that vmsctl does not follow")
	default:
		if !slices.ContainsFunc(rsyslogOtherDirectives, func(prefix string) bool { return strings.HasPrefix(name, prefix) }) {
			r.fail(where, rsyslogUnknownValue)
		}
	}
}

// rsyslogOldTemplate is the text of a template of the old notation, up to the first quote. What can follow are options.
var rsyslogOldTemplate = regexp.MustCompile(`(?s)^"((?:[^"\\]|\\.)*)"[ ]*(?:,.*)?$`)

const rsyslogEveryPeer = "permitted peers that every server, or most, can be"

func rsyslogAnyPeer(name string) bool { return strings.Trim(name, "*. ") == "" }

// rsyslogInteger is the number that a text begins with, without zeros in front of it.
func rsyslogInteger(text string) string {
	if number, found := strings.CutPrefix(text, "-"); found {
		return "-" + rsyslogInteger(number)
	}
	digits := text[:len(text)-len(strings.TrimLeft(text, "0123456789"))]
	return cmp.Or(strings.TrimLeft(digits, "0"), digits[:min(len(digits), 1)])
}

// owner looks for a user or group, without which rsyslogd does not start or turns the action off.
func (r *rsyslogReader) owner(where, file, name string) {
	data, err := r.fsys.ReadFile(file)
	if err != nil || name == "" || !strings.Contains("\n"+string(data), "\n"+name+":") {
		r.fail(where, "a user or group that is not in "+file)
	}
}

// rsyslogProperties are the properties of a message that a template can have.
var rsyslogProperties = strings.Fields(`msg timestamp timereported hostname source syslogtag pri pri-text iut syslogfacility syslogfacility-text syslogseverity syslogseverity-text syslogpriority
	syslogpriority-text timegenerated programname protocol-version structured-data app-name procid msgid jsonmesg parsesuccess inputname rawmsg rawmsg-after-pri fromhost fromhost-ip fromhost-port uuid
	$now $year $month $day $hour $hhour $qhour $minute $now-utc $year-utc $month-utc $day-utc $hour-utc $hhour-utc $qhour-utc $minute-utc $wday $now-unixtimestamp $myhostname $bom $uptime`)

func rsyslogIsProperty(name string) bool {
	return slices.Contains(rsyslogProperties, strings.ToLower(name)) || len(name) >= 2 && name != "$/" && slices.Contains([]string{"$!", "$.", "$/"}, name[:2])
}

var rsyslogEscaped = regexp.MustCompile(`\\.`)

// rsyslogTemplateText says whether rsyslogd takes the text of a template, where properties are between percent signs.
func rsyslogTemplateText(text string) bool {
	parts := strings.Split(rsyslogEscaped.ReplaceAllString(text, ""), "%")
	for i, part := range parts {
		if name, option, _ := strings.Cut(part, ":"); i%2 == 1 && (!rsyslogIsProperty(name) || !rsyslogIsOption(option)) {
			return false
		}
	}
	return len(parts)%2 == 1
}

// limits looks at what the lines of the old notation have set for all messages together, in the end.
func (s *rsyslogSettings) limits(r *rsyslogReader) {
	n := s.numbers
	if rsyslogNoBurst(n, "imjournalratelimitburst", "imjournalratelimitinterval", "600") || rsyslogNoBurst(n, "systemlogratelimitburst", "systemlogratelimitinterval", "0") {
		r.fail(rsyslogConf, rsyslogNoMessage)
	}
	if rsyslogDiscards(n, "mainmsgqueue") {
		r.fail(rsyslogConf, rsyslogDrops)
	}
	if s.diskQueue && s.workDirectory != "" && !r.isDir(s.workDirectory) {
		r.fail(rsyslogConf, rsyslogNoSpool)
	}
}

const rsyslogNoSpool = "a queue on the disk in a directory that is missing"

const rsyslogNoMessage = "a rate limit that lets few messages through, or none"

// rsyslogNoBurst says whether a rate limit lets so few messages through that it loses some of any host: those of rsyslog are 500 and more. Its interval turns it off with 0.
func rsyslogNoBurst(values map[string]string, burst, interval, standard string) bool {
	number, found := values[burst]
	return found && len(strings.TrimLeft(number, "0")) < 3 && strings.Trim(cmp.Or(values[interval], standard), "0") != ""
}

// rsyslogDiscards says whether a queue throws messages away long before it is full. Without a severity it does not.
func rsyslogDiscards(values map[string]string, prefix string) bool {
	small := func(name string) bool {
		number := rsyslogInteger(values[prefix+name])
		return number != "" && number[0] != '-' && len(number) < 3
	}
	_, severity := values[prefix+"discardseverity"]
	return severity && (small("discardmark") || small("size"))
}

// module notes the modules that read the messages of the host. rsyslogd keeps the settings of the first line that loads a module.
func (s *rsyslogSettings) module(r *rsyslogReader, where, name string, devLog bool) {
	module := strings.TrimSuffix(path.Base(name), ".so")
	if module != "imjournal" && module != "imuxsock" {
		s.others = s.others || strings.HasPrefix(module, "im") && !slices.Contains([]string{"imklog", "imkmsg", "immark", "impstats"}, module)
		return
	}
	switch first := s.modules[module]; {
	case first == "":
		s.modules[module] = name
		s.journal, s.socket = s.journal || module == "imjournal", s.socket || module == "imuxsock" && devLog
	case first != name:
		r.fail(where, "a module that is loaded twice, by different names")
	}
}

// rsyslogSockets are those that messages of the host come to. systemd-journald passes them on to the second one.
var rsyslogSockets = []string{"/dev/log", "/run/systemd/journal/syslog"}

// input looks at the socket of an input that comes beside those of the modules.
func (s *rsyslogSettings) input(r *rsyslogReader, where, socket string) {
	if slices.Contains(rsyslogSockets, socket) && !s.journal && !s.socket {
		r.fail(where, "an input of its own for the messages of the host, which vmsctl does not follow")
	}
}

// object reads an object that is no statement.
func (r *rsyslogReader) object(where, name string) {
	p, s, good := r.params(where), &r.settings, true
	if name == "template" && r.eat("{") {
		for r.problem == "" && !r.eat("}") {
			part := r.next()
			if part.kind != rsyslogBegin || part.text != "property" && part.text != "constant" {
				r.fail(where, rsyslogNotRead)
			}
			v := r.params(where)
			if part.text == "property" {
				good = v.property() && good
			} else {
				good = v.harmless() && v.has("value") && (!v.has("format") || v.value("format") == "jsonf") && good
			}
		}
	}
	if p.off {
		return
	}
	switch name {
	case "template":
		good = p.harmless() && good
		formats := 0 // of which a template has one at most
		for _, option := range []string{"option.sql", "option.stdsql", "option.json", "option.jsonf", "option.jsonftree"} {
			if p.value(option) == "on" {
				formats++
			}
		}
		if good = good && formats < 2; !good {
			break
		}
		switch p.value("type") {
		case "list":
		case "string":
			good = p.has("string") && rsyslogTemplateText(p.values["string"][0].text)
		default:
			good = false
		}
		s.templates[p.value("name")] = good
	case "module":
		module := p.value("load")
		switch strings.TrimSuffix(path.Base(module), ".so") {
		case "builtin:omfile", "builtin:omfwd":
			p.check()
			p.owners()
			s.template(r, where, p.value("template"))
		case "imjournal", "imuxsock":
			if p.check(); p.has("ratelimit.name") { // of a ratelimit() that vmsctl does not look for
				r.fail(where, rsyslogUnknownValue)
			}
			if n := p.texts(); rsyslogNoBurst(n, "ratelimit.burst", "ratelimit.interval", "600") || rsyslogNoBurst(n, "syssock.ratelimit.burst", "syssock.ratelimit.interval", "0") {
				r.fail(where, rsyslogNoMessage)
			}
		}
		devLog := !p.has("syssock.name") || slices.Contains(rsyslogSockets, p.value("syssock.name"))
		s.module(r, where, module, devLog && (!p.has("syssock.use") || p.value("syssock.use") == "on"))
	case "input":
		if p.value("type") == "imjournal" && p.has("ruleset") {
			r.fail(where, "the messages of the journal go to a ruleset of their own, which vmsctl does not follow")
		}
		s.others = true
		s.input(r, where, p.value("socket"))
	case "global":
		p.check()
		for _, name := range []string{"defaultnetstreamdrivercafile", "defaultnetstreamdrivercertfile", "defaultnetstreamdriverkeyfile", "defaultnetstreamdrivercrlfile", "workdirectory"} {
			if p.has(name) {
				s.directive(r, where, name, p.value(name))
			}
		}
		if p.has("defaultnetstreamdriver") {
			driver := p.value("defaultnetstreamdriver")
			if s.netDriver != "" && s.netDriver != driver {
				r.fail(where, "a second default for the network stream driver")
			}
			s.netDriver, s.netDriverObject = driver, true
		}
	case "main_queue":
		if p.queue(); p.drops() {
			r.fail(where, rsyslogDrops)
		}
	case "property", "constant":
		r.fail(where, rsyslogNotRead)
	}
}

var (
	// What makes the action skip messages when rsyslogd does not find it, writes them in a way that nobody can read as they are, or moves them away.
	rsyslogLookups = []string{"sig.provider", "cry.provider", "queue.cry.provider", "compression.driver", "ratelimit.name", "rotation.sizelimitcommand"}
	// The output modules that keep messages on the host. Those that change a message (mmjsonparse) have no output.
	rsyslogLocalOutputs = []string{"omusrmsg", "omjournal", "ompipe", "omprog", "omstdout", "omshell", "omuxsock"}
	// Priorities for GnuTLS that leave a version of TLS that servers have.
	rsyslogCiphers = regexp.MustCompile(`^(NORMAL|SECURE128|SECURE192|SECURE256|PFS)(:-VERS-(SSL3\.0|TLS1\.[01])|:\+COMP-NULL)*$`)
)

var (
	rsyslogServer = regexp.MustCompile(`^[A-Za-z0-9_.:%-]+$`)
)

const rsyslogDrops = "a queue that takes only some of the messages"

// drops says whether a queue leaves messages out by its settings, and not only when it is full.
func (p rsyslogParams) drops() bool {
	return strings.Trim(p.value("queue.samplinginterval"), "0") != "" || rsyslogDiscards(p.texts(), "queue.")
}

// queue looks at the parameters of a main queue, or of the queue of a ruleset or action.
func (p rsyslogParams) queue() {
	p.check()
	if strings.EqualFold(p.value("queue.type"), "disk") {
		if p.r.settings.diskQueue = true; p.has("queue.spooldirectory") && !p.r.isDir(p.value("queue.spooldirectory")) {
			p.r.fail(p.where, rsyslogNoSpool)
		}
	}
}

// owners looks for the users and groups of the parameters.
func (p rsyslogParams) owners() {
	for _, name := range p.names {
		switch name {
		case "fileowner", "dirowner":
			p.r.owner(p.where, "/etc/passwd", p.value(name))
		case "filegroup", "dirgroup":
			p.r.owner(p.where, "/etc/group", p.value(name))
		}
	}
}

const rsyslogNoHost = "an action that sends to no host, or to one that rsyslogd cannot find"

// action reads the parameters of an action.
func (s *rsyslogSettings) action(r *rsyslogReader, where string, p rsyslogParams) (out rsyslogOutput) {
	kind := strings.ToLower(p.value("type"))
	delete(s.numbers, "actionqueuetype") // $ActionQueueType counts for one action, also when that does not use it
	if kind != "omfile" && kind != "omfwd" {
		out = s.otherModule(r, where, kind)
		if strings.Trim(p.value("action.resumeretrycount"), "0") != "" && !p.queued() {
			out.waits(r, where, kind)
		}
		out.none = kind != "omusrmsg" || !p.has("users")
		return out
	}
	p.queue()
	p.owners()
	out.some = p.drops()
	for _, name := range p.names {
		switch name {
		case "action.execonlywhenpreviousissuspended":
			out.some = out.some || p.value(name) == "on"
		case "action.execonlyeverynthtime":
			out.some = out.some || !slices.Contains([]string{"", "1"}, strings.TrimLeft(p.value(name), "0"))
		case "action.execonlyonceeveryinterval", "ratelimit.interval":
			out.some = out.some || strings.TrimLeft(p.value(name), "0") != ""
		case "rotation.sizelimit", "ziplevel":
			// What is over the size is moved away, or thrown away, and nothing reads a compressed file as it is. A server takes compressed messages.
			out.some = out.some || kind == "omfile" && strings.Trim(p.value(name), "0kmgKMG") != ""
		case "gnutlsprioritystring":
			if out.tls = true; !rsyslogCiphers.MatchString(p.value(name)) {
				r.fail(where, "an action with settings for TLS that vmsctl does not know: they can allow connections without encryption, or none")
			}
		case "streamdriver.cafile", "streamdriver.certfile", "streamdriver.keyfile", "streamdriver.crlfile":
			out.ca = out.ca || name == "streamdriver.cafile"
			out.tls, out.files = true, append(out.files, p.value(name))
		case "streamdriver.remotesni", "streamdriverremotesni", "streamdriver.permitexpiredcerts":
			out.tls = true
		case "streamdriver.checkextendedkeypurpose", "streamdriver.prioritizesan":
			out.tls = out.tls || p.value(name) == "on"
		case "streamdriverpermittedpeers":
			if slices.ContainsFunc(p.all(name), rsyslogAnyPeer) {
				r.fail(where, rsyslogEveryPeer)
			}
		}
		out.some = out.some || slices.Contains(rsyslogLookups, name)
	}
	s.template(r, where, p.value("template"))
	if kind == "omfile" {
		if name := p.value("dynafile"); name != "" {
			s.template(r, where, name)
			out.file = true
			return out
		}
		log, sure := r.isLog(where, p.value("file"), p.value("createdirs") != "off")
		out.file, out.some = log || !sure, out.some || !sure
		return out
	}
	targets := slices.Concat(p.all("target"), p.all("targetsrv"))
	if len(targets) == 0 || p.has("target") == p.has("targetsrv") || slices.ContainsFunc(targets, func(t string) bool { return !rsyslogServer.MatchString(t) }) ||
		slices.ContainsFunc(targets, r.unreachable) {
		r.fail(where, rsyslogNoHost)
		return out
	}
	own := slices.DeleteFunc(slices.Clone(targets), func(t string) bool { return !rsyslogIsLoopback(t) })
	out.host, out.some = len(own) < len(targets), out.some || len(own) > 0
	out.tcp = strings.EqualFold(p.value("protocol"), "tcp")
	out.driver, out.mode, out.auth = p.value("streamdriver")+p.value("streamdriver.name"), rsyslogInteger(p.value("streamdrivermode")), p.value("streamdriverauthmode")
	out.peers, out.retries = p.has("streamdriverpermittedpeers"), strings.Trim(p.value("action.resumeretrycount"), "0") != "" && !p.queued()
	switch {
	case p.has("streamdriver") && p.has("streamdriver.name"):
		r.fail(where, "an object that rsyslogd refuses, or with a parameter that is there twice")
	case p.has("streamdriver.mode") && rsyslogInteger(p.value("streamdriver.mode")) != out.mode:
		out.mode = rsyslogDotted
	}
	if p.has("streamdriver.authmode") && p.value("streamdriver.authmode") != out.auth {
		out.auth = rsyslogDotted
	}
	return out
}

// queued says whether an action has a queue, so that nothing else waits for it.
func (p rsyslogParams) queued() bool {
	return p.has("queue.type") && !strings.EqualFold(p.value("queue.type"), "direct")
}

// waits is for an action without a queue that rsyslogd tries again and again when it fails: a pipe that nothing reads, or a program that is missing, stops all others.
func (rsyslogOutput) waits(r *rsyslogReader, where, module string) {
	if slices.Contains([]string{"ompipe", "omprog", "omuxsock"}, module) {
		r.fail(where, "an action without a queue that rsyslogd can wait for before it does anything else, as it has action.resumeRetryCount")
	}
}

// unreachable says whether a target is an address of the version of IP that rsyslogd is not to use.
func (r *rsyslogReader) unreachable(target string) bool {
	ip, err := netip.ParseAddr(target)
	return err == nil && (strings.Contains(r.families, "4") && !ip.Is4() || strings.Contains(r.families, "6") && !ip.Is6())
}

func (s *rsyslogSettings) otherModule(r *rsyslogReader, where, module string) rsyslogOutput {
	switch {
	case module == "" || strings.HasPrefix(module, "builtin:") || module == "omdiscard":
		r.fail(where, "an action with a type that vmsctl cannot follow")
	case slices.Contains(rsyslogLocalOutputs, module) || strings.HasPrefix(module, "mm"):
		return rsyslogOutput{}
	}
	return rsyslogOutput{host: true, some: true, opaque: where + " has an output module that can send messages to other hosts, and vmsctl does not know how: look at its settings"}
}

// oldAction reads an action of the old notation.
func (s *rsyslogSettings) oldAction(r *rsyslogReader, where, text string) (out rsyslogOutput, stop bool) {
	out.some = s.standby || s.once || s.nth || rsyslogDiscards(s.numbers, "actionqueue")
	retries := s.retries && !slices.Contains([]string{"fixedarray", "linkedlist", "disk"}, strings.ToLower(s.numbers["actionqueuetype"]))
	s.nth = false
	delete(s.numbers, "actionqueuetype")
	// template looks at what is behind the target: nothing, a comment, or a semicolon and the name of a template.
	template := func(rest string) {
		rest = strings.TrimSpace(rest)
		name, found := strings.CutPrefix(rest, ";")
		if !found && rest != "" && rest[0] != '#' {
			r.fail(where, "an action that rsyslogd refuses")
		}
		if name = strings.TrimSpace(name); found && name != "" {
			s.template(r, where, name[:len(name)-len(strings.TrimLeftFunc(name, func(c rune) bool { return !strings.ContainsRune("# \t", c) }))])
		}
	}
	if module, _, found := strings.Cut(text[1:], ":"); found && text[0] == ':' && !strings.HasPrefix(text, ":omfile:") {
		other := s.otherModule(r, where, strings.ToLower(module))
		if retries {
			other.waits(r, where, strings.ToLower(module))
		}
		other.some, other.none = other.some || out.some, !strings.EqualFold(module, "omusrmsg")
		return other, false
	}
	text = strings.TrimPrefix(text, ":omfile:")
	file := strings.TrimPrefix(text, "-") // no sync after every message
	switch {
	case text == "":
		r.fail(where, "an action that writes to no file, or to one without a full path")
	case text[0] == '~':
		return out, true
	case file != "" && strings.ContainsRune("/.?", rune(file[0])):
		name, rest := file, ""
		if i := strings.IndexAny(file, "; "); i >= 0 {
			name, rest = file[:i], file[i:]
		}
		if template(rest); file[0] == '?' {
			s.template(r, where, name[1:])
		}
		if out.file = true; file[0] != '?' {
			log, sure := r.isLog(where, name, !s.noDirs)
			out.file, out.some = log || !sure, out.some || !sure
		}
	case file != "" && file[0] == '$':
		out.file, out.some = true, true // an output channel, which vmsctl does not look for
	case text[0] == '>':
		return s.otherModule(r, where, "ommysql"), false
	case text[0] == '@':
		out.host = true
		text, out.tcp = strings.CutPrefix(text[1:], "@")
		if strings.HasPrefix(text, "(") {
			_, text, _ = strings.Cut(text, ")")
		}
		host, rest := "", ""
		if strings.HasPrefix(text, "[") {
			host, rest, _ = strings.Cut(text[1:], "]")
		} else {
			i := strings.IndexAny(text+";", ";:#")
			host, rest = text[:i], text[i:]
		}
		i := strings.IndexAny(rest+";", ";# \t")
		if template(rest[i:]); !rsyslogServer.MatchString(host) || r.unreachable(host) || strings.Trim(rest[:i], ":") != "" && !rsyslogHarmless["port"].MatchString(strings.TrimPrefix(rest[:i], ":")) {
			r.fail(where, rsyslogNoHost)
		}
		out.host = !rsyslogIsLoopback(host)
		if out.driver, out.mode, out.auth, out.retries = s.driver, s.mode, s.auth, retries; out.tcp {
			out.peers, s.peers = s.peers, false // the first connection gets them
		}
	case strings.ContainsRune("|^*", rune(text[0])) || rsyslogUsers.MatchString(text): // a pipe, a program, terminals
		if retries && text[0] == '|' {
			out.waits(r, where, "ompipe")
		}
	default:
		r.fail(where, "an action that vmsctl cannot read")
	}
	return out, false
}

var rsyslogUsers = regexp.MustCompile(`^[A-Za-z0-9_]`)

// rsyslogUse is an action that sends messages to another host, or a file, and the messages that get there.
type rsyslogUse struct {
	rsyslogOutput
	where       string
	sure, maybe rsyslogMask
	dead        bool // rsyslogd never sends anything over it
}

// rsyslogFlow follows the messages of the host through the statements.
type rsyslogFlow struct {
	reader    *rsyslogReader
	uses      []rsyslogUse // of the messages of the host
	elsewhere []rsyslogUse // in rulesets that these do not come to
	steps     int
	calls     []string // the rulesets that are being followed
	seen      map[string]bool
}

// all follows the messages of the host, and then those of the other rulesets, which can come from anywhere.
func (f *rsyslogFlow) all() {
	f.seen = map[string]bool{}
	f.ruleset(f.reader.settings.defaultRuleset, rsyslogAll, rsyslogAll)
	uses := f.uses
	for _, name := range slices.Sorted(maps.Keys(f.reader.rulesets)) {
		if f.uses = nil; !f.seen[name] {
			f.ruleset(name, rsyslogMask{}, rsyslogAll)
			f.elsewhere = append(f.elsewhere, f.uses...)
		}
	}
	f.uses = uses
}

func (f *rsyslogFlow) ruleset(name string, sure, maybe rsyslogMask) (goes, mayGo rsyslogMask) {
	f.seen[name], f.calls = true, append(f.calls, name)
	goes, mayGo = f.run(f.reader.rulesets[name].statements, sure, maybe)
	f.calls = f.calls[:len(f.calls)-1]
	return goes, mayGo
}

// run follows messages through a list of statements: those that surely come to it, and those that may. It returns which messages go on after the list, if they come to it: those that surely do, and those that may.
func (f *rsyslogFlow) run(list []rsyslogStatement, sure, maybe rsyslogMask) (goes, mayGo rsyslogMask) {
	goes, mayGo = rsyslogAll, rsyslogAll
	for _, s := range list {
		if f.steps++; f.steps > 20000 {
			f.reader.fail(s.where, "too many statements, or rulesets that call each other")
		}
		if f.reader.stopped(s.where) {
			return goes, mayGo
		}
		sureHere, maybeHere := sure.and(goes), maybe.and(mayGo)
		switch {
		case s.stop:
			return rsyslogMask{}, rsyslogMask{}
		case s.call != "":
			called := f.reader.rulesets[s.call]
			if called == nil || slices.Contains(f.calls, s.call) {
				f.reader.fail(s.where, "a call of a ruleset that is not there, or that calls itself")
				return goes, mayGo
			}
			if !called.queue && len(called.statements) > 0 && called.statements[0].empty() {
				f.reader.fail(s.where, "a call of a ruleset that begins with a statement that does nothing, at which rsyslogd 8.2604 crashes")
				return goes, mayGo
			}
			if a, b := f.ruleset(s.call, sureHere, maybeHere); !called.queue {
				goes, mayGo = goes.and(a), mayGo.and(b)
			}
		case s.filter:
			a, b := f.run(s.then, sureHere.and(s.yes), maybeHere.and(s.maybe))
			c, d := f.run(s.otherwise, sureHere.without(s.maybe), maybeHere.without(s.yes))
			// A message surely goes on when it does so on each way that it can take.
			goes = goes.and(a.or(rsyslogAll.without(s.maybe))).and(c.or(s.yes))
			mayGo = mayGo.and(b.and(s.maybe).or(d.without(s.yes)))
		case s.action.file || s.action.host:
			if s.action.some {
				sureHere = rsyslogMask{}
			}
			f.uses = append(f.uses, rsyslogUse{rsyslogOutput: s.action, where: s.where, sure: sureHere, maybe: maybeHere})
		}
	}
	return goes, mayGo
}

// rsyslogAudit are the messages of audit records: with the facility and priority of auditd's syslog plugin (user.info, or what its settings name), or from the journal (auth.notice).
var rsyslogAudit = rsyslogOf("user,auth,local0,local1,local2,local3,local4,local5,local6,local7.=info;user,auth,local0,local1,local2,local3,local4,local5,local6,local7.=notice")

// driver is the network stream driver of a connection.
func (f *rsyslogFlow) driver(u rsyslogUse) string {
	return cmp.Or(u.driver, f.reader.settings.netDriver)
}

// fails says why rsyslogd never sends anything over a connection, because of its driver or what that does not take, or "". Whether the certificates are right is another question.
func (f *rsyslogFlow) fails(u rsyslogOutput) string {
	const (
		wrong = "its network stream driver is not one of rsyslog, or does not take its mode, authentication mode or another setting"
		peers = "its authentication mode needs the names or fingerprints of permitted peers"
	)
	mode, auth, r := u.mode, strings.ToLower(u.auth), f.reader
	if !u.tcp || mode == rsyslogDotted || auth == rsyslogDotted {
		return ""
	}
	module := ""
	driver := cmp.Or(u.driver, r.settings.netDriver)
	switch driver {
	case "", "ptcp":
		if mode != "" && mode != "0" || auth != "" && auth != "anon" || u.peers || u.tls {
			return wrong
		}
		return ""
	case "gtls":
		module = "lmnsd_gtls.so, which rsyslog-gnutls has,"
	case "ossl":
		module = "lmnsd_ossl.so, which rsyslog-openssl has,"
	case "mbedtls":
		module = "lmnsd_mbedtls.so"
	default:
		return wrong
	}
	name, _, _ := strings.Cut(module, ",")
	checks := mode == "1" && auth != "anon" // without a mode it wants to check it too
	switch {
	case !slices.Contains([]string{"", "0", "1"}, mode) || !slices.Contains([]string{"", "anon", "x509/name", "x509/fingerprint", "x509/certvalid"}, auth):
		return wrong
	case mode == "1" && !u.peers && (auth == "x509/fingerprint" || driver != "gtls" && (auth == "x509/name" || auth == "")):
		// Without the names of hosts gtls compares the certificate with the target, and the others refuse it.
		return peers
	case !slices.ContainsFunc(rsyslogModuleDirs, func(dir string) bool { return r.isFileThere(dir + "/" + name) }):
		return "the module for its network stream driver, " + module + " is not installed"
	case checks && !u.ca && !r.settings.ca:
		return "it checks the certificate of the server, and no line names a file with certificate authorities for that"
	case slices.ContainsFunc(slices.Concat(u.files, r.settings.files), func(file string) bool { return !r.isFileThere(file) }):
		return "a file for its certificates is missing"
	}
	return ""
}

// logs says which messages get to an output that counts, whatever way they take through a list of statements. after are those that do so in what comes behind the
// list. Unlike run, it knows that a message that a filter sends one way or the other is logged when it is so on both.
func (f *rsyslogFlow) logs(list []rsyslogStatement, after rsyslogMask, counts func(rsyslogOutput) bool) rsyslogMask {
	for _, s := range slices.Backward(list) {
		if f.steps++; f.steps > 40000 {
			return rsyslogMask{}
		}
		switch {
		case s.stop:
			after = rsyslogMask{}
		case s.call != "":
			if called := f.reader.rulesets[s.call]; called.queue {
				after = after.or(f.logs(called.statements, rsyslogMask{}, counts))
			} else {
				after = f.logs(called.statements, after, counts)
			}
		case s.filter:
			then, otherwise := f.logs(s.then, after, counts), f.logs(s.otherwise, after, counts)
			after = then.or(rsyslogAll.without(s.maybe)).and(otherwise.or(s.yes))
		case !s.action.some && f.fails(s.action) == "" && counts(s.action):
			after = rsyslogAll
		}
	}
	return after
}

// judge answers the questions of the facts.
func (f *rsyslogFlow) judge(out *RsyslogRouting, result *engine.Facts) {
	unknown := func(field, why string) {
		result.Unknown, result.Skipped = append(result.Unknown, field), append(result.Skipped, why)
	}
	waits := false // for a connection that never works
	for _, uses := range [][]rsyslogUse{f.uses, f.elsewhere} {
		for i := range uses {
			u := &uses[i]
			why := f.fails(u.rsyslogOutput)
			if u.dead = why != ""; !u.dead {
				continue
			}
			u.sure, waits = rsyslogMask{}, waits || u.retries
			u.where += " (nothing is sent: " + why + ")"
		}
	}
	for i := range f.uses {
		if waits { // and the messages with it
			f.uses[i].sure = rsyslogMask{}
		}
	}
	const (
		nothing = "nothing is sent to another host"
		noInput = "rsyslogd reads neither the journal nor /dev/log: no line loads imjournal or imuxsock for that"
	)
	settings := f.reader.settings
	reads := settings.journal || settings.socket && !settings.noLocal
	if !reads {
		// Files that it reads, such as the log of auditd, can still go the same way.
		if f.uses, f.elsewhere = nil, append(f.elsewhere, f.uses...); !settings.others {
			f.elsewhere = nil
		}
		for i := range f.elsewhere {
			f.elsewhere[i].sure = rsyslogMask{}
		}
	}
	surely := func(counts func(rsyslogOutput) bool) rsyslogMask {
		if waits || !reads {
			return rsyslogMask{}
		}
		return f.logs(f.reader.rulesets[settings.defaultRuleset].statements, rsyslogMask{}, counts)
	}
	logged := surely(func(o rsyslogOutput) bool { return o.file || o.host })
	for _, name := range []string{"auth", "authpriv", "cron", "daemon"} {
		need := rsyslogOf(name + ".*")
		sure, maybe, from := rsyslogReach(f.uses, need)
		switch {
		case !reads:
			out.Logged[name] = facts.Setting{Value: "no", Explicit: true, Source: noInput}
		case sure.or(logged).has(need):
			out.Logged[name] = facts.Setting{Value: "yes", Explicit: true, Source: from}
		case maybe.has(need):
			unknown("logged."+name, "vmsctl cannot tell whether all messages of "+name+" are logged, as a filter, a stop or a setting of the action decides about some: "+from)
		case from != "":
			out.Logged[name] = facts.Setting{Value: "no", Explicit: true, Source: "only some of the messages: " + from}
		default:
			out.Logged[name] = facts.Setting{Value: "no", Source: "no line for these messages in " + rsyslogConf + " and the files that it includes"}
		}
	}

	// What sends audit records to other hosts, and that over TCP, also in rulesets that messages of the host do not come to: a file such as the log of auditd can have a ruleset of its own.
	hosts := slices.DeleteFunc(slices.Concat(f.uses, f.elsewhere), func(u rsyslogUse) bool { return !u.host || !u.maybe.hits(rsyslogAudit) })
	tcp := slices.DeleteFunc(slices.Clone(hosts), func(u rsyslogUse) bool { return !u.tcp && u.opaque == "" })
	sure, _, from := rsyslogReach(tcp, rsyslogAudit)
	// A file that rsyslogd reads can have a ruleset of its own.
	apart := slices.IndexFunc(f.elsewhere, func(u rsyslogUse) bool {
		return settings.others && u.host && !u.tcp && u.opaque == "" && u.maybe.hits(rsyslogAudit)
	})
	why := ""
	switch {
	case sure.or(surely(func(o rsyslogOutput) bool { return o.host && o.tcp })).has(rsyslogAudit):
		if apart >= 0 && reads {
			why = "messages from another input go to another host over UDP, and vmsctl cannot tell whether audit records are among them: " + f.elsewhere[apart].where
			unknown("forwarding.tcp", why)
			break
		}
		out.Forwarding["tcp"] = facts.Setting{Value: "yes", Explicit: true, Source: from}
	case len(tcp) > 0:
		why = "not all messages that audit records can come in surely go to another host over TCP, and vmsctl cannot tell whether the audit records do: " + from
		unknown("forwarding.tcp", why)
	case len(hosts) > 0:
		out.Forwarding["tcp"] = facts.Setting{Value: "no", Explicit: true, Source: "over UDP: " + hosts[0].where}
	case !reads:
		out.Forwarding["tcp"] = facts.Setting{Value: "no", Explicit: true, Source: noInput}
	case slices.ContainsFunc(f.uses, func(u rsyslogUse) bool { return u.host }):
		out.Forwarding["tcp"] = facts.Setting{Value: "no", Explicit: true, Source: "no message that an audit record can come in is sent to another host"}
	default:
		out.Forwarding["tcp"] = facts.Setting{Value: "no", Source: nothing}
	}
	for _, name := range []string{"driver", "mode", "auth_mode"} {
		if len(hosts) == 0 {
			setting := out.Forwarding["tcp"]
			setting.Value = ""
			out.Forwarding[name] = setting
			continue
		}
		// Settings that are right say nothing as long as the audit records may not go there.
		value, right, problem := f.connections(hosts, name)
		if problem == "" && right {
			problem = why
		}
		if out.Forwarding[name] = value; problem != "" {
			delete(out.Forwarding, name)
			unknown("forwarding."+name, problem)
		}
	}
}

// rsyslogReach are the messages of need that surely get to one of the uses, those that may, and the first lines that they get there by.
func rsyslogReach(uses []rsyslogUse, need rsyslogMask) (sure, maybe rsyslogMask, from string) {
	var lines []string
	for _, u := range uses {
		if !u.maybe.hits(need) {
			continue
		}
		sure, maybe = sure.or(u.sure), maybe.or(u.maybe)
		if len(lines) < 3 && !slices.Contains(lines, u.where) {
			lines = append(lines, u.where)
		}
	}
	return sure, maybe, strings.Join(lines, ", ")
}

// connections is what the connections to other hosts have for a setting: the compliant value when all have it (good), and another one when all have another, or one that surely carries audit records. why is set when that cannot be told.
func (f *rsyslogFlow) connections(hosts []rsyslogUse, name string) (s facts.Setting, good bool, why string) {
	var right, wrong, surelyWrong *facts.Setting
	for _, u := range hosts {
		value, want := u.mode, "1"
		switch name {
		case "driver":
			value, want = f.driver(u), "gtls"
		case "auth_mode":
			value, want = strings.ToLower(u.auth), "x509/name"
		}
		found := &facts.Setting{Value: value, Explicit: value != "", Source: u.where}
		switch {
		case u.opaque != "":
			why = u.opaque
			continue
		case !u.tcp:
			found.Value, found.Source = "", u.where+" (over UDP, without encryption)"
		case value == rsyslogDotted:
			why = u.where + " has StreamDriver.Mode or StreamDriver.AuthMode, which rsyslog 8.2604 of Enterprise Linux 9 takes and does not use, so that it sends plain text: write StreamDriverMode and StreamDriverAuthMode"
			continue
		case value == want && u.dead:
			why = u.where
			continue
		case value == want:
			right = found
			continue
		case !slices.Contains([]string{"", "ossl", "ptcp", "mbedtls", "0", "2", "anon", "x509/fingerprint", "x509/certvalid"}, value):
			found.Value = facts.Invalid("another value")
		}
		if wrong == nil {
			wrong = found
		}
		if surelyWrong == nil && u.sure.hits(rsyslogAudit) {
			surelyWrong = found
		}
	}
	switch {
	case surelyWrong != nil:
		return *surelyWrong, false, ""
	case why != "":
		return s, false, why
	case wrong == nil:
		return *right, true, ""
	case right == nil:
		return *wrong, false, ""
	}
	return s, false, "vmsctl cannot tell whether audit records go over the connection at " + wrong.Source + ", which has not the settings of the one at " + right.Source
}
