package collect

import (
	"errors"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// rsyslogd turns an action, a module or a queue off when it does not like a value, and other values are taken and lose messages. There are too many to know them
// all, so this file lists the other way round: the parameters and directives that are known to lose no message, with the values for which that is so (each was
// tried with rsyslogd 8.2604), and those that other code looks at. With anything else vmsctl does not say where messages go.

const (
	rsyslogAny    = `(?s).*`
	rsyslogOnOff  = `on|off`
	rsyslogCount  = `[0-9]{1,9}`
	rsyslogSize   = `[0-9]{1,9}[kmgKMG]?`
	rsyslogBuffer = `[1-9][0-9]{2,5}[kK]?|[1-9][0-9]?[kKmM]`
	rsyslogLength = `[1-9][0-9]{2,6}|[1-9][0-9]{0,2}[kK]|[1-9][mM]`
)

type rsyslogNames struct{ pattern, names string }

func rsyslogTable(list []rsyslogNames) map[string]*regexp.Regexp {
	table := map[string]*regexp.Regexp{}
	for _, k := range list {
		re := regexp.MustCompile(`^(?:` + k.pattern + `)$`)
		for name := range strings.FieldsSeq(k.names) {
			table[name] = re
		}
	}
	return table
}

var rsyslogHarmless = rsyslogTable([]rsyslogNames{
	// Those that other code looks at, and texts. que.size is a misspelling in the STIG that rsyslogd passes over.
	{rsyslogAny, `config.enabled type load file dynafile target targetsrv streamdriverpermittedpeers gnutlsprioritystring
		defaultnetstreamdriver defaultnetstreamdrivercafile defaultnetstreamdrivercertfile defaultnetstreamdriverkeyfile defaultnetstreamdrivercrlfile netstreamdrivercaextrafiles workdirectory
		syssock.name sig.provider cry.provider queue.cry.provider compression.driver ratelimit.name rotation.sizelimitcommand
		fileowner filegroup dirowner dirgroup action.errorfile outname value string subtree plugin que.size localhostname defaultseverity defaultfacility oversizemsg.errorfile oversizemsg.input.mode reportchildprocessexits`},
	{`\S+`, `name streamdriver streamdriver.name streamdriverauthmode streamdriver.authmode streamdriver.cafile streamdriver.certfile streamdriver.keyfile streamdriver.crlfile
		streamdriver.remotesni streamdriverremotesni template queue.filename queue.spooldirectory queue.oncorruption statefile operatingstatefile defaulttag`},
	{rsyslogOnOff, `action.writeallmarkmessages action.execonlywhenpreviousissuspended action.repeatedmsgcontainsoriginalmsg action.reportsuspension action.reportsuspensioncontinuation action.copymsg
		queue.syncqueuefiles queue.saveonshutdown queue.takeflowctlfrommsg asyncwriting veryrobustzip flushontxend failonchownfailure createdirs sync addlf rotation.sizelimitcommandpassfilename dynafile.donotsuspend
		compression.stream.flushontxend keepalive resendlastmsgonreconnect extendedconnectioncheck udp.sendtoall streamdriver.checkextendedkeypurpose streamdriver.prioritizesan
		droplastlf fixedwidth mandatory omitifzero spifno1stsp position.relativetoend compressspace date.inutc
		option.stdsql option.sql option.json option.jsonf option.jsonftree option.casesensitive ignorepreviousmessages ignorenonvalidstatefile usepidfromsystem workaroundjournalbug
		fsync remote syssock.use syssock.unlink syssock.ignoretimestamp syssock.ignoreownmessages syssock.flowcontrol syssock.usesystimestamp syssock.annotate syssock.parsetrusted
		syssock.usespecialparser syssock.parsehostname syssock.usepidfromsystem dropmsgswithmaliciousdnsptrrecords compactjsonstring preservefqdn debug.onshutdown debug.abortonprogramerror
		debug.unloadmodules debug.whitelist oversizemsg.report parser.droptrailinglfonreception parser.escapecontrolcharactersonreceive parser.spacelfonreceive parser.escape8bitcharactersonreceive
		parser.escapecontrolcharactertab parser.escapecontrolcharacterscstyle parser.parsehostnameandtag parser.permitslashinprogramname parser.supportcompressionextension senders.reportnew
		senders.reportgoneaway senders.keeptrack privdrop.group.keepsupplemental net.acladdhostnameonfail net.aclresolvehostname net.enabledns net.permitaclwarning
		variables.casesensitive processinternalmessages security.abortonidresolutionfail allmessagestostderr shutdown.enable.ctlc shutdown.queue.doublesize
		reverselookup.cache.ttl.enable libcapng.default libcapng.enable`},
	{`off`, `abortonuncleanconfig abortonfailedqueuestartup`}, // with on, an error that vmsctl may not see keeps rsyslogd from starting
	{rsyslogCount, `action.errorfile.maxsize action.execonlyeverynthtime action.execonlyeverynthtimetimeout action.execonlyonceeveryinterval action.resumeinterval
		queue.mindequeuebatchsize.timeout queue.highwatermark queue.lowwatermark queue.fulldelaymark queue.lightdelaymark queue.discardmark queue.discardseverity
		queue.checkpointinterval queue.timeoutshutdown queue.timeoutactioncompletion queue.timeoutenqueue queue.timeoutworkerthreadshutdown queue.workerthreadminimummessages
		queue.samplinginterval dirownernum dirgroupnum fileownernum filegroupnum syssock.ratelimit.interval syssock.ratelimit.burst syssock.ratelimit.severity persiststateinterval
		default.action.queue.timeoutshutdown default.action.queue.timeoutactioncompletion default.action.queue.timeoutenqueue default.action.queue.timeoutworkerthreadshutdown
		default.ruleset.queue.timeoutshutdown default.ruleset.queue.timeoutactioncompletion default.ruleset.queue.timeoutenqueue default.ruleset.queue.timeoutworkerthreadshutdown
		position.from position.to field.number maxerrormessages rebindinterval udp.senddelay ratelimit.interval ratelimit.burst keepalive.probes keepalive.time keepalive.interval conerrskip
		iobuffer.maxsize debug.gnutls reverselookup.cache.ttl.default`},
	{`-1|` + rsyslogCount, `action.resumeretrycount`},
	{`-?[0-9]{1,4}`, `streamdrivermode streamdriver.mode`},
	{`[1-9][0-9]{0,8}`, `queue.dequeuebatchsize`},
	{`0*[1-9][0-9]{0,4}`, `action.resumeintervalmax closetimeout pool.resumeinterval streamdriver.tlsverifydepth compression.zstd.workers janitor.interval senders.timeoutafter inputs.timeout.shutdown
		internalmsg.ratelimit.interval internalmsg.ratelimit.burst errormessagestostderr.maxnumber dynafilecachesize flushinterval`},
	{`[1-9][0-9]{0,2}`, `queue.workerthreads`},
	{`[0-9]{1,5}`, `queue.dequeueslowdown`}, // microseconds for each batch
	{`0`, `queue.mindequeuebatchsize`},
	{`[0-9]`, `ziplevel regex.match regex.submatch`},
	{`[0-2]`, `ipfreebind`},
	{`0*([01]?[0-9]?[0-9]|2[0-4][0-9]|25[0-5])`, `tcp_framedelimiter field.delimiter`},
	{rsyslogSize, `queue.size queue.maxdiskspace queue.maxfilesize rotation.sizelimit udp.sendbuf`},
	{rsyslogBuffer, `iobuffersize`},
	{rsyslogLength, `maxmessagesize`},
	{`6553[0-5]|655[0-2][0-9]|65[0-4][0-9]{2}|6[0-4][0-9]{3}|[1-5][0-9]{4}|[1-9][0-9]{0,3}`, `port`},
	{`(?s).`, `parser.controlcharacterescapeprefix`},
	{`string|number|bool|auto`, `datatype`},
	{`keep|skip|null`, `onempty`},
	{`ERE`, `regex.type`},
	{rsyslogAny, `regex.expression`},
	{`DFLT|BLANK|FIELD|ZERO`, `regex.nomatchmode`},
	{`csv|jsonf?r?`, `format`},
	{`escape|space|drop`, `controlcharacters`},
	{`drop|replace`, `securepath`},
	{`lower|upper`, `caseconversion`},
	{`mysql|pgsql|rfc3164|rfc3164-buggyday|rfc3339|unixtimestamp|subseconds|wdayname|wday|year|month|day|hour|minute|second|tzoffshour|tzoffsmin|tzoffsdirection|ordinal|week`, `dateformat`},
	{`(?i:fixedarray|linkedlist|disk|direct)`, `queue.type`},
	{`0[0-7]{3}`, `dircreatemode filecreatemode umask`},
	{`(?i:traditional|octet-counted)`, `tcp_framing`},
	{`(?i:stream:always|none|single)`, `compression.mode`},
	{`(?i:tcp|udp)`, `protocol`},
	{`on|off|warn`, `streamdriver.permitexpiredcerts`},
	{`system|syslog|both`, `usepid`},
	{`rsyslog\.rfc3164`, `parser`}, // it takes any message
	{`unspecified`, `net.ipprotocol`},
	{`root`, `privdrop.user.name privdrop.group.name`}, // whether another user can write the files, and where, is hard to tell
})

// rsyslogDirectives are those of the old notation that no other code looks at.
var rsyslogDirectives = rsyslogTable([]rsyslogNames{
	{rsyslogAny, `actionname localhostname outchannel allowedsender debugfile defaultopensslengine imjournaldefaultfacility imjournaldefaultseverity optimizeforuniprocessor sleep
		controlcharacterescapeprefix actionqueuefilename mainmsgqueuefilename`},
	{`\S+`, `imjournalstatefile`},
	{rsyslogOnOff, `actionfileenablesync actionsendresendlastmsgonreconnect actionsendtcpkeepalive actionwriteallmarkmessages actionqueuesaveonshutdown actionqueuesyncqueuefiles mainmsgqueuesaveonshutdown
		mainmsgqueuesyncqueuefiles dropmsgswithmaliciousdnsptrrecords droptrailinglfonreception errormessagestostderr escape8bitcharactersonreceive escapecontrolcharactersonreceive
		escapecontrolcharactertab failonchownfailure imjournalignorepreviousmessages imjournalusepidfromsystem logrsyslogstatusmessages omfileasyncwriting omfileflushontxend preservefqdn
		repeatedmsgcontainsoriginalmsg repeatedmsgreduction spacelfonreceive systemlogparsetrusted systemlogsocketannotate systemlogsocketflowcontrol systemlogsocketignoremsgtimestamp
		systemlogusepidfromsystem systemlogusesystimestamp`},
	{`off`, `abortonuncleanconfig`},
	{`root`, `privdroptouser privdroptogroup`},
	{`0`, `privdroptouserid privdroptogroupid omfileziplevel`},
	{rsyslogCount, `actionexeconlyeverynthtimetimeout actionresumeinterval actionsendtcprebindinterval actionsendudprebindinterval imjournalpersiststateinterval omfileflushinterval debuglevel
		systemlogratelimitseverity imuxsockratelimitburst imuxsockratelimitinterval imuxsockratelimitseverity fileownernum filegroupnum dirownernum dirgroupnum
		actionqueuecheckpointinterval actionqueuehighwatermark actionqueuelowwatermark actionqueuetimeoutactioncompletion actionqueuetimeoutenqueue actionqueuetimeoutshutdown
		actionqueueworkerthreadminimummessages actionqueueworkertimeoutthreadshutdown mainmsgqueuecheckpointinterval mainmsgqueuehighwatermark mainmsgqueuelowwatermark
		mainmsgqueuetimeoutactioncompletion mainmsgqueuetimeoutenqueue mainmsgqueuetimeoutshutdown mainmsgqueueworkerthreadminimummessages mainmsgqueueworkertimeoutthreadshutdown`},
	{rsyslogSize, `actionqueuemaxdiskspace actionqueuemaxfilesize mainmsgqueuemaxdiskspace mainmsgqueuemaxfilesize`},
	{`[1-9][0-9]{0,8}`, `actionqueuedequeuebatchsize mainmsgqueuedequeuebatchsize`},
	{`[0-9]{1,5}`, `actionqueuedequeueslowdown mainmsgqueuedequeueslowdown`},
	{`[1-9][0-9]{0,2}`, `actionqueueworkerthreads mainmsgqueueworkerthreads`},
	{`[1-9][0-9]{0,4}`, `dynafilecachesize`},
	{rsyslogBuffer, `omfileiobuffersize`},
	{rsyslogLength, `maxmessagesize`},
	{`0[0-7]{3}`, `dircreatemode filecreatemode umask`},
	{`/dev/log|/run/systemd/journal/syslog`, `systemlogsocketname`},
})

// rsyslogOtherDirectives are what the directives of modules begin with that read other things than the messages of the host, or send them in their own way.
var rsyslogOtherDirectives = []string{"input", "udpserver", "klog", "debugprint", "mark", "pstat", "actionmail", "actionom", "actionrelp", "actionsnmp", "actionlibdbi", "actionudpspoof", "omhdfs"}

const rsyslogUnknownValue = "a setting that vmsctl does not know to lose no messages: rsyslogd can refuse its value, or log or send less because of it"

// harmless looks whether all parameters are known, with one of the values for which they lose no message.
func (p rsyslogParams) harmless() bool {
	return !slices.ContainsFunc(p.names, func(name string) bool {
		re := rsyslogHarmless[name]
		if re != nil && re.String() == "^(?:"+rsyslogAny+")$" {
			return false
		}
		return re == nil || slices.ContainsFunc(p.all(name), func(v string) bool { return !re.MatchString(v) })
	})
}

// check stops at a parameter that is not.
func (p rsyslogParams) check() {
	if !p.harmless() {
		p.r.fail(p.where, rsyslogUnknownValue)
	}
}

// property says whether rsyslogd takes a property of a template. Without that it refuses the template.
func (p rsyslogParams) property() bool {
	number := func(name string) int {
		n, _ := strconv.Atoi(p.value(name))
		return n
	}
	with := func(prefix string) bool {
		return slices.ContainsFunc(p.names, func(name string) bool { return strings.HasPrefix(name, prefix) })
	}
	switch {
	case !p.harmless() || !rsyslogIsProperty(p.value("name")):
		return false
	case with("regex."):
		return p.has("regex.expression") && p.values["regex.expression"][0].plain && p.value("regex.type") == "ERE" && rsyslogIsRegex(p.value("regex.expression")) && !with("field.") && !with("position.")
	case with("position."):
		return !with("field.") && !p.has("position.relativetoend") && (!p.has("position.to") || number("position.from") <= number("position.to"))
	case with("field."):
		return number("field.number") > 0
	}
	return true
}

// rsyslogIsRegex knows only expressions that mean the same everywhere.
func rsyslogIsRegex(text string) bool {
	if text == "" || strings.ContainsAny(text, "\\{}\x7f") {
		return false
	}
	_, err := regexp.CompilePOSIX(text)
	return err == nil
}

// rsyslogOption is what can follow the name of a property between percent signs: the part of the text (from:to, a field, or a regular expression), and the options and a name.
var rsyslogOption = regexp.MustCompile(`(?s)^(?:R,ERE,[0-9],(?:DFLT|BLANK|ZERO|FIELD)(?:,[0-9])?:(.*)--end|(?:([0-9]{1,5}):([0-9]{1,5}|\$)|F(?:,[0-9]{1,2})?:[1-9][0-9]?|:?)(?::[A-Za-z0-9,-]*(?::[A-Za-z0-9@_.!-]*)?)?)$`)

func rsyslogIsOption(text string) bool {
	m := rsyslogOption.FindStringSubmatch(text)
	if m == nil {
		return false
	}
	from, _ := strconv.Atoi(m[2])
	to, _ := strconv.Atoi(m[3])
	return (!strings.HasPrefix(text, "R") || rsyslogIsRegex(m[1])) && (m[3] == "" || m[3] == "$" || from <= to)
}

// rsyslogIsLoopback says whether a target is this host, in any way that the resolver takes it: 127.1, 2130706433 and 0x7f.1 are 127.0.0.1.
func rsyslogIsLoopback(target string) bool {
	host, _, _ := strings.Cut(strings.ToLower(target), "%")
	if name := strings.TrimSuffix(host, "."); regexp.MustCompile(`^((localhost|localhost[46]|ip6-localhost|ip6-loopback)(\.localdomain[46]?)?|(.*\.)?localhost)$`).MatchString(name) {
		return true
	}
	if strings.Contains(host, ":") {
		ip, err := netip.ParseAddr(host)
		return err == nil && (ip.Unmap().IsLoopback() || ip.Unmap().IsUnspecified())
	}
	var first uint64
	parts := strings.Split(host, ".")
	for i, part := range parts {
		// In base 0 a leading 0 stands for an octal and 0x for a hexadecimal number, as for the resolver.
		n, err := strconv.ParseUint(part, 0, 32)
		if err != nil || strings.Contains(part, "_") || len(parts) > 4 {
			return false
		}
		if i == 0 {
			if first = n; len(parts) == 1 {
				first >>= 24
			}
		}
	}
	return first == 127 || first == 0
}

// The places where rsyslogd looks for its modules, without another one in its settings.
var rsyslogModuleDirs = []string{"/usr/lib64/rsyslog", "/usr/lib/rsyslog", "/usr/lib/x86_64-linux-gnu/rsyslog", "/usr/lib/aarch64-linux-gnu/rsyslog"}

// isFileThere says whether there is a file at a full path. rsyslogd takes others from the directory that it runs in, which vmsctl does not look at.
func (r *rsyslogReader) isFileThere(name string) bool {
	fi, err := r.fsys.Stat(path.Clean(name))
	return path.IsAbs(name) && err == nil && fi.IsRegular()
}

func (r *rsyslogReader) isDir(name string) bool {
	fi, err := r.fsys.Stat(path.Clean(name))
	return path.IsAbs(name) && err == nil && fi.IsDir()
}

// isLog says whether what is written to a path can be read later. sure is false when that cannot be told: systemd gives rsyslogd /home, /root and /run/user only to read
// on Enterprise Linux.
func (r *rsyslogReader) isLog(where, file string, create bool) (log, sure bool) {
	if !strings.HasPrefix(file, "/") || strings.HasSuffix(file, "/") {
		r.fail(where, "an action that writes to no file, or to one without a full path")
		return false, false
	}
	name := path.Clean(file)
	for range 20 { // links, each of which gives another path
		if slices.ContainsFunc([]string{"/dev/", "/proc/", "/sys/"}, func(dir string) bool { return strings.HasPrefix(name+"/", dir) }) {
			return false, true
		}
		if slices.ContainsFunc([]string{"/home/", "/root/", "/run/user/"}, func(dir string) bool { return strings.HasPrefix(name+"/", dir) }) {
			return false, false
		}
		link, at, missing, problem := "", "", false, false
		for part := range strings.SplitSeq(name[1:], "/") {
			at += "/" + part
			fi, err := r.fsys.Lstat(at)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				missing = true
			case err != nil:
				problem = true
			case fi.Mode&fs.ModeSymlink != 0:
				link = at
			case at == name && !fi.IsRegular(), at != name && !fi.IsDir():
				return false, true
			}
			if link != "" || missing || problem {
				break
			}
		}
		if link == "" {
			// rsyslogd makes the directories that are missing, but not when it is told not to.
			if missing && at != name && !create {
				return false, true
			}
			return !problem, !problem
		}
		target, err := r.fsys.ReadLink(link)
		if err != nil {
			return false, false
		}
		to, ok := hostfs.LinkTarget(path.Dir(link), target)
		if !ok {
			return false, false
		}
		name = path.Join(to, name[len(link):])
	}
	return false, false
}

// rsyslogIncluded are the files that an include names, in their order. rsyslogd puts a * behind the name of a directory: with a slash at its end that stands for
// the files in it, and without one for the directory and what else begins with the name. A directory among what a pattern matches is included as well. A name
// without a pattern comes back also when there is no such file.
func rsyslogIncluded(fsys hostfs.FS, pattern string, depth int) (files, problems []string, err error) {
	name, slash := strings.CutSuffix(pattern, "/")
	if fi, err := fsys.Stat(name); err == nil && fi.IsDir() {
		if pattern = name + "*"; slash {
			pattern = name + "/*"
		}
	}
	if !hostfs.HasMeta(pattern) {
		return []string{pattern}, nil, nil
	}
	if depth > 8 {
		return nil, []string{name + ": directories within each other that are too deep to include"}, nil
	}
	matches, problems, err := hostfs.Glob(fsys, pattern)
	for _, match := range matches {
		more := []string{match}
		if fi, statErr := fsys.Stat(match); statErr == nil && fi.IsDir() && err == nil {
			var others []string
			more, others, err = rsyslogIncluded(fsys, match+"/", depth+1)
			problems = append(problems, others...)
		}
		files = append(files, more...)
	}
	return files, problems, err
}
