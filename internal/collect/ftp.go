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
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// FTP is the `ftp` facts: how vsftpd is configured, by the files and options
// that it is started with (a unit with its drop-ins and environment files, an
// init script, inetd), or by the default vsftpd.conf. Other FTP servers are not
// read. When several vsftpd are started, a fact is that of the least secure one.
type FTP struct {
	// Present is false when vsftpd has no configuration: there is no
	// vsftpd.conf, and no option sets anything.
	Present bool `json:"present"`
	// Settings are the options the checks read: set in a configuration file or
	// on the command line (-o), or their built-in defaults (vsftpd.conf(5)).
	// Booleans are YES or NO.
	Settings map[string]facts.Setting `json:"settings"`
	// Banner says what a client is told when it connects: "default" (the
	// vsftpd banner, which names the version), "custom" or "version" (a custom
	// banner, or banner_file, that still shows a version or the name vsftpd).
	Banner string `json:"banner"`
	// RootDenied is true when root cannot log in with the right password: the
	// auth rules of the PAM stack of the FTP service refuse root, mostly by a
	// file that lists root (pam_listfile, /etc/ftpusers), or userlist_enable
	// and userlist_deny do.
	RootDenied bool `json:"root_denied"`
	// RootDeniedBy is the list that refuses root when RootDenied, or the PAM
	// file when another module does.
	RootDeniedBy string `json:"root_denied_by"`
}

var vsftpdConfigs = []string{"/etc/vsftpd.conf", "/etc/vsftpd/vsftpd.conf"}

// vsftpdMaxFile is how much of a configuration file, and of a user list, vsftpd reads.
const vsftpdMaxFile = 100_000

// vsftpdDefaults are the built-in defaults of the options the checks read.
var vsftpdDefaults = map[string]string{
	"anonymous_enable": "YES", "ssl_enable": "NO", "userlist_enable": "NO", "userlist_deny": "YES",
	"pam_service_name": "ftp", "force_local_logins_ssl": "YES", "force_local_data_ssl": "YES",
}

var vsftpdBools = []string{"anonymous_enable", "ssl_enable", "userlist_enable", "userlist_deny", "force_local_logins_ssl", "force_local_data_ssl"}

var (
	ftpName   = regexp.MustCompile(`(?i)vsftpd|version`)
	ftpDotted = regexp.MustCompile(`\d+\.\d+\.\d+(\.\d+)?`)
)

// ftpShowsVersion reports whether a banner names the software or a version
// number (x.y.z; a four-part number is an address, not a version).
func ftpShowsVersion(text string) bool {
	if ftpName.MatchString(text) {
		return true
	}
	for _, m := range ftpDotted.FindAllStringSubmatch(text, -1) {
		if m[1] == "" {
			return true
		}
	}
	return false
}

type ftpCollector struct{}

func (ftpCollector) Name() string          { return "ftp" }
func (ftpCollector) Version() int          { return 2 }
func (ftpCollector) Access() engine.Access { return engine.AccessFilesystem }
func (ftpCollector) Type() reflect.Type    { return reflect.TypeFor[FTP]() }

// vsftpdDaemon is vsftpd.
var vsftpdDaemon = daemon[vsftpdOptions]{
	name: vsftpdName, what: "FTP server", services: []string{"vsftpd"}, programs: []string{"/usr/sbin/vsftpd", "/usr/local/sbin/vsftpd"},
	parse: parseVsftpdOptions, script: vsftpdScriptArgs,
}

// vsftpdOptions are the arguments of vsftpd: configuration files and settings
// (-o), in order. A later one wins. Without a file the default one is read,
// after the settings.
type vsftpdOptions []vsftpdArg

type vsftpdArg struct {
	file         string // "" for a setting
	name, value  string
	optionSource string
	session      bool // the file is read for each session
}

// parseVsftpdOptions reads the arguments of vsftpd (vsftpd(8)), which knows only
// -v and -oNAME=VALUE.
func parseVsftpdOptions(args []commandArg) (o vsftpdOptions, server bool, problem string) {
	at := func(what string, a commandArg) string { return what + " at " + a.source }
	for _, a := range args {
		switch {
		case strings.HasPrefix(a.text, "-v"):
			return o, false, ""
		case strings.HasPrefix(a.text, "-o"):
			name, value, ok := strings.Cut(strings.TrimLeft(a.text[2:], " \t"), "=")
			switch {
			case a.open >= 0:
				return o, true, at("a setting that is not known", a)
			case !ok:
				return o, true, at("a setting that vsftpd does not take", a)
			}
			o = append(o, vsftpdArg{name: name, value: value, optionSource: a.source})
		case a.open >= 0 || strings.HasPrefix(a.text, "-") || a.text == "":
			return o, true, at("an argument that is not known", a)
		case !path.IsAbs(a.text):
			return o, true, at("a configuration file without a full path", a)
		default:
			o = append(o, vsftpdArg{file: path.Clean(a.text)})
		}
	}
	return o, true, ""
}

// vsftpdScriptArgs is for the init scripts of Debian and Ubuntu, which start
// vsftpd without arguments.
func vsftpdScriptArgs(_ hostfs.FS, script string, text []byte) (args []commandArg, unknown string) {
	if !packagedScript(text, "0ca26f1fbb1c65c0c43ec212e92027c167a18342059645a47a1fdee957144f76", "1aa826ecfb6388246ce8d3e952779025425755b2fd101e3c5772546c8636933f") {
		return nil, script + " is not the packaged one"
	}
	return nil, ""
}

// vsftpdLoadConf is a variable that names a file which vsftpd reads for each
// session, after its configuration.
const vsftpdLoadConf = "VSFTPD_LOAD_CONF"

// vsftpdSession adds that file, of the environment of a unit, to the options.
// The access rules of tcp_wrappers can set the variable too.
func vsftpdSession(units *unitFiles, s daemonStart[vsftpdOptions]) (o vsftpdOptions, problem string) {
	o = s.options
	if s.unit != "" {
		switch v, state := units.variable(units.load(s.unit), s.unit, vsftpdLoadConf); {
		case state == varUnknown || state == varSet && !path.IsAbs(v.value):
			return nil, "which file vsftpd of " + s.unit + " reads for a session is not known (" + vsftpdLoadConf + ")"
		case state == varSet:
			o = append(slices.Clone(o), vsftpdArg{file: path.Clean(v.value), session: true})
		}
	}
	for _, file := range []string{"/etc/hosts.allow", "/etc/hosts.deny"} {
		data, err := units.fsys.ReadFile(file)
		if err != nil && !hostfs.IsMissing(err) {
			return nil, err.Error()
		}
		if bytes.Contains(data, []byte(vsftpdLoadConf)) {
			return nil, file + " may give a session of vsftpd another configuration"
		}
	}
	return o, ""
}

// ftpServer is the configuration of one vsftpd.
type ftpServer struct {
	present  bool
	settings map[string]facts.Setting
	banner   string // "" when it is not known
	// rootKnown is false when it is not known whether root is refused.
	rootDenied, rootKnown bool
	rootDeniedBy          string
}

func (ftpCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	f := &FTP{Settings: map[string]facts.Setting{}, Banner: "default"}
	started := vsftpdDaemon.starts(ctx, h)
	if !started.found && !installed(h.FS, slices.Concat(vsftpdConfigs, []string{"/etc/vsftpd"}, vsftpdDaemon.programs)) {
		return engine.Facts{Value: f, Complete: true}, nil
	}
	problems := started.problems
	options := make([]vsftpdOptions, 0, 1)
	for _, s := range started.servers {
		o, problem := vsftpdSession(started.units, s)
		if problem != "" {
			problems = append(problems, problem)
			continue
		}
		options = append(options, o)
	}
	if !started.found {
		options = append(options, nil) // nothing starts it: the file says how it would be configured
	}
	if p := vsftpdOthers(h.FS, started); p != "" {
		problems = append(problems, p)
	}
	var servers []ftpServer
	var unsure []string // what is not known of a server whose configuration is
	for _, o := range options {
		s, skipped, problem, err := readVsftpd(ctx, h.FS, o)
		if err != nil {
			return engine.Facts{}, err
		}
		if problem != "" {
			problems = append(problems, problem)
			f.Present = true
			continue
		}
		f.Present = f.Present || s.present
		servers, unsure = append(servers, s), append(unsure, skipped...)
	}
	if len(problems) > 0 && !f.Present {
		f.Present = started.found && !started.listens || installed(h.FS, vsftpdConfigs) // a configuration that is not known is one
	}
	out := engine.Facts{Value: f, Complete: true, Skipped: append(problems, unsure...)}
	if f.Present {
		var differ string
		if out.Unknown, differ = f.merge(servers, len(problems) > 0 || len(servers) == 0); differ != "" {
			out.Skipped = append(out.Skipped, differ)
		}
	}
	return out, nil
}

// ftpWorst are the least secure values of the settings that have one.
var ftpWorst = map[string]string{"anonymous_enable": "YES", "ssl_enable": "NO", "force_local_logins_ssl": "NO", "force_local_data_ssl": "NO"}

// merge makes one set of facts of the servers: the least secure of each, so that
// a check passes only when it does for every server. hidden is true when the
// configuration of another server is not known: then only the least secure
// value is known. It returns the fields that are not.
func (f *FTP) merge(servers []ftpServer, hidden bool) (unknown []string, differ string) {
	keys := slices.AppendSeq([]string{"ftpd_banner", "banner_file"}, maps.Keys(vsftpdDefaults))
	slices.Sort(keys)
	var differing []string
	for _, key := range keys {
		if i := slices.IndexFunc(servers, func(s ftpServer) bool { return ftpWorst[key] != "" && s.settings[key].Value == ftpWorst[key] }); i >= 0 {
			f.Settings[key] = servers[i].settings[key]
			continue
		}
		same := !slices.ContainsFunc(servers, func(s ftpServer) bool { return s.settings[key].Value != servers[0].settings[key].Value })
		switch {
		case hidden:
			unknown = append(unknown, "settings."+key)
		case !same:
			unknown, differing = append(unknown, "settings."+key), append(differing, key)
		default:
			if set, ok := servers[0].settings[key]; ok {
				f.Settings[key] = set
			}
		}
	}
	bannerKnown, rootKnown, denied := !hidden, !hidden, true
	f.Banner = "custom"
	for _, s := range servers {
		switch {
		case s.banner == "":
			bannerKnown = false
		case s.banner != "custom":
			f.Banner = s.banner
		}
		rootKnown = rootKnown && s.rootKnown
		if s.rootKnown && !s.rootDenied {
			denied = false
		}
		f.RootDeniedBy = cmp.Or(f.RootDeniedBy, s.rootDeniedBy)
	}
	bannerKnown = bannerKnown || f.Banner != "custom"
	rootKnown = rootKnown || !denied
	if f.RootDenied = rootKnown && denied; !f.RootDenied {
		f.RootDeniedBy = ""
	}
	if !bannerKnown {
		f.Banner = ""
	}
	if !bannerKnown {
		unknown = append(unknown, "banner")
	}
	if !rootKnown {
		unknown = append(unknown, "root_denied", "root_denied_by")
	}
	if len(differing) > 0 {
		differ = "several vsftpd are started, with different values of " + strings.Join(differing, ", ")
	}
	return unknown, differ
}

// vsftpdOthers says when there may be servers that were not seen: vsftpd.target
// of Red Hat starts one for each file of /etc/vsftpd, with units that a
// generator writes at boot. When nothing that is seen starts vsftpd, another
// file there may be the one in use.
func vsftpdOthers(fsys hostfs.FS, started *daemonStarts[vsftpdOptions]) string {
	target := slices.ContainsFunc(started.services.Started, func(s StartedService) bool { return s.Name == "vsftpd.target" })
	if started.found && !target {
		return ""
	}
	entries, err := fsys.ReadDir("/etc/vsftpd")
	if err != nil && !hostfs.IsMissing(err) {
		return err.Error()
	}
	usual := !started.found || slices.ContainsFunc(started.servers, func(s daemonStart[vsftpdOptions]) bool {
		return !slices.ContainsFunc(s.options, func(a vsftpdArg) bool { return a.file != "" })
	})
	for _, e := range entries {
		read := usual && path.Base(e.Path) == "vsftpd.conf" || slices.ContainsFunc(started.servers, func(s daemonStart[vsftpdOptions]) bool {
			return slices.ContainsFunc(s.options, func(a vsftpdArg) bool { return a.file == e.Path })
		})
		if !read && strings.HasSuffix(e.Path, ".conf") && hostfs.RegularFile(fsys, e) {
			return e.Path + ": another vsftpd configuration exists; whether it is in use is not seen"
		}
	}
	return ""
}

// readVsftpd reads the configuration of a server. problem says why it is not
// known, skipped what is not known of it.
func readVsftpd(ctx context.Context, fsys hostfs.FS, options vsftpdOptions) (s ftpServer, skipped []string, problem string, err error) {
	args := slices.Clone(options)
	conf := "" // the last file: it tells whose packaging this is
	session := len(args)
	for i, a := range args {
		switch {
		case a.session:
			session = i
		case a.file != "":
			conf = a.file
		}
	}
	if conf == "" {
		// The default file, whose path is built in: that of the distribution.
		for _, c := range vsftpdConfigs {
			switch _, err := fsys.Stat(c); {
			case hostfs.IsMissing(err):
			case conf != "":
				return s, nil, fmt.Sprintf("both %s and %s exist, and which one vsftpd reads is not seen", conf, c), nil
			default:
				conf, args = c, slices.Insert(args, session, vsftpdArg{file: c})
			}
		}
	}
	s.present = len(args) > 0
	raw := map[string]string{}
	s.settings = map[string]facts.Setting{}
	set := func(name, value, source string) {
		if value == "" && (name == "ftpd_banner" || name == "banner_file") {
			delete(raw, name) // no banner is the default one
			delete(s.settings, name)
			return
		}
		raw[name] = value // the last assignment wins
		if _, ok := vsftpdDefaults[name]; ok || name == "ftpd_banner" || name == "banner_file" {
			s.settings[name] = facts.Setting{Value: value, Explicit: true, Source: source}
		}
	}
	for _, a := range args {
		if a.file == "" {
			set(a.name, a.value, a.optionSource)
			continue
		}
		data, err := fsys.ReadFile(a.file)
		switch {
		case errors.Is(err, fs.ErrPermission):
			return s, nil, "", errors.New("vsftpd.conf cannot be read (run vmsctl as root)")
		case err != nil:
			return s, nil, "a configuration file that vsftpd is started with cannot be read: " + err.Error(), nil
		case len(data) > vsftpdMaxFile:
			return s, nil, a.file + " is longer than what vsftpd reads of it", nil
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for line := 1; sc.Scan(); line++ {
			text := strings.TrimSpace(sc.Text())
			if name, value, ok := strings.Cut(text, "="); ok && !strings.HasPrefix(text, "#") {
				set(strings.TrimSpace(name), value, fmt.Sprintf("%s:%d", a.file, line))
			}
		}
		if err := sc.Err(); err != nil {
			return s, nil, fmt.Sprintf("%s: the rest of the file was not read (%v)", a.file, err), nil
		}
	}
	for name, def := range vsftpdDefaults {
		if _, ok := s.settings[name]; !ok {
			s.settings[name] = facts.Setting{Value: def, Source: "default (vsftpd.conf(5))"}
		}
	}
	for _, name := range vsftpdBools {
		v := s.settings[name]
		v.Value = ftpBool(v.Value)
		s.settings[name] = v
	}
	if s.banner = ftpBanner(fsys, raw, &skipped); len(skipped) > 0 {
		s.banner = ""
	}
	before := len(skipped)
	s.rootDenied, s.rootDeniedBy = ftpRootDenied(ctx, fsys, conf, s.settings, raw, &skipped)
	s.rootKnown = len(skipped) == before
	return s, skipped, "", nil
}

// ftpBool normalizes a vsftpd boolean (YES, NO, TRUE, FALSE, 1, 0, in any
// case) to YES or NO; anything else is left as it is.
func ftpBool(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "true", "1":
		return "YES"
	case "no", "false", "0":
		return "NO"
	}
	return v
}

// ftpBanner classifies the connection banner: banner_file (which overrides
// ftpd_banner), else ftpd_banner, else the default (which shows the version).
func ftpBanner(fsys hostfs.FS, raw map[string]string, skipped *[]string) string {
	var text string
	if file, ok := raw["banner_file"]; ok {
		data, err := fsys.ReadFile(file)
		if err != nil {
			*skipped = append(*skipped, fmt.Sprintf("banner_file %s: %v", file, err))
			return "default"
		}
		text = string(data[:min(len(data), 4096)])
	} else if t, ok := raw["ftpd_banner"]; ok {
		text = t
	} else {
		return "default"
	}
	if ftpShowsVersion(text) {
		return "version"
	}
	return "custom"
}

// ftpRootDenied decides whether root is refused: by the auth stack of the FTP
// service, or by vsftpd's own user list (a deny list that holds root, or an
// allow list that does not).
func ftpRootDenied(ctx context.Context, fsys hostfs.FS, conf string, settings map[string]facts.Setting, raw map[string]string, skipped *[]string) (bool, string) {
	by, unknown := ftpPAMDenies(ctx, fsys, settings["pam_service_name"].Value)
	if by != "" {
		return true, by
	}
	if settings["userlist_enable"].Value == "YES" {
		// vsftpd uses one default file, the one its packaging puts next to its configuration.
		file := "/etc/vsftpd.user_list"
		if _, err := fsys.Stat(vsftpdConfigs[0]); err != nil && (path.Dir(conf) == "/etc/vsftpd" || isFile(fsys, vsftpdConfigs[1])) {
			file = "/etc/vsftpd/user_list"
		}
		if f, ok := raw["userlist_file"]; ok {
			file = f
		}
		switch data, err := fsys.ReadFile(file); {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			unknown = append(unknown, fmt.Sprintf("%s: %v", file, err))
		default:
			listed := slices.Contains(strings.Split(string(data[:min(len(data), vsftpdMaxFile)]), "\n"), "root") // a blank next to it makes it another name
			if deny := settings["userlist_deny"].Value; deny == "YES" && listed || deny == "NO" && !listed {
				return true, file // a deny list with root, or an allow list without it
			}
		}
	}
	*skipped = append(*skipped, unknown...)
	return false, ""
}

// listfileHasRoot reports whether pam_listfile finds root in a list. A blank
// next to root makes it another name. The module of Linux-PAM 1.5.3 and before
// reads a line in pieces of 255 bytes, and drops one CR at the end of each; that
// of 1.7.0 reads it whole, up to the first CR. known is false when that makes a difference.
func listfileHasRoot(data []byte) (listed, known bool) {
	var old, whole bool
	for line := range strings.Lines(string(data)) {
		text, _, _ := strings.Cut(line, "\x00")
		if i := strings.IndexAny(text, "\r\n"); i >= 0 {
			text = text[:i]
		}
		whole = whole || text == "root"
		for len(line) > 0 {
			piece := line[:min(len(line), 255)]
			line = line[len(piece):]
			piece, _, _ = strings.Cut(piece, "\x00")
			old = old || strings.TrimSuffix(strings.TrimSuffix(piece, "\n"), "\r") == "root"
		}
	}
	return old, old == whole
}

// ftpPAMDenies decides whether the auth stack of the service refuses root with
// the right password. by is the list of the pam_listfile line that does, or the
// file of the service when other modules do, and "" when root gets in. unknown
// says why it is not known.
func ftpPAMDenies(ctx context.Context, fsys hostfs.FS, service string) (by string, unknown []string) {
	r := &pamReader{ctx: ctx, fsys: fsys, unknown: map[string]bool{}}
	service = pamServiceName(service)
	where := r.serviceFile(service)
	rules, err := r.read(where, "auth", "", 0)
	if errors.Is(err, fs.ErrNotExist) || err == nil && len(rules) == 0 {
		where = r.serviceFile("other") // libpam takes the rules of a type that the service has none of from there
		if rules, err = r.read(where, "auth", "", 0); errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
	}
	if err != nil {
		return "", []string{fmt.Sprintf("%s: %v", where, err)}
	}
	lists := map[int]pamList{}
	read := map[string]func() (listed bool, result string){}
	for i, rule := range rules {
		if rule.Module == "pam_listfile.so" {
			lists[i] = r.listfile(rule, read)
		}
	}
	if why := r.odd.any("auth"); why != "" {
		r.skip(why)
	}
	if len(r.skipped) > 0 {
		return "", r.skipped
	}
	if len(rules) == 0 {
		return "", nil // no PAM: nothing there refuses anyone
	}
	by, unknown = r.ftpRefusesRoot(service, where, rules, lists)
	if others, why := otherModules(rules, "auth"); others != nil && len(unknown) == 0 {
		if other, otherUnknown := r.ftpRefusesRoot(service, where, others, lists); len(otherUnknown) > 0 || (other == "") != (by == "") {
			return "", []string{why}
		}
	}
	return by, unknown
}

// ftpRefusesRoot decides what ftpPAMDenies does for the rules of a service; lists are those of the pam_listfile lines.
func (r *pamReader) ftpRefusesRoot(service, where string, rules []PAMRule, lists map[int]pamList) (by string, unknown []string) {
	login := pamLogin{service: service, user: r.root(), caller: r.root()}
	options := func(i int) []string {
		rule := rules[i]
		if rule.missing() {
			return []string{"module_unknown"}
		}
		if list, ok := lists[i]; ok && rule.Module == "pam_listfile.so" {
			return list.results
		}
		if o, ok := login.condition(rule); ok {
			return o
		}
		if o, ok := login.plain(rule); ok {
			return o
		}
		switch rule.Module {
		case "pam_deny.so":
			return refused
		case "pam_unix.so", "pam_unix2.so":
			return passed
		case "pam_faillock.so", "pam_tally2.so":
			// These may give "ignore". For these controls a success lets in
			// whoever any other result does.
			if slices.Contains([]string{"required", "requisite", "optional"}, rule.Control) {
				return passed
			}
		}
		return opaqueOptions(rule) // also a directory, which may not know root
	}
	var refusing []int // the rules that are there to refuse root
	for i, rule := range rules {
		letsPass := func(result string) bool { return result == "success" || result == "ignore" }
		if rule.Module != "pam_deny.so" && !rule.missing() && !slices.ContainsFunc(options(i), letsPass) {
			refusing = append(refusing, i)
		}
	}
	// Whether a condition refuses root is not known when it has no single result.
	conditional := func(ch pamChoice) bool { return rules[ch.rule].Module == "pam_succeed_if.so" }
	open, unsure, denied := false, false, false
	complete := r.eachCase(rules, options, func(c *pamCase) {
		ok, ran := evaluate(rules, "auth", c.result)
		switch skipped := slices.ContainsFunc(refusing, func(i int) bool { return !ran[i] }); {
		case ok && (skipped && len(c.choices) > 0 || slices.ContainsFunc(c.choices, conditional)):
			unsure = true
		case ok:
			open = true
		default:
			denied = true
			for _, i := range refusing {
				if act := pamAction(rules[i].Control, options(i)[0]); ran[i] && (act == "bad" || act == "die") {
					by = cmp.Or(by, lists[i].file)
				}
			}
		}
	})
	switch {
	case open || unsure && !denied && complete:
		return "", nil
	case unsure:
		return "", []string{where + ": whether a rule refuses root, or lets root skip the one that does, is not known"}
	case !complete:
		return "", []string{where + ": too many modules that may or may not let root pass"}
	}
	return cmp.Or(by, where), nil
}

// pamList is a pam_listfile line: its list, and what it may give root.
type pamList struct {
	file    string
	results []string
}

// listfile returns what a pam_listfile line gives root, as pam_listfile.c does.
// read keeps what was read of each list.
func (r *pamReader) listfile(rule PAMRule, read map[string]func() (listed bool, result string)) pamList {
	onerr, item, sense, file, apply := "service_err", "", "", "", "root"
	gives := func(result string) pamList { return pamList{file: file, results: []string{result}} }
	for _, arg := range rule.Args {
		key, value, ok := strings.Cut(arg, "=")
		if !ok {
			continue // logged, no more
		}
		switch {
		case key == "onerr" && value == "succeed":
			onerr = "success"
		case key == "onerr" && value == "fail":
			onerr = "service_err"
		case key == "onerr":
			return gives("service_err")
		case key == "sense" && (value == "allow" || value == "deny"):
			sense = value
		case key == "file":
			file = value
		case key == "item" && item != "" && item != value:
			return pamList{file: file, results: eitherWay} // the module mixes them
		case key == "item":
			item = value
		case key == "apply":
			apply = strings.TrimPrefix(value, "@")
		default:
			return gives(onerr)
		}
	}
	switch {
	case !slices.Contains([]string{"user", "ruser", "group", "shell", "tty", "rhost"}, item), sense == "", file == "", apply == "":
		return gives(onerr)
	case item != "user" && item != "ruser": // vsftpd makes both the user that logs in, and apply= is for the others
		return pamList{file: file, results: []string{"success", "auth_err", "ignore"}}
	}
	if read[file] == nil {
		read[file] = sync.OnceValues(func() (listed bool, result string) {
			fi, err := r.fsys.Lstat(file)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				return false, "onerr"
			case err == nil && (!fi.IsRegular() || fi.Perm()&0o002 != 0):
				return false, "auth_err" // it does not trust the file, and refuses everyone
			}
			var data []byte
			if err == nil {
				data, err = r.fsys.ReadFile(file)
			}
			if err != nil {
				r.skip(fmt.Sprintf("%s: %v", file, err))
			}
			listed, known := listfileHasRoot(data)
			if !known {
				r.skip(file + ": versions of pam_listfile differ in whether this list has root, for a line that is too long or has a carriage return in it")
			}
			return listed, ""
		})
	}
	switch listed, result := read[file](); {
	case result == "onerr":
		return gives(onerr)
	case result != "":
		return gives(result)
	case listed == (sense == "deny"):
		return gives("auth_err")
	}
	return gives("success")
}
