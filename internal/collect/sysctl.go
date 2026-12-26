package collect

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"maps"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Sysctl are the `sysctl` facts: the kernel parameters that checks read (sysctlKeys, not every parameter).
type Sysctl struct {
	// Live is true when the values are what the running kernel reports (/proc/sys). Otherwise they are what
	// the configuration files set at boot, those of sysctl.d(5) and the one of ufw where it starts at boot. A parameter
	// they do not set has the kernel's default, with explicit false, where the source of every supported kernel
	// fixes it (sysctlDefaults), and is absent otherwise. A container image shares the kernel of its host, so it has no values at all
	// (the checks do not apply to it).
	Live bool `json:"live"`
	// Params are keyed by the parameter's name with dots, e.g. kernel.kptr_restrict. From the files, a parameter
	// whose value at boot depends on the tool that applies them is absent and not determined (unknown to the checks):
	// such as one that only a wildcard key (net.ipv4.conf.*.log_martians) sets, that a line sets and a later "-key"
	// line takes out, that hidden files of sysctl.d change, or that /etc/sysctl.conf changes where no link in sysctl.d
	// has systemd-sysctl read it or a later file sets another value. So is one that ufw sets to another value than those files.
	Params map[string]facts.Setting `json:"params"`
	// InterfacesAcceptingRedirects are the network interfaces that accept ICMP redirects, each as "eth0 (where the value
	// is from)". On a running host the kernel's own rule decides, for every interface but the loopback one: accept_redirects of
	// "all" or of the interface is on, or both where the interface forwards. From the files they are the interfaces that a
	// line turns it on for by name. Where others may too (a wildcard, net.ipv4.conf.*.accept_redirects = 1, or one that could not
	// be read) an empty list is not determined, and one with an interface in it may not have all of them.
	InterfacesAcceptingRedirects []string `json:"interfaces_accepting_redirects"`
	// InterfacesSendingRedirects are the same for sending: send_redirects of "all" or of the interface is on. The kernel
	// sends redirects only while it forwards, which this does not look at.
	InterfacesSendingRedirects []string `json:"interfaces_sending_redirects"`
	// InterfacesWithoutRPFilter are the network interfaces that do not filter by the reverse path, each as "eth0 (where the
	// value is from)": rp_filter of "all" and of the interface are both 0, since the kernel takes the higher one. "default"
	// is in the list for the interfaces that are added later, which start with its value. The loopback interface is left out.
	// From the files they are the interfaces that a line names, and "default" (the kernel's default when no line sets it).
	// Where only "default" or a wildcard turns it on, an empty list is not determined: an interface that had an
	// address before the files were applied keeps its value, and not every tool applies wildcards.
	InterfacesWithoutRPFilter []string `json:"interfaces_without_rp_filter"`
	// InterfacesNotLoggingMartians are the same for log_martians: it is 0 for both "all" and the interface.
	InterfacesNotLoggingMartians []string `json:"interfaces_not_logging_martians"`
	// InterfacesAcceptingSourceRoutes are the same for accept_source_route: it is on for both "all" and the interface, as the
	// kernel needs both.
	InterfacesAcceptingSourceRoutes []string `json:"interfaces_accepting_source_routes"`
	// Saved is what the configuration files say of each parameter, on a running host too, for the standards that ask for the
	// line as well as for the value in the kernel: every line of a *.conf file of sysctl.d(5) or of /etc/sysctl.conf that sets it by its
	// name, also in a file that another one of the same name hides. The value is the one of the line, or, when the lines do not agree, all of
	// them ("0 and 1"); the source lists the lines. A parameter that no line names has what wildcard lines set it to, and is absent
	// when none covers it. Partial when a file cannot be read.
	Saved map[string]facts.Setting `json:"saved"`
	// SavedNotApplied are the parameters of Saved that no line surely sets at boot: the only lines are in a file that another one hides, in one
	// that not every tool reads (a hidden file, an /etc/sysctl.conf that no link in sysctl.d leads to), or are wildcards, or a line takes
	// the value out again, or ufw sets another value when it starts.
	SavedNotApplied []string `json:"saved_not_applied"`
}

// sysctlKeys are the only parameters the collector reads, with those of the interfaces the kernel lists
// (liveInterfaces): no path of /proc/sys is chosen by a rule or by what a configuration says.
var sysctlKeys = []string{
	"fs.protected_hardlinks",
	"fs.protected_symlinks",
	"fs.suid_dumpable",
	corePattern,
	"kernel.dmesg_restrict",
	"kernel.kexec_load_disabled",
	"kernel.kptr_restrict",
	"kernel.perf_event_paranoid",
	"kernel.randomize_va_space",
	"kernel.unprivileged_bpf_disabled",
	"kernel.yama.ptrace_scope",
	"net.core.bpf_jit_harden", // only root can read it
	"net.ipv4.conf.all.accept_redirects",
	"net.ipv4.conf.all.accept_source_route",
	allForwarding,
	"net.ipv4.conf.all.log_martians",
	"net.ipv4.conf.all.rp_filter",
	"net.ipv4.conf.all.send_redirects",
	"net.ipv4.conf.default.accept_redirects",
	"net.ipv4.conf.default.accept_source_route",
	"net.ipv4.conf.default.log_martians",
	"net.ipv4.conf.default.rp_filter",
	"net.ipv4.conf.default.send_redirects",
	"net.ipv4.icmp_echo_ignore_broadcasts",
	"net.ipv4.icmp_ignore_bogus_error_responses",
	ipForward,
	"net.ipv4.tcp_syncookies",
	"net.ipv6.conf.all.accept_ra",
	"net.ipv6.conf.all.accept_redirects",
	"net.ipv6.conf.all.accept_source_route",
	"net.ipv6.conf.all.forwarding",
	"net.ipv6.conf.default.accept_ra",
	"net.ipv6.conf.default.accept_redirects",
	"net.ipv6.conf.default.accept_source_route",
	"user.max_user_namespaces",
}

// sysctlDefaults are the defaults of the kernel that its source fixes: net/ipv4/devinet.c and net/ipv4/icmp.c of the kernels
// of the supported distributions, 3.10 to 7.0, with their patches. The others are absent on purpose. A build option decides
// kernel.randomize_va_space, kernel.dmesg_restrict and net.ipv4.tcp_syncookies, a patch of Debian the links in fs, a parameter at
// boot whether there is IPv6, forwarding turns net.ipv4.conf.all.accept_redirects off, and programs of the distributions
// set fs.suid_dumpable (apport) and forwarding when they start.
var sysctlDefaults = map[string]string{
	"net.ipv4.conf.all.accept_source_route":      "0",
	"net.ipv4.conf.all.log_martians":             "0",
	"net.ipv4.conf.all.rp_filter":                "0",
	"net.ipv4.conf.all.send_redirects":           "1",
	"net.ipv4.conf.default.accept_redirects":     "1",
	"net.ipv4.conf.default.accept_source_route":  "1",
	"net.ipv4.conf.default.log_martians":         "0",
	"net.ipv4.conf.default.rp_filter":            "0",
	"net.ipv4.conf.default.send_redirects":       "1",
	"net.ipv4.icmp_echo_ignore_broadcasts":       "1",
	"net.ipv4.icmp_ignore_bogus_error_responses": "1",
}

// corePattern is the name of the core dump files, or "|" and the program that gets the dumps.
const corePattern = "kernel.core_pattern"

// ipForward and allForwarding are two names of one parameter of the kernel: what is written to either is read from both.
const (
	ipForward     = "net.ipv4.ip_forward"
	allForwarding = "net.ipv4.conf.all.forwarding"
)

// allRedirects is the parameter that the kernel sets when that one changes: to 0 when forwarding is turned on, to 1 when it is turned off.
const allRedirects = "net.ipv4.conf.all.accept_redirects"

// sysctlDirs are the directories of sysctl.d(5) in the order of precedence: a file of a name in a directory
// before another hides the file of that name in the later one.
var sysctlDirs = []string{"/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d"}

// sysctlConf is not in a directory of sysctl.d. procps's sysctl --system reads it after every other file; systemd-sysctl
// only where a link in sysctlDirs (/etc/sysctl.d/99-sysctl.conf, when the distribution has it) leads to it.
const sysctlConf = "/etc/sysctl.conf"

// sysctlByPath maps the path of a parameter below /proc/sys to its name in sysctlKeys; it is never changed.
var sysctlByPath = func() map[string]string {
	m := map[string]string{}
	for _, k := range sysctlKeys {
		m[strings.ReplaceAll(k, ".", "/")] = k
	}
	return m
}()

type sysctlCollector struct{}

func (sysctlCollector) Name() string { return "sysctl" }

// Version 2 leaves unknown what hidden files change (#492), 3 what only a wildcard sets (#501), and 4 what /etc/sysctl.conf
// changes where systemd-sysctl does not read it last (#511). Version 5 adds the interfaces that accept or send redirects,
// 6 the ones that rp_filter, log_martians and accept_source_route leave open (#594), and 7 the parameters that the STIG for RHEL 9
// asks for; one that cannot be read leaves the others known (#701). Version 8 adds what the files say on a running host (#711), 9 the file of ufw and
// the defaults that every kernel has (#705), 10 leaves unknown what turning forwarding off resets, and what a ufw sets that may not start (#733), and 11 the
// forwarding that ufw's file sets by one name and by a wildcard (#737).
func (sysctlCollector) Version() int          { return 11 }
func (sysctlCollector) Access() engine.Access { return engine.AccessFilesystem }
func (sysctlCollector) Type() reflect.Type    { return reflect.TypeFor[Sysctl]() }

func (sysctlCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	s := &Sysctl{Live: h.Live, Params: map[string]facts.Setting{}, Saved: map[string]facts.Setting{}, SavedNotApplied: []string{}}
	if h.Image {
		return engine.Facts{Value: s, Complete: true}, nil
	}
	matches, problems, err := sysctlMatches(h.FS)
	if err != nil {
		return engine.Facts{}, err
	}
	if h.Live {
		var skipped, unknown []string
		for _, key := range sysctlKeys {
			file := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
			data, err := h.FS.ReadFile(file)
			switch {
			case err == nil:
				s.Params[key] = facts.Setting{Value: sysctlValue(key, string(data)), Explicit: true, Source: file} // what the kernel holds, from /proc/sys
			case hostfs.IsMissing(err):
				// The kernel has no such parameter (a module that is not loaded, no Yama): absent, so a check
				// that needs it cannot decide.
			default:
				// One that cannot be read leaves the others known: only root can read net.core.bpf_jit_harden.
				skipped = append(skipped, fmt.Sprintf("%s: %v", file, err))
				unknown = append(unknown, "params."+key)
			}
		}
		partial, why := s.liveInterfaces(ctx, h.FS)
		skipped = append(skipped, why...)
		ufw, problem := ufwSysctl(ctx, h)
		if problems = append(problems, s.savedIn(h.FS, matches, ufw)...); len(problems) > 0 {
			partial = append(partial, "saved")
		}
		if problem != nil { // Saved has nothing of ufw
			problems = append(problems, problem.Error())
		}
		if len(problems) > 0 {
			partial, skipped = append(partial, "saved_not_applied"), append(skipped, problems...)
		}
		return engine.Facts{Value: s, Complete: true, Unknown: unknown, Partial: partial, Skipped: skipped}, nil
	}

	// A mounted root: what the configuration files set at boot. The files of every directory, by name, a file
	// of an earlier directory hiding the one of the same name later (and a link to /dev/null masking it); in
	// the order of the names. The last value of a parameter wins.
	//
	// procps's sysctl --system reads hidden files (names that start with a dot) too, and /etc/sysctl.conf last;
	// systemd-sysctl skips hidden files, and reads /etc/sysctl.conf only as a link in sysctl.d, in the place of the
	// link's name. Every tested distribution runs systemd-sysctl at boot, but an administrator or another init may run
	// procps's, and which one applied the files last is not known here. So the parameters are worked out both ways, and
	// a parameter on which the two disagree is unknown: neither value can pass a check (#492, #511).
	//
	// ufw applies a file of its own when it starts, and systemd does not order it and systemd-sysctl. It is the last in
	// practice, but not when loading modules takes longer than the firewall, so a parameter that both set, and not
	// to the same value, is unknown too (#705).
	skipped := problems
	ufw, problem := ufwSysctl(ctx, h)
	if problem != nil {
		skipped = append(skipped, problem.Error())
	}
	s.savedIn(h.FS, matches, ufw) // a file that cannot be read makes all of the facts incomplete below
	type content struct {
		data []byte
		ok   bool
	}
	read := map[string]content{} // each file is read once, for both ways
	readFile := func(file string) ([]byte, bool) {
		if c, seen := read[file]; seen {
			return c.data, c.ok
		}
		data, err := h.FS.ReadFile(file)
		c := content{data, err == nil}
		if err != nil && !hostfs.IsMissing(err) {
			skipped = append(skipped, fmt.Sprintf("%s: %v", file, err))
		}
		read[file] = c
		return c.data, c.ok
	}
	tools := sysctlToolsOf(h.FS)
	procpsFiles := append(sysctlFiles(h.FS, matches, true, readFile), sysctlConf)
	systemdFiles := sysctlFiles(h.FS, matches, false, readFile)
	if tools.confLast {
		systemdFiles = append(systemdFiles, sysctlConf)
	}
	procps := sysctlFromFiles(procpsFiles, readFile, tools.dash)
	systemd := sysctlFromFiles(systemdFiles, readFile, tools.dash)
	// What /etc/sysctl.conf alone changes, without the hidden files: to say which of the two is the reason.
	withConf := sysctlFromFiles(append(slices.Clone(systemdFiles), sysctlConf), readFile, tools.dash)
	for _, states := range []map[string]sysctlState{procps, systemd, withConf} {
		withUfw(states, ufw)
	}
	f := engine.Facts{Value: s, Complete: len(skipped) == 0}
	var differ []string
	var doubts []sysctlDoubt // of all but the hidden files, in the order of the keys
	inDoubt := map[sysctlDoubt][]string{}
	notKnown := func(key string) {
		field := "params." + key
		if _, param, ok := interfaceOfKey(key); ok {
			field = interfaceFields[param]
		}
		if !slices.Contains(f.Unknown, field) {
			f.Unknown = append(f.Unknown, field)
		}
	}
	note := func(key string, d sysctlDoubt) {
		if inDoubt[d] == nil {
			doubts = append(doubts, d)
		}
		inDoubt[d] = append(inDoubt[d], key)
	}
	doubt := func(key string, d sysctlDoubt) {
		note(key, d)
		notKnown(key)
	}
	for _, key := range append(slices.Clone(sysctlKeys), redirectKeys(procps, systemd, withConf)...) {
		a, b, c := procps[key], systemd[key], withConf[key]
		iface, param, ofInterface := interfaceOfKey(key)
		switch {
		case iface == anyInterface:
			for _, st := range []sysctlState{b, c, a} {
				if st.on != "" && (st.set && !redirectOff(st.setting.Value) || st.doubt != sysctlDoubt{}) {
					doubt(key, sysctlDoubt{st.on, doubtWildcard})
					break
				}
			}
		case b.doubt != sysctlDoubt{} && !c.set:
			doubt(key, b.doubt)
		case strings.HasPrefix(b.doubt.why, doubtUfw):
			doubt(key, b.doubt)
		case strings.HasPrefix(c.doubt.why, doubtUfw):
			doubt(key, c.doubt)
		case !c.same(b): // the line of /etc/sysctl.conf that makes the difference is the last that says something of the key
			why := doubtConf
			if slices.Contains(systemdFiles, sysctlConf) { // it has the parameter from a line after the link
				why = fmt.Sprintf(doubtConfLink, b.at())
			}
			doubt(key, sysctlDoubt{c.at(), why})
		case !a.same(b):
			differ = append(differ, key)
			notKnown(key)
		case b.set && ofInterface:
			switch on, number := redirectValue(b.setting.Value); {
			case !number:
				doubt(key, sysctlDoubt{b.setting.Source, doubtNumber})
			case on:
				s.addInterface(iface, param, b.setting.Source)
			}
		case b.set:
			s.Params[key] = b.setting // the same either way; from a file that is read either way
		}
	}
	s.oneForwarding(slices.Contains(f.Unknown, "params."+ipForward) || slices.Contains(f.Unknown, "params."+allForwarding), notKnown,
		func(key string, other facts.Setting) { doubt(key, sysctlDoubt{other.Source, doubtForwarding}) })
	for _, param := range eitherParams {
		allKey := interfaceKey("all", param)
		if set, ok := s.Params[allKey]; ok {
			if _, number := sysctlNumber(set.Value); !number { // the kernel keeps what it had
				delete(s.Params, allKey)
				doubt(allKey, sysctlDoubt{set.Source, doubtNumber})
			}
		}
		if slices.Contains(f.Unknown, "params."+allKey) {
			f.Unknown = append(f.Unknown, interfaceFields[param])
			continue
		}
		if key, d := s.interfacesFromFiles(param, systemd, withConf, procps); len(*s.interfaces(param)) == 0 && key != "" {
			f.Unknown = append(f.Unknown, interfaceFields[param])
			if d != (sysctlDoubt{}) {
				note(key, d)
			}
		}
	}
	f.Unknown = slices.DeleteFunc(f.Unknown, s.hasInterfaces)
	if os, err := hostfs.DetectOS(h.FS); err == nil && os.Supported && f.Complete {
		for key, value := range sysctlDefaults {
			if _, set := s.Params[key]; !set && !slices.Contains(f.Unknown, "params."+key) {
				s.Params[key] = facts.Setting{Value: value, Source: "the kernel's default"}
			}
		}
	}
	f.Skipped = skipped
	if len(doubts) > 0 {
		// One note for all: the reason of a check shows only so many notes, and its own must not be left out.
		notes := make([]string, len(doubts))
		for i, d := range doubts {
			notes[i] = fmt.Sprintf("%s: %s: %s", d.at, strings.Join(inDoubt[d], ", "), d.why)
		}
		f.Skipped = append(f.Skipped, strings.Join(notes, "; "))
	}
	if len(differ) > 0 {
		// The hidden files with a line for a parameter that differs.
		var hidden []string
		for _, file := range procpsFiles {
			data, ok := readFile(file)
			if !ok || !strings.HasPrefix(path.Base(file), ".") {
				continue
			}
			if slices.ContainsFunc(parseSysctl(file, data), func(l sysctlLine) bool { return slices.Contains(differ, l.key) }) {
				hidden = append(hidden, file)
			}
		}
		f.Skipped = append(f.Skipped, fmt.Sprintf("hidden files (%s) change %s: systemd-sysctl skips hidden files, procps's "+
			"sysctl --system applies them, and which one runs is not known", strings.Join(hidden, ", "), strings.Join(differ, ", ")))
	}
	return f, nil
}

// sysctlMatches lists the *.conf files of sysctlDirs, in the order of the directories, hidden names included. problems are the
// directories that cannot be read.
func sysctlMatches(fsys hostfs.FS) (matches, problems []string, err error) {
	for _, dir := range sysctlDirs {
		m, p, err := hostfs.GlobHidden(fsys, dir+"/*.conf")
		if err != nil {
			return nil, nil, err
		}
		matches, problems = append(matches, m...), append(problems, p...)
	}
	return matches, problems, nil
}

// savedIn fills Saved and SavedNotApplied from the files and /etc/sysctl.conf, and returns the ones that cannot be read. A file with the content of an earlier one (a
// link, or /lib/sysctl.d where /lib is /usr/lib) says nothing new, and a link to /dev/null has no lines. ufw is what ufw sets when it starts.
func (s *Sysctl) savedIn(fsys hostfs.FS, files []string, ufw map[string]sysctlState) (unread []string) {
	type said struct{ values, sources []string }
	named, covered := map[string]*said{}, map[string]*said{} // by a line with its name, and by a wildcard
	contents, seen := map[string][]byte{}, map[string]bool{}
	for _, file := range append([]string{sysctlConf}, files...) {
		if target, err := fsys.ReadLink(file); err == nil && isDevNull(path.Dir(file), target) {
			continue
		}
		data, err := fsys.ReadFile(file)
		if err != nil {
			if !hostfs.IsMissing(err) {
				unread = append(unread, fmt.Sprintf("%s: %v", file, err))
			}
			continue
		}
		contents[file] = data
		if seen[string(data)] {
			continue
		}
		seen[string(data)] = true
		for _, l := range parseSysctl(file, data) {
			if !l.hasValue || !slices.Contains(sysctlKeys, l.key) {
				continue
			}
			lines := named
			if l.wildcard {
				lines = covered
			}
			if lines[l.key] == nil {
				lines[l.key] = &said{}
			}
			of := lines[l.key]
			if v := sysctlValue(l.key, l.value); !slices.Contains(of.values, v) {
				of.values = append(of.values, v)
			}
			of.sources = append(of.sources, l.at)
		}
	}
	// What the tools make of the files, as for a mounted root (see Collect).
	read := func(file string) ([]byte, bool) {
		data, ok := contents[file]
		return data, ok
	}
	tools := sysctlToolsOf(fsys)
	procps := sysctlFromFiles(append(sysctlFiles(fsys, files, true, read), sysctlConf), read, tools.dash)
	systemdFiles := sysctlFiles(fsys, files, false, read)
	withConf := sysctlFromFiles(append(slices.Clone(systemdFiles), sysctlConf), read, tools.dash)
	systemd := withConf
	if !tools.confLast {
		systemd = sysctlFromFiles(systemdFiles, read, tools.dash)
	}
	overUfw := maps.Clone(systemd)
	withUfw(overUfw, ufw)
	for _, key := range sysctlKeys {
		of := named[key]
		if of == nil && !systemd[key].excluded {
			of = covered[key]
		}
		if of == nil {
			continue
		}
		s.Saved[key] = facts.Setting{Value: strings.Join(of.values, " and "), Explicit: true, Source: strings.Join(of.sources, ", ")}
		if b := systemd[key]; !b.set || !b.same(procps[key]) || !b.same(withConf[key]) || !b.same(overUfw[key]) {
			s.SavedNotApplied = append(s.SavedNotApplied, key)
		}
	}
	return unread
}

// oneForwarding makes the two names of the forwarding of all interfaces say the same. One that the files do not set is what the
// other one is, and where one is not known neither is. Where they set both to different values, the one that is applied last counts; which one that is differs between
// the tools (a line that says the same as an earlier one of its key keeps the place of that one for systemd-sysctl), so neither is
// known, and differ is called for each with the setting of the other.
func (s *Sysctl) oneForwarding(unsure bool, notKnown func(key string), differ func(key string, other facts.Setting)) {
	ip, hasIP := s.Params[ipForward]
	all, hasAll := s.Params[allForwarding]
	switch {
	case unsure:
		delete(s.Params, ipForward)
		delete(s.Params, allForwarding)
		notKnown(ipForward)
		notKnown(allForwarding)
	case hasIP && hasAll && ip.Value != all.Value:
		delete(s.Params, ipForward)
		delete(s.Params, allForwarding)
		differ(ipForward, all)
		differ(allForwarding, ip)
	case hasIP && !hasAll:
		s.Params[allForwarding] = ip
	case hasAll && !hasIP:
		s.Params[ipForward] = all
	}
}

// sysctlFiles orders the configuration files that matches (the *.conf files of sysctlDirs, in their order) hold:
// by name, a file of an earlier directory hiding the one of the same name later, a link to /dev/null masking it.
// Hidden names are left out unless hidden is true. A link that leads to /etc/sysctl.conf is given as that file, which is
// the one to edit; read returns a file's content.
func sysctlFiles(fsys hostfs.FS, matches []string, hidden bool, read func(string) ([]byte, bool)) []string {
	byName := map[string]string{}
	masked := map[string]bool{}
	for _, m := range matches {
		name := path.Base(m)
		if !hidden && strings.HasPrefix(name, ".") {
			continue
		}
		if _, seen := byName[name]; seen || masked[name] {
			continue
		}
		if li, err := fsys.Lstat(m); err == nil && li.IsSymlink() {
			if target, err := fsys.ReadLink(m); err == nil && isDevNull(path.Dir(m), target) {
				masked[name] = true
				continue
			}
			if leadsToSysctlConf(fsys, m, read) {
				m = sysctlConf
			}
		}
		byName[name] = m
	}
	files := make([]string, 0, len(byName))
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		files = append(files, byName[name])
	}
	return files
}

// leadsToSysctlConf reports whether a link leads to /etc/sysctl.conf, over other links or not. The targets are followed by
// name only, which a linked directory can lead astray, so the content must be the same too.
func leadsToSysctlConf(fsys hostfs.FS, link string, read func(string) ([]byte, bool)) bool {
	data, ok := read(link)
	if !ok {
		return false
	}
	conf, ok := read(sysctlConf)
	if !ok || !bytes.Equal(data, conf) {
		return false
	}
	for range 10 {
		target, err := fsys.ReadLink(link)
		if err != nil {
			return false // not a link: another file
		}
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(link), target)
		}
		if link = path.Clean(target); link == sysctlConf {
			return true
		}
	}
	return false
}

// sysctlDoubt is why the files do not say what a parameter is at boot: the line at fault ("file:line") and the reason.
type sysctlDoubt struct{ at, why string }

const (
	doubtWildcard   = "set by a wildcard key, which not every version of systemd-sysctl and procps's sysctl --system applies"
	doubtExcluded   = `taken out by a "-key" line after a line that sets it: systemd-sysctl does not set it, procps's sysctl --system does`
	doubtDash       = `set by a "-key = value" line, which not every version of systemd-sysctl and procps's sysctl --system applies`
	doubtConf       = "procps's sysctl --system reads this file after all others, systemd-sysctl does not read it (no link in sysctl.d leads to it), and which one runs is not known"
	doubtConfLink   = "procps's sysctl --system reads this file after all others, systemd-sysctl in the place of its link in sysctl.d, before %s, and which one runs is not known"
	doubtNumber     = "not a number, which the kernel refuses"
	doubtAddress    = "an interface that has an address before the files are applied keeps its own value, which the files do not say"
	doubtForwarding = "net.ipv4.ip_forward and net.ipv4.conf.all.forwarding are the same parameter, and the files set them to different values"
	doubtUfw        = "ufw applies this file when it starts, which systemd does not order with systemd-sysctl, and another value is at "
	doubtReset      = "this line turns forwarding off after another turned it on, and the kernel sets this parameter to 1 then (of lines with the same key, systemd-sysctl applies the last one only)"
	doubtSpelling   = "the key is spelled in a way that systemd-sysctl and procps's sysctl --system do not read alike"
)

// sysctlDash is what the tools of a system do with the "-" of a "-key" line.
type sysctlDash int

const (
	dashUnsure sysctlDash = iota
	dashKnown             // an error to ignore, or an exclusion
	dashInName            // part of the name of a parameter that does not exist: the line does nothing
)

// sysctlTools is what differs between the tools of the releases.
type sysctlTools struct {
	dash     sysctlDash
	confLast bool // systemd-sysctl reads /etc/sysctl.conf itself, after all other files, as procps does
}

// sysctlToolsOf goes by the release: the tested ones know the dash and leave /etc/sysctl.conf to a link, except
// Enterprise Linux 7 (systemd 208 and 219 of 7.0 to 7.9). Of the others, Debian 10 does not know the dash and in Enterprise
// Linux 8 only systemd-sysctl does.
func sysctlToolsOf(fsys hostfs.FS) sysctlTools {
	switch os, err := hostfs.DetectOS(fsys); {
	case err != nil || !os.Supported:
		return sysctlTools{dash: dashUnsure}
	case os.Family == hostfs.FamilyRHEL && os.VersionMajor == 7:
		return sysctlTools{dash: dashInName, confLast: true}
	default:
		return sysctlTools{dash: dashKnown}
	}
}

// sysctlState is what the files say of one parameter: its setting when set, or the doubt about it, or neither
// when they leave the kernel's default.
type sysctlState struct {
	set     bool
	setting facts.Setting
	doubt   sysctlDoubt

	excluded bool   // a "-key" line keeps wildcards from setting it
	wildcard string // the last wildcard line that covers it ("file:line")
	on       string // the last line that sets it to something other than 0
	zero     string // the last line that sets it to 0
	allOff   bool   // of anyInterface: a line has turned it off for all
}

// same reports whether two states say the same of the parameter, wherever they have it from.
func (s sysctlState) same(o sysctlState) bool {
	return s.doubt == o.doubt && s.set == o.set && s.setting.Value == o.setting.Value
}

// at is the line that decides the state ("file:line").
func (s sysctlState) at() string {
	if s.set {
		return s.setting.Source
	}
	return s.doubt.at
}

// ufwSysctl is what ufw sets when it starts at boot: with "sysctl -p" and the file that IPT_SYSCTL names in /etc/default/ufw.
// The error says why that is not known.
func ufwSysctl(ctx context.Context, h *hostfs.Host) (map[string]sysctlState, error) {
	unknown := func(why any) (map[string]sysctlState, error) {
		return nil, fmt.Errorf("which parameters ufw sets when it starts is not known: %v", why)
	}
	u := Ufw{Settings: map[string]facts.Setting{}}
	enabled := u.read(h.FS) // an error is one only where ufw starts and has a file
	if enabled == nil && u.Settings["enabled"].Value != "yes" || u.Missing != "" || !installed(h.FS, ufwInit) {
		return nil, nil
	}
	r := newServiceReader(ctx, h)
	unit, script := r.units()["ufw.service"], r.sysv()["ufw"]
	systemd := r.systemd && r.bySystemd
	// As in started of serviceReader: systemd starts the script where there is no unit of its name.
	byUnit, byScript := systemd && unit.Enabled && !unit.Masked, script.Enabled && (!systemd || unit.Source == "")
	if !byUnit && !byScript {
		if len(r.skipped) > 0 {
			return unknown(r.skipped[0])
		}
		return nil, nil
	}
	file, _, err := ufwSetting(h.FS, "IPT_SYSCTL")
	switch {
	case err != nil:
		return unknown(err)
	case file.Value == "":
		return nil, nil
	case strings.ContainsAny(file.Value, " \t\n*?["):
		return unknown(file.Source + ": the name of the file is more than one word to the shell")
	}
	name := path.Join("/", file.Value)
	data, err := h.FS.ReadFile(name)
	if err != nil && !hostfs.IsMissing(err) {
		return unknown(fmt.Sprintf("%s: %v", name, err))
	}
	states := sysctlFromFiles([]string{name}, func(string) ([]byte, bool) { return data, err == nil }, sysctlToolsOf(h.FS).dash)
	for key, other := range map[string]string{ipForward: allForwarding, allForwarding: ipForward} { // two names of one parameter
		otherwise := states[other].on // a line, a wildcard say, that may leave another value
		if !redirectOff(states[key].setting.Value) {
			otherwise = states[other].zero
		}
		if states[key].set && !states[other].set && otherwise == "" {
			states[other] = states[key]
		}
	}
	switch {
	case len(states) == 0:
		return nil, nil
	case enabled != nil:
		return unknown(enabled)
	case byUnit:
		if why := r.mayNotRun("ufw.service", path.Base(ufwInit[0])); why != "" {
			return unknown(why)
		}
	}
	return states, nil
}

// mayNotRun says why it is not known that a service runs a program when systemd starts it: "" when nothing in its files keeps it from that.
func (r *serviceReader) mayNotRun(name, program string) string {
	s := r.unitFiles.load(name)
	if len(s.problems) > 0 {
		return s.problems[0]
	}
	left := map[string]string{} // the conditions by kind; an empty line takes back all of its kind before it
	for _, c := range s.conditions {
		kind := c.key
		for _, k := range []string{"Unit.Condition", "Unit.Assert"} {
			if strings.HasPrefix(c.key, k) {
				kind = k
			}
		}
		if left[kind] = c.source; c.value == "" {
			delete(left, kind)
		}
	}
	for _, kind := range slices.Sorted(maps.Keys(left)) {
		return left[kind] + ": whether this condition lets " + name + " start is not known"
	}
	for _, c := range s.pre {
		if !c.mayFail {
			return c.source + ": " + name + " does not start when this command fails"
		}
	}
	if !slices.ContainsFunc(s.exec, func(c unitCommand) bool { return path.Base(c.program) == program }) {
		return name + " does not run " + program + " itself"
	}
	return ""
}

// withUfw adds what ufw sets to what the other files do. Which of two values counts is in doubt: see Collect.
func withUfw(states, ufw map[string]sysctlState) {
	// Where one of the two turns forwarding on and the other off, a 0 of allRedirects may not be left.
	either := func(of map[string]sysctlState, on bool) (at string) {
		for _, key := range []string{ipForward, allForwarding} {
			st := of[key]
			line := st.zero
			if on {
				line = st.on
			}
			if st.set && redirectOff(st.setting.Value) != on || st.doubt != (sysctlDoubt{}) {
				at = cmp.Or(at, line)
			}
		}
		return at
	}
	for _, on := range []bool{true, false} {
		if theirs, others := either(ufw, on), either(states, !on); theirs != "" && others != "" {
			doubtRedirects(states, sysctlDoubt{theirs, doubtUfw + others})
		}
	}
	for key, u := range ufw {
		st := states[key]
		switch {
		case !u.set && u.doubt == sysctlDoubt{}, st.doubt != sysctlDoubt{}:
			// ufw sets nothing, or it is in doubt already
		case !st.set:
			st.set, st.setting, st.doubt = u.set, u.setting, u.doubt
		case !u.same(st):
			st.set, st.setting, st.doubt = false, facts.Setting{}, sysctlDoubt{u.at(), doubtUfw + st.at()}
		}
		st.on, st.zero = cmp.Or(st.on, u.on), cmp.Or(st.zero, u.zero)
		states[key] = st
	}
}

// sysctlFromFiles is what the files, in their order, say of the parameters. read returns a file's content, or
// false when it is missing or could not be read.
//
// It follows what systemd-sysctl (219 to 259) and procps's sysctl --system (3.3.10 to 4.0.4) do. The last line
// that names a parameter wins, and a wildcard never changes a parameter that a line names, before or after it, in
// any file. Of the parameters no line names, a wildcard sets those that no "-key" line excludes; systemd 219 and
// procps 3.3 of some distributions ignore wildcards, so what it sets is in doubt. A "-key" line after one that sets
// the key unsets it for systemd-sysctl only. An odd spelling leaves the parameter in doubt whatever follows: whether
// a later line replaces it differs between the versions too.
func sysctlFromFiles(files []string, read func(string) ([]byte, bool), dash sysctlDash) map[string]sysctlState {
	states := map[string]sysctlState{}
	var inOrder []sysctlLine // those that forwardingReset needs
	for _, file := range files {
		data, ok := read(file)
		if !ok {
			continue
		}
		for _, l := range parseSysctl(file, data) {
			st := states[l.key]
			on, zero, allOff := st.on, st.zero, st.allOff
			off := redirectOff(l.value)
			if off {
				zero = l.at
			}
			switch {
			case l.hasValue && !off:
				on = l.at
			case off && l.key == interfaceKey(anyInterface, acceptRedirects) || off && l.key == interfaceKey(anyInterface, sendRedirects):
				if allOff {
					// systemd-sysctl leaves a line that says the same as an earlier one of its key in the place of that one,
					// so it does not take back what another wildcard has turned on since.
					continue
				}
				allOff = true
			}
			if l.hasValue && (l.key == ipForward || l.key == allForwarding || l.key == allRedirects && !l.wildcard) && (!l.dash || dash != dashInName) {
				inOrder = append(inOrder, l)
			}
			switch {
			case st.doubt.why == doubtSpelling:
				// stays in doubt
			case l.dash && dash == dashInName && !l.wildcard && (l.hasValue || st.set):
				// the line does nothing
			case l.odd && l.hasValue:
				st = sysctlState{doubt: sysctlDoubt{l.at, doubtSpelling}}
			case l.wildcard:
				st.wildcard = l.at
			case l.hasValue && l.dash && dash != dashKnown:
				st = sysctlState{doubt: sysctlDoubt{l.at, doubtDash}}
			case l.hasValue:
				st = sysctlState{set: true, setting: facts.Setting{Value: sysctlValue(l.key, l.value), Explicit: true, Source: l.at}}
			case st.set:
				st = sysctlState{doubt: sysctlDoubt{l.at, doubtExcluded}}
			case !l.odd:
				st.excluded = true
			}
			st.on, st.zero, st.allOff = on, zero, allOff
			states[l.key] = st
		}
	}
	for key, st := range states {
		if !st.set && st.doubt == (sysctlDoubt{}) && st.wildcard != "" && !st.excluded {
			st.doubt = sysctlDoubt{st.wildcard, doubtWildcard}
			states[key] = st
		}
	}
	if at := forwardingReset(inOrder); at != "" {
		doubtRedirects(states, sysctlDoubt{at, doubtReset})
	}
	return states
}

// forwardingReset is the line that turns forwarding off after another turned it on, when no line sets allRedirects again after it ("file:line"), or
// "". It is worked out as procps's sysctl --system writes the lines, each in its place, and as systemd-sysctl does: the last value of
// each key, in the place of the first line that has it since another value.
func forwardingReset(lines []sysctlLine) string {
	var last []sysctlLine
	for _, l := range lines {
		same := func(o sysctlLine) bool { return o.key == l.key && o.wildcard == l.wildcard }
		if i := slices.IndexFunc(last, same); i < 0 || last[i].value != l.value {
			last = append(slices.DeleteFunc(last, same), l)
		}
	}
	for _, written := range [][]sysctlLine{lines, last} {
		on, reset := false, ""
		for _, l := range written {
			switch off := redirectOff(l.value); {
			case l.key == allRedirects:
				reset = ""
			case off && on:
				on, reset = false, l.at
			case !off:
				on = true
			}
		}
		if reset != "" {
			return reset
		}
	}
	return ""
}

// doubtRedirects puts allRedirects in doubt, unless it is already.
func doubtRedirects(states map[string]sysctlState, d sysctlDoubt) {
	if st := states[allRedirects]; st.doubt == (sysctlDoubt{}) {
		st.set, st.setting, st.doubt = false, facts.Setting{}, d
		states[allRedirects] = st
	}
}

// sysctlValue is what a parameter holds as one line of text: runs of white space are one space. Of kernel.core_pattern only the first word is
// kept: what follows are the arguments of the program that gets the dumps, which can hold a token, whatever a mistake in the file (quotes, a
// second "=", no "|") makes of the first.
func sysctlValue(key, s string) string {
	words := strings.Fields(s)
	if key == corePattern && len(words) > 1 {
		return words[0] + " (the rest is not shown)"
	}
	return strings.Join(words, " ")
}

// sysctlLine is what one line of a file says of one parameter of sysctlKeys, or of an interface (interfaceKey).
type sysctlLine struct {
	key      string
	at       string // "file:line"
	value    string
	hasValue bool // false for "-key", which excludes the parameter from wildcards
	dash     bool // the key starts with "-"
	wildcard bool // the key of the line is a wildcard that covers the parameter
	odd      bool // the key is spelled in a way that the tools do not read alike
}

// parseSysctl reads one file of sysctl.d(5): "key = value" lines, "#" and ";" comments, a leading "-" on the
// key (an error to ignore; without a value, a parameter that wildcards leave alone), wildcard keys. It returns the
// lines about the parameters of sysctlKeys in their order, a wildcard key as one line for each it covers, and those about
// the parameters of the interfaces. For the interfaces that no line names, a wildcard is a line of its own key
// (anyInterface): of the redirects when it turns the parameter on for any, or off for all, and of the others (eitherParams)
// whatever it sets.
func parseSysctl(file string, data []byte) []sysctlLine {
	var lines []sysctlLine
	for i, line := range strings.Split(string(data), "\n") {
		text := strings.TrimSpace(line)
		if text == "" || text[0] == '#' || text[0] == ';' {
			continue
		}
		key, value, hasValue := strings.Cut(text, "=")
		key, dash := strings.CutPrefix(strings.TrimSpace(key), "-")
		if !hasValue && !dash {
			continue
		}
		name, odd := sysctlPath(key)
		l := sysctlLine{at: fmt.Sprintf("%s:%d", file, i+1), value: strings.Join(strings.Fields(value), " "), hasValue: hasValue, dash: dash, odd: odd}
		switch {
		case !hasValue && strings.ContainsAny(name, "*?[{"):
			continue // only a key without wildcards excludes
		case strings.ContainsAny(name, "*?["):
			l.wildcard = true
			covers := sysctlPattern(name)
			for _, k := range sysctlKeys {
				if covers(strings.ReplaceAll(k, ".", "/")) {
					l.key = k
					lines = append(lines, l)
				}
			}
			l.wildcard = false
		case strings.Contains(name, "{"):
			// Not a wildcard for systemd-sysctl, which looks for a parameter of that name; glob(3) can expand it.
		default:
			k, ok := sysctlByPath[name]
			if !ok {
				k, ok = interfaceOfPath(name)
			}
			if ok {
				l.key = k
				lines = append(lines, l)
			}
			continue
		}
		for _, param := range []string{acceptRedirects, sendRedirects} {
			if name == sysctlConfDir+"*/"+param || !redirectOff(l.value) && reachesInterfaces(name, param) {
				l.key = interfaceKey(anyInterface, param)
				lines = append(lines, l)
			}
		}
		for _, param := range eitherParams {
			if reachesInterfaces(name, param) {
				l.key = interfaceKey(anyInterface, param)
				lines = append(lines, l)
			}
		}
	}
	return lines
}

// sysctlPath is the path below /proc/sys that a key names: the first "." or "/" of the key says which of the two
// separates its parts, and when it is "." a "/" stands for a dot in a part. A key with more in it than that (a
// second "-", white space after the "-", empty, "." or ".." parts) is odd: one tool cleans it up where another
// takes it as it is.
func sysctlPath(key string) (name string, odd bool) {
	bare := strings.TrimLeft(key, "- \t")
	p := bare
	if i := strings.IndexAny(p, "./"); i >= 0 && p[i] == '.' {
		p = strings.NewReplacer(".", "/", "/", ".").Replace(p)
	}
	name = strings.TrimPrefix(path.Clean("/"+p), "/")
	return name, bare != key || name != p
}

// sysctlPattern returns what reports whether a wildcard, a glob(3) pattern, matches the parameter at a path. It has the
// character classes and the braces of glob(3), braces because systemd-sysctl expands them. A pattern that it cannot
// read matches every parameter that starts like it: a parameter that is wrongly covered is not determined, one that is
// wrongly left out would be taken for not set.
func sysctlPattern(pattern string) func(name string) bool {
	var re strings.Builder
	readable := !strings.Contains(pattern, `\`)
	depth := 0 // of braces
	for i := 0; i < len(pattern) && readable; i++ {
		switch c := pattern[i]; {
		case c == '*':
			re.WriteString("[^/]*")
		case c == '?':
			re.WriteString("[^/]")
		case c == '[':
			class := globClass.FindString(pattern[i:])
			if class == "" {
				readable = false
				break
			}
			i += len(class) - 1
			if after, ok := strings.CutPrefix(class, "[!"); ok {
				class = "[^" + after
			}
			re.WriteString(class)
		case c == '{':
			re.WriteString("(?:")
			depth++
		case c == ',' && depth > 0:
			re.WriteByte('|')
		case c == '}':
			re.WriteByte(')')
			depth--
		default:
			re.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		}
	}
	if compiled, err := regexp.Compile("^(?:" + re.String() + ")$"); err == nil && readable && depth == 0 {
		return compiled.MatchString
	}
	start := pattern[:strings.IndexAny(pattern, `*?[{}\`)]
	return func(name string) bool { return strings.HasPrefix(name, start) }
}

// globClass is a character class of glob(3) at the start of the text: a "]" that comes first is one of its characters.
var globClass = regexp.MustCompile(`^\[[!^]?\]?(?:\[:[a-z]+:\]|[^\]])*\]`)

// isDevNull reports whether a link in dir with this target leads to /dev/null, however it is written.
func isDevNull(dir, target string) bool {
	if !path.IsAbs(target) {
		target = path.Join(dir, target)
	}
	return path.Clean(target) == "/dev/null"
}
