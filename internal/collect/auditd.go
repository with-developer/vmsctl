package collect

import (
	"bytes"
	"cmp"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file finds out whether an init script starts auditd and how it loads the rules, and whether auditd and auditctl take the files
// that they read. All of it was seen by running audit 3.0.7 on the kernel of Ubuntu 22.04, and the sources of 2.8.5 to 4.0.3 agree.

const (
	auditdConf     = "/etc/audit/auditd.conf"
	auditdDefaults = "/etc/default/auditd"
)

var (
	auditdPrograms   = []string{"/usr/sbin/auditd", "/sbin/auditd"}
	auditctlPrograms = []string{"/usr/sbin/auditctl", "/sbin/auditctl"}

	// auditdDebian are the init scripts of Debian 12 and 13 and of Ubuntu 22.04 to 26.04. They run augenrules, unless USE_AUGENRULES
	// is no, and then auditctl -R.
	auditdDebian = []string{
		"42be3e66d014a04eb1cbccd57b3a4ef2c92b268798e2322ec87582271b9fed65",
		"e72ad7e023466ea4f29712ca7404fa06682382fdfa394dd82b20f2137f511d7b",
	}
	// auditdAlpine are those of Alpine 3.18 to 3.23. They run auditctl -R only.
	auditdAlpine = []string{
		"cc0ee19077620711932c90b80c0ae100ad9203d574584d1c5d86f79620881b90",
		"3ef6aa22050a2c3d4d2cc6ee8e8539317c913a219690a3891b43e6363820f319",
	}
	// auditdSettings are the variables that the init scripts use. Another one could change what they run.
	auditdSettings = []string{"EXTRAOPTIONS", "USE_AUGENRULES", "AUDITD_CLEAN_STOP", "AUDITD_LANG", "RULEFILE_STARTUP", "RULEFILE_STOP_PRE", "RULEFILE_STOP_POST"}
)

// auditdOfInit finds what starts auditd where systemd does not: an init script or OpenRC.
func (r *serviceReader) auditdOfInit(scripts map[string]SysVScript) (load auditLoad, err error) {
	service, byOpenRC := r.openrc["auditd"]
	switch {
	case r.nothingInstalled(auditdPrograms):
		load.problem = "auditd is not installed"
	case byOpenRC && path.Dir(path.Dir(service.source)) != openrcState: // not only started by hand
		load, err = r.auditdScript(service.script)
	case scripts["auditd"].Enabled:
		load, err = r.auditdScript(initScript(r.fsys, "auditd"))
	default:
		if _, err := r.fsys.Lstat("/sbin/init"); err != nil {
			return load, undecided("what starts auditd is not known: there is neither systemd nor /sbin/init")
		}
		load.problem = "no init script starts auditd at boot"
	}
	if err != nil {
		return auditLoad{}, err
	}
	// Something else may start auditd, load the rules or delete them.
	other := func(name string) (auditLoad, error) {
		return auditLoad{}, undecided("whether " + name + " starts auditd or changes the audit rules is not known")
	}
	for _, l := range r.initLines {
		if strings.Contains(l.process, "audit") {
			return other(l.source)
		}
	}
	files := map[string]bool{}
	for name, s := range scripts {
		files[initScript(r.fsys, name)] = s.Enabled
	}
	for _, s := range r.openrc {
		files[s.script] = true
	}
	if file := r.scriptWithRules(files); file != "" {
		return other(file)
	}
	return load, nil
}

// scriptWithRules returns the first of some init scripts (those that are true) which may change the audit rules, "" for none. The script
// of auditd is left out, and rc.local, which runs last, is one of them.
func (r *serviceReader) scriptWithRules(files map[string]bool) string {
	for _, file := range []string{"/etc/rc.local", "/etc/rc.d/rc.local"} {
		if fi, err := r.fsys.Stat(file); err == nil {
			files[file] = fi.Perm()&0o111 != 0
		}
	}
	for _, file := range slices.Sorted(maps.Keys(files)) {
		if !files[file] || path.Base(file) == "auditd" {
			continue
		}
		if text, err := r.fsys.ReadFile(file); err != nil && !hostfs.IsMissing(err) || namesAuditTool(string(text)) {
			return file
		}
	}
	return ""
}

// nothingInstalled reports whether it is known that none of some programs is there.
func (r *serviceReader) nothingInstalled(programs []string) bool {
	return !slices.ContainsFunc(programs, func(p string) bool { return !r.nothingAt(p, isProgramPath) })
}

// auditdScript reads how an init script starts auditd and loads the rules. Loading them can fail without an effect on auditd.
func (r *serviceReader) auditdScript(script string) (load auditLoad, err error) {
	if r.nothingInstalled(auditdPrograms) {
		return auditLoad{problem: "auditd is not installed"}, nil // the script ends
	}
	unknown := func(why string) (auditLoad, error) {
		return auditLoad{}, undecided("how the init script " + script + " starts auditd and loads the audit rules is not known (" + why + ")")
	}
	text, err := r.fsys.ReadFile(script)
	if err != nil {
		return unknown(err.Error())
	}
	settings := rcSettings{vars: map[string]envEntry{}}
	debian := packagedScript(text, auditdDebian...)
	switch {
	case debian:
		settings.read(r.fsys, auditdDefaults)
	case packagedScript(text, auditdAlpine...):
		settings = r.rcSettings("auditd", script)
	default:
		return unknown("it is not the packaged one")
	}
	for _, name := range slices.Sorted(maps.Keys(settings.vars)) {
		if settings.unsure == "" && !slices.Contains(auditdSettings, name) && (debian || !strings.HasPrefix(name, "rc_") && name != "unicode") {
			settings.unsure = settings.vars[name].source
		}
	}
	if settings.unsure != "" {
		return unknown(settings.unsure)
	}
	options := settings.vars["EXTRAOPTIONS"]
	args, where := evalArgs(options)
	if where != "" {
		return unknown(where)
	}
	words := make([]string, 0, len(args))
	for _, a := range args {
		words = append(words, a.text)
	}
	var records bool
	if load.links, records = auditdOptions(words); !records || slices.Contains(words, "-n") { // with -n the script waits for auditd to end
		return unknown(options.source)
	}
	if debian {
		load.direct = slices.Contains([]string{"no", "NO"}, settings.vars["USE_AUGENRULES"].value)
		return load, nil
	}
	load.direct = true
	switch file := settings.vars["RULEFILE_STARTUP"]; file.value {
	case auditRulesFile:
	case "":
		load.problem = "the init script " + script + " loads no rules, as RULEFILE_STARTUP is not set"
	default:
		return unknown(file.source + ": another file with rules")
	}
	return load, nil
}

// auditdNewSettings are the settings of auditd.conf that are not in every version of auditd from 2.8 on.
var auditdNewSettings = []string{"transport", "q_depth", "overflow_action", "max_restarts", "plugin_dir", "end_of_event_timeout", "report_interval"}

// auditdLine is a line of auditd.conf that sets something. The name is in small letters, and the value too where auditd reads it as a word.
type auditdLine struct {
	source, name, value string
	// program is what the action exec runs, "" for another value. The file may name a secret there by mistake, so it is not told.
	program string
}

// auditdLines reads the lines as auditd does (nv_split of auditd-config.c): a word, "=" and a word, with blanks between them, and one more
// word after the action exec: a program. auditd does not start with another line.
func auditdLines(data []byte) ([]auditdLine, error) {
	var lines []auditdLine
	n := 0
	for line := range bytes.Lines(data) {
		n++
		l := auditdLine{source: auditdConf + ":" + strconv.Itoa(n)}
		text := strings.TrimSuffix(string(line), "\n")
		words := strings.FieldsFunc(text, func(c rune) bool { return c == ' ' })
		switch {
		case len(words) == 0 || words[0][0] == '#':
			continue
		case len(line) >= 160 || len(text) == len(line):
			return nil, undecided(l.source + ": auditd may pass over a line that is too long or does not end")
		}
		l.name = strings.ToLower(words[0])
		if len(words) < 3 || len(words) > 4 || len(words) == 4 && (!strings.HasSuffix(l.name, "_action") || !strings.EqualFold(words[2], "exec")) || words[1] != "=" || strings.ContainsFunc(text, unicode.IsControl) {
			return nil, undecided(l.source + ": auditd may not start with a line that is not a word, a blank, =, a blank and a word")
		}
		l.value = words[2]
		if len(words) == 4 {
			l.program = words[3]
		}
		if !slices.Contains(auditdText, l.name) {
			l.value = strings.ToLower(l.value)
		}
		lines = append(lines, l)
	}
	return lines, nil
}

// auditdWritesNothing says which line makes auditd write no log, "" when it writes one. auditd takes the lines in their order, and a line
// log_format = NOLOG turns write_logs off: another format after it does not turn it on again, only write_logs = yes does (log_format_parser).
// With NOLOG as the last format there is no log whatever write_logs is.
func auditdWritesNothing(lines []auditdLine) string {
	off, format := "", ""
	for _, l := range lines {
		switch {
		case l.name == "log_format":
			if format = ""; l.value == "nolog" {
				format = l.source + ": auditd writes no log with log_format = NOLOG"
				off = format
			}
		case l.name == "write_logs" && l.value == "no":
			off = l.source + ": auditd writes no log with write_logs = no"
		case l.name == "write_logs" && l.value == "yes":
			off = ""
		}
	}
	return cmp.Or(format, off)
}

// auditdConfValues are the settings of auditd.conf and their values: words in small letters, a number up to one, "#" for any number, "%"
// for a number or a percentage, and "*" for anything. The action exec is not here: see auditdRuns.
var auditdConfValues = map[string]string{
	"local_events": "yes no", "write_logs": "yes no", "verify_email": "yes no", "use_libwrap": "yes no", "distribute_network": "yes no", "enable_krb5": "yes no",
	"log_format": "raw enriched nolog", "flush": "none incremental incremental_async data sync", "name_format": "none hostname fqd numeric user", "transport": "tcp krb5",
	"max_log_file_action": "ignore syslog suspend rotate keep_logs", "space_left_action": "ignore syslog rotate email suspend single halt",
	"admin_space_left_action": "ignore syslog rotate email suspend single halt", "disk_full_action": "ignore syslog rotate suspend single halt",
	"disk_error_action": "ignore syslog suspend single halt", "overflow_action": "ignore syslog suspend single halt", "disp_qos": "lossy lossless",
	"num_logs": "999", "q_depth": "99999", "freq": "#", "max_log_file": "#", "priority_boost": "#", "max_restarts": "#", "end_of_event_timeout": "#",
	"report_interval": "#", "tcp_client_max_idle": "#", "space_left": "%", "admin_space_left": "%",
	"plugin_dir": "*", "dispatcher": "*", "name": "*", "krb5_principal": "*", "krb5_key_file": "*",
	// Where auditd listens for other hosts; 0 is too small for these.
	"tcp_listen_port": "65535", "tcp_listen_queue": "65535", "tcp_max_per_addr": "1024", "tcp_client_ports": "-",
}

// auditdExecActions are the actions for which every auditd from 2.8 on takes exec and a program.
var auditdExecActions = []string{"space_left_action", "admin_space_left_action", "disk_full_action", "disk_error_action"}

// auditdRunnable are the directories of the programs that are looked at. What is in others can be on a file system that is mounted after
// auditd starts, or hidden from it by a setting of its unit such as ProtectHome=. auditdLabels are the types of the files and directories that auditd may
// look at with the policy of SELinux (sesearch, Rocky Linux 9): it does not start with a program that it may not even stat, such as that
// of logrotate in /usr/sbin, or one that was moved to /usr/local/bin from /root and has kept its label.
var (
	auditdRunnable = []string{"/usr/local/bin", "/usr/local/sbin", "/usr/local/libexec", "/etc/audit"}
	auditdLabels   = []string{"bin_t", "usr_t", "etc_t", "auditd_etc_t"}
)

// auditdRuns reports whether auditd is known to start with a program for an action (check_exe_name of auditd-config.c), and whether the
// program leaves the audit rules alone. It has to be a regular file of root's with one of the modes that auditd wants: its message lists
// 0550, which it does not take. auditd follows links, but may not be allowed to look at every directory on their way.
func auditdRuns(h *hostfs.Host, action, program string) bool {
	if !slices.Contains(auditdExecActions, action) || !slices.Contains(auditdRunnable, path.Dir(program)) || hostfs.RealPath(h.FS, program, nil) != program {
		return false
	}
	if at, ok := hostfs.NewMountTable(h.Mounts).Of(program); ok && at.Path != "/" && !walkedTypes[at.Type] {
		return false // of the network, most likely: it is mounted later
	}
	fi, err := h.FS.Stat(program)
	if err != nil || !fi.IsRegular() || fi.UID != 0 {
		return false
	}
	switch fi.Perm() & 0o777 {
	case 0o750, 0o755:
	case 0o555:
		if !auditdKnows(h.FS, "0750, 0755, 0555 or 0550 - line %d") { // audit 2.8 does not take it
			return false
		}
	default:
		return false
	}
	if hasSelinuxPolicy(h.FS) {
		for _, p := range []string{path.Dir(program), program} {
			if label, err := hostfs.ReadLabelType(h.FS, p); err != nil || !slices.Contains(auditdLabels, label) {
				return false
			}
		}
	}
	text, err := h.FS.ReadFile(program)
	return err == nil && !namesAuditTool(program) && !namesAuditTool(string(text))
}

// auditdTakes reports whether auditd is known to start with a value, in small letters, of a setting.
func auditdTakes(fsys hostfs.FS, name, value string) bool {
	number := func(v string) (uint64, bool) {
		n, err := strconv.ParseUint(v, 10, 31)
		return n, err == nil
	}
	switch name {
	case "log_group":
		_, ok := number(value)
		return ok || accountIDs(fsys, "/etc/group")[value] != ""
	case "log_file":
		if !path.IsAbs(value) || path.Dir(value) == "/var/log" || len(path.Dir(value)) < 4 {
			return false
		}
		if dir, err := fsys.Stat(path.Dir(value)); err != nil || !dir.IsDir() {
			return false
		}
		fi, err := fsys.Stat(value)
		return hostfs.IsMissing(err) || err == nil && fi.IsRegular() && fi.UID == 0
	case "action_mail_acct":
		_, host, mail := strings.Cut(value, "@")
		return len(value) > 1 && (!mail || strings.Contains(host, ".")) &&
			!slices.ContainsFunc([]byte(value), func(c byte) bool { return !isLetter(c) && !isDigit(c) && strings.IndexByte("@.-_", c) < 0 })
	}
	if name == "dispatcher" && !auditdKnows(fsys, "q_depth") { // audit 2.8 starts it, later versions do not
		fi, err := fsys.Stat(value)
		return err == nil && fi.IsRegular() && fi.UID == 0
	}
	if name == "transport" && value == "krb5" && !auditdKnows(fsys, "libgssapi_krb5.so.2") {
		return false // that of Enterprise Linux is built with it, and others may not be
	}
	kinds, known := auditdConfValues[name]
	switch n, isNumber := number(strings.TrimSuffix(value, "%")); {
	case !known:
		return false
	case kinds == "*":
	case kinds == "%":
		return isNumber && (!strings.HasSuffix(value, "%") || n < 100)
	case kinds == "#":
		return isNumber && !strings.HasSuffix(value, "%")
	case kinds == "-":
		from, to, _ := strings.Cut(value, "-")
		low, ok := number(from)
		high, ok2 := number(cmp.Or(to, from))
		return ok && ok2 && low <= high && high <= 65535
	case isDigit(kinds[0]):
		most, _ := number(kinds)
		return isNumber && !strings.HasSuffix(value, "%") && n <= most && (n > 0 || !strings.HasPrefix(name, "tcp_"))
	default:
		return slices.Contains(strings.Fields(kinds), value)
	}
	return true
}

// readAuditdConf returns auditd.conf, nil when there is none, and an error when it cannot be read or auditd does not start with such a file.
func readAuditdConf(fsys hostfs.FS, links bool) ([]byte, error) {
	fi, err := fsys.Lstat(auditdConf)
	if hostfs.IsMissing(err) {
		return nil, nil
	}
	if err == nil && fi.IsSymlink() {
		if !links {
			return nil, undecided(auditdConf + " is a symbolic link, which auditd does not open")
		}
		fi, err = fsys.Stat(auditdConf)
	}
	switch {
	case err != nil:
		return nil, err
	case !fi.IsRegular():
		return nil, undecided(auditdConf + " is not a regular file")
	case fi.UID != 0:
		return nil, undecided(auditdConf + " is not owned by root, so auditd does not start")
	case fi.Perm()&0o002 != 0:
		return nil, undecided(auditdConf + " can be written by everyone, so auditd does not start")
	}
	return fsys.ReadFile(auditdConf)
}

// auditdRecords reads auditd.conf, and returns why it is not known that auditd starts with it and writes the events of this host to its
// log. They can still get to the journal, the kernel's log or a plugin of auditd then, which is not looked at. auditd starts with its
// defaults when there is no file. hides is a line of its unit that may hide files from it.
func auditdRecords(h *hostfs.Host, links bool, hides string) error {
	fsys := h.FS
	unknown := func(why string) error {
		return undecided(why + ": whether anything records what the rules audit is not known")
	}
	data, err := readAuditdConf(fsys, links)
	if err != nil {
		return unknown(err.Error())
	}
	if len(data) == 0 { // or no file
		return nil
	}
	noEvents := "" // the line that turns local_events off
	last := map[string]string{}
	lines, err := auditdLines(data)
	if err != nil {
		return unknown(err.Error())
	}
	for _, l := range lines {
		name, value, source := l.name, l.value, l.source
		if l.program != "" {
			if hides != "" {
				return unknown(source + ": auditd may not see the program that it is to run (" + hides + ")")
			}
			if !auditdRuns(h, name, l.program) {
				return unknown(source + ": auditd may not start with the program that it is to run, or the program may change the rules")
			}
			last[name] = value
			continue
		}
		if !auditdTakes(fsys, name, value) || slices.Contains(auditdNewSettings, name) && !auditdKnows(fsys, name) {
			return unknown(source + ": auditd may not start with this setting or value")
		}
		last[name] = value
		if name == "local_events" {
			if noEvents = ""; value == "no" {
				noEvents = source + ": auditd does not get the events of this host with local_events = no"
			}
		}
	}
	if off := cmp.Or(noEvents, auditdWritesNothing(lines)); off != "" {
		return unknown(off)
	}
	left, adminLeft := cmp.Or(last["space_left"], "0"), cmp.Or(last["admin_space_left"], "0")
	if !strings.HasSuffix(left, "%") && !strings.HasSuffix(adminLeft, "%") {
		a, _ := strconv.Atoi(left)
		b, _ := strconv.Atoi(adminLeft)
		if a <= b {
			return unknown(auditdConf + ": auditd does not start when space_left is not larger than admin_space_left")
		}
	}
	if strings.Trim(last["freq"], "0") == "" && strings.HasPrefix(last["flush"], "incremental") {
		return unknown(auditdConf + ": auditd does not start with flush = " + last["flush"] + " and no freq")
	}
	if last["name_format"] == "user" && last["name"] == "" {
		return unknown(auditdConf + ": auditd does not start with name_format = user and no name")
	}
	return nil
}

// auditdKnows reports whether the auditd of the target has a setting that is not in every version. The linker lets a string share the end
// of a longer one, so only what follows it is looked at.
func auditdKnows(fsys hostfs.FS, setting string) bool {
	return slices.ContainsFunc(auditdPrograms, func(program string) bool {
		data, err := fsys.ReadFile(program)
		return err == nil && bytes.Contains(data, []byte(setting+"\x00"))
	})
}

// auditRulesRefused returns why auditctl does not read audit.rules, "" when it does. made are the texts that augenrules may write to it
// first, none when it does not run: it writes into the file that is there, which keeps its owner, and takes the right to write from
// others. A file that has that text already is left as it is.
func auditRulesRefused(fsys hostfs.FS, made []string) (string, error) {
	fi, err := fsys.Stat(auditRulesFile)
	if hostfs.IsMissing(err) {
		if _, err := fsys.Lstat(auditRulesFile); err == nil && len(made) > 0 {
			return "", undecided(auditRulesFile + " is a link to nothing: whether augenrules can write it is not known")
		}
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !fi.IsRegular() {
		return "it is not a regular file", nil
	}
	open := fi.Perm()&0o002 != 0
	if open && len(made) > 0 {
		data, err := fsys.ReadFile(auditRulesFile)
		if err != nil {
			return "", err
		}
		switch same := slices.Contains(made, string(data)); {
		case !same:
			open = false
		case slices.ContainsFunc(made, func(m string) bool { return m != string(data) }):
			return "", undecided("whether augenrules writes " + auditRulesFile + ", which everyone can write to, is not known")
		}
	}
	why := ""
	switch {
	case fi.UID != 0:
		why = "it is not owned by root"
	case open:
		why = "everyone can write to it"
	default:
		return "", nil
	}
	// auditctl asks for this up to audit 3.0 (Ubuntu 22.04, Debian 12) and not in 3.1.
	for _, program := range auditctlPrograms {
		data, err := fsys.ReadFile(program)
		switch {
		case hostfs.IsMissing(err):
		case err != nil:
			return "", err
		case bytes.Contains(data, []byte("isn't owned by root")):
			return why, nil
		default:
			return "", nil
		}
	}
	return "", undecided(auditRulesFile + ": " + why + ", and whether auditctl reads such a file is not known")
}
