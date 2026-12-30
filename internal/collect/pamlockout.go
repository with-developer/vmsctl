package collect

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// lockout returns the lockout policy of the auth stack of a service, which is
// at key in the facts. It is
// enforced when, for every account that can log in, a wrong password is
// counted, a locked account is denied even with the right password, an
// unlocked one still gets in, and no option of the module takes that away.
func (r *pamReader) lockout(key, service string, rules []PAMRule) LockoutPolicy {
	p := r.lockoutOf(key, service, rules)
	if others, why := otherModules(rules, "auth"); others != nil {
		if o := r.lockoutOf(key, service, others); o.Enforced != p.Enforced || o.Enforced && !sameLockout(o, p) {
			r.unknownField("lockout."+key, why)
		}
	}
	return p
}

func (r *pamReader) lockoutOf(key, service string, rules []PAMRule) LockoutPolicy {
	p := LockoutPolicy{Settings: map[string]facts.Setting{}, Actions: []string{}}
	modes := map[string]bool{}
	for _, rule := range rules {
		switch {
		case rule.Module == "pam_faillock.so" && rule.Type == "account":
			modes["account"] = true
		case rule.Module == "pam_faillock.so" && rule.Type == "auth" && (p.Module == "" || p.Module == rule.Module):
			p.Module = rule.Module
			modes[faillockMode(rule)] = true
		case rule.Module == "pam_tally2.so" && rule.Type == "auth" && p.Module == "":
			p.Module = rule.Module
		}
	}
	for _, m := range []string{"preauth", "authfail", "authsucc", "account"} {
		if modes[m] {
			p.Actions = append(p.Actions, m)
		}
	}
	if p.Module == "" {
		return p
	}

	r.tallyUnknown = ""
	read := r.lockoutLines(p.Module)
	byRule := map[int]lockoutLine{}
	for i, rule := range rules {
		if rule.Type == "auth" && rule.Module == p.Module {
			byRule[i] = read(rule)
		}
	}
	var found []map[string]facts.Setting // of the lines that lock
	good, complete := false, true
	// The first reason of each kind: with the accounts that it holds for, and
	// without; of a module that vmsctl does not know; and of a stack that lets
	// nobody in.
	var bad, badFor, unsure, denied string
	otherWay := r.otherWayIn()
	for _, login := range r.logins(service, r.passwordAccounts(), otherAccounts) {
		login.otherWay = otherWay
		options := func(i int) []string {
			rule := rules[i]
			if o, ok := login.condition(rule); ok {
				return o
			}
			if o, ok := login.plain(rule); ok {
				return o
			}
			if rule.Module == p.Module || rule.Module == "pam_deny.so" || slices.Contains(passwordModules, rule.Module) {
				return passed
			}
			return opaqueOptions(rule)
		}
		complete = r.eachCase(rules, options, func(c *pamCase) {
			why, settings, lets := r.lockoutCase(rules, p.Module, login, byRule, c)
			if settings != nil {
				found = append(found, settings)
			}
			by, opaque := c.decidedBy(rules, login)
			if by != "" {
				by = ", when " + by
			}
			by += login.who()
			switch {
			case !lets:
				denied = cmp.Or(denied, why)
			case why == "":
				good = true
			case opaque || login.user.unsure:
				unsure = cmp.Or(unsure, why+by)
			default:
				bad, badFor = cmp.Or(bad, why), cmp.Or(badFor, why+by)
			}
		}) && complete
	}
	where := r.serviceFile(service) + ": "
	switch {
	case bad != "" && good:
		p.Why = badFor
	case bad != "":
		p.Why = bad
	case !complete:
		r.unknownField("lockout."+key, where+"too many modules that may or may not let a login pass")
	case unsure != "":
		r.unknownField("lockout."+key, where+unsure)
	case good:
		p.Enforced = true
		if r.tallyUnknown != "" {
			r.unknownField("lockout."+key, r.tallyUnknown)
		}
	default:
		p.Why = denied
	}
	if i := slices.IndexFunc(rules, func(rule PAMRule) bool { return rule.Type == "auth" && rule.endsInCR() }); i >= 0 && p.Why != "" {
		p.Why += "; the line at " + rules[i].Source + " ends in a carriage return (CRLF line ends), which is a part of its last word to libpam"
	}
	if len(found) == 0 {
		found = append(found, read(PAMRule{Module: p.Module}).settings)
	}
	p.Settings = found[0]
	for _, s := range found[1:] {
		p.Settings = weakerLockout(p.Settings, s)
	}
	return p
}

// passwordAccounts are the kinds of accounts but root that a password guess
// can be for: the usual ones, and the others of which /etc/passwd has one
// with a password. authconfig, for one, writes a stack that never counts the
// failures of system accounts.
func (r *pamReader) passwordAccounts() []pamAccount {
	if r.accounts != nil {
		return r.accounts
	}
	state := map[string]string{}
	shadow, err := hostfs.ReadShadow(r.fsys)
	for _, e := range shadow {
		state[e.Name] = e.State
	}
	unread := err != nil && !errors.Is(err, fs.ErrNotExist)
	data, passwdErr := r.fsys.ReadFile("/etc/passwd")
	forNIS := sync.OnceValue(func() bool { return !isMusl(r.fsys) })
	r.accounts = []pamAccount{regularAccount}
	for _, kind := range otherAccounts[1:] {
		has, maybe := false, passwdErr != nil && !errors.Is(passwdErr, fs.ErrNotExist)
		for line := range strings.Lines(string(data)) {
			f := strings.Split(strings.TrimSpace(line), ":")
			if len(f) < 7 || f[0] != "" && strings.ContainsAny(f[0][:1], "+-") && forNIS() {
				continue // a line for NIS is no account (nisLines)
			}
			if uid, err := strconv.ParseInt(f[2], 10, 64); err != nil || uid < kind.uidMin || uid > kind.uidMax {
				continue
			}
			switch {
			case f[1] != "x":
				has = has || !strings.HasPrefix(f[1], "*") && !strings.HasPrefix(f[1], "!") // a hash, or no password
			case unread:
				maybe = true
			default:
				has = has || state[f[0]] == "set" || state[f[0]] == "empty"
			}
		}
		if kind.unsure = !has; has || maybe {
			r.accounts = append(r.accounts, kind)
		}
	}
	return r.accounts
}

// otherWayIn returns which rules of an auth stack are for something else than
// a password: a fingerprint, a Kerberos ticket, a security key or a smart card. No password
// makes them succeed. A pam_sss that does not know the options for smart cards
// (CentOS 7) checks the password on such a line too.
func (r *pamReader) otherWayIn() func(PAMRule) bool {
	knows, keyless := map[string]bool{}, map[string]bool{}
	return func(rule PAMRule) bool {
		switch rule.Module {
		case "pam_fprintd.so", "pam_sss_gss.so":
			return true
		case "pam_u2f.so":
			if _, asked := keyless[rule.Source]; !asked {
				keyless[rule.Source] = r.withoutKey(rule)
			}
			return !keyless[rule.Source]
		case "pam_sss.so":
		default:
			return false
		}
		return slices.ContainsFunc([]string{"try_cert_auth", "require_cert_auth"}, func(option string) bool {
			if !slices.Contains(rule.Args, option) {
				return false
			}
			if _, asked := knows[option]; !asked {
				found := false
				if knows[option], found = r.moduleReads(rule.Module, option); !found {
					r.unknownField("lockout", fmt.Sprintf("%s: module not found, so whether it knows %s is unknown", rule.Module, option))
				}
			}
			return knows[option]
		})
	}
}

// withoutKey reports whether a pam_u2f line may let in users who have no security key: with nouserok, which is a success to versions
// before 1.3.1, or alwaysok. Both are arguments or, since 1.4.0, lines of a file.
func (r *pamReader) withoutKey(rule PAMRule) bool {
	const usual = "/etc/security/pam_u2f.conf"
	conf := usual
	for _, a := range rule.Args {
		if a == "nouserok" || a == "alwaysok" {
			return true
		}
		if file, ok := strings.CutPrefix(a, "conf="); ok {
			conf = file
		}
	}
	data, _ := r.readConf(conf)
	found := false
	r.eachConfLine(conf, data, func(_ int, key, _ string) bool {
		found = key == "nouserok" || key == "alwaysok"
		return !found
	})
	if found && conf == usual {
		reads, installed := r.moduleReads(rule.Module, usual)
		return reads || !installed
	}
	return found
}

// lockoutCase evaluates an auth stack in one case. why says what is missing,
// settings are those of the line that locks (nil when no line does), and lets
// is true when an account that is not locked gets in with its password, or when
// all is well but that the stack refuses passwords on purpose. Where the user gets in by another way,
// whatever the password, there is none to guess: why is "", and lets is false.
// The case where that way fails says what a password does.
func (r *pamReader) lockoutCase(rules []PAMRule, module string, login pamLogin, lines map[int]lockoutLine, c *pamCase) (why string, settings map[string]facts.Setting, lets bool) {
	isLock := func(rule PAMRule) bool { return rule.Type == "auth" && rule.Module == module }
	checksPassword := func(rule PAMRule) bool {
		return slices.Contains(passwordModules, rule.Module) && !login.otherWay(rule)
	}
	// The situations: a wrong password, and the right password for a locked
	// and an unlocked account. by is the line that finds the lock, -1 for all.
	sim := func(rightPassword, locked bool, by int) (bool, map[int]bool) {
		return evaluate(rules, "auth", func(i int) string {
			rule := rules[i]
			switch {
			case checksPassword(rule):
				if rightPassword {
					return "success"
				}
				return "auth_err"
			case rule.Module == "pam_deny.so":
				return "auth_err"
			case isLock(rule) && locked && (by < 0 || by == i):
				return "auth_err"
			case isLock(rule) && module == "pam_faillock.so" && faillockMode(rule) == "authfail":
				return "ignore" // it records the failure
			}
			return c.result(i)
		})
	}
	wrongOK, wrongRan := sim(false, false, -1)
	if wrongOK && slices.ContainsFunc(c.choices, func(ch pamChoice) bool {
		rule := rules[ch.rule] // one with "ok" is asked for besides the password
		return wrongRan[ch.rule] && ch.options[ch.at] == "success" && login.otherWay(rule) && pamAction(rule.Control, "success") != "ok"
	}) {
		return "", nil, false
	}
	lets, letsRan := sim(true, false, -1)
	unlocked := len(c.choices)
	_, lockedRan := sim(true, true, -1)
	// A pam_deny before the password check is there to refuse passwords, as
	// with-smartcard-required of authselect writes it.
	first := slices.IndexFunc(rules, func(rule PAMRule) bool {
		return rule.Type == "auth" && (checksPassword(rule) || rule.Module == "pam_deny.so" && rule.Control == "required")
	})
	refused := !lets && first >= 0 && letsRan[first] && rules[first].Module == "pam_deny.so"

	var counts, checks []lockoutLine
	cleared := "" // an authsucc line that a wrong password reaches
	for i, rule := range rules {
		if !isLock(rule) {
			continue
		}
		mode := faillockMode(rule)
		if wrongRan[i] && module == "pam_faillock.so" && mode == "authsucc" {
			cleared = cmp.Or(cleared, rule.Source)
		}
		if wrongRan[i] && (module == "pam_tally2.so" || mode == "authfail") {
			counts = append(counts, lines[i])
		}
		if lockedRan[i] && (module == "pam_tally2.so" || mode != "authfail") {
			// A line that cannot deny the login by itself does not lock.
			if lockedOK, _ := sim(true, true, i); !lockedOK {
				checks = append(checks, lines[i])
			}
		}
	}
	if len(checks) > 0 {
		settings = checks[0].settings
	}
	switch {
	case len(counts) == 0:
		// Whatever else a locked account runs does not matter, nor is it a
		// reason.
		c.choices = c.choices[:unlocked]
		return "no " + module + " line counts a failed login (pam_faillock needs authfail, reached when the password check fails)", settings, lets
	case cleared != "":
		return "a wrong password reaches the authsucc line at " + cleared + ", which clears the count of failures (the authfail line must end the stack, as [default=die] does)", settings, lets
	case len(checks) == 0:
		return "a locked account still logs in with the right password (pam_faillock needs preauth or authsucc, reached and able to fail the stack)", settings, lets
	case !lets && !refused:
		return "the stack denies every login", settings, lets
	case wrongOK:
		return "a wrong password lets a user in (a pam_deny line after the password check is missing)", settings, lets
	}
	// One line that locks is enough.
	for i, check := range checks {
		s, problem := lockingOptions(check, counts[0], login.service)
		if problem == "" && module == "pam_faillock.so" {
			problem = r.neverLocks(s)
		}
		if problem == "" {
			return "", s, true
		}
		if i == 0 {
			why = problem
		}
	}
	return why, settings, lets
}

// maxFaillockDeny is the highest number of failures that pam_faillock can count: it reads no more records of an account (pam 1.5.1).
const maxFaillockDeny = 1024

// neverLocks says why pam_faillock locks no account with settings that it takes, "" when it does.
func (r *pamReader) neverLocks(s map[string]facts.Setting) string {
	const never = "pam_faillock.so never locks: "
	dir := s["dir"]
	if dir.Value == "" {
		dir = facts.Setting{Value: "/var/run/faillock", Source: "default (faillock.conf(5))"}
	}
	switch deny, _ := strconv.Atoi(s["deny"].Value); {
	case deny == 0:
		return never + "deny is 0 at " + s["deny"].Source
	case deny > maxFaillockDeny:
		return never + "deny is " + s["deny"].Value + " at " + s["deny"].Source + ", more failures than it can count"
	case s["fail_interval"].Value == "0":
		return never + "fail_interval is 0 at " + s["fail_interval"].Source
	}
	why, err := r.tallies(dir.Value)
	switch {
	case err != nil:
		// The error may have the name of the directory, which is text of a PAM line.
		r.tallyUnknown = "whether pam_faillock.so can count failures in the directory at " + dir.Source + " is not known: something on its path cannot be read, may not be mounted, or is made when the host starts"
	case why != "":
		return never + "it cannot count failures in its directory, by " + dir.Source + ": " + why
	}
	return ""
}

// lockoutLine is a line of pam_faillock or pam_tally2 with its options.
type lockoutLine struct {
	rule     PAMRule
	settings map[string]facts.Setting
	// broken says why the module fails before it does anything.
	broken string
}

func (l lockoutLine) number(key string) int {
	n, _ := strconv.Atoi(l.settings[key].Value)
	return n
}

// dir is where the line keeps its counts.
func (l lockoutLine) dir() string {
	dir := path.Clean(cmp.Or(l.settings["dir"].Value, "/var/run/faillock"))
	return strings.TrimPrefix(dir, "/var") // /var/run is a link to /run
}

// lockingOptions decides whether the options of the line that checks for a
// lock, and of the one that counts, let them lock an account. It returns the
// settings that the two amount to.
func lockingOptions(check, count lockoutLine, service string) (map[string]facts.Setting, string) {
	s := map[string]facts.Setting{}
	for key, set := range check.settings {
		s[key] = set
	}
	at := func(l lockoutLine, key string) string { return " (" + key + " at " + l.settings[key].Source + ")" }
	for _, l := range []lockoutLine{check, count} {
		if l.broken != "" {
			return s, l.broken
		}
	}
	if check.rule.Module == "pam_tally2.so" {
		for _, l := range []lockoutLine{check, count} {
			if _, set := l.settings["magic_root"]; set && service != "su" && service != "su-l" {
				return s, "with magic_root, pam_tally2 does not count or lock for a program that root runs, such as login and sshd" + at(l, "magic_root")
			}
		}
		return s, ""
	}
	_, denyRoot := s["even_deny_root"]
	switch {
	case s["admin_group"].Value != "" && !denyRoot:
		return s, "members of the group " + s["admin_group"].Value + " are never locked: admin_group without even_deny_root" + at(check, "admin_group")
	case check.dir() != count.dir():
		return s, "failures are counted in another directory than the one that is checked" + at(cmpDir(check, count), "dir")
	}
	// pam_faillock counts nothing more once the count line's own deny is
	// reached, until its own unlock_time passes.
	deny := count.number("deny")
	if deny > 0 && deny < check.number("deny") {
		return s, fmt.Sprintf("the authfail line stops counting at %d failures (%s), before the %d that lock an account", deny, count.settings["deny"].Source, check.number("deny"))
	}
	// What the lines do to an ordinary account, and to a member of admin_group.
	for i, member := range []bool{false, true} {
		unlock, countUnlock := check.unlockTime(member), count.unlockTime(member)
		if deny > 0 && shorter(unlock, countUnlock) {
			return s, "an account unlocks before the authfail line, with another unlock_time, counts failures again (unlock_time at " + countUnlock.Source + ")"
		}
		if deny > 0 && shorter(countUnlock, unlock) {
			unlock = countUnlock
		}
		if i == 0 || shorter(unlock, s["unlock_time"]) {
			s["unlock_time"] = unlock
		}
	}
	if count.number("fail_interval") < check.number("fail_interval") {
		s["fail_interval"] = count.settings["fail_interval"]
	}
	return s, ""
}

// unlockTime is how long the line keeps an account locked; member is true for
// a member of admin_group, who has the time of root.
func (l lockoutLine) unlockTime(member bool) facts.Setting {
	if root, set := l.settings["root_unlock_time"]; set && member && l.settings["admin_group"].Value != "" {
		return root
	}
	return l.settings["unlock_time"]
}

// shorter reports whether an account unlocks earlier with a than with b; with
// 0 it never does.
func shorter(a, b facts.Setting) bool {
	n, _ := strconv.Atoi(a.Value)
	m, _ := strconv.Atoi(b.Value)
	return n != 0 && (m == 0 || n < m)
}

// cmpDir returns the line that names a directory.
func cmpDir(a, b lockoutLine) lockoutLine {
	if a.settings["dir"].Explicit {
		return a
	}
	return b
}

// weakerLockout merges the settings of two lines that lock different accounts:
// for each, the one that protects less.
func weakerLockout(a, b map[string]facts.Setting) map[string]facts.Setting {
	out := map[string]facts.Setting{}
	for key, set := range a {
		out[key] = set
	}
	number := func(s facts.Setting) int { n, _ := strconv.Atoi(s.Value); return n }
	for key, set := range b {
		prev, ok := out[key]
		n, p := number(set), number(prev)
		switch {
		case !ok:
			out[key] = set
		case key == "deny" && p != 0 && (n == 0 || n > p), // 0 never locks
			key == "unlock_time" && shorter(set, prev),
			key == "fail_interval" && n < p:
			out[key] = set
		}
	}
	return out
}

// lockoutLines returns how to read the options of a line of the module.
func (r *pamReader) lockoutLines(module string) func(PAMRule) lockoutLine {
	if module == "pam_tally2.so" {
		return func(rule PAMRule) lockoutLine {
			l := lockoutLine{rule: rule, settings: map[string]facts.Setting{}}
			addArgs(l.settings, rule, tally2Args)
			if deny, ok := l.settings["deny"]; ok {
				deny.Value = strconv.Itoa(l.number("deny") & 0xffff) // it is stored in 16 bits
				l.settings["deny"] = deny
			}
			for _, a := range rule.Args {
				if name, value, ok := strings.Cut(a, "="); ok && slices.Contains(tally2Args.numbers, name) {
					if _, ok := scanUnsigned(value); !ok {
						l.broken = name + "= of " + rule.Module + " at " + rule.Source + " is not a number, so the module fails"
					}
				}
			}
			addDefaults(l.settings, tally2Defaults, "default (pam_tally2(8): no lockout)")
			return l
		}
	}
	const usual = "/etc/security/faillock.conf"
	reads, found := r.moduleReads(module, usual)
	if !found {
		r.unknownField("lockout", fmt.Sprintf("%s: module not found, so whether it reads %s is unknown", module, usual))
	}
	return func(rule PAMRule) lockoutLine {
		l := lockoutLine{rule: rule, settings: map[string]facts.Setting{}}
		if reads {
			conf, own := usual, false
			for _, a := range rule.Args {
				if name, ok := strings.CutPrefix(a, "conf="); ok {
					conf, own = name, true // the last one wins
				}
			}
			data, ok := r.readConf(conf)
			if !ok && own {
				l.broken = "the file that " + rule.Module + " names at " + rule.Source + " cannot be read, so the module fails"
			}
			r.eachConfLine(conf, data, func(line int, key, value string) bool {
				faillockSet(l.settings, key, value, fmt.Sprintf("%s:%d", conf, line))
				return true
			})
		}
		for _, a := range rule.Args {
			key, value, hasValue := strings.Cut(a, "=")
			if !hasValue && (key == "preauth" || key == "authfail" || key == "authsucc") {
				value = "1"
			}
			faillockSet(l.settings, key, value, rule.Source)
		}
		addDefaults(l.settings, faillockDefaults, "default (faillock.conf(5))")
		return l
	}
}

// maxFaillockTime is the longest time pam_faillock takes, in seconds.
const maxFaillockTime = 604800

// faillockSet applies an option as pam_faillock does (faillock_config.c): a
// later one replaces an earlier one, a value it cannot read changes nothing,
// and an option without a value is on. A time of "never" is stored as 0.
func faillockSet(s map[string]facts.Setting, key, value, source string) {
	switch key {
	case "deny":
		n, ok := scanUnsigned(value)
		if !ok {
			return
		}
		value = strconv.FormatUint(n&0xffff, 10) // it is stored in 16 bits
	case "fail_interval", "unlock_time", "root_unlock_time":
		n, ok := scanUnsigned(value)
		switch {
		case value == "never" && key != "fail_interval":
			n = 0
		case !ok || n > maxFaillockTime:
			return
		}
		value = strconv.FormatUint(n, 10)
	case "dir":
		if !path.IsAbs(value) {
			return
		}
	case "admin_group":
	default:
		value = cmp.Or(value, "1")
	}
	s[key] = facts.Setting{Value: value, Explicit: true, Source: source}
}

// scanUnsigned reads the number at the start of a value as scanf's %u does:
// what follows it does not matter, and a minus sign wraps around.
func scanUnsigned(value string) (uint64, bool) {
	value = strings.TrimLeft(value, asciiSpace)
	digits := strings.TrimPrefix(strings.TrimPrefix(value, "-"), "+")
	if len(value)-len(digits) > 1 {
		return 0, false
	}
	end := 0
	for end < len(digits) && digits[end] >= '0' && digits[end] <= '9' {
		end++
	}
	n, _ := strconv.ParseUint(digits[:end], 10, 64) // the largest number when it does not fit
	if end == 0 {
		return 0, false
	}
	if value[0] == '-' {
		n = -n
	}
	return n & 0xffffffff, true
}

// faillockMode is a pam_faillock line's mode, the last one it names; preauth
// when it names none, as pam_faillock does.
func faillockMode(rule PAMRule) string {
	mode := "preauth"
	for _, a := range rule.Args {
		if a == "preauth" || a == "authfail" || a == "authsucc" {
			mode = a
		}
	}
	return mode
}
