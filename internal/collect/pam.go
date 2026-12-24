package collect

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// PAM are the `pam` facts: the PAM stacks of the services vmsctl checks and
// the policies they enforce. Policies are decided here by evaluating each
// stack the way libpam does (controls, jumps, substacks) for the situation
// that matters, with each module's version-specific configuration, so rules
// do not have to re-implement PAM.
type PAM struct {
	// Stacks maps a service (login, sshd, su, su-l, passwd) to its rules, with
	// @include, include and substack expanded in place. A service without
	// its own file gets the "other" stack, as PAM does. sshd is the service of
	// the SSH server, whatever its name (PAMServiceName, or in OpenSSH before
	// 9.8 the name that it is started by).
	Stacks map[string][]PAMRule `json:"stacks"`
	// PasswordQuality is the policy that rejects weak new passwords in the
	// passwd service: pam_pwquality or pam_cracklib. Module is "" when no
	// such module can reject a password (absent, ignored or skipped).
	PasswordQuality PasswordPolicy `json:"password_quality"`
	// PasswordHistory is the policy that rejects reused passwords in the
	// passwd service: pam_pwhistory, or pam_unix's remember option.
	PasswordHistory PasswordPolicy `json:"password_history"`
	// Lockout maps a service to the lockout policy of its auth stack.
	Lockout map[string]LockoutPolicy `json:"lockout"`
	// Effective holds what the stacks amount to. A key is absent when the
	// stacks do not decide it:
	//   - su_wheel: "restricted" when the su stack, and the su-l stack of "su -",
	//     deny a user outside the pam_wheel group who knows root's password,
	//     whatever other modules say of that user; otherwise "not
	//     restricted: <why>". Unknown when a module that vmsctl does not know
	//     may skip pam_wheel, or when the group of pam_wheel may be one that
	//     every user is in. "restricted" also when every su found is
	//     restricted by its permissions: setuid root, a group of
	//     administrators (wheel, sudo, admin, adm), not executable by others.
	//     Absent when neither stack has a pam_wheel.so nor su is so restricted.
	//   - password_hash: the hash pam_unix in the passwd stack uses (md5,
	//     sha256, sha512, yescrypt, ...): its last hash option, or else the
	//     first ENCRYPT_METHOD of /etc/login.defs, which pam_unix reads.
	//   - password_rounds: the last rounds= option of that pam_unix rule,
	//     as written. Absent when the rule has none (pam_unix may then take
	//     SHA_CRYPT_MAX_ROUNDS from /etc/login.defs, which is not reported).
	//   Both are unknown when the passwd stack does not certainly reach
	//   pam_unix, or when several pam_unix rules that run disagree on them.
	Effective map[string]facts.Setting `json:"effective"`
}

// pamUnixHashes are pam_unix's hashing options (pam_unix(8)); the last one
// on a line wins.
var pamUnixHashes = []string{"des", "md5", "bigcrypt", "sha256", "sha512", "blowfish", "gost_yescrypt", "yescrypt"}

// PAMRule is one line of a PAM stack.
type PAMRule struct {
	Type    string `json:"type"`    // auth, account, password or session
	Control string `json:"control"` // required, requisite, sufficient, optional or [...]
	Module  string `json:"module"`  // base name, e.g. pam_pwquality.so
	// Args are the module arguments; values of arguments that carry
	// credentials (secret=, password=, key=, ...) and pam_exec's command
	// are replaced by "<redacted>".
	Args   []string `json:"args"`
	Source string   `json:"source"`
	// Scope names the substack a rule came from ("" for the service's own
	// stack): a sufficient or done result only ends its own scope.
	Scope string `json:"scope"`
}

// PasswordPolicy is the effective configuration of the module that enforces
// a password policy, or Module "" when none does.
type PasswordPolicy struct {
	Module   string                   `json:"module"`
	Settings map[string]facts.Setting `json:"settings"`
	// Ignored lists modules of this kind that are in the stack but cannot
	// reject a password, with why (e.g. a sufficient rule ends the stack
	// first).
	Ignored []string `json:"ignored"`
}

// LockoutPolicy is the effective configuration of pam_faillock or pam_tally2.
type LockoutPolicy struct {
	Module string `json:"module"` // "" when neither is in the stack
	// Settings are those of the line that checks for a lock. unlock_time (0:
	// until an administrator unlocks) and fail_interval of pam_faillock are
	// the shorter ones of that line and of the one that counts.
	Settings map[string]facts.Setting `json:"settings"`
	// Actions are the pam_faillock modes present: preauth, authfail and
	// authsucc on auth lines, and account for an account line.
	Actions []string `json:"actions"`
	// Enforced is true when the auth stack, evaluated as libpam does, counts
	// a wrong password, denies a locked account even with the right
	// password, and still lets an unlocked account in, for every account
	// of the host but root, and no option (admin_group, magic_root, options
	// that differ between the lines) takes the lock away.
	Enforced bool `json:"enforced"`
	// Why says what is missing when Enforced is false.
	Why string `json:"why"`
}

// pamServices are the stacks collected, besides that of the SSH server.
var pamServices = []string{"login", "su", "su-l", "passwd"}

// passwordModules verify the password in an auth stack.
var passwordModules = []string{"pam_unix.so", "pam_unix2.so", "pam_sss.so", "pam_ldap.so", "pam_krb5.so", "pam_winbind.so"}

// Documented defaults (faillock.conf(5), pam_pwhistory(8); pam_tally2(8):
// without deny it never locks). libpwquality's depend on its version; see
// pwqualityLibrary. pam_cracklib's vary too much between versions to assume.
var (
	faillockDefaults  = map[string]string{"deny": "3", "unlock_time": "600", "fail_interval": "900"}
	pwhistoryDefaults = map[string]string{"remember": "10"}
	tally2Defaults    = map[string]string{"deny": "0", "unlock_time": "0"}
)

// libDirs are where distributions install shared libraries and PAM modules
// ("*-linux-gnu*" covers arm-linux-gnueabihf).
var libDirs = []string{"/usr/lib64", "/lib64", "/usr/lib/*-linux-gnu*", "/lib/*-linux-gnu*", "/usr/lib", "/lib"}

// Bounds on what one collection reads: includes can repeat files.
const (
	maxPAMDepth = 8
	maxPAMReads = 500
	maxPAMRules = 5000
)

// secretArg matches the names of module arguments whose values are
// credentials (secret=, passwd=, bindpw=, key=, api_key=, token=, ...).
var secretArg = regexp.MustCompile(`(?i)^(.*[_-])?(secret|pass|passwd|password|pwd|bindpw|key|apikey|token|credentials?)$`)

type pamCollector struct{}

func (pamCollector) Name() string          { return "pam" }
func (pamCollector) Version() int          { return 3 }
func (pamCollector) Access() engine.Access { return engine.AccessFilesystem }
func (pamCollector) Type() reflect.Type    { return reflect.TypeFor[PAM]() }

func (pamCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	r := &pamReader{ctx: ctx, fsys: h.FS, unknown: map[string]bool{}}
	p := &PAM{Stacks: map[string][]PAMRule{}, Lockout: map[string]LockoutPolicy{}, Effective: map[string]facts.Setting{}}
	for _, svc := range pamServices {
		rules, err := r.stack(svc, "")
		if err != nil {
			return engine.Facts{}, err
		}
		p.Stacks[svc] = rules
		p.Lockout[svc] = r.lockout(svc, svc, rules)
	}
	if err := r.sshd(ctx, h, p); err != nil {
		return engine.Facts{}, err
	}
	if err := ctx.Err(); err != nil {
		return engine.Facts{}, err
	}
	p.PasswordQuality = r.quality(p.Stacks["passwd"])
	p.PasswordHistory = r.history(p.Stacks["passwd"])
	wheel, wheelUnknown := r.suWheel(p.Stacks["su"], p.Stacks["su-l"])
	if wheel.Value != "restricted" {
		if s, ok := r.suPermissions(); ok {
			wheel, wheelUnknown = s, ""
		}
	}
	switch {
	case wheelUnknown != "":
		r.unknownField("effective.su_wheel", wheelUnknown)
	case wheel.Value != "":
		p.Effective["su_wheel"] = wheel
	}
	s, unix, state := r.passwordHash(p.Stacks["passwd"])
	switch state {
	case hashDecided:
		p.Effective["password_hash"] = s
	case hashNone:
		// Nothing to report.
	case hashElsewhere:
		// Passwords are changed by another module (pam_sss, pam_ldap, ...), or
		// pam_unix is not certain to run (a sufficient module before it):
		// ENCRYPT_METHOD says nothing about them.
		why := "the passwd stack does not certainly reach pam_unix: the hash of new passwords may be set elsewhere"
		r.unknownField("effective.password_hash", why)
		r.unknownField("effective.password_rounds", why)
	case hashConflict:
		// Each pam_unix that runs stores the password again with its own
		// options; which one the stored hash ends up with is not certain.
		why := "more than one pam_unix in the passwd stack sets the password, with different hashing options"
		r.unknownField("effective.password_hash", why)
		r.unknownField("effective.password_rounds", why)
	}
	if rounds, ok := passwordRounds(unix); ok {
		p.Effective["password_rounds"] = rounds
	}
	f := engine.Facts{Value: p, Complete: len(r.skipped) == 0, Skipped: append(r.skipped, r.notes...)}
	for field := range r.unknown {
		f.Unknown = append(f.Unknown, field)
	}
	slices.Sort(f.Unknown)
	return f, nil
}

// suPaths are where su is found; on a merged /usr they are the same file.
var suPaths = []string{"/usr/bin/su", "/bin/su"}

// adminGroups are the groups whose members administer the host. su restricted
// to another group (users, staff) may still be open to every user, so only
// these count; a site's own group is not recognized (the check then fails
// rather than passes).
var adminGroups = []string{"wheel", "sudo", "admin", "adm"}

// suPermissions reports a restriction of su by its file permissions: owned by
// root, a group of administrators, setuid, and not executable by others, so
// only members of that group can run it. Every su found must be restricted.
func (r *pamReader) suPermissions() (facts.Setting, bool) {
	groups := r.groupNames()
	var source string
	for _, p := range suPaths {
		fi, err := r.fsys.Stat(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			r.unknownField("effective.su_wheel", p+": "+err.Error())
			return facts.Setting{}, false
		}
		perm := fi.Perm()
		if !fi.IsRegular() || fi.UID != 0 || !slices.Contains(adminGroups, groups[fi.GID]) || perm&0o4000 == 0 || perm&0o010 == 0 || perm&0o001 != 0 {
			return facts.Setting{}, false
		}
		if source == "" {
			source = fmt.Sprintf("%s (mode %04o, group %s)", p, perm, groups[fi.GID])
		}
	}
	if source == "" {
		return facts.Setting{}, false
	}
	return facts.Setting{Value: "restricted", Explicit: true, Source: source}, true
}

// groupNames maps group ids to names from /etc/group; empty when it cannot be read.
func (r *pamReader) groupNames() map[int64]string {
	names := map[int64]string{}
	data, err := r.fsys.ReadFile("/etc/group")
	if err != nil {
		return names
	}
	for line := range strings.Lines(string(data)) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 3 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if gid, err := strconv.ParseInt(f[2], 10, 64); err == nil {
			if _, dup := names[gid]; !dup {
				names[gid] = f[0]
			}
		}
	}
	return names
}

type pamReader struct {
	ctx      context.Context
	fsys     hostfs.FS
	reads    int
	scopes   int
	skipped  []string     // what could not be read: the facts are incomplete
	absent   bool         // a file of an include or substack line does not exist
	accounts []pamAccount // see passwordAccounts
	// unknown are policy fields that could not be decided, while the stacks
	// are complete; notes say why.
	unknown map[string]bool
	notes   []string
}

// skip records something that could not be read, once.
func (r *pamReader) skip(msg string) {
	if !slices.Contains(r.skipped, msg) {
		r.skipped = append(r.skipped, msg)
	}
}

// unknownField marks a policy field undecided, saying why.
func (r *pamReader) unknownField(field, why string) {
	r.unknown[field] = true
	if !slices.Contains(r.notes, why) {
		r.notes = append(r.notes, why)
	}
}

// stack reads a service's stack, only the rules of one type if onlyType is
// not empty; a missing service file means "other".
func (r *pamReader) stack(service, onlyType string) ([]PAMRule, error) {
	rules, err := r.read(r.serviceFile(service), onlyType, "", 0)
	if errors.Is(err, fs.ErrNotExist) {
		rules, err = r.read(r.serviceFile("other"), onlyType, "", 0)
		if errors.Is(err, fs.ErrNotExist) {
			return []PAMRule{}, nil
		}
	}
	return rules, err
}

// serviceFile is the file of a service: the first that exists in pamDirs, or
// the path in /etc/pam.d.
func (r *pamReader) serviceFile(service string) string {
	for _, dir := range pamDirs {
		p := path.Join(dir, service)
		if _, err := r.fsys.Stat(p); !errors.Is(err, fs.ErrNotExist) {
			return p
		}
	}
	return path.Join(pamDirs[0], service)
}

// read parses one PAM file as libpam does. With onlyType set (include,
// substack), only rules of that type are kept; scope is the substack the
// rules belong to.
func (r *pamReader) read(file, onlyType, scope string, depth int) ([]PAMRule, error) {
	switch {
	case depth > maxPAMDepth:
		r.skip(file + ": includes nested too deeply")
		return nil, nil
	case r.reads >= maxPAMReads:
		r.skip(fmt.Sprintf("more than %d PAM files read: the stacks are incomplete", maxPAMReads))
		return nil, nil
	case r.ctx.Err() != nil:
		return nil, r.ctx.Err()
	}
	r.reads++
	data, err := r.fsys.ReadFile(file)
	if err != nil {
		return nil, err
	}
	rules := []PAMRule{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for line := 1; sc.Scan(); line++ {
		// libpam drops a comment before joining continued lines, so a
		// comment ending in a backslash does not swallow the next line.
		text := trimASCII(stripComment(sc.Text()))
		start := line
		for strings.HasSuffix(text, `\`) && sc.Scan() {
			line++
			text = strings.TrimSuffix(text, `\`) + " " + trimASCII(stripComment(sc.Text()))
		}
		if text == "" {
			continue
		}
		src := fmt.Sprintf("%s:%d", file, start)
		if inc, ok := strings.CutPrefix(text, "@include"); ok {
			// Without the file, Debian's libpam refuses every stack of the
			// service; that of others does not know @include.
			absent := r.absent
			rules = append(rules, r.include(trimASCII(inc), onlyType, scope, depth)...)
			r.absent = absent
			continue
		}
		f := pamFields(text)
		if len(f) < 3 {
			r.skip(src + ": malformed rule")
			continue
		}
		typ := strings.ToLower(strings.TrimPrefix(f[0], "-"))
		if onlyType != "" && typ != onlyType {
			continue
		}
		control := f[1]
		if !strings.HasPrefix(control, "[") {
			control = strings.ToLower(control) // libpam compares keywords with strcasecmp
		}
		switch control {
		case "include":
			rules = append(rules, r.include(f[2], typ, scope, depth)...)
			continue
		case "substack":
			r.scopes++
			sub := strconv.Itoa(r.scopes)
			if scope != "" {
				sub = scope + "/" + sub
			}
			rules = append(rules, r.include(f[2], typ, sub, depth)...)
			continue
		}
		module := path.Base(f[2])
		rules = append(rules, PAMRule{Type: typ, Control: control, Module: module, Args: redactArgs(module, f[3:]), Source: src, Scope: scope})
		if len(rules) > maxPAMRules {
			r.skip(file + ": too many rules")
			return rules, nil
		}
	}
	if err := sc.Err(); err != nil {
		r.skip(fmt.Sprintf("%s: %v", file, err))
	}
	return rules, nil
}

func stripComment(line string) string {
	if i := strings.IndexByte(line, '#'); i >= 0 {
		return line[:i]
	}
	return line
}

func (r *pamReader) include(name, onlyType, scope string, depth int) []PAMRule {
	if !path.IsAbs(name) {
		name = r.serviceFile(name)
	}
	rules, err := r.read(path.Clean(name), onlyType, scope, depth+1)
	if err != nil {
		r.absent = r.absent || errors.Is(err, fs.ErrNotExist)
		r.skip(err.Error())
	}
	return rules
}

// pamFields splits a rule on ASCII whitespace, keeping a bracketed control
// like "[success=1 default=ignore]" in one field.
func pamFields(text string) []string {
	var out []string
	for text = trimASCII(text); text != ""; text = trimASCII(text) {
		if text[0] == '[' {
			end := strings.IndexByte(text, ']')
			if end < 0 {
				return append(out, text)
			}
			out = append(out, text[:end+1])
			text = text[end+1:]
			continue
		}
		i := strings.IndexAny(text, asciiSpace)
		if i < 0 {
			return append(out, text)
		}
		out = append(out, text[:i])
		text = text[i:]
	}
	return out
}

// redactArgs replaces the values of credential arguments, and pam_exec's
// command line, so no secret becomes a fact.
func redactArgs(module string, args []string) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		k, _, hasValue := strings.Cut(a, "=")
		switch {
		case module == "pam_exec.so" && strings.HasPrefix(a, "/"):
			return append(out, "<redacted command>")
		case hasValue && secretArg.MatchString(k):
			out = append(out, k+"=<redacted>")
		default:
			out = append(out, a)
		}
	}
	return out
}

// --- Policies ------------------------------------------------------------------

// quality returns the policy that rejects weak passwords: the pam_pwquality
// or pam_cracklib rule whose rejection fails the passwd stack.
func (r *pamReader) quality(rules []PAMRule) PasswordPolicy {
	p := PasswordPolicy{Settings: map[string]facts.Setting{}, Ignored: []string{}}
	isQuality := func(rule PAMRule) bool {
		return rule.Type == "password" && (rule.Module == "pam_pwquality.so" || rule.Module == "pam_cracklib.so")
	}
	rule, ok := rejecting(rules, isQuality, &p)
	if !ok {
		return p
	}
	p.Module = rule.Module
	if rule.Module == "pam_cracklib.so" {
		addArgs(p.Settings, rule, false)
		return p
	}
	lib, ok := r.pwqualityLibrary()
	if !ok {
		r.unknownField("password_quality", "libpwquality not found, so its version, defaults and configuration files are unknown")
		return p
	}
	p.Settings = r.pwqualityConf(lib)
	addDefaults(p.Settings, lib.defaults, lib.defaultSource)
	pwqualityArgs(p.Settings, lib, rule)
	return p
}

// history returns the policy that rejects reused passwords: pam_pwhistory,
// or pam_unix with remember, whose rejection fails the passwd stack.
func (r *pamReader) history(rules []PAMRule) PasswordPolicy {
	p := PasswordPolicy{Settings: map[string]facts.Setting{}, Ignored: []string{}}
	isHistory := func(rule PAMRule) bool {
		return rule.Type == "password" && (rule.Module == "pam_pwhistory.so" || rule.Module == "pam_unix.so" && hasArg(rule, "remember"))
	}
	rule, ok := rejecting(rules, isHistory, &p)
	if !ok {
		return p
	}
	p.Module = rule.Module
	if rule.Module == "pam_pwhistory.so" {
		conf := argValue(rule, "conf", "/etc/security/pwhistory.conf")
		switch reads, found := r.moduleReads(rule.Module, "/etc/security/pwhistory.conf"); {
		case !found:
			r.unknownField("password_history", fmt.Sprintf("%s: module not found, so whether it reads %s is unknown", rule.Module, conf))
			return p
		case reads:
			p.Settings = r.searchKeyConf(conf, []string{"remember", "enforce_for_root", "retry", "file", "debug"})
		}
		addDefaults(p.Settings, pwhistoryDefaults, "default (pam_pwhistory(8))")
	}
	addArgs(p.Settings, rule, false)
	return p
}

// rejecting finds the first rule matching is whose rejection fails the
// passwd stack when every other module succeeds; the others are listed in
// p.Ignored.
func rejecting(rules []PAMRule, is func(PAMRule) bool, p *PasswordPolicy) (PAMRule, bool) {
	for i, rule := range rules {
		if !is(rule) {
			continue
		}
		ok, ran := evaluate(rules, "password", func(i int) string {
			switch other := rules[i]; {
			case other.Source == rule.Source && other.Module == rule.Module:
				return "authtok_err"
			case other.Module == "pam_deny.so":
				return "auth_err"
			}
			return "success"
		})
		writer, writes := writesAnyway(rules, ran, i)
		switch {
		case !ran[i]:
			p.Ignored = append(p.Ignored, rule.Module+" at "+rule.Source+": not reached when the modules before it succeed")
		case ok:
			p.Ignored = append(p.Ignored, rule.Module+" at "+rule.Source+": its rejection does not fail the stack (control "+rule.Control+")")
		case writes:
			p.Ignored = append(p.Ignored, rule.Module+" at "+rule.Source+": its rejection does not stop "+writer.Module+" at "+writer.Source+" from storing the password")
		default:
			return rule, true
		}
	}
	return PAMRule{}, false
}

// writesAnyway returns a module that stores the new password although the
// rule at i rejected it, which only fails the call afterwards: one that ran
// before it, or one after it that asks for the password again. A rejecting
// pam_pwquality, pam_cracklib or pam_pwhistory clears the password it was
// given, so a module with use_authtok after it has nothing to store.
func writesAnyway(rules []PAMRule, ran map[int]bool, i int) (PAMRule, bool) {
	for j, w := range rules {
		if j == i || !ran[j] || w.Type != "password" || !slices.Contains(passwordModules, w.Module) {
			continue
		}
		if j < i || !hasArg(w, "use_authtok") {
			return w, true
		}
	}
	return PAMRule{}, false
}

// hashState says what is known of the hash of new passwords.
type hashState int

const (
	hashNone      hashState = iota // no password rules to speak of (or none that sets a password)
	hashDecided                    // the hash is known
	hashElsewhere                  // password rules exist but pam_unix does not certainly run
	hashConflict                   // several pam_unix rules run, with different hash or rounds options
)

// passwordHash returns the hash pam_unix uses in the passwd stack: the last
// hash option of the pam_unix rule that changes the password, or else the
// first ENCRYPT_METHOD of /etc/login.defs (pam_unix reads it with
// pam_modutil_search_key). When password rules exist but no pam_unix runs, the
// hash is set elsewhere (hashElsewhere); rules that only deny or permit say
// nothing. Several pam_unix rules that run with different hash or rounds
// options leave it undecided (hashConflict). It also returns the pam_unix
// rule, or nil when none runs.
func (r *pamReader) passwordHash(rules []PAMRule) (facts.Setting, *PAMRule, hashState) {
	_, ran := evaluate(rules, "password", func(i int) string {
		if rules[i].Module == "pam_deny.so" {
			return "auth_err"
		}
		return "success"
	})
	setters := false // a password rule that runs, other than pam_deny and pam_permit
	var unix []PAMRule
	for i, rule := range rules {
		if rule.Type != "password" || !ran[i] {
			continue
		}
		if rule.Module != "pam_deny.so" && rule.Module != "pam_permit.so" {
			setters = true
		}
		if rule.Module == "pam_unix.so" {
			unix = append(unix, rule)
		}
	}
	if len(unix) == 0 {
		if setters {
			return facts.Setting{}, nil, hashElsewhere
		}
		return facts.Setting{}, nil, hashNone
	}
	rule := unix[0]
	rounds, _ := passwordRounds(&rule)
	for _, other := range unix[1:] {
		if o, _ := passwordRounds(&other); unixHash(other) != unixHash(rule) || o.Value != rounds.Value {
			return facts.Setting{}, nil, hashConflict
		}
	}
	if hash := unixHash(rule); hash != "" {
		return facts.Setting{Value: hash, Explicit: true, Source: rule.Source}, &rule, hashDecided
	}
	conf := r.searchKeyConf("/etc/login.defs", []string{"ENCRYPT_METHOD"})
	if s, ok := conf["encrypt_method"]; ok {
		s.Value, s.Explicit = strings.ToLower(s.Value), false
		s.Source += " (ENCRYPT_METHOD, read by pam_unix)"
		return s, &rule, hashDecided
	}
	return facts.Setting{}, &rule, hashNone
}

// unixHash returns the hash option of a pam_unix rule, "" when it has none:
// pam_unix applies its options in order, so the last one wins.
func unixHash(rule PAMRule) string {
	hash := ""
	for _, a := range rule.Args {
		if slices.Contains(pamUnixHashes, a) {
			hash = a
		}
	}
	return hash
}

// passwordRounds returns the last rounds= option of a pam_unix rule, as
// written: pam_unix applies its options in order.
func passwordRounds(rule *PAMRule) (facts.Setting, bool) {
	if rule == nil {
		return facts.Setting{}, false
	}
	s, found := facts.Setting{}, false
	for _, a := range rule.Args {
		if v, ok := strings.CutPrefix(a, "rounds="); ok {
			s, found = facts.Setting{Value: v, Explicit: true, Source: rule.Source}, true
		}
	}
	return s, found
}

// --- Configuration files ----------------------------------------------------------

// pwqualityLib describes the installed libpwquality.
type pwqualityLib struct {
	options       map[string]bool // the settings it knows
	readsDropIns  bool            // pwquality.conf.d, since 1.3
	defaults      map[string]string
	defaultSource string
}

// pwqualityOptions are the settings libpwquality has had; which ones the
// installed version knows is read from its binary.
var pwqualityOptions = []string{
	"difok", "minlen", "dcredit", "ucredit", "lcredit", "ocredit", "minclass", "maxrepeat", "maxclassrepeat",
	"maxsequence", "gecoscheck", "dictcheck", "usercheck", "usersubstr", "enforcing", "badwords", "dictpath",
	"retry", "enforce_for_root", "local_users_only",
}

// pwqualityLibrary identifies the installed libpwquality from the names in
// its binary: versions from 1.3 read pwquality.conf.d and have "enforcing";
// 1.2 (EL7) has neither and different defaults.
func (r *pamReader) pwqualityLibrary() (pwqualityLib, bool) {
	data, ok := r.findLibrary("libpwquality.so.1")
	if !ok {
		return pwqualityLib{}, false
	}
	lib := pwqualityLib{options: map[string]bool{}}
	for _, o := range pwqualityOptions {
		if regexp.MustCompile(`\b` + o + `\b`).Match(data) {
			lib.options[o] = true
		}
	}
	lib.readsDropIns = bytes.Contains(data, []byte("%s.d"))
	if lib.options["enforcing"] {
		lib.defaults = map[string]string{"minlen": "8", "dcredit": "0", "ucredit": "0", "lcredit": "0", "ocredit": "0", "minclass": "0", "enforcing": "1"}
		lib.defaultSource = "default (pwquality.conf(5), libpwquality 1.3 and later)"
	} else {
		// libpwquality 1.2: minlen 9, each credit 1, and no enforcing setting
		// (it always enforces).
		lib.defaults = map[string]string{"minlen": "9", "dcredit": "1", "ucredit": "1", "lcredit": "1", "ocredit": "1", "minclass": "0", "enforcing": "1"}
		lib.defaultSource = "default (libpwquality 1.2)"
	}
	return lib, true
}

// pwqualityConf reads pwquality.conf.d/*.conf (when this version does) and
// then pwquality.conf, as libpwquality does: later values replace earlier
// ones, names are case-insensitive, and an unknown or invalid setting stops
// the reading there, leaving the rest of that file and the files after it
// unread.
func (r *pamReader) pwqualityConf(lib pwqualityLib) map[string]facts.Setting {
	s := map[string]facts.Setting{}
	var files []string
	if lib.readsDropIns {
		files = r.pwqualityDropIns()
	}
	files = append(files, "/etc/security/pwquality.conf")
	for _, file := range files {
		data, ok := r.readConf(file)
		if !ok {
			continue
		}
		stopped := false
		r.eachConfLine(file, data, func(line int, key, value string) bool {
			key = strings.ToLower(key)
			v, ok := pwqualityValue(lib, key, value)
			if !ok {
				r.notes = append(r.notes, fmt.Sprintf("%s:%d: libpwquality stops reading its configuration at %q", file, line, key))
				stopped = true
				return false
			}
			s[key] = facts.Setting{Value: v, Explicit: true, Source: fmt.Sprintf("%s:%d", file, line)}
			return true
		})
		if stopped {
			break
		}
	}
	return s
}

// pwqualityValue is the value libpwquality's set_name_value stores for key:
// a flag is set whatever its value, a number is read by strtol in base 10
// (so "00" and "+0" are 0) and must fit an int, a string is kept. It is
// false for what libpwquality rejects.
func pwqualityValue(lib pwqualityLib, key, value string) (string, bool) {
	switch {
	case !lib.options[key]:
		return "", false
	case key == "enforce_for_root" || key == "local_users_only":
		return "1", true
	case key == "badwords" || key == "dictpath":
		return value, true
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n >= math.MaxInt32 || n <= math.MinInt32 {
		return "", false
	}
	return strconv.FormatInt(n, 10), true
}

// pwqualityArgs applies pam_pwquality's arguments as it does: the ones the
// module uses itself are skipped, each other one is set as a configuration
// line would be, and one libpwquality rejects is ignored.
func pwqualityArgs(s map[string]facts.Setting, lib pwqualityLib, rule PAMRule) {
	for _, arg := range rule.Args {
		if arg == "debug" || slices.ContainsFunc([]string{"type=", "difignore=", "reject_username", "authtok_type", "use_authtok", "use_first_pass", "try_first_pass"},
			func(prefix string) bool { return strings.HasPrefix(arg, prefix) }) {
			continue
		}
		key, value, _ := strings.Cut(arg, "=")
		key = strings.ToLower(key)
		// Up to libpwquality 1.4.0 the module itself looks for these two flags
		// with a case-sensitive prefix match (any suffix, such as "=0", is
		// ignored); that library has no such settings. Later versions read
		// them as settings below.
		if flag, ok := moduleFlag(arg); ok && !lib.options[flag] {
			s[flag] = facts.Setting{Value: "1", Explicit: true, Source: rule.Source}
			continue
		}
		if v, ok := pwqualityValue(lib, key, value); ok {
			s[key] = facts.Setting{Value: v, Explicit: true, Source: rule.Source}
		}
	}
}

// moduleFlag is the flag pam_pwquality up to 1.4.0 finds in an argument:
// strncmp against the flag's name, so the case must match and a suffix is
// ignored.
func moduleFlag(arg string) (string, bool) {
	for _, flag := range []string{"enforce_for_root", "local_users_only"} {
		if strings.HasPrefix(arg, flag) {
			return flag, true
		}
	}
	return "", false
}

// pwqualityDropIns lists the files libpwquality reads from
// pwquality.conf.d: every name whose first ".conf" ends it, hidden files
// included, in strcmp order (libpwquality 1.4.5 filter_conf).
func (r *pamReader) pwqualityDropIns() []string {
	const dir = "/etc/security/pwquality.conf.d"
	entries, err := r.fsys.ReadDir(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		r.skip(err.Error())
		return nil
	}
	var files []string
	for _, e := range entries {
		name := path.Base(e.Path)
		if i := strings.Index(name, ".conf"); i < 0 || i+len(".conf") != len(name) || e.IsDir() {
			continue
		}
		files = append(files, path.Join(dir, name))
	}
	slices.Sort(files)
	return files
}

// searchKeyConf reads keys as pam_modutil_search_key does (pwhistory.conf,
// and login.defs for pam_unix): the first line of each key counts and names
// are case-insensitive. Keys are returned lowercased.
func (r *pamReader) searchKeyConf(file string, keys []string) map[string]facts.Setting {
	s := map[string]facts.Setting{}
	data, ok := r.readConf(file)
	if !ok {
		return s
	}
	r.eachConfLine(file, data, func(line int, key, value string) bool {
		key = strings.ToLower(key)
		if _, seen := s[key]; seen || !slices.ContainsFunc(keys, func(k string) bool { return strings.EqualFold(k, key) }) {
			return true
		}
		if value == "" {
			value = "1"
		}
		s[key] = facts.Setting{Value: value, Explicit: true, Source: fmt.Sprintf("%s:%d", file, line)}
		return true
	})
	return s
}

// readConf reads a configuration file; a missing one is empty.
func (r *pamReader) readConf(file string) ([]byte, bool) {
	data, err := r.fsys.ReadFile(file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, false
	case err != nil:
		r.skip(err.Error())
		return nil, false
	}
	return data, true
}

// eachConfLine calls fn for each setting line: "#" starts a comment
// anywhere, and the key ends at whitespace or "=". fn returns false to stop.
func (r *pamReader) eachConfLine(file string, data []byte, fn func(line int, key, value string) bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for line := 1; sc.Scan(); line++ {
		text := trimASCII(stripComment(sc.Text()))
		if text == "" {
			continue
		}
		key, value := splitKeyValue(text)
		if !fn(line, key, value) {
			return
		}
	}
	if err := sc.Err(); err != nil {
		r.skip(fmt.Sprintf("%s: %v", file, err))
	}
}

// moduleReads reports whether the installed module's binary contains the
// path conf, i.e. this version reads that file; found is false when no
// readable module file exists.
func (r *pamReader) moduleReads(module, conf string) (reads, found bool) {
	for _, dir := range libDirs {
		if data, ok := r.readLibrary(dir + "/security/" + module); ok {
			return bytes.Contains(data, []byte(conf)), true
		}
	}
	return false, false
}

// findLibrary reads the first copy of a shared library in libDirs.
func (r *pamReader) findLibrary(name string) ([]byte, bool) {
	for _, dir := range libDirs {
		if data, ok := r.readLibrary(dir + "/" + name); ok {
			return data, true
		}
	}
	return nil, false
}

func (r *pamReader) readLibrary(pattern string) ([]byte, bool) {
	candidates := []string{pattern}
	if hostfs.HasMeta(pattern) {
		candidates = r.glob(pattern)
	}
	for _, p := range candidates {
		data, err := r.fsys.ReadFile(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			r.skip(err.Error())
			continue
		}
		return data, true
	}
	return nil, false
}

// glob expands pattern; unreadable directories make the facts incomplete.
func (r *pamReader) glob(pattern string) []string {
	matches, problems, err := hostfs.Glob(r.fsys, pattern)
	if err != nil {
		r.skip(err.Error())
		return nil
	}
	for _, p := range problems {
		r.skip(p)
	}
	return matches
}

func hasArg(rule PAMRule, key string) bool {
	for _, a := range rule.Args {
		if k, _, _ := strings.Cut(a, "="); k == key {
			return true
		}
	}
	return false
}

// argValue returns the value of key=value in a rule's arguments.
func argValue(rule PAMRule, key, def string) string {
	for _, a := range rule.Args {
		if k, v, ok := strings.Cut(a, "="); ok && k == key {
			return v
		}
	}
	return def
}

// addArgs applies module arguments, which override configuration files.
func addArgs(s map[string]facts.Setting, rule PAMRule, foldCase bool) {
	for _, arg := range rule.Args {
		key, value, hasValue := strings.Cut(arg, "=")
		if !hasValue {
			value = "1"
		}
		if foldCase {
			key = strings.ToLower(key)
		}
		s[key] = facts.Setting{Value: value, Explicit: true, Source: rule.Source}
	}
}

func addDefaults(s map[string]facts.Setting, defaults map[string]string, source string) {
	for key, value := range defaults {
		if _, ok := s[key]; !ok {
			s[key] = facts.Setting{Value: value, Source: source}
		}
	}
}
