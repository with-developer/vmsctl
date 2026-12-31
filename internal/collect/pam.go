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
// do not have to re-implement PAM. What depends on a module with a path outside
// the directories of the system, such as /opt/x/pam_faillock.so, is unknown: only
// its name says that it is that module.
type PAM struct {
	// Stacks maps a service (login, sshd, su, su-l, passwd) to its rules, with
	// @include, include and substack expanded in place. The files are those of
	// /etc/pam.d, and of /usr/lib/pam.d, /usr/etc/pam.d and /usr/share/pam.d
	// where the installed libpam reads them. A service without its own file
	// gets the "other" stack, as PAM does. sshd is the service of the SSH
	// server, whatever its name (PAMServiceName, or in OpenSSH before 9.8 the
	// name that it is started by).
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
	//     every user is in (a directory can add members to it). "restricted" also when every su found is
	//     restricted by its permissions: setuid root, a group of
	//     administrators (wheel, sudo, admin, adm), not executable by others.
	//     Absent when neither stack has a pam_wheel.so nor su is so restricted.
	//   - su_wheel_line: "yes" when /etc/pam.d/su itself, not a file that it
	//     includes, has an auth line with pam_wheel.so for the group wheel,
	//     whatever that line does; otherwise "no". It is also "no", with that
	//     line as the source, when another pam_wheel.so lets the members of
	//     another group past it (trust).
	//   - password_hash: the hash pam_unix in the passwd stack uses (md5,
	//     sha256, sha512, yescrypt, ...): its last hash option, or else the
	//     ENCRYPT_METHOD that pam_unix reads in /etc/login.defs, and in
	//     login.defs.d where libpam is built with a libeconf that adds it, or
	//     else des. Unknown when libpam may read login.defs in several ways,
	//     and they give different hashes.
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
	// absent is true when the module is not installed, gone when it has a path of its own and nothing is there: it may be on a file system that is
	// not mounted.
	absent, gone bool
	// foreign is true when it is the module of a path outside the directories of the system, which may be another one with the same name (see
	// otherModules), and isa when that path has $ISA in it. empty is true for what stands for a substack without rules of the type: it does nothing,
	// and a jump over it counts it.
	foreign, isa, empty bool
	// name is the base name as it is written, where Module has the one that the module is known by: pam_unix.so for a link to it.
	name string
	// actions are those of a control in brackets, nil for one that is not parsed yet.
	actions map[string]string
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
	// a wrong password (and no authsucc line clears the count), denies a
	// locked account even with the right password, and still lets an
	// unlocked account in or refuses every password with a pam_deny before
	// it checks one, for every account of the host but root, and no option
	// (admin_group, magic_root, a deny that is 0 or too high to count to, a
	// directory that cannot be made, options that differ between the lines) takes
	// the lock away. Ways in without a password (a fingerprint, a Kerberos
	// ticket, a security key, a smart card) do not count against it.
	Enforced bool `json:"enforced"`
	// Why says what is missing when Enforced is false.
	Why string `json:"why"`
}

// pamServices are the stacks collected, besides that of the SSH server.
var pamServices = []string{"login", "su", "su-l", "passwd"}

// unixAliases are the links to pam_unix.so that Enterprise Linux has beside it.
var unixAliases = []string{"pam_unix_acct.so", "pam_unix_auth.so", "pam_unix_passwd.so", "pam_unix_session.so"}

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
func (pamCollector) Version() int          { return 8 }
func (pamCollector) Access() engine.Access { return engine.AccessFilesystem }
func (pamCollector) Type() reflect.Type    { return reflect.TypeFor[PAM]() }

func (pamCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	r := newPAMReader(ctx, h)
	stacks := map[string][]PAMRule{}
	p := &PAM{Stacks: map[string][]PAMRule{}, Lockout: map[string]LockoutPolicy{}, Effective: map[string]facts.Setting{}}
	oddSu := ""
	for _, svc := range pamServices {
		r.odd = nil
		rules, err := r.stack(svc, "")
		if err != nil {
			return engine.Facts{}, err
		}
		odd := map[string][]string{"lockout." + svc: {"auth", "account"}}
		switch {
		case svc == "passwd":
			for _, field := range []string{"password_quality", "password_history", "effective.password_hash", "effective.password_rounds"} {
				odd[field] = []string{"password"}
			}
		case svc == "su", svc == "su-l" && r.suHasLogin():
			oddSu = cmp.Or(oddSu, r.odd.any("auth"))
		}
		r.oddStack(svc, odd)
		stacks[svc], p.Stacks[svc] = rules, asWritten(rules)
		p.Lockout[svc] = r.lockout(svc, svc, rules)
	}
	if err := r.sshd(ctx, h, p); err != nil {
		return engine.Facts{}, err
	}
	if err := ctx.Err(); err != nil {
		return engine.Facts{}, err
	}
	p.PasswordQuality = r.quality(stacks["passwd"])
	p.PasswordHistory = r.history(stacks["passwd"])
	r.su(stacks, oddSu, p)
	s, unix, state := r.passwordHash(stacks["passwd"])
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
	case hashOutside:
		r.unknownField("effective.password_hash", s.Source)
		r.unknownField("effective.password_rounds", s.Source)
	case hashUnread:
		r.unknownField("effective.password_hash", s.Source)
	case hashConflict:
		// Each pam_unix that runs stores the password again with its own
		// options; which one the stored hash ends up with is not certain.
		why := "more than one pam_unix in the passwd stack sets the password, with different hashing options"
		r.unknownField("effective.password_hash", why)
		r.unknownField("effective.password_rounds", why)
	}
	switch rounds, ok := passwordRounds(unix); {
	case ok && strings.HasSuffix(rounds.Value, "\r"):
		r.unknownField("effective.password_rounds", rounds.Source+": rounds= is followed by a carriage return (CRLF line ends), which some versions of pam_unix take and others do not")
	case ok:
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
	odd      oddLines     // of the stacks read since it was reset
	accounts []pamAccount // see passwordAccounts
	included bool         // it is one of pam_files, which any service may include
	// tallies says why pam_faillock cannot count in a directory, "" when it can
	tallies func(dir string) (why string, err error)
	// tallyUnknown is why that is not known for a line that locks otherwise
	tallyUnknown string
	libpam       map[string]bool        // see readsDir
	libConf      *qualityConf           // see qualitySettings
	historyConfs map[string]historyConf // see historySettings, by the file of settings
	modules      []string               // see lacksModule
	// see waysToReadDefs and defsFile
	defsWays   []defsWay
	defsUnsure string
	defsFiles  map[string]defsContent
	defsBytes  int
	// unknown are policy fields that could not be decided, while the stacks
	// are complete; notes say why.
	unknown map[string]bool
	notes   []string
}

// oddLines says for a type of rules why it is not known which ones there are:
// where a continued line comes before a blank or comment line. Some versions of
// libpam pass over that line, so the next rule is lost in the arguments of the
// continued one. For others it ends the rule, which is how read takes it.
type oddLines map[string]string

// add notes a continued line at src for the type of a rule, given its first
// word: the continued one or the next one.
func (o *oddLines) add(src, word, onlyType string) {
	for _, typ := range pamTypes {
		if onlyType != "" && typ != onlyType || !strings.EqualFold(word, "@include") && !strings.EqualFold(strings.TrimPrefix(word, "-"), typ) {
			continue
		}
		if *o == nil {
			*o = oddLines{}
		}
		if (*o)[typ] == "" {
			(*o)[typ] = src + ": a line that ends in a backslash comes before a blank or comment line, and versions of libpam differ in whether the next rule is a part of it"
		}
	}
}

// any returns the reason for the first of the types that has one, "" for none.
func (o oddLines) any(types ...string) string {
	for _, typ := range types {
		if o[typ] != "" {
			return o[typ]
		}
	}
	return ""
}

// oddStack marks as undecided the stack of a service, and what is made of its
// rules of some types.
func (r *pamReader) oddStack(service string, fields map[string][]string) {
	if why := r.odd.any(pamTypes...); why != "" {
		r.unknownField("stacks."+service, why)
	}
	for _, field := range slices.Sorted(maps.Keys(fields)) {
		if why := r.odd.any(fields[field]...); why != "" {
			r.unknownField(field, why)
		}
	}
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

// serviceFile is the file of a service: the first that exists in those of
// pamDirs that libpam reads, or the path in /etc/pam.d.
func (r *pamReader) serviceFile(service string) string {
	for _, dir := range pamDirs {
		p := path.Join(dir, service)
		if _, err := r.fsys.Stat(p); !errors.Is(err, fs.ErrNotExist) && r.readsDir(dir) {
			return p
		}
	}
	return path.Join(pamDirs[0], service)
}

// readsDir reports whether the installed libpam looks in one of pamDirs, for a
// file that is there: its name has to be in the library, since versions and
// builds differ. That of CentOS 7 has only /etc/pam.d, most have /usr/lib/pam.d
// too, that of Enterprise Linux 9 also /usr/share/pam.d. Without a library, it
// is not known, and the facts are incomplete.
func (r *pamReader) readsDir(dir string) bool {
	if dir == pamDirs[0] {
		return true
	}
	if r.libpam == nil {
		r.libpam = map[string]bool{}
		if _, data, ok := r.findLibrary("libpam.so.0"); ok {
			for _, d := range pamDirs {
				r.libpam[d] = bytes.Contains(data, []byte(d+"/"))
			}
		}
	}
	if len(r.libpam) == 0 {
		r.skip("libpam.so.0 not found, so whether it reads " + dir + " is unknown")
		return true
	}
	return r.libpam[dir]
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
	crlf, continued := false, ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	sc.Split(scanLF)
	for line := 1; sc.Scan(); line++ {
		if len(rules) > maxPAMRules { // with those of an include, and what stands for an empty substack
			r.skip(file + ": too many rules")
			return rules, nil
		}
		text, continues := pamLineText(sc.Text())
		start, odd := line, false
		for continues && sc.Scan() {
			line++
			var next string
			next, continues = pamLineText(sc.Text())
			odd = next == ""
			text = strings.TrimSuffix(text, `\`) + " " + next
		}
		f := pamFields(text)
		if len(f) == 0 {
			continue // also after a backslash: what follows is a rule of its own, or the same one
		}
		src := fmt.Sprintf("%s:%d", file, start)
		if continued != "" {
			r.odd.add(continued, f[0], onlyType)
		}
		continued = ""
		if odd {
			r.odd.add(src, f[0], onlyType)
			continued = src
		}
		if len(f) > 1 && strings.EqualFold(f[0], "@include") {
			// Without the file, Debian's libpam refuses every stack of the
			// service; that of others does not know @include.
			absent := r.absent
			rules = append(rules, r.include(f[1], onlyType, scope, depth)...)
			r.absent = absent
			continue
		}
		typ := strings.ToLower(strings.TrimPrefix(f[0], "-"))
		if onlyType != "" && typ != onlyType && slices.Contains(pamTypes, typ) {
			continue // libpam does not look at the rest of the line
		}
		if len(f) < 3 || !slices.Contains(pamTypes, typ) || !pamControl(f[1]) || oddModule(f[2]) {
			// libpam makes it a rule that always fails, or it has a module that
			// cannot be there.
			switch {
			case !strings.Contains(text, "\r"):
				r.skip(src + ": malformed rule")
			case !crlf:
				crlf = true // the other lines of the file are likely to have one too
				r.skip(src + ": malformed rule: the line has a carriage return (CRLF line ends), which is a part of a word to libpam")
			}
			continue
		}
		control := f[1]
		if keyword := strings.ToLower(unbracket(control)); slices.Contains(pamKeywords, keyword) {
			control = keyword // libpam compares these with strcasecmp, and nothing else in a control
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
			inside := r.include(f[2], typ, sub, depth)
			if len(inside) == 0 {
				inside = []PAMRule{{Type: typ, Source: src, Scope: sub, empty: true}}
			}
			rules = append(rules, inside...)
			continue
		}
		name := path.Base(f[2])
		module := name
		if slices.Contains(unixAliases, strings.TrimSuffix(module, "\r")) {
			module = "pam_unix.so"
		}
		args, cut := redactArgs(module, f[3:])
		if cut && slices.Contains(argModules, strings.TrimSuffix(module, "\r")) {
			r.skip(src + ": an argument with the name of a credential hides the options of " + strings.TrimSuffix(module, "\r"))
		}
		rule := PAMRule{Type: typ, Control: control, Module: module, Args: args, Source: src, Scope: scope, name: name, absent: r.lacksModule(f[2])}
		if !slices.Contains(pamKeywords, control) {
			rule.actions = bracketActions(control)
		}
		if strings.Contains(f[2], "/") {
			dirs := r.modules // where libpam looks for a relative path
			if path.IsAbs(f[2]) {
				dirs = []string{"/"}
			}
			rule.gone = !slices.ContainsFunc(dirs, func(dir string) bool {
				_, err := r.fsys.Lstat(path.Join(dir, f[2]))
				return !errors.Is(err, fs.ErrNotExist)
			})
			rule.foreign, rule.isa = !r.systemModule(f[2]), strings.Contains(f[2], "$ISA")
			rule.absent = rule.gone && !rule.foreign && len(r.modules) > 0 // the directory is there
		}
		rules = append(rules, rule)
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

// pamLineText returns what a line has besides a comment, and whether it goes on
// in the next one. A comment ends the rule, whether the backslash is in it or
// before it.
func pamLineText(line string) (text string, continues bool) {
	text, _, comment := strings.Cut(line, "#")
	text = strings.Trim(text, pamSpace)
	return text, !comment && strings.HasSuffix(text, `\`)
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

// pamSpace is what separates the words of a line for libpam. Other white space,
// such as the CR of a file with CRLF line ends, is a part of a word.
const pamSpace = " \t\n"

var (
	pamTypes    = []string{"auth", "account", "password", "session"}
	pamKeywords = []string{"required", "requisite", "sufficient", "optional", "include", "substack"}
)

// pamFields splits a rule into words as libpam does (_pam_StrTok). One that
// starts with "[" ends at the next "]", whatever is in it, but for "\]", which
// is a "]". The control keeps its brackets, the other words do not have them.
func pamFields(text string) []string {
	var out []string
	for {
		text = strings.TrimLeft(text, pamSpace)
		if text == "" {
			return out
		}
		if text[0] != '[' {
			i := strings.IndexAny(text, pamSpace)
			if i < 0 {
				return append(out, text)
			}
			out, text = append(out, text[:i]), text[i:]
			continue
		}
		var word strings.Builder
		i := 1
		for ; i < len(text) && text[i] != ']'; i++ {
			if strings.HasPrefix(text[i:], `\]`) {
				i++
			}
			word.WriteByte(text[i])
		}
		text = text[min(i+1, len(text)):]
		if len(out) == 1 {
			out = append(out, "["+word.String()+"]")
		} else {
			out = append(out, word.String())
		}
	}
}

// unbracket is a control without the brackets that pamFields keeps.
func unbracket(control string) string {
	if word, ok := strings.CutPrefix(control, "["); ok {
		return strings.TrimSuffix(word, "]")
	}
	return control
}

// mistypedControl matches a control that libpam cannot read but that has nothing except names, numbers and "=" in it.
var mistypedControl = regexp.MustCompile(`^[\w=,;:+\-\s\x0b]*=[\w=,;:+\-\s\x0b]*$`)

// pamControl reports whether a word can be a control: a keyword, or actions, mistyped ones too.
// Anything else may be a module, with what follows it, on a line without a control, or have both in it.
func pamControl(word string) bool {
	word = strings.ToLower(unbracket(word))
	return slices.Contains(pamKeywords, word) || mistypedControl.MatchString(word) && !strings.Contains(word, "pam_") && !credential.MatchString(word)
}

// oddModule reports whether the name of a module has white space in it, but for a CR
// at the end: it is several words to whoever wrote it.
func oddModule(word string) bool {
	name := strings.TrimSuffix(word, "\r")
	return name == "" || strings.ContainsAny(name, asciiSpace) || credential.MatchString(word)
}

// endsInCR reports whether the last word of a rule ends in a CR, so that libpam or the module
// may not know it.
func (rule PAMRule) endsInCR() bool {
	return strings.HasSuffix(slices.Concat([]string{rule.Module}, rule.Args)[len(rule.Args)], "\r")
}

// missing reports whether libpam has nothing to call for the rule, which is "module_unknown" for its control, also behind a "-": the module is
// not installed or does nothing for this type of rules, or its name ends in the CR of a line without arguments, in a file with CRLF line ends.
func (rule PAMRule) missing() bool {
	return rule.absent || strings.HasSuffix(rule.Module, "\r") || slices.Contains(moduleLacks[rule.Type], rule.Module)
}

// moduleLacks are the modules of Linux-PAM, libcap and systemd without a function for a type of rules, by the names in the programs of
// CentOS 7, Rocky Linux 9 and 10, Debian 12, and Ubuntu 24.04 and 26.04. pam_chroot is not among them: the one of Debian has all functions.
var moduleLacks = map[string][]string{
	"auth": {
		"pam_cracklib.so", "pam_limits.so", "pam_loginuid.so", "pam_mkhomedir.so", "pam_motd.so", "pam_namespace.so", "pam_pwhistory.so",
		"pam_pwquality.so", "pam_setquota.so", "pam_systemd.so", "pam_time.so", "pam_tty_audit.so", "pam_umask.so", "pam_xauth.so",
	},
	"password": {
		"pam_cap.so", "pam_console.so", "pam_faildelay.so", "pam_faillock.so", "pam_ftp.so", "pam_group.so", "pam_issue.so",
		"pam_keyinit.so", "pam_lastlog.so", "pam_limits.so", "pam_loginuid.so", "pam_mail.so", "pam_mkhomedir.so", "pam_motd.so", "pam_namespace.so",
		"pam_nologin.so", "pam_rhosts.so", "pam_securetty.so", "pam_selinux.so", "pam_sepermit.so", "pam_setquota.so", "pam_shells.so", "pam_systemd.so",
		"pam_tally2.so", "pam_time.so", "pam_timestamp.so", "pam_tty_audit.so", "pam_umask.so", "pam_userdb.so", "pam_wheel.so", "pam_xauth.so",
	},
	"session": {
		"pam_cap.so", "pam_cracklib.so", "pam_faildelay.so", "pam_faillock.so", "pam_ftp.so", "pam_group.so", "pam_issue.so", "pam_nologin.so",
		"pam_pwhistory.so", "pam_pwquality.so", "pam_rhosts.so", "pam_rootok.so", "pam_securetty.so", "pam_sepermit.so", "pam_shells.so",
		"pam_tally2.so", "pam_time.so", "pam_userdb.so", "pam_wheel.so",
	},
}

// lacksModule reports whether the module of a rule is not installed. That is known only when the directory of the modules is there, which has
// pam_permit.so: a mounted root or an image can be without it.
func (r *pamReader) lacksModule(module string) bool {
	if r.modules == nil {
		r.modules = []string{}
		for _, dir := range libDirs {
			dirs := []string{dir}
			if hostfs.HasMeta(dir) {
				dirs, _, _ = hostfs.Glob(r.fsys, dir)
			}
			for _, dir := range dirs {
				if _, err := r.fsys.Lstat(dir + "/security/pam_permit.so"); err == nil {
					r.modules = append(r.modules, dir+"/security")
				}
			}
		}
		if slices.ContainsFunc(r.modules, func(dir string) bool { return strings.Contains(dir, "-linux-gnu") }) {
			r.modules = append(r.modules, "/lib/security", "/usr/lib/security") // where libpam of Debian looks next
		}
	}
	// One with a path of its own may be on a file system that is not mounted, and so may what a link leads to.
	return len(r.modules) > 0 && !strings.Contains(module, "/") && !strings.HasSuffix(module, "\r") && !slices.ContainsFunc(r.modules, func(dir string) bool {
		_, err := r.fsys.Lstat(path.Join(dir, module))
		return !errors.Is(err, fs.ErrNotExist)
	})
}

// systemModule reports whether a path of a module, relative to where libpam looks or not, is one of a directory of the system, also by links such as
// those of /lib64 and /lib. A path with $ISA is none: libpam puts a directory of its build there, which hardly any system has.
func (r *pamReader) systemModule(module string) bool {
	system := func(dir string) bool {
		return slices.ContainsFunc(libDirs, func(lib string) bool {
			ok, _ := path.Match(lib+"/security", dir)
			return ok
		})
	}
	files := []string{module}
	if !path.IsAbs(module) {
		files = nil
		for _, dir := range r.modules {
			files = append(files, dir+"/"+module)
		}
	}
	links := &mountReader{fsys: r.fsys}
	if len(r.modules) > 0 { // otherwise only the names are known
		var dirs []string
		for _, dir := range r.modules {
			if at, err := links.follow(dir); err == nil {
				dirs = append(dirs, at)
			}
		}
		system = func(dir string) bool {
			at, err := links.follow(dir)
			return err == nil && slices.Contains(dirs, at)
		}
	}
	return slices.ContainsFunc(files, func(file string) bool {
		if dir, _ := path.Split(file); system(strings.TrimRight(dir, "/")) {
			return true
		}
		at, err := links.follow(file)
		return err == nil && path.Base(at) == path.Base(file) && system(path.Dir(at))
	})
}

// knownModules are the modules that vmsctl takes for what they are by their name.
var knownModules = slices.Concat(pamPlain, passwordModules, askingModules, argModules, []string{
	"pam_access.so", "pam_deny.so", "pam_fprintd.so", "pam_rootok.so", "pam_sss_gss.so", "pam_time.so",
})

// otherModules returns the rules with every known module of a path outside the directories of the system taken for one that is not known, and why that
// may be so; nil when there is none. What a policy is decided to be holds when the rules and these say the same.
func otherModules(rules []PAMRule, typ string) (others []PAMRule, why string) {
	for i, rule := range rules {
		if known := slices.Contains(knownModules, strings.TrimSuffix(rule.Module, "\r")) || slices.Contains(moduleLacks[typ], rule.Module); !known || rule.Type != typ || !rule.foreign {
			continue
		}
		if others == nil {
			others, why = slices.Clone(rules), rule.badPath()
		}
		others[i].Module = "another " + rule.Module
	}
	return others, why
}

// badPath says why it is not known what the module of a path does, "" when it is.
func (rule PAMRule) badPath() string {
	switch {
	case rule.isa:
		return rule.Source + ": the path of " + rule.name + " has $ISA in it, an old notation: libpam puts a directory of its own build there, which most systems do not have, " +
			"and then the rule fails for everyone. Write the name of the module alone"
	case rule.gone:
		return rule.Source + ": the path of " + rule.name + " is not there"
	case rule.foreign:
		return rule.Source + ": the path of " + rule.name + " is outside the directories that the system has for modules, so what it does is not known"
	}
	return ""
}

// asWritten returns the rules as facts: with the names that they have in the files, and without what stands for an empty substack.
func asWritten(rules []PAMRule) []PAMRule {
	out := make([]PAMRule, 0, len(rules))
	for _, rule := range rules {
		if rule.empty {
			continue
		}
		rule.Module = rule.name
		out = append(out, rule)
	}
	return out
}

// credential matches the name of a credential and "=", wherever they are in a
// text: "[debug secret = value]", "secret= value".
var credential = regexp.MustCompile(`(?i)(?:^|[\s\x0b\[\]"'=])((?:[^\s\x0b\[\]"'=]*[_-])?(?:secret|pass|passwd|password|pwd|bindpw|key|apikey|token|credentials?))[\s\x0b\]"']*=`)

// pamExecOptions are the options of pam_exec; its command is what follows them.
var pamExecOptions = regexp.MustCompile(`^(?:debug|expose_authtok|seteuid|quiet|quiet_log|stdout|(?:type|log)=[^\s\x0b]*)$`)

// argModules are the modules whose arguments decide a policy, or what the module gives.
var argModules = slices.Concat(passwordModules, []string{
	"pam_cracklib.so", "pam_env.so", "pam_faillock.so", "pam_limits.so", "pam_listfile.so", "pam_loginuid.so", "pam_namespace.so", "pam_pwhistory.so", "pam_pwquality.so",
	"pam_succeed_if.so", "pam_tally2.so", "pam_u2f.so", "pam_umask.so", "pam_usertype.so", "pam_wheel.so",
})

// redactArgs replaces the values of credential arguments, and pam_exec's
// command line, so no secret becomes a fact. A credential that is not one word,
// name=value, may go on in the next ones, so nothing after it is kept, nor
// after a pam_exec.so (of the next line, when a file has only CRs as line
// ends). cut is true then: the module may have options that are not in out.
func redactArgs(module string, args []string) (out []string, cut bool) {
	out = make([]string, 0, len(args))
	names := credential.FindAllStringSubmatchIndex(strings.Join(args, " "), -1)
	start, end := 0, 0 // of the argument, in the joined ones
	for _, a := range args {
		start, end = end, end+len(a)+1
		k, v, hasValue := strings.Cut(a, "=")
		if strings.TrimSuffix(module, "\r") == "pam_exec.so" && !pamExecOptions.MatchString(strings.TrimSuffix(a, "\r")) {
			return append(out, "<redacted command>"), true
		}
		if hasValue && secretArg.MatchString(k) && v != "" && !strings.ContainsAny(v[:1], `['"`) && !strings.ContainsAny(strings.TrimSuffix(a, "\r"), asciiSpace) {
			out = append(out, k+"=<redacted>")
			continue
		}
		for len(names) > 0 && names[0][2] < start {
			names = names[1:]
		}
		if len(names) > 0 && names[0][2] < end || strings.Contains(a, "pam_exec") {
			return append(out, "<redacted>"), true
		}
		out = append(out, a)
	}
	return out, false
}

// --- Policies ------------------------------------------------------------------

// quality returns the policy that rejects weak passwords: the pam_pwquality
// or pam_cracklib rule whose rejection fails the passwd stack.
func (r *pamReader) quality(rules []PAMRule) PasswordPolicy {
	return r.eitherModule(rules, "password_quality", r.qualityOf)
}

// eitherModule returns a policy of the passwd stack, which is unknown when it depends on what a module outside the directories of the system is.
func (r *pamReader) eitherModule(rules []PAMRule, field string, policy func([]PAMRule) PasswordPolicy) PasswordPolicy {
	p := policy(rules)
	if others, why := otherModules(rules, "password"); others != nil {
		if o := policy(others); o.Module != p.Module || !maps.Equal(o.Settings, p.Settings) {
			r.unknownField(field, why)
		}
	}
	return p
}

func (r *pamReader) qualityOf(rules []PAMRule) PasswordPolicy {
	p := PasswordPolicy{Settings: map[string]facts.Setting{}, Ignored: []string{}}
	isQuality := func(rule PAMRule) bool {
		return rule.Type == "password" && (rule.Module == "pam_pwquality.so" || rule.Module == "pam_cracklib.so")
	}
	rule, ok := r.rejecting(rules, isQuality, "password_quality", &p)
	if !ok {
		return p
	}
	p.Module = rule.Module
	if rule.Module == "pam_cracklib.so" {
		addArgs(p.Settings, rule, cracklibArgs)
		r.forRoot(rules, rule, "password_quality", &p)
		return p
	}
	settings, ok := r.qualitySettings(rule)
	for _, problem := range r.libConf.problems {
		r.skip(problem)
	}
	if !ok {
		r.unknownField("password_quality", "libpwquality not found, so its version, defaults and configuration files are unknown")
		return p
	}
	p.Settings = settings
	r.forRoot(rules, rule, "password_quality", &p)
	return p
}

// history returns the policy that rejects reused passwords: pam_pwhistory,
// or pam_unix with remember, whose rejection fails the passwd stack.
func (r *pamReader) history(rules []PAMRule) PasswordPolicy {
	return r.eitherModule(rules, "password_history", r.historyOf)
}

func (r *pamReader) historyOf(rules []PAMRule) PasswordPolicy {
	p := PasswordPolicy{Settings: map[string]facts.Setting{}, Ignored: []string{}}
	isHistory := func(rule PAMRule) bool {
		return rule.Type == "password" && (rule.Module == "pam_pwhistory.so" || rule.Module == "pam_unix.so" && argValue(rule, "remember", "") != "")
	}
	rule, ok := r.rejecting(rules, isHistory, "password_history", &p)
	if !ok {
		return p
	}
	p.Module = rule.Module
	if rule.Module == "pam_pwhistory.so" {
		settings, conf, found := r.historySettings(rule)
		for _, problem := range r.historyConfs[conf].problems {
			r.skip(problem)
		}
		if !found {
			r.unknownField("password_history", fmt.Sprintf("%s: module not found, so whether it reads %s is unknown", rule.Module, conf))
			return p
		}
		p.Settings = settings
		r.forRoot(rules, rule, "password_history", &p)
		return p
	}
	addArgs(p.Settings, rule, pamUnixArgs)
	return p
}

// qualityConf is what the files of libpwquality set, with its defaults.
type qualityConf struct {
	problems []string // what could not be read, which matters only for a policy that needs the settings
	lib      pwqualityLib
	found    bool
	settings map[string]facts.Setting
}

// qualitySettings are the settings of a line of pam_pwquality, false when the library is not found.
func (r *pamReader) qualitySettings(rule PAMRule) (map[string]facts.Setting, bool) {
	if r.libConf == nil {
		r.libConf = &qualityConf{settings: map[string]facts.Setting{}}
		r.libConf.problems = r.quietly(func() {
			if r.libConf.lib, r.libConf.found = r.pwqualityLibrary(); r.libConf.found {
				r.libConf.settings = r.pwqualityConf(r.libConf.lib)
				addDefaults(r.libConf.settings, r.libConf.lib.defaults, r.libConf.lib.defaultSource)
			}
		})
	}
	s := maps.Clone(r.libConf.settings)
	pwqualityArgs(s, r.libConf.lib, rule)
	return s, r.libConf.found
}

// quietly calls fn and returns what it could not read, which is not noted then.
func (r *pamReader) quietly(fn func()) (problems []string) {
	before := r.skipped
	r.skipped = nil
	fn()
	problems, r.skipped = r.skipped, before
	return problems
}

// historyConf is what a file of settings of pam_pwhistory sets, with the defaults.
type historyConf struct {
	found    bool     // the module, which reads the file or not
	none     bool     // the file says to remember no password, or may say so
	problems []string // what could not be read
	settings map[string]facts.Setting
}

// historySettings are the settings of a line of pam_pwhistory and its file of settings; found is false when the module is not there to say
// whether it reads that file, whose settings are left out then.
func (r *pamReader) historySettings(rule PAMRule) (s map[string]facts.Setting, conf string, found bool) {
	conf = argValue(rule, "conf", "/etc/security/pwhistory.conf")
	c, ok := r.historyConfs[conf]
	if !ok {
		c.settings = map[string]facts.Setting{}
		c.problems = r.quietly(func() {
			reads, found := r.moduleReads("pam_pwhistory.so", "/etc/security/pwhistory.conf")
			c.found = found
			if !reads && found {
				return
			}
			set := r.pwhistoryConf(conf)
			remember, ok := set["remember"]
			c.none = ok && leadingInt(remember.Value) <= 0
			if reads {
				c.settings = set
			}
		})
		c.none = c.none || len(c.problems) > 0
		addDefaults(c.settings, pwhistoryDefaults, "default (pam_pwhistory(8))")
		if r.historyConfs == nil {
			r.historyConfs = map[string]historyConf{}
		}
		r.historyConfs[conf] = c
	}
	s = maps.Clone(c.settings)
	addArgs(s, rule, pwhistoryArgs)
	return s, conf, c.found
}

// refusals are the results that a line gives for a password that it rejects: "maxtries" is for one that asks again (retry), tried with
// libpwquality 1.4.4 and Linux-PAM 1.5.1. There are two when it is not known which one it is, or when it does not matter.
func (r *pamReader) refusals(rule PAMRule) []string {
	either, one, many := []string{"authtok_err", "maxtries"}, []string{"authtok_err"}, []string{"maxtries"}
	if slices.Contains(pamKeywords, rule.Control) {
		return one // both are a failure for it
	}
	takes := takesPassword(rule)
	switch rule.Module {
	case "pam_pwquality.so":
		s, ok := r.qualitySettings(rule)
		retry, set := s["retry"]
		ok = ok && (len(r.libConf.problems) == 0 || set && retry.Source == rule.Source)
		if ok && !r.libConf.lib.options["retry"] { // the module itself reads the option
			retry.Value = argValue(rule, "retry", "1")
			set = true
		}
		switch {
		case takes, ok && !set, ok && leadingInt(retry.Value) <= 1:
			return one
		case ok:
			return many
		}
		return either
	case "pam_cracklib.so":
		switch {
		case leadingInt(argValue(rule, "retry", "1")) <= 1:
			return one
		case takes:
			return either
		}
		return many
	case "pam_pwhistory.so":
		s, conf, found := r.historySettings(rule)
		found = found && len(r.historyConfs[conf].problems) == 0 || s["retry"].Source == rule.Source
		switch {
		case !takes:
			return many
		case !found:
			return either
		case leadingInt(s["retry"].Value) > 1:
			return one // there is no other password to ask for
		}
		return many
	case "pam_unix.so":
		return one
	}
	return either
}

// gives are the results of a line of pam_pwhistory for a password that it accepts, nil for a success: it does nothing when it is to remember none.
func (r *pamReader) gives(rule PAMRule) []string {
	if rule.Module != "pam_pwhistory.so" {
		return nil
	}
	switch s, conf, found := r.historySettings(rule); {
	case leadingInt(s["remember"].Value) <= 0:
		return []string{"ignore"}
	case r.historyConfs[conf].none && (!found || len(r.historyConfs[conf].problems) > 0) && s["remember"].Source != rule.Source:
		return []string{"success", "ignore"}
	}
	return nil
}

// rejecting finds the first rule matching is whose rejection fails the
// passwd stack for every account, and keeps the password that it
// rejected from being stored; the others are listed in p.Ignored. A module of
// pamPlain gives what it gives; where that depends on the host, or the module is not known, the rule has to
// reject in each case, and field is unknown when it does in some.
func (r *pamReader) rejecting(rules []PAMRule, is func(PAMRule) bool, field string, p *PasswordPolicy) (PAMRule, bool) {
	steps := r.passwordSteps(rules)
	unsure := ""
	var partly []string // the lines that reject the passwords of some accounts
	type lineKind struct {
		check   int
		control string
	}
	failed := map[lineKind]rejection{}
	for i, rule := range rules {
		if !is(rule) {
			continue
		}
		if rule.missing() {
			p.Ignored = append(p.Ignored, rule.Module+" at "+rule.Source+": the module is not installed, or has nothing for passwords")
			continue
		}
		// Another line that rejects the same passwords has the same answer, when the first one ran in each case and did not keep them out.
		kind := lineKind{steps[i].check, rule.Control}
		v, ok := failed[kind]
		if !ok {
			v = r.rejects(rules, steps, i, r.passwordLogins())
			if v.complete && !v.rejects && !v.unreached {
				failed[kind] = v
			}
		}
		where := rule.Module + " at " + rule.Source + ": "
		switch {
		case !v.complete:
			unsure = cmp.Or(unsure, where+"too many modules that may or may not keep it from rejecting a password")
		case v.rejects && v.why == "":
			return rule, true
		case v.rejects && v.sure != "" && !r.included:
			p.Ignored = append(p.Ignored, where+v.sure)
			partly = append(partly, where+v.sure)
		case v.rejects:
			unsure = cmp.Or(unsure, where+"whether it rejects a password depends on a module whose result is not known: "+v.why)
		default:
			p.Ignored = append(p.Ignored, where+cmp.Or(v.why, v.never, notReached))
		}
	}
	if len(partly) > 1 {
		unsure = cmp.Or(unsure, "several lines each reject the passwords of some accounts, which may be all of them together: "+partly[0])
	}
	if unsure != "" {
		r.unknownField(field, unsure)
	}
	return PAMRule{}, false
}

// rejection is what the rejection of a password by a rule comes to in the cases of a stack.
type rejection struct {
	rejects, complete bool   // it keeps the password from being stored in some case; every case was evaluated
	why, sure         string // why it does not in some case, and in one that comes about for sure
	never             string // the same of a stack that nobody can change a password with
	unreached         bool   // the rule does not run in some case
}

const notReached = "not reached when the modules before it succeed"

// mayAskOrNot are the cases of a module that may ask for a password (passwordStep.unknown): that it does, too, when there is one.
func mayAskOrNot(steps []passwordStep) []bool {
	if slices.ContainsFunc(steps, func(s passwordStep) bool { return s.unknown }) {
		return []bool{false, true}
	}
	return []bool{false}
}

func (r *pamReader) rejects(rules []PAMRule, steps []passwordStep, i int, logins []pamLogin) rejection {
	v := rejection{complete: true}
	for _, login := range logins {
		options := r.passwordOptions(rules, steps, login)
		v.complete = r.eachCase(rules, func(j int) []string {
			if steps[j].check == steps[i].check {
				return steps[j].refusals
			}
			return options(j)
		}, func(c *pamCase) {
			for _, asks := range mayAskOrNot(steps) {
				w, changed := notRejected(rules, steps, i, asks, c)
				v.unreached = v.unreached || w == notReached
				if !changed && w != "" {
					v.never = cmp.Or(v.never, w)
					continue // nobody can change a password in this case
				}
				v.rejects, v.why = v.rejects || w == "", cmp.Or(v.why, w)
				if w != "" && !asks && c.certain(rules, login) {
					by, _ := c.decidedBy(rules, login)
					if by != "" {
						by = ", when " + by
					}
					v.sure = cmp.Or(v.sure, w+by+login.who())
				}
			}
		})
		if !v.complete {
			break // the answer is not known, whatever the others are
		}
	}
	return v
}

// forRoot takes enforce_for_root out of the settings of a policy when its rule is not for the password of root itself, which a condition on the
// account can skip: the field is unknown when it may be.
func (r *pamReader) forRoot(rules []PAMRule, rule PAMRule, field string, p *PasswordPolicy) {
	i := slices.IndexFunc(rules, func(other PAMRule) bool {
		return other.Type == rule.Type && other.Source == rule.Source && other.Scope == rule.Scope
	})
	if _, ok := p.Settings["enforce_for_root"]; !ok || i < 0 {
		return
	}
	v := r.rejects(rules, r.passwordSteps(rules), i, []pamLogin{r.rootPassword()})
	where := rule.Module + " at " + rule.Source + ": "
	switch {
	case !v.complete, v.rejects && v.why != "":
		r.unknownField(field, where+"whether it rejects a password of root depends on a module whose result is not known")
	case v.why != "":
		delete(p.Settings, "enforce_for_root")
		p.Ignored = append(p.Ignored, where+"enforce_for_root is not for the password of root itself: "+v.why)
	}
}

// rootPassword is root who changes its own password.
func (r *pamReader) rootPassword() pamLogin {
	return pamLogin{service: "passwd", user: r.root(), caller: r.root(), included: r.included}
}

// passwordLogins are who changes a password: root that of each kind of account, or the account its own.
func (r *pamReader) passwordLogins() []pamLogin {
	var out []pamLogin
	for _, user := range r.passwordAccounts() {
		for _, caller := range []pamAccount{user, r.root()} {
			out = append(out, pamLogin{service: "passwd", user: user, caller: caller, included: r.included})
		}
	}
	return out
}

// notRejected says why the rejection of the rule at i does not keep a password
// from being stored in a case, "" when it does. changed is false when the stack
// fails before it reaches the rule, with no password stored.
func notRejected(rules []PAMRule, steps []passwordStep, i int, unknownAsks bool, c *pamCase) (why string, changed bool) {
	// A module that wants the password of the one before it may fail when
	// there is none left, or be happy with that: what follows depends on it.
	change := changePassword(rules, steps, i, "success", unknownAsks, c)
	if other := changePassword(rules, steps, i, "authtok_err", unknownAsks, c); change.stored == "" {
		change.stored = other.stored
		change.ok = change.ok || other.ok
	}
	switch {
	case !change.reached:
		return notReached, change.ok || change.stored != ""
	case change.ok:
		return "its rejection does not fail the stack (control " + rules[i].Control + ")", true
	case change.stored != "":
		return "its rejection does not stop " + change.stored, true
	}
	return "", true
}

// passwordOptions are what the modules of a passwd stack can give that let an account change its password: a module that is not known may give
// anything.
func (r *pamReader) passwordOptions(rules []PAMRule, steps []passwordStep, login pamLogin) func(i int) []string {
	return func(i int) []string {
		rule := rules[i]
		if steps[i].gives != nil {
			return steps[i].gives
		}
		if o, ok := login.condition(rule); ok {
			if r.included {
				return opaqueOptions(rule) // which accounts a file is for is up to the services that include it
			}
			return o
		}
		if o, ok := login.plain(rule); ok {
			return o
		}
		if rule.Module != "pam_deny.so" && rule.Module != "pam_unix.so" && !slices.Contains(askingModules, rule.Module) {
			return opaqueOptions(rule)
		}
		return passed
	}
}

// passwordStep is what a rule does when a password is changed.
type passwordStep struct {
	check         int      // the same for rules that reject the same passwords
	stores, takes bool     // the new password: stores it; takes only one that is there (takesPassword)
	asks          bool     // for a new password, when there is none
	needs         bool     // fails when no module before it has asked for one
	unknown       bool     // it is a module that vmsctl does not know, which may ask for one
	refusals      []string // the results for a password that it rejects
	gives         []string // the results for one that it accepts, nil for a success
}

// prompts follows whether a module has asked for a new password.
type prompts struct {
	unknownAsks bool // what is taken for the modules that vmsctl does not know
	asked       bool
}

// lacks reports whether a step fails as there is no new password, and notes when it asks for one.
func (p *prompts) lacks(step passwordStep) bool {
	lacks := step.needs && !p.asked
	p.asked = p.asked || step.asks || step.unknown && p.unknownAsks
	return lacks
}

func (r *pamReader) passwordSteps(rules []PAMRule) []passwordStep {
	checks := map[string]int{}
	steps := make([]passwordStep, len(rules))
	for i, rule := range rules {
		check := rule.Type + "\x00" + rule.Module
		for _, a := range rule.Args {
			if name, _, _ := strings.Cut(a, "="); !slices.Contains(promptOptions, strings.ToLower(name)) {
				check += "\x00" + a
			}
		}
		if _, ok := checks[check]; !ok {
			checks[check] = len(checks)
		}
		s := passwordStep{check: checks[check], stores: slices.Contains(passwordModules, rule.Module), takes: takesPassword(rule)}
		asking := slices.Contains(askingModules, rule.Module)
		s.asks = !s.takes && (s.stores || asking)
		s.needs = s.takes && (asking || rule.Module == "pam_unix.so")
		s.unknown = mayAsk(rule)
		if rule.Type == "password" {
			s.refusals, s.gives = r.refusals(rule), r.gives(rule)
		}
		switch {
		case len(s.gives) == 1:
			s.takes, s.asks, s.needs = false, false, false
		case s.gives != nil:
			s.asks, s.needs, s.unknown = false, false, !s.takes // it may ask
		}
		steps[i] = s
	}
	return steps
}

// mayAsk reports whether a rule may ask for a new password when no module before it has: whether it does depends on the module, and pam_exec does
// so only since Linux-PAM 1.6, to give the password to its command.
func mayAsk(rule PAMRule) bool {
	switch rule.Module {
	case "pam_exec.so":
		return slices.Contains(rule.Args, "expose_authtok") || slices.Contains(rule.Args, "<redacted>") // which hides the rest
	case "pam_gnome_keyring.so":
		return !slices.Contains(rule.Args, "use_authtok")
	}
	return !slices.Contains(knownModules, rule.Module)
}

// promptOptions are the options of askingModules that do not matter for which
// passwords they reject.
var promptOptions = []string{"use_authtok", "use_first_pass", "try_first_pass", "retry", "type", "authtok_type", "debug"}

// passwordChange is what the passwd stack makes of a password that one of its
// rules rejects.
type passwordChange struct {
	reached bool   // the rule ran
	ok      bool   // the stack succeeds all the same
	stored  string // the module that stores the password, and why; "" for none
}

// changePassword evaluates the passwd stack for a user who gives, whenever a
// module asks, the password that the rule at i rejects and the others accept,
// but for one that checks the same. That rule is pam_pwquality, pam_cracklib,
// pam_pwhistory or pam_unix, which clears a password that it rejects. A later
// module then asks for one again, unless it has use_authtok; without is what the
// module gives that has, and results are those of the other modules. What is
// stored stays so, although the rejection fails the call afterwards.
func changePassword(rules []PAMRule, steps []passwordStep, i int, without string, unknownAsks bool, results *pamCase) (c passwordChange) {
	prompts := prompts{unknownAsks: unknownAsks}
	rejected := false // and no module asked for a password since
	asked := -1
	c.ok, _ = evaluate(rules, "password", func(j int) string {
		c.reached = c.reached || j == i
		step := steps[j]
		lacks := prompts.lacks(step)
		switch {
		case step.check == steps[i].check:
			rejected = true
			if lacks {
				return "authtok_err"
			}
			return results.result(j)
		case rules[j].Module == "pam_deny.so":
			return "auth_err"
		case lacks:
			return "authtok_err"
		case rejected && step.takes:
			return without
		case rejected && (step.asks || step.unknown && unknownAsks):
			rejected, asked = false, j
		}
		if step.stores && c.stored == "" {
			c.stored = rules[j].Module + " at " + rules[j].Source + " from storing the password"
			if asked >= 0 && asked != j {
				c.stored += " that " + rules[asked].Module + " at " + rules[asked].Source + " asks for again (" + asksWhy(rules[asked]) + ")"
			}
		}
		return results.result(j)
	})
	return c
}

// asksWhy says why a module asks for a password again.
func asksWhy(rule PAMRule) string {
	for _, a := range rule.Args {
		if strings.HasPrefix(strings.ToLower(a), "use_authtok") {
			return "it does not know its option as use_authtok, which has to be in lower case, without a carriage return or other letters after it"
		}
	}
	return "it has no use_authtok"
}

// askingModules are those that ask for a new password and do not store it.
var askingModules = []string{"pam_pwquality.so", "pam_cracklib.so", "pam_pwhistory.so", "pam_passwdqc.so"}

// hashState says what is known of the hash of new passwords.
type hashState int

const (
	hashNone      hashState = iota // no password rules to speak of (or none that sets a password)
	hashDecided                    // the hash is known
	hashElsewhere                  // password rules exist but pam_unix does not certainly run
	hashConflict                   // several pam_unix rules run, with different hash or rounds options
	hashOutside                    // it depends on what a module outside the directories of the system is; the source says which
	hashUnread                     // the line names none, and what pam_unix reads in login.defs is not known; the source says why
)

// passwordHash returns the hash pam_unix uses in the passwd stack: the last
// hash option of the pam_unix rule that changes the password, or else the
// ENCRYPT_METHOD of login.defs that libpam finds (loginDefsKey), or else DES.
// When password rules exist but no pam_unix runs, the
// hash is set elsewhere (hashElsewhere); rules that only deny or permit say
// nothing. Several pam_unix rules that run with different hash or rounds
// options leave it undecided (hashConflict). It also returns the pam_unix
// rule, or nil when none runs.
func (r *pamReader) passwordHash(rules []PAMRule) (facts.Setting, *PAMRule, hashState) {
	s, rule, state := r.passwordHashOf(rules)
	if others, why := otherModules(rules, "password"); others != nil {
		rounds, _ := passwordRounds(rule)
		o, other, otherState := r.passwordHashOf(others)
		if otherRounds, _ := passwordRounds(other); otherState != state || o != s || otherRounds != rounds {
			return facts.Setting{Source: why}, nil, hashOutside
		}
	}
	return s, rule, state
}

func (r *pamReader) passwordHashOf(rules []PAMRule) (facts.Setting, *PAMRule, hashState) {
	runs := map[int]bool{} // the rules that run in some case
	without := false       // a password is changed without pam_unix in some case
	steps := r.passwordSteps(rules)
	differ := false // a password that is refused matters only when another line stores one with another hash
	var first *PAMRule
	for i, rule := range rules {
		if rule.Type != "password" || rule.Module != "pam_unix.so" || rule.missing() {
			continue
		}
		if first == nil {
			first = &rules[i]
			continue
		}
		differ = differ || !sameHash(*first, rule)
	}
	evaluated := func(c *pamCase) {
		for _, asks := range mayAskOrNot(steps) {
			prompts := prompts{unknownAsks: asks}
			failed, stored := map[int]bool{}, false // the lines of pam_unix without a new password to store, and whether another has one
			refused := false                        // a module refused a password, such as pam_pwhistory one that is stored already
			ok, ran := evaluate(rules, "password", func(i int) string {
				lacks := prompts.lacks(steps[i])
				switch {
				case rules[i].Module == "pam_deny.so":
					return "auth_err"
				case lacks:
					failed[i] = true
					return "authtok_err"
				}
				stored = stored || rules[i].Module == "pam_unix.so"
				result := c.result(i)
				if result != "success" && result != "ignore" && slices.Contains(askingModules, rules[i].Module) {
					refused, prompts.asked = true, false // it clears the password
				}
				return result
			})
			maps.DeleteFunc(ran, func(i int, _ bool) bool { return rules[i].missing() })
			if refused && !stored {
				continue // the password stays as it was
			}
			// What a line has stored stays so when the stack fails afterwards.
			unsure := slices.ContainsFunc(c.choices, func(ch pamChoice) bool { return !slices.Contains(askingModules, rules[ch.rule].Module) })
			if unsure && !ok && !stored {
				continue // nobody can change a password in this case
			}
			if stored || ok {
				maps.DeleteFunc(ran, func(i int, _ bool) bool { return failed[i] })
			}
			maps.Copy(runs, ran)
			without = without || !slices.ContainsFunc(slices.Collect(maps.Keys(ran)), func(i int) bool { return rules[i].Module == "pam_unix.so" })
		}
	}
	complete := true
	for _, login := range append(r.passwordLogins(), r.rootPassword()) {
		options := r.passwordOptions(rules, steps, login)
		complete = complete && r.eachCase(rules, func(i int) []string {
			if differ && steps[i].gives == nil && slices.Contains(askingModules, rules[i].Module) {
				return append([]string{"success"}, steps[i].refusals...)
			}
			return options(i)
		}, evaluated)
	}
	setters := !complete // a password rule that runs, other than pam_deny and pam_permit
	var unix []PAMRule
	for i, rule := range rules {
		if rule.Type != "password" || !runs[i] {
			continue
		}
		if rule.Module != "pam_deny.so" && rule.Module != "pam_permit.so" {
			setters = true
		}
		if rule.Module == "pam_unix.so" {
			unix = append(unix, rule)
		}
	}
	if len(unix) == 0 || without || !complete {
		if setters {
			return facts.Setting{}, nil, hashElsewhere
		}
		return facts.Setting{}, nil, hashNone
	}
	rule := unix[0]
	for _, other := range unix[1:] {
		if !sameHash(rule, other) {
			return facts.Setting{}, nil, hashConflict
		}
	}
	if hash := unixHash(rule); hash != "" {
		return facts.Setting{Value: hash, Explicit: true, Source: rule.Source}, &rule, hashDecided
	}
	meaning := func(s facts.Setting, _ bool) string { return cmp.Or(unixHashName(strings.ToLower(s.Value)), "des") }
	s, found, unknown := r.loginDefsKey("ENCRYPT_METHOD", meaning)
	switch {
	case unknown != "":
		return facts.Setting{Source: unknown}, &rule, hashUnread
	case !found:
		return facts.Setting{Value: "des", Source: rule.Source + " (no hash, and pam_unix finds no ENCRYPT_METHOD)"}, &rule, hashDecided
	}
	word, _, _ := strings.Cut(strings.ToLower(s.Value), "\n") // libeconf may add the lines below
	s.Value, s.Explicit = cmp.Or(unixHashName(word), word), false
	s.Source += " (ENCRYPT_METHOD, read by pam_unix)"
	return s, &rule, hashDecided
}

// sameHash reports whether two lines of pam_unix store a password with the same hash and rounds.
func sameHash(a, b PAMRule) bool {
	ra, _ := passwordRounds(&a)
	rb, _ := passwordRounds(&b)
	return unixHash(a) == unixHash(b) && ra.Value == rb.Value
}

// unixHash returns the hash option of a pam_unix rule, "" when it has none:
// pam_unix applies its options in order, so the last one wins.
func unixHash(rule PAMRule) string {
	hash := ""
	for _, a := range rule.Args {
		hash = cmp.Or(unixHashName(a), hash)
	}
	return hash
}

// unixHashName is the hash that pam_unix takes a word for: it compares only as
// many characters as the name has, so "sha512" and a CR is sha512.
func unixHashName(word string) string {
	if i := slices.IndexFunc(pamUnixHashes, func(name string) bool { return strings.HasPrefix(word, name) }); i >= 0 {
		return pamUnixHashes[i]
	}
	return ""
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
	_, data, ok := r.findLibrary("libpwquality.so.1")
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
		data, long := readableConf(data)
		r.eachConfLine(file, data, func(line int, key, value string) bool {
			key = strings.ToLower(key)
			v, ok := pwqualityValue(lib, key, value)
			if !ok {
				at := "a word that is none of its settings"
				if slices.Contains(pwqualityOptions, key) {
					at = strconv.Quote(key)
				}
				r.notes = append(r.notes, fmt.Sprintf("%s:%d: libpwquality stops reading its configuration at %s", file, line, at))
				stopped = true
				return false
			}
			s[key] = facts.Setting{Value: v, Explicit: true, Source: fmt.Sprintf("%s:%d", file, line)}
			return true
		})
		if long > 0 && !stopped {
			r.notes = append(r.notes, fmt.Sprintf("%s:%d: libpwquality stops reading its configuration at a line that is longer than %d bytes, or has a null byte", file, long, maxPwqualityLine))
		}
		if stopped || long > 0 {
			break
		}
	}
	return s
}

// maxPwqualityLine is the longest line that libpwquality reads, a comment or a blank one too.
const maxPwqualityLine = 1022

// readableConf returns what libpwquality reads of a file, and the line where it stops, 0 for none. It reads with fgets and 1024 bytes, and takes
// the file for malformed when what it got has no newline at the end, as with a longer line or a null byte. One that starts with a null byte is empty
// to it (tried with 1.4.4).
func readableConf(data []byte) (read []byte, stops int) {
	line := 1
	for len(data) > 0 {
		n := min(len(data), maxPwqualityLine+1)
		if i := bytes.IndexByte(data[:n], '\n'); i >= 0 {
			n = i + 1
		}
		text, atEnd := data[:n], n == len(data) && n <= maxPwqualityLine
		data = data[n:]
		ended := text[n-1] == '\n'
		null := bytes.IndexByte(text, 0)
		switch {
		case null == 0 && ended:
			read = append(read, '\n')
		case null == 0:
		case null > 0 && atEnd && !ended:
			read = append(read, text[:null]...)
		case null > 0, !ended && !atEnd:
			return read, line
		default:
			read = append(read, text...)
		}
		if ended {
			line++
		}
	}
	return read, 0
}

// pwqualityValue is the value libpwquality's set_name_value stores for key:
// a flag is set whatever its value, a number is read by strtol in base 10
// (so "00", "+0" and " 0" are 0) and must fit an int, a string is kept. It is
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
	n, err := strconv.ParseInt(strings.TrimLeft(value, asciiSpace), 10, 64) // [enforcing= 0]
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

// pwhistoryConf reads pwhistory.conf (pwhistory_config.c): an option without a
// value is on, and remember must start with a number to count.
func (r *pamReader) pwhistoryConf(file string) map[string]facts.Setting {
	s := r.searchKeyConf(file, []string{"remember", "enforce_for_root", "retry", "file", "debug"})
	for _, key := range []string{"remember", "retry"} {
		if set, ok := s[key]; ok {
			n, ok := scanUnsigned(set.Value)
			if !ok {
				delete(s, key)
				continue
			}
			set.Value = strconv.FormatInt(int64(int32(n)), 10) //nolint:gosec // G115: as the module stores it
			s[key] = set
		}
	}
	for key, set := range s {
		set.Value = cmp.Or(set.Value, "1")
		s[key] = set
	}
	return s
}

// searchKeyConf reads keys as pam_modutil_search_key does (pwhistory.conf and
// /etc/default/login). For login.defs, libpam may use libeconf: see
// loginDefsKey.
func (r *pamReader) searchKeyConf(file string, keys []string) map[string]facts.Setting {
	data, _ := r.readConf(file)
	return searchKey(string(data), file, keys)
}

// searchKey finds keys in a file that libpam reads itself: the first line of
// each key counts and names are case-insensitive. A name ends at a space, a
// tab or "=", so the CR of a line without a value is a part of it, and nothing
// is taken off the end of a value. Keys are returned lowercased.
func searchKey(data, file string, keys []string) map[string]facts.Setting {
	s := map[string]facts.Setting{}
	line := 0
	for text := range strings.SplitSeq(data, "\n") {
		line++
		text, _, _ = strings.Cut(text, "\x00") // where a string of C ends
		text = strings.TrimLeft(stripComment(text), asciiSpace)
		key, value := text, ""
		if i := strings.IndexAny(text, " \t="); i >= 0 {
			key, value = text[:i], strings.TrimLeft(text[i+1:], asciiSpace+"=")
		}
		key = strings.ToLower(key)
		if _, seen := s[key]; seen || !slices.ContainsFunc(keys, func(k string) bool { return strings.EqualFold(k, key) }) {
			continue
		}
		s[key] = facts.Setting{Value: value, Explicit: true, Source: fmt.Sprintf("%s:%d", file, line)}
	}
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

// eachConfLine calls fn for each setting line of pwquality.conf or
// faillock.conf: "#" starts a comment anywhere, the key ends at whitespace or
// "=", and whitespace at the end, such as the CR of CRLF, does not count. fn
// returns false to stop.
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
		if _, data, ok := r.readLibrary(dir + "/security/" + module); ok {
			return bytes.Contains(data, []byte(conf)), true
		}
	}
	return false, false
}

// findLibrary reads the first copy of a shared library in libDirs.
func (r *pamReader) findLibrary(name string) (file string, data []byte, ok bool) {
	for _, dir := range libDirs {
		if file, data, ok := r.readLibrary(dir + "/" + name); ok {
			return file, data, true
		}
	}
	return "", nil, false
}

func (r *pamReader) readLibrary(pattern string) (file string, data []byte, ok bool) {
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
		return p, data, true
	}
	return "", nil, false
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

// takesPassword reports whether a module that stores or checks the new password
// fails when no module before it has asked for one, instead of asking for it.
// pam_unix and askingModules (but pam_passwdqc, which knows both words itself)
// leave that to pam_get_authtok of libpam, which looks for the word, with a
// value or not. The pam_unix that does not (Linux-PAM 1.1) takes an argument
// that only starts with the word, which does not count here. Its
// use_first_pass is the same for a new password, on all distributions.
func takesPassword(rule PAMRule) bool {
	words := []string{"use_authtok"}
	asks := slices.Contains(askingModules, rule.Module)
	switch {
	case asks, rule.Module == "pam_unix.so":
		words = append(words, "use_first_pass")
	case !slices.Contains(passwordModules, rule.Module):
		return false
	}
	return slices.ContainsFunc(rule.Args, func(a string) bool {
		name, _, hasValue := strings.Cut(a, "=")
		return slices.Contains(words, name) && (!hasValue || asks || rule.Module == "pam_unix.so")
	})
}

// argValue returns the value of the last key=value in a rule's arguments.
func argValue(rule PAMRule, key, def string) string {
	for _, a := range rule.Args {
		if k, v, ok := strings.Cut(a, "="); ok && k == key {
			def = v
		}
	}
	return def
}

// moduleArgs are the arguments of a module that reads its options from them.
type moduleArgs struct {
	words   []string // options that are on when the word is there
	numbers []string // name=number: what follows the digits does not matter
	texts   []string // name=text
	prefix  bool     // a word is one that starts with the option
	anyCase bool
}

var (
	pwhistoryArgs = moduleArgs{anyCase: true, words: []string{"debug", "enforce_for_root", "use_authtok", "use_first_pass", "try_first_pass"},
		numbers: []string{"remember", "retry"}, texts: []string{"authtok_type", "file", "conf"}}
	pamUnixArgs  = moduleArgs{numbers: []string{"remember"}}
	cracklibArgs = moduleArgs{prefix: true, words: []string{"debug", "reject_username", "gecoscheck", "enforce_for_root", "use_authtok", "use_first_pass", "try_first_pass"},
		numbers: []string{"retry", "difok", "minlen", "dcredit", "ucredit", "lcredit", "ocredit", "minclass", "maxrepeat", "maxsequence", "maxclassrepeat"},
		texts:   []string{"type", "dictpath"}}
	tally2Args = moduleArgs{words: []string{"debug", "serialize", "magic_root", "even_deny_root", "even_deny_root_account", "quiet", "silent", "no_log_info", "audit"},
		numbers: []string{"deny", "lock_time", "unlock_time", "root_unlock_time"}, texts: []string{"file", "onerr"}}
)

// addArgs applies module arguments, which override configuration files, as the
// module does: a word that it does not know changes nothing. So
// "deny = 5" is none of its options, nor is "enforce_for_root=1" a word.
func addArgs(s map[string]facts.Setting, rule PAMRule, known moduleArgs) {
	for _, arg := range rule.Args {
		name, value, hasValue := strings.Cut(arg, "=")
		if known.anyCase {
			name = strings.ToLower(name)
		}
		if arg = name; hasValue {
			arg += "=" + value
		}
		word := slices.IndexFunc(known.words, func(w string) bool { return arg == w || known.prefix && strings.HasPrefix(arg, w) })
		switch {
		case word >= 0:
			name, value = known.words[word], "1"
		case hasValue && slices.Contains(known.numbers, name):
			value = strconv.FormatInt(int64(leadingInt(value)), 10)
		case hasValue && slices.Contains(known.texts, name):
		default:
			continue
		}
		s[name] = facts.Setting{Value: value, Explicit: true, Source: rule.Source}
	}
}

// leadingInt is the int that strtol in base 10 gives for the start of a value, 0
// without a number.
func leadingInt(value string) int32 {
	value = strings.TrimLeft(value, asciiSpace)
	end := 0
	for end < len(value) && (value[end] >= '0' && value[end] <= '9' || end == 0 && (value[end] == '-' || value[end] == '+')) {
		end++
	}
	n, _ := strconv.ParseInt(value[:end], 10, 64) // the largest or smallest number when it does not fit
	return int32(n)                               //nolint:gosec // G115: as the modules store it
}

func addDefaults(s map[string]facts.Setting, defaults map[string]string, source string) {
	for key, value := range defaults {
		if _, ok := s[key]; !ok {
			s[key] = facts.Setting{Value: value, Source: source}
		}
	}
}
