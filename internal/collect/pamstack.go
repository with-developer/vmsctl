package collect

import (
	"errors"
	"io/fs"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// evaluate runs the rules of one type as libpam does (pam_dispatch.c), giving
// each module the result that result returns for the rule at an index
// ("success", "ignore", or a failure such as "auth_err", "perm_denied" or
// "authtok_err"). It reports whether the stack succeeds and which rules ran.
func evaluate(rules []PAMRule, typ string, result func(i int) string) (ok bool, ran map[int]bool) {
	var idx []int
	for i, rule := range rules {
		if rule.Type == typ {
			idx = append(idx, i)
		}
	}
	// ends are where the rules of each rule's scope, and of the substacks in
	// it, end.
	ends := make([]int, len(idx))
	for k := len(idx) - 1; k >= 0; k-- {
		end := k + 1
		for end < len(idx) && inScope(rules[idx[end]].Scope, rules[idx[k]].Scope) {
			end = ends[end]
		}
		ends[k] = end
	}
	// What the stack amounts to so far: nothing yet, a success, a result that
	// is no success but counts as one (such as auth_err=ok), or a failure.
	// Only a reset undoes a failure.
	const (
		undefined = iota
		succeeded
		accepted
		failed
	)
	state := undefined
	ran = map[int]bool{}
	entry := map[string]int{} // the state when each scope was entered
	for k := 0; k < len(idx); {
		rule := rules[idx[k]]
		if rule.empty {
			k++
			continue
		}
		for scope := ""; ; scope = childScope(scope, rule.Scope) {
			if _, entered := entry[scope]; !entered {
				entry[scope] = state
			}
			if scope == rule.Scope {
				break
			}
		}
		ran[idx[k]] = true
		res, end := "module_unknown", ends[k]
		if !rule.missing() {
			res = result(idx[k])
		}
		k++
		switch act := rule.action(res); act {
		case "ok", "done":
			if state == undefined || state == succeeded {
				if state = accepted; res == "success" {
					state = succeeded
				}
			}
			if act == "done" && state != failed {
				k = end
			}
		case "bad":
			state = failed
		case "die":
			state, k = failed, end
		case "ignore":
		case "reset":
			state = entry[rule.Scope]
		default: // a jump, which leaves the state as it is
			n, _ := strconv.Atoi(act)
			for ; n > 0 && k < end; n-- {
				k = skipUnit(rules, idx, k, end, rule.Scope)
			}
			if n > 0 {
				state = failed // a jump past the end
			}
		}
	}
	return state == succeeded, ran
}

// skipUnit returns the index after the module at k: a rule of this scope,
// or a whole nested substack.
func skipUnit(rules []PAMRule, idx []int, k, to int, scope string) int {
	s := rules[idx[k]].Scope
	if s == scope {
		return k + 1
	}
	child := childScope(scope, s)
	for k < to && inScope(rules[idx[k]].Scope, child) {
		k++
	}
	return k
}

// inScope reports whether a rule of scope s belongs to scope (or below it).
func inScope(s, scope string) bool {
	return scope == "" || s == scope || strings.HasPrefix(s, scope+"/")
}

// childScope is the scope directly below parent that contains s.
func childScope(parent, s string) string {
	if s == parent {
		return s
	}
	rest := s
	if parent != "" {
		rest = strings.TrimPrefix(s, parent+"/")
	}
	first, _, _ := strings.Cut(rest, "/")
	if parent == "" {
		return first
	}
	return parent + "/" + first
}

// pamAction is what a control does with a result: ok, done, bad, die,
// ignore, reset, or a number of modules to jump over.
func pamAction(control, res string) string {
	success := res == "success"
	if res == "ignore" && slices.Contains(pamKeywords, control) {
		return "ignore" // PAM_IGNORE never counts for a keyword control
	}
	switch control {
	case "required":
		if success {
			return "ok"
		}
		return "bad"
	case "requisite":
		if success {
			return "ok"
		}
		return "die"
	case "sufficient":
		if success {
			return "done"
		}
		return "ignore"
	case "optional":
		if success {
			return "ok"
		}
		return "ignore"
	}
	return bracketAction(bracketActions(control), res)
}

// action is what the control of the rule does with a result.
func (rule PAMRule) action(res string) string {
	if rule.actions == nil {
		return pamAction(rule.Control, res)
	}
	return bracketAction(rule.actions, res)
}

func bracketAction(actions map[string]string, res string) string {
	if a, ok := actions[res]; ok {
		return a
	}
	if a, ok := actions["default"]; ok {
		return a
	}
	return "bad"
}

// pamResults are the names of the results of a module, with "default" for those
// that a control does not name, and pamActions those of what it does with one.
var (
	pamResults = []string{
		"success", "open_err", "symbol_err", "service_err", "system_err", "buf_err", "perm_denied", "auth_err", "cred_insufficient",
		"authinfo_unavail", "user_unknown", "maxtries", "new_authtok_reqd", "acct_expired", "session_err", "cred_unavail", "cred_expired",
		"cred_err", "no_module_data", "conv_err", "authtok_err", "authtok_recover_err", "authtok_lock_busy", "authtok_disable_aging",
		"try_again", "ignore", "abort", "authtok_expired", "module_unknown", "bad_item", "conv_again", "incomplete", "default",
	}
	pamActions = []string{"ignore", "ok", "done", "bad", "die", "reset"}
)

// bracketActions parses "[value=action ...]" as libpam does
// (_pam_parse_control). Names are case-sensitive, and there can be white space
// around "=" and none after an action. One that libpam cannot read makes every
// result a failure.
func bracketActions(control string) map[string]string {
	actions := map[string]string{}
	broken := map[string]string{"default": "bad"}
	rest := unbracket(control)
	word := func(names ...string) (string, bool) {
		rest = strings.TrimLeft(rest, asciiSpace)
		for _, name := range names {
			if after, ok := strings.CutPrefix(rest, name); ok {
				rest = after
				return name, true
			}
		}
		return "", false
	}
	for {
		result, ok := word(pamResults...)
		if !ok && rest == "" {
			return actions
		}
		if !ok {
			return broken
		}
		if _, ok := word("="); !ok {
			return broken
		}
		action, ok := word(pamActions...)
		if !ok {
			digits := len(rest) - len(strings.TrimLeft(rest, "0123456789"))
			n, err := strconv.ParseInt(rest[:digits], 10, 32)
			if err != nil || n == 0 {
				return broken
			}
			action, rest = strconv.FormatInt(n, 10), rest[digits:]
		}
		if _, set := actions[result]; result != "default" || !set { // the first default counts, of the others the last
			actions[result] = action
		}
	}
}

// --- Rules whose result depends on the login -----------------------------------

// pamCase is one combination of the results of the rules that the
// configuration does not decide.
type pamCase struct {
	choices []pamChoice // of the rules that ran, in order
	index   map[int]int // where the choice of a rule is among them, or was before some of them were dropped
	options func(i int) []string
}

type pamChoice struct {
	rule    int
	options []string
	at      int
}

// result returns what the rule at i gives in this case.
func (c *pamCase) result(i int) string {
	if at, ok := c.index[i]; ok && at < len(c.choices) && c.choices[at].rule == i {
		ch := c.choices[at]
		return ch.options[ch.at]
	}
	options := c.options(i)
	if len(options) > 1 {
		c.index[i] = len(c.choices)
		c.choices = append(c.choices, pamChoice{rule: i, options: options})
	}
	return options[0]
}

// maxPAMCases bounds the combinations of one stack, and maxPAMSteps the rules
// that are evaluated for all of them.
const (
	maxPAMCases = 10000
	maxPAMSteps = 200000
)

// eachCase calls fn for each combination of what the rules can give, options
// (never empty) being those of the rule at an index; the first case is that
// of the first options. It is false when there are too many combinations, or
// no time is left.
func (r *pamReader) eachCase(rules []PAMRule, options func(i int) []string, fn func(c *pamCase)) bool {
	c := &pamCase{options: options, index: map[int]int{}}
	for range min(maxPAMCases, maxPAMSteps/(len(rules)+1)) {
		if r.ctx.Err() != nil {
			return false
		}
		fn(c)
		// The next one: another result of the last rule that has any left.
		for len(c.choices) > 0 {
			last := &c.choices[len(c.choices)-1]
			if last.at++; last.at < len(last.options) {
				break
			}
			c.choices = c.choices[:len(c.choices)-1]
		}
		if len(c.choices) == 0 {
			return true
		}
	}
	return false
}

// pamAccount is what is known of an account that a stack is evaluated for.
type pamAccount struct {
	name           string // "" for any account but root
	unsure         bool   // whether there is such an account is not known
	about          string // which accounts it stands for, "" for the usual ones
	uidMin, uidMax int64
	// member reports whether the account is in a group, when known.
	member func(group string) (is, known bool)
	// regular reports whether pam_usertype may take root for a regular user; nil for the other accounts.
	regular func() bool
}

// regularAccount is an account of /etc/passwd that a person logs in with. It
// stands for all of them, so its name and groups are not known.
var regularAccount = pamAccount{uidMin: 1000, uidMax: 59999, member: anyGroup}

// otherAccounts are all accounts but root, by what a condition on the uid
// tells apart. The first ones are those that a reason does not name.
var otherAccounts = []pamAccount{
	regularAccount,
	{about: "accounts with a uid below 1000", uidMin: 1, uidMax: 999, member: anyGroup},
	{about: "accounts with a uid of 60000 or more", uidMin: 60000, uidMax: math.MaxUint32 - 1, member: anyGroup},
}

func anyGroup(string) (is, known bool) { return false, false }

// root is the account of root, with its groups in /etc/group.
func (r *pamReader) root() pamAccount {
	groups := sync.OnceValue(func() string {
		data, _ := r.fsys.ReadFile("/etc/group") // without it, no group is known
		return string(data)
	})
	return pamAccount{name: "root", regular: sync.OnceValue(r.rootIsRegular), member: func(name string) (is, known bool) {
		for line := range strings.Lines(groups()) {
			f := strings.Split(strings.TrimSpace(line), ":")
			if len(f) >= 4 && f[0] == name {
				return f[2] == "0" || slices.Contains(strings.Split(f[3], ","), "root"), true
			}
		}
		return false, false
	}}
}

// uidMinZeroRe is a line that makes every uid that of a regular user for pam_usertype. It reads login.defs in its own
// way: also "uid_min = 0", and 010 is ten. Built with libeconf, it takes a value in quotes too.
var uidMinZeroRe = regexp.MustCompile(`(?im)^[ \t]*UID_MIN[ \t=]+"?[-+]?0+"?[ \t\r]*(?:#.*)?$`)

// rootIsRegular reports whether UID_MIN may be 0 for pam_usertype. Versions differ in which of several lines and
// files counts (on Debian 12, none does), so any line will do, and so does a file that cannot be read.
func (r *pamReader) rootIsRegular() bool {
	var files []string
	for _, dir := range []string{"/etc", "/usr/etc", "/usr/share"} { // the directory of the vendor is one of the last two
		dropIns, problems, err := hostfs.GlobHidden(r.fsys, dir+"/login.defs.d/*.defs")
		if err != nil || len(problems) > 0 {
			return true
		}
		files = append(append(files, dir+"/login.defs"), dropIns...)
	}
	return slices.ContainsFunc(files, func(name string) bool {
		data, err := r.fsys.ReadFile(name)
		return err != nil && !errors.Is(err, fs.ErrNotExist) || uidMinZeroRe.Match(data)
	})
}

// logins returns the logins of users to a service: root runs the program
// (login, sshd), or, with su, each of callers. A file of pam_files is for both.
func (r *pamReader) logins(service string, users, callers []pamAccount) []pamLogin {
	switch {
	case r.included:
		callers = append([]pamAccount{r.root()}, callers...)
	case service != "su" && service != "su-l":
		callers = []pamAccount{r.root()}
	}
	var out []pamLogin
	for _, user := range users {
		for _, caller := range callers {
			out = append(out, pamLogin{service: service, user: user, caller: caller, included: r.included})
		}
	}
	return out
}

// pamLogin is the situation a stack is evaluated in.
type pamLogin struct {
	service string
	user    pamAccount // PAM_USER
	caller  pamAccount // who runs the program (use_uid)
	// included is true when service is a file that any service may include.
	included bool
	// otherWay reports whether a rule is for something else than a password,
	// for a check of what a password does; nil when that does not matter.
	otherWay func(PAMRule) bool
}

var (
	passed    = []string{"success"}
	refused   = []string{"auth_err"}
	eitherWay = []string{"success", "auth_err"}
)

// who says which accounts a login stands for, after a reason; "" for the
// usual ones.
func (l pamLogin) who() string {
	who := ""
	if l.user.about != "" {
		who = ", for " + l.user.about
	}
	if l.caller.about != "" {
		who += ", run by " + l.caller.about
	}
	return who
}

// otherWayFailures are what the modules of other ways in give, besides
// "auth_err", to a user who has none: a control may name only some of them.
var otherWayFailures = map[string][]string{
	"pam_fprintd.so": {"authinfo_unavail", "maxtries"},
	"pam_sss.so":     {"authinfo_unavail", "cred_insufficient"}, // the second of require_cert_auth, after a password
	"pam_sss_gss.so": {"authinfo_unavail", "user_unknown"},
	"pam_u2f.so":     {"authinfo_unavail"},
}

// condition returns what a module that tests the login can give; ok is false
// for another module.
func (l pamLogin) condition(rule PAMRule) (options []string, ok bool) {
	switch rule.Module {
	case "pam_rootok.so":
		if l.caller.name == "root" {
			return passed, true
		}
		return refused, true
	case "pam_succeed_if.so":
		return l.succeedIf(rule.Args), true
	case "pam_usertype.so":
		who := l.user
		if slices.Contains(rule.Args, "use_uid") {
			who = l.caller
		}
		if !slices.Contains(rule.Args, "isregular") && !slices.Contains(rule.Args, "issystem") {
			return []string{"service_err"}, true
		}
		if slices.Contains(rule.Args, "isregular") && slices.Contains(rule.Args, "issystem") {
			return eitherWay, true
		}
		if who.regular != nil && who.regular() {
			return eitherWay, true
		}
		regular := who.uidMin >= 1000
		if regular == slices.Contains(rule.Args, "isregular") {
			return passed, true
		}
		return refused, true
	case "pam_listfile.so":
		return []string{"success", "auth_err", "ignore"}, true
	case "pam_access.so", "pam_time.so":
		return []string{"success", "perm_denied"}, true
	}
	if l.otherWay != nil && l.otherWay(rule) { // that a user has the finger, the ticket or the card is a condition too
		options = opaqueOptions(rule)
		for _, result := range otherWayFailures[rule.Module] {
			if !slices.Contains(options, result) {
				options = append(options, result)
			}
		}
		return options, true
	}
	return nil, false
}

// succeedIf returns what pam_succeed_if can give: every condition must hold.
func (l pamLogin) succeedIf(args []string) []string {
	who := l.user
	if slices.Contains(args, "use_uid") {
		who = l.caller
	}
	var words []string
	for _, a := range args {
		if !slices.Contains([]string{"debug", "use_uid", "quiet", "quiet_fail", "quiet_success", "audit"}, a) {
			words = append(words, a)
		}
	}
	unsure := false
	for ; len(words) >= 3; words = words[3:] {
		holds, known := l.holds(who, strings.ToLower(words[0]), strings.ToLower(words[1]), words[2])
		if known && !holds {
			return refused
		}
		unsure = unsure || !known
	}
	switch {
	case len(words) > 0:
		return []string{"service_err"}
	case unsure:
		return eitherWay
	}
	return passed
}

// holds decides one condition of pam_succeed_if: an attribute, a comparison
// and a value.
func (l pamLogin) holds(who pamAccount, attribute, comparison, value string) (holds, known bool) {
	switch comparison {
	case "ingroup", "notingroup": // whatever the attribute
		is := false
		for group := range strings.SplitSeq(value, ":") {
			member, known := who.member(group)
			if !known {
				return false, false
			}
			is = is || member
		}
		if is && strings.Contains(value, ":") {
			return false, false // before Linux-PAM 1.4 the list is the name of one group, which nobody is in
		}
		return is == (comparison == "ingroup"), true
	}
	low, high, name := int64(math.MinInt64), int64(math.MaxInt64), ""
	switch attribute {
	case "user", "login", "name":
		name = who.name
	case "ruser":
		if l.service != "su" && l.service != "su-l" {
			return false, false
		}
		name = l.caller.name
	case "service":
		if l.included {
			return false, false // any service may include the file
		}
		name = l.service
	case "uid":
		low, high = who.uidMin, who.uidMax
		if low == high {
			name = strconv.FormatInt(low, 10)
		}
	default:
		return false, false
	}
	// A comparison of words. Of a name that is not known, only that it is not
	// root is.
	if equal, words := map[string]bool{"=": true, "!=": false, "in": true, "notin": false}[comparison]; words {
		list := []string{value}
		if strings.HasSuffix(comparison, "in") {
			list = strings.Split(value, ":")
		}
		if name != "" {
			return slices.Contains(list, name) == equal, true
		}
		for _, w := range list {
			n, err := strconv.ParseInt(w, 10, 64)
			if attribute == "uid" && (err != nil || n < low || n > high) || attribute != "uid" && w == "root" {
				continue // it is not this account
			}
			return false, false
		}
		return !equal, true
	}
	n, err := strconv.ParseInt(value, 0, 64)
	if attribute != "uid" || err != nil {
		return false, false
	}
	always, never := false, false // for every id from low to high
	switch comparison {
	case "<", "lt":
		always, never = high < n, low >= n
	case "<=", "le":
		always, never = high <= n, low > n
	case ">", "gt":
		always, never = low > n, high <= n
	case ">=", "ge":
		always, never = low >= n, high < n
	case "eq":
		always, never = low == n && high == n, n < low || n > high
	case "ne":
		always, never = n < low || n > high, low == n && high == n
	}
	return always, always || never
}

// pamPlain are modules that let a login pass, and do not decide which rules
// of an auth stack run, on a system that is set up. Any other module, but for
// those that this package evaluates, may give anything.
var pamPlain = []string{
	"pam_cap.so", "pam_debug.so", "pam_echo.so", "pam_env.so", "pam_faildelay.so", "pam_gnome_keyring.so", "pam_group.so",
	"pam_issue.so", "pam_keyinit.so", "pam_kwallet.so", "pam_kwallet5.so", "pam_lastlog.so", "pam_lastlog2.so",
	"pam_limits.so", "pam_localuser.so", "pam_loginuid.so", "pam_mail.so", "pam_mkhomedir.so", "pam_motd.so",
	"pam_namespace.so", "pam_nologin.so", "pam_permit.so", "pam_reauthorize.so", "pam_securetty.so", "pam_selinux.so",
	"pam_sepermit.so", "pam_systemd.so", "pam_umask.so", "pam_warn.so", "pam_xauth.so",
}

// plainResults are what the modules of pamPlain give for a type of rules when
// it is always the same, on a system that is set up; plain knows the
// exceptions. The distributions were tried, from Linux-PAM 1.1.8 to 1.7. Many
// give "ignore", which a control can tell from a success.
var plainResults = map[string]map[string][]string{
	"auth": {
		"ignore":   {"pam_env.so", "pam_faildelay.so", "pam_group.so", "pam_issue.so", "pam_mail.so", "pam_nologin.so", "pam_warn.so"},
		"success":  {"pam_localuser.so", "pam_permit.so"},
		"auth_err": {"pam_selinux.so"},
	},
	"password": {
		"ignore":      {"pam_echo.so", "pam_warn.so"}, // of the call that changes it, not of the one before
		"success":     {"pam_localuser.so", "pam_permit.so"},
		"service_err": {"pam_env.so"},
	},
	"session": {
		"ignore": {"pam_motd.so", "pam_warn.so"},
		"success": {
			"pam_env.so", "pam_lastlog.so", "pam_limits.so", "pam_localuser.so", "pam_loginuid.so", "pam_mail.so", "pam_mkhomedir.so",
			"pam_namespace.so", "pam_permit.so", "pam_selinux.so", "pam_umask.so",
		},
	},
}

// sessionFailures are what modules give for a session with an option, when there is no such file, no auditd or no SELinux.
var sessionFailures = map[string]map[string]string{
	"pam_env.so":       {"conffile=": "ignore"},
	"pam_limits.so":    {"conf=": "service_err"},
	"pam_loginuid.so":  {"require_auditd": "session_err"},
	"pam_namespace.so": {"require_selinux": "session_err"},
}

// plain returns what a module of pamPlain can give the login; ok is false for
// another module. Where the result depends on the host or its version, the
// login passes with a control that lets it pass, and any result is tried for a
// control that may tell the results apart.
func (l pamLogin) plain(rule PAMRule) (options []string, ok bool) {
	if !slices.Contains(pamPlain, rule.Module) {
		return nil, false
	}
	for result, modules := range plainResults[rule.Type] {
		if !slices.Contains(modules, rule.Module) || rule.Module == "pam_localuser.so" && strings.Contains(strings.Join(rule.Args, " "), "file=") {
			continue // also a list of accounts of its own
		}
		if rule.Module == "pam_nologin.so" && rule.Type == "auth" && slices.Contains(rule.Args, "successok") {
			result = "success"
		}
		options = []string{result}
		// These may give another result, which matters only when the
		// control does something else for it.
		other := ""
		for option, failure := range sessionFailures[rule.Module] {
			if rule.Type == "session" && slices.ContainsFunc(rule.Args, func(a string) bool { return strings.HasPrefix(a, option) }) {
				other = failure
			}
		}
		switch {
		case rule.Type != "auth" || slices.Contains(pamKeywords, rule.Control):
		case rule.Module == "pam_issue.so":
			other = "service_err" // it cannot read its file
		case rule.Module == "pam_nologin.so" && l.user.name != "root":
			other = "auth_err" // its file is there
		}
		if other != "" && (result == "success" || pamAction(rule.Control, other) != pamAction(rule.Control, result)) {
			options = append(options, other)
		}
		return options, true
	}
	switch {
	case slices.Contains([]string{"pam_debug.so", "pam_echo.so"}, rule.Module) && !strings.Contains(strings.Join(rule.Args, " "), "="), // no result, and no file
		rule.Module == "pam_securetty.so" && l.user.name != "root", // it tests the terminal of root only
		slices.Contains([]string{"required", "requisite", "optional"}, rule.Control):
		return passed, true
	}
	return opaqueOptions(rule), true
}

// opaqueOptions are the results tried for a module that vmsctl does not know:
// those that its control tells apart.
func opaqueOptions(rule PAMRule) []string {
	options := []string{"success", "auth_err", "ignore"}
	for value := range bracketActions(rule.Control) {
		if value != "default" && !slices.Contains(options, value) {
			options = append(options, value)
		}
	}
	slices.Sort(options[3:])
	return options
}

// distinctOptions keeps one of the options that let the same rules run after
// this one.
func distinctOptions(rule PAMRule, options []string) []string {
	var out, seen []string
	for _, o := range options {
		act := pamAction(rule.Control, o)
		if _, err := strconv.Atoi(act); err != nil && act != "done" && act != "die" {
			act = "" // the next rule runs
		}
		if !slices.Contains(seen, act) {
			out, seen = append(out, o), append(seen, act)
		}
	}
	return out
}

// certain reports whether the case comes about whatever the modules are that vmsctl does not know: these do as if they were not there, and only
// conditions on the login decide.
func (c *pamCase) certain(rules []PAMRule, login pamLogin) bool {
	return !login.user.unsure && !slices.ContainsFunc(c.choices, func(ch pamChoice) bool {
		rule := rules[ch.rule]
		if _, condition := login.condition(rule); condition {
			return false
		}
		if slices.Contains(askingModules, rule.Module) {
			return true // its settings are not known (refusals, gives)
		}
		act := pamAction(rule.Control, ch.options[ch.at])
		return act != "ok" && act != "ignore"
	})
}

// decidedBy names the rules whose results make a case, for the reason of a
// verdict that holds for that case only. opaque is true when one of them is
// a module that vmsctl does not know, that does not simply succeed.
func (c *pamCase) decidedBy(rules []PAMRule, login pamLogin) (names string, opaque bool) {
	var said []string
	for _, ch := range c.choices {
		rule, result := rules[ch.rule], ch.options[ch.at]
		if _, condition := login.condition(rule); !condition {
			if act := pamAction(rule.Control, result); result == "success" && (act == "ok" || act == "ignore") {
				continue // as if it were not there
			}
			opaque = opaque || result != "success"
		}
		verb := " fails"
		if result == "success" {
			verb = " succeeds"
		}
		said = append(said, rule.Module+" at "+rule.Source+verb)
	}
	return strings.Join(said, " and "), opaque
}

// pamDirs are where libpam looks for the file of a service, in order; see
// readsDir.
var pamDirs = []string{"/etc/pam.d", "/usr/lib/pam.d", "/usr/etc/pam.d", "/usr/share/pam.d"}

// pamServiceName is the service libpam looks up for a name that a program
// gives it (pam_start.c).
func pamServiceName(name string) string {
	return strings.ToLower(name[strings.LastIndexByte(name, '/')+1:])
}
