package collect

import (
	"bytes"
	"cmp"
	"errors"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// su adds what the stacks of su and "su -" amount to: effective.su_wheel and effective.su_wheel_line. odd says why the rules are not known.
func (r *pamReader) su(stacks map[string][]PAMRule, odd string, p *PAM) {
	f := r.suFacts(stacks["su"], stacks["su-l"])
	su, why := otherModules(stacks["su"], "auth")
	suL, whyLogin := otherModules(stacks["su-l"], "auth")
	if why = cmp.Or(why, whyLogin); why != "" {
		if su == nil {
			su = stacks["su"]
		}
		if suL == nil {
			suL = stacks["su-l"]
		}
		o := r.suFacts(su, suL)
		if (o.wheel.Value == "restricted") != (f.wheel.Value == "restricted") || o.wheelUnknown != "" {
			f.wheelUnknown = cmp.Or(f.wheelUnknown, why)
		}
		if o.line.Value != f.line.Value || o.lineUnknown != "" {
			f.lineUnknown = cmp.Or(f.lineUnknown, why)
		}
	}
	if odd != "" {
		f.wheel, f.wheelUnknown, f.lineUnknown = facts.Setting{}, odd, odd
	}
	if f.wheel.Value != "restricted" || f.wheelUnknown != "" {
		if s, ok := r.suPermissions(); ok {
			f.wheel, f.wheelUnknown = s, ""
		}
	}
	switch {
	case f.wheelUnknown != "":
		r.unknownField("effective.su_wheel", f.wheelUnknown)
	case f.wheel.Value != "":
		p.Effective["su_wheel"] = f.wheel
	}
	if f.lineUnknown != "" {
		r.unknownField("effective.su_wheel_line", f.lineUnknown)
		return
	}
	p.Effective["su_wheel_line"] = f.line
}

// suFacts are the two facts about su; the unknown ones say why.
type suFacts struct {
	wheel, line               facts.Setting
	wheelUnknown, lineUnknown string
}

func (r *pamReader) suFacts(su, suL []PAMRule) (f suFacts) {
	f.wheel, f.wheelUnknown = r.suWheel(su, suL)
	line := slices.IndexFunc(su, func(rule PAMRule) bool {
		return rule.Type == "auth" && rule.Module == "pam_wheel.so" && wheelGroup(rule) == "wheel" && strings.HasPrefix(rule.Source, "/etc/pam.d/su:")
	})
	trusted, unsure := r.trustedGroup("su", su)
	if trusted == "" && r.suHasLogin() {
		var unsureLogin string
		trusted, unsureLogin = r.trustedGroup("su-l", suL)
		unsure = cmp.Or(unsure, unsureLogin)
	}
	switch {
	case trusted != "":
		f.line = facts.Setting{Value: "no", Explicit: true, Source: trusted}
	case line >= 0 && unsure != "":
		f.lineUnknown = unsure
	case line >= 0:
		f.line = facts.Setting{Value: "yes", Explicit: true, Source: su[line].Source}
	default:
		f.line = facts.Setting{Value: "no", Source: "/etc/pam.d/su"}
	}
	return f
}

// suWheel decides whether su lets only the pam_wheel group become root. "su -"
// is another PAM service, su-l, in the su of util-linux, so its stack counts
// too when that is the su there is. The setting is empty when there is no
// pam_wheel to speak of; unknown says why it cannot be decided.
func (r *pamReader) suWheel(su, suL []PAMRule) (s facts.Setting, unknown string) {
	verdicts := []suVerdict{r.suStack("su", su, "")}
	if r.suHasLogin() {
		verdicts = append(verdicts, r.suStack("su-l", suL, ""))
	}
	if !slices.ContainsFunc(verdicts, func(v suVerdict) bool { return v.wheel != "" }) {
		return facts.Setting{}, ""
	}
	for i, v := range verdicts {
		if v.open == "" {
			continue
		}
		why, source := v.open, cmp.Or(v.wheel, r.serviceFile(v.service))
		if len(verdicts) > 1 && verdicts[1-i].open != why {
			why = v.command() + ": " + why
		}
		return facts.Setting{Value: "not restricted: " + why, Explicit: true, Source: source}, ""
	}
	for _, v := range verdicts {
		if v.unknown != "" {
			return facts.Setting{}, r.serviceFile(v.service) + ": " + v.unknown
		}
	}
	return facts.Setting{Value: "restricted", Explicit: true, Source: cmp.Or(verdicts[0].wheel, verdicts[len(verdicts)-1].wheel)}, ""
}

// suVerdict is what the stack of su, or of "su -", does to a user outside the
// pam_wheel group who knows root's password.
type suVerdict struct {
	service string
	wheel   string // where the first pam_wheel line is, "" for none
	open    string // why that user gets in, "" when they do not
	unknown string // why that is not known
}

func (v suVerdict) command() string {
	if v.service == "su-l" {
		return "su - (the PAM service su-l)"
	}
	return "su"
}

// suHasLogin reports whether su uses the PAM service su-l for "su -". The su
// of util-linux does; that of shadow-utils always uses the service su.
func (r *pamReader) suHasLogin() bool {
	for _, p := range suPaths {
		if data, err := r.fsys.ReadFile(p); err == nil && len(data) > 0 {
			return bytes.Contains(data, []byte("su-l"))
		}
	}
	// No program, or one that cannot be read: a file for the service tells.
	_, err := r.fsys.Stat(r.serviceFile("su-l"))
	return !errors.Is(err, fs.ErrNotExist)
}

// suStack follows a stack for such a user. in is a group that the user is a member of all the same, "" for none.
func (r *pamReader) suStack(service string, rules []PAMRule, in string) suVerdict {
	v := suVerdict{service: service}
	var groups []string           // of the pam_wheel lines, which the user is not in
	everyone := map[string]bool{} // those of them that every user is in
	members := ""                 // why it is not known whether every user is in one
	for _, rule := range rules {
		if rule.Type != "auth" || rule.Module != "pam_wheel.so" {
			continue
		}
		v.wheel = cmp.Or(v.wheel, rule.Source)
		group := wheelGroup(rule)
		if group == in {
			everyone[group] = true
			continue
		}
		if !slices.Contains(rule.Args, "deny") { // a line that denies members lets others in, whoever they are
			is, why := r.everyonesGroup(group)
			members = cmp.Or(members, why)
			if everyone[group] = is; is {
				continue
			}
		}
		groups = append(groups, group)
	}
	denied, complete := false, true
	var open, openFor, unsure string
	for _, caller := range otherAccounts {
		caller.member = func(group string) (is, known bool) {
			return everyone[group], everyone[group] || slices.Contains(groups, group)
		}
		login := pamLogin{service: service, user: r.root(), caller: caller}
		options := func(i int) []string {
			rule := rules[i]
			switch rule.Module {
			case "pam_deny.so":
				return refused // always
			case "pam_wheel.so":
				return []string{wheelResult(rule, everyone[wheelGroup(rule)])}
			case "pam_faillock.so":
				if faillockMode(rule) == "authfail" {
					return []string{"ignore"} // it records the failure
				}
				return passed
			case "pam_tally2.so":
				return passed
			}
			if o, ok := login.condition(rule); ok {
				return o
			}
			if o, ok := login.plain(rule); ok {
				return o
			}
			if rule.Module == "pam_unix.so" || rule.Module == "pam_unix2.so" {
				return passed
			}
			return opaqueOptions(rule) // also a directory, which may not know root, and a card that is not there
		}
		complete = r.eachCase(rules, options, func(c *pamCase) {
			ok, ran := evaluate(rules, "auth", c.result)
			if !ok {
				denied = true
				return
			}
			why := "there is no pam_wheel.so"
			for i, rule := range rules {
				if rule.Type != "auth" || rule.Module != "pam_wheel.so" {
					continue
				}
				if !ran[i] {
					why = "pam_wheel.so is not reached: a rule before it ends the stack"
					if slices.ContainsFunc(slices.Collect(maps.Keys(ran)), func(after int) bool { return after > i }) {
						why = "pam_wheel.so is not reached: a rule before it skips it"
					}
					break
				}
				why = "pam_wheel.so does not deny users outside the group"
				if group := wheelGroup(rule); everyone[group] {
					why = "every account that people log in with is in the group " + group
				}
			}
			by, opaque := c.decidedBy(rules, login)
			if by != "" {
				by = ", when " + by
			}
			by += login.who()
			if opaque {
				unsure = cmp.Or(unsure, why+by)
				return
			}
			open, openFor = cmp.Or(open, why), cmp.Or(openFor, why+by)
		}) && complete
	}
	switch {
	case open != "" && denied:
		v.open = openFor
	case open != "":
		v.open = open
	case !complete:
		v.unknown = "too many modules that may or may not let su pass"
	case unsure != "" && !denied:
		v.open = unsure
	default:
		v.unknown = cmp.Or(unsure, members)
	}
	return v
}

// wheelGroup is the group that a pam_wheel line asks for: the last group= counts, and an empty one is none.
func wheelGroup(rule PAMRule) string {
	group := ""
	for _, a := range rule.Args {
		if g, ok := strings.CutPrefix(a, "group="); ok {
			group = g
		}
	}
	return cmp.Or(group, "wheel")
}

// trustedGroup finds a pam_wheel line that lets others than the members of wheel become root, past the line that asks for wheel: one with trust for another
// group, or with deny, which trusts everyone else. unknown says why that cannot be told.
func (r *pamReader) trustedGroup(service string, rules []PAMRule) (source, unknown string) {
	seen := map[string]bool{}
	for _, rule := range rules {
		if rule.Type != "auth" || rule.Module != "pam_wheel.so" || !slices.Contains(rule.Args, "trust") {
			continue
		}
		group := wheelGroup(rule)
		if slices.Contains(rule.Args, "deny") {
			group = "" // a user who is in none of the groups
		} else if group == "wheel" {
			continue
		}
		if seen[group] {
			continue
		}
		seen[group] = true
		switch v := r.suStack(service, rules, group); {
		case v.open != "":
			return rule.Source, ""
		case v.unknown != "":
			unknown = r.serviceFile(service) + ": " + v.unknown
		}
	}
	return "", unknown
}

// wheelResult is what pam_wheel gives a user who is a member of its group, or is not.
func wheelResult(rule PAMRule, member bool) string {
	deny, trust := slices.Contains(rule.Args, "deny"), slices.Contains(rule.Args, "trust")
	switch {
	case member && deny, !member && !deny:
		return "perm_denied"
	case trust:
		return "success"
	}
	return "ignore"
}

// everyonesGroup reports whether every user is in the group of a pam_wheel line, so that the line stops nobody; unsure says why that
// is not known. The groups of administrators are for the check of their members. The group users is where useradd and adduser put
// accounts on many systems, so it is everyone's when all the accounts that people log in with are in it, and may be so anyway. Another group may
// be everyone's when all of those accounts (more than one) are in it, or when it is the primary group of more than one; when one is not, it was
// given to the others. Another service of nsswitch.conf can add members to a group of /etc/group, with or without [SUCCESS=merge]: pam_wheel
// asks for all groups of a login (initgroups), and that of CentOS 7 for the members of the group. Both count the primary group of an account.
func (r *pamReader) everyonesGroup(name string) (is bool, unsure string) {
	if name == "root" || slices.Contains(adminGroups, name) {
		return false, ""
	}
	in, primary, others, found, err := r.groupAccounts(name)
	switch {
	case err != nil:
		return false, "who is in the group " + name + " is not known: " + err.Error()
	case !found && r.otherGroupSource() != "":
		return false, "who is in the group " + name + " is not known: it is not in /etc/group, and " + r.otherGroupSource()
	case name == "users" && in > 0 && others == 0:
		return true, ""
	case name == "users":
		return false, "the group users is the one that new accounts are put in on many systems, so it may be the group of all users rather than of administrators"
	case in > 1 && others == 0:
		return false, "every account that people log in with is in the group " + name + ", so it may be the group of all users rather than of administrators"
	case primary > 1:
		return false, "the group " + name + " is the primary group of " + strconv.Itoa(primary) + " accounts, so it may be the group of all users rather than of administrators"
	case found:
		if other, _ := otherAccountSource(r.fsys, false, "passwd", "group", "initgroups"); other != "" {
			return false, "who is in the group " + name + " besides those in /etc/group is not known: " + other
		}
	}
	return false, ""
}

// groupAccounts counts the accounts that people log in with: those in a group of /etc/group, those of them whose primary group it is, and
// the others.
func (r *pamReader) groupAccounts(name string) (in, primary, others int, found bool, err error) {
	var skipped []string
	var gid int64
	var members []string
	groups, err := eachEntry(r.fsys, "/etc/group", 4, func(f []string, _ string) error {
		if f[0] != name || found { // the first entry counts
			return nil
		}
		n, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			return errMalformed
		}
		gid, found, members = n, true, strings.Split(f[3], ",")
		return nil
	}, &skipped)
	var accounts nisLines
	if err == nil && found {
		accounts, err = eachEntry(r.fsys, "/etc/passwd", 7, func(f []string, _ string) error {
			uid, err := strconv.ParseInt(f[2], 10, 64)
			if err != nil {
				return errMalformed
			}
			switch {
			case uid < regularAccount.uidMin || uid > regularAccount.uidMax || noLoginShells[f[6]]:
			case f[3] == strconv.FormatInt(gid, 10):
				in, primary = in+1, primary+1
			case slices.Contains(members, f[0]):
				in++
			default:
				others++
			}
			return nil
		}, &skipped)
	}
	switch {
	case hostfs.IsMissing(err):
		err = nil
	case err == nil && len(skipped) > 0:
		err = errors.New(skipped[0])
	case err == nil && groups.unseen+accounts.unseen != "":
		err = errors.New(cmp.Or(groups.unseen, accounts.unseen))
	}
	return in, primary, others, found, err
}

// otherGroupSource names where nsswitch.conf has groups from besides /etc/group; "" for nowhere. A service that is not known counts, and SSSD
// also where it is not set up: see otherAccountSource.
func (r *pamReader) otherGroupSource() string {
	name, data, err := readNsswitch(r.fsys)
	if err != nil {
		if hostfs.IsMissing(err) {
			return ""
		}
		return err.Error()
	}
	for database, services := range nsswitchLines(data) {
		if database != "group" {
			continue
		}
		for _, service := range services {
			if service == "sss" || !localSource(r.fsys, service) {
				return name + " names " + service + " for groups too"
			}
		}
	}
	return ""
}
