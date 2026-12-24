package collect

import (
	"bytes"
	"cmp"
	"errors"
	"io/fs"
	"maps"
	"slices"

	"github.com/with-developer/vmsctl/internal/facts"
)

// suWheel decides whether su lets only the pam_wheel group become root. "su -"
// is another PAM service, su-l, in the su of util-linux, so its stack counts
// too when that is the su there is. The setting is empty when there is no
// pam_wheel to speak of; unknown says why it cannot be decided.
func (r *pamReader) suWheel(su, suL []PAMRule) (s facts.Setting, unknown string) {
	verdicts := []suVerdict{r.suStack("su", su)}
	if r.suHasLogin() {
		verdicts = append(verdicts, r.suStack("su-l", suL))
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

func (r *pamReader) suStack(service string, rules []PAMRule) suVerdict {
	v := suVerdict{service: service}
	var groups []string // of the pam_wheel lines, which the user is not in
	for _, rule := range rules {
		if rule.Type == "auth" && rule.Module == "pam_wheel.so" {
			v.wheel = cmp.Or(v.wheel, rule.Source)
			groups = append(groups, argValue(rule, "group", "wheel"))
		}
	}
	denied, complete := false, true
	var open, openFor, unsure string
	for _, caller := range otherAccounts {
		caller.member = func(group string) (bool, bool) { return false, slices.Contains(groups, group) }
		login := pamLogin{service: service, user: r.root(), caller: caller}
		options := func(i int) []string {
			rule := rules[i]
			switch rule.Module {
			case "pam_deny.so":
				return refused // always
			case "pam_wheel.so":
				switch {
				case !slices.Contains(rule.Args, "deny"):
					return []string{"perm_denied"} // trust only changes what members get
				case slices.Contains(rule.Args, "trust"):
					return passed
				}
				return []string{"ignore"} // reversed: it only denies members
			case "pam_faillock.so", "pam_tally2.so":
				return passed
			}
			if o, ok := login.condition(rule); ok {
				return o
			}
			if slices.Contains(passwordModules, rule.Module) || slices.Contains(pamPlain, rule.Module) {
				return passed
			}
			return opaqueOptions(rule)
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
		v.unknown = unsure
	}
	return v
}
