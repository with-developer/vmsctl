package collect

import (
	"cmp"
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// SSSD are the `sssd` facts: what /etc/sssd/sssd.conf and /etc/sssd/conf.d say about logins with a certificate (a smart card) and logins without the directory. They have answers and the places of lines, never the text of a line: the files have the password that SSSD asks a directory with.
type SSSD struct {
	// Present is true when /usr/sbin/sssd is installed.
	Present bool `json:"present"`
	// Settings are answers, each with its reason and the line in the source. cert_login is "yes" when SSSD takes the certificate of a smart card at a login on the machine: pam_cert_auth is true, SSSD starts with its configuration, has a domain that takes cards and answers PAM, and a login that passes the PAM rules of login or of a display manager gets to the one that asks it, before another module asks for a password. It is "no" otherwise.
	// cert_status is "yes" when SSSD asks the issuer of the certificate over OCSP, with SHA-512 (certificate_verification), "no" when that check is turned off, and "review" for all else. cert_mapping is "yes" when a section [certmap/...] of a domain in use has a rule that SSSD takes, "no" when SSSD refuses every rule, and "review" for all else.
	// cached_logins is "yes" when a domain keeps a hash of passwords for logins without the directory (cache_credentials). offline_credentials_expiration is for how many days such a login is good, 0 for ever.
	Settings map[string]facts.Setting `json:"settings"`
}

// sssdLogins are the PAM services of a login on the machine itself, which can have a card reader.
var sssdLogins = []string{"login", "gdm-smartcard", "gdm-password", "kdm", "lightdm", "lxdm", "sddm", "xdm"}

type sssdCollector struct{}

func (sssdCollector) Name() string          { return "sssd" }
func (sssdCollector) Version() int          { return 1 }
func (sssdCollector) Access() engine.Access { return engine.AccessFilesystem }
func (sssdCollector) Type() reflect.Type    { return reflect.TypeFor[SSSD]() }

func (sssdCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	out := &SSSD{Settings: map[string]facts.Setting{}}
	f := engine.Facts{Value: out, Complete: true}
	if _, err := h.FS.Stat("/usr/sbin/sssd"); hostfs.IsMissing(err) {
		return f, nil
	} else if err != nil {
		return f, err
	}
	out.Present = true
	c, err := hostfs.ReadSSSDConfig(h.FS)
	if err != nil {
		return f, err
	}
	problem := c.Problem
	if problem == "" && !h.Image {
		units := newServiceReader(ctx, h)
		units.units()
		problem = units.unitFiles.onlyOptions("sssd.service", "sssd", hostfs.SSSDConf, "-i", "--interactive", "--logger=files", "--logger=journald", "--logger=stderr", "--debug-level=")
		if user := units.unitFiles.load("sssd.service").user; problem == "" && user != "" && user != "root" {
			problem = "sssd.service does not run as root, and SSSD then takes files that are for its own account"
		}
		if problem == "" && len(units.skipped) > 0 {
			problem = units.skipped[0]
		}
	}
	if problem != "" {
		f.Unknown, f.Skipped = []string{"settings"}, append([]string{problem}, c.Passed...)
		return f, nil
	}
	unknown := func(key, why string) {
		f.Unknown = append(f.Unknown, "settings."+key)
		if !slices.Contains(f.Skipped, why) {
			f.Skipped = append(f.Skipped, why)
		}
	}
	answer := func(key string, a hostfs.SSSDAnswer) {
		out.Settings[key] = facts.Setting{Value: a.Answer, Explicit: a.Where != "", Source: withPlace(a.Why, a.Where)}
	}

	// A file that SSSD does not use says what somebody wants, and may count once its mode is put right.
	days := facts.Setting{Value: c.OfflineDays, Explicit: c.OfflineDaysWhere != "", Source: cmp.Or(c.OfflineDaysWhere, "no line sets offline_credentials_expiration: a cached login is good for ever")}
	if days.Value == "" {
		days.Value = facts.Invalid("not a plain number")
	}
	if c.CachedLogins.Answer == hostfs.SSSDNo && len(c.Passed) > 0 {
		unknown("cached_logins", c.Passed[0])
	} else {
		answer("cached_logins", c.CachedLogins)
	}
	out.Settings["offline_credentials_expiration"] = days

	login, why := c.CertLogin, ""
	switch {
	case login.Answer == hostfs.SSSDReview:
		why = withPlace(login.Why, login.Where)
	case login.Answer == hostfs.SSSDYes:
		login, why = sssdAsked(ctx, h, c)
	case c.BySocket:
		if sockets, _, err := hostfs.Glob(h.FS, "/etc/systemd/system/*/sssd-pam.socket"); err != nil || len(sockets) > 0 {
			why = "systemd may start the part of SSSD for PAM (sssd-pam.socket), which vmsctl does not follow"
		}
	}
	if why != "" {
		for _, key := range []string{"cert_login", "cert_status", "cert_mapping"} {
			unknown(key, why)
		}
		return f, nil
	}
	if login.Answer == hostfs.SSSDNo && len(c.Passed) > 0 {
		login.Why = cmp.Or(login.Why, "no") + "; " + c.Passed[0]
	}
	answer("cert_login", login)
	for key, a := range map[string]hostfs.SSSDAnswer{"cert_status": c.CertStatus, "cert_mapping": c.CertMap} {
		if login.Answer != hostfs.SSSDYes { // nothing uses the setting, and another program may do its work
			a = hostfs.SSSDAnswer{Answer: hostfs.SSSDReview, Why: "SSSD takes no certificate at a login: " + withPlace(login.Why, login.Where)}
		}
		answer(key, a)
	}
	return f, nil
}

// sssdAsked looks for a login on the machine whose PAM rules ask SSSD for a card. problem says why it is not known whether there is one.
func sssdAsked(ctx context.Context, h *hostfs.Host, c *hostfs.SSSDConfig) (a hostfs.SSSDAnswer, problem string) {
	unreached := ""
	for _, service := range sssdLogins {
		if !c.TakesCards(service) {
			continue
		}
		r := newPAMReader(ctx, h) // for each, as it says only once what it cannot read
		if _, err := h.FS.Stat(r.serviceFile(service)); hostfs.IsMissing(err) {
			continue // the program is not installed
		}
		rules, err := r.stack(service, "auth")
		if err != nil {
			problem = cmp.Or(problem, err.Error())
			continue
		}
		if why := r.odd.any("auth"); why != "" {
			problem = cmp.Or(problem, why)
			continue
		}
		if len(r.skipped) > 0 {
			problem = cmp.Or(problem, r.skipped[0])
			continue
		}
		for i, rule := range rules {
			// With use_first_pass it only checks the password that a module before it asked for.
			if rule.Type != "auth" || rule.Module != "pam_sss.so" || rule.missing() || slices.Contains(rule.Args, "use_first_pass") {
				continue
			}
			otherDomains := false
			for _, arg := range rule.Args { // the last one counts
				if only, ok := strings.CutPrefix(arg, "domains="); ok {
					otherDomains = !c.TakesCardsOf(only)
				}
			}
			if otherDomains {
				continue
			}
			switch where := service + " at " + rule.Source; r.reaches(service, rules, i) {
			case hostfs.SSSDYes:
				return hostfs.SSSDAnswer{Answer: hostfs.SSSDYes, Where: c.CertLogin.Where + ", asked by " + where}, ""
			case hostfs.SSSDNo:
				unreached = cmp.Or(unreached, where)
			default:
				problem = cmp.Or(problem, "whether pam_sss.so of "+where+" asks for a card depends on modules that vmsctl does not know")
			}
		}
	}
	if problem != "" {
		return a, problem
	}
	if unreached != "" {
		return hostfs.SSSDAnswer{Answer: hostfs.SSSDNo, Why: "no login that passes has pam_sss.so of " + unreached + " ask for a card: other rules end it, skip that one or ask for a password first", Where: c.CertLogin.Where}, ""
	}
	return hostfs.SSSDAnswer{Answer: hostfs.SSSDNo, Why: fmt.Sprintf("no PAM rule of a login on the machine (%s and the like) asks SSSD for a card", sssdLogins[0]), Where: c.CertLogin.Where}, ""
}

// reaches reports whether a login that passes can get to the rule of pam_sss at an index of an auth stack, which then asks for a card and lets it in: "yes",
// "no", or "review" when that is up to a module that vmsctl does not know. After a module that asked for a password pam_sss takes that and asks for nothing,
// unless it has prompt_always.
func (r *pamReader) reaches(service string, rules []PAMRule, at int) string {
	answer := hostfs.SSSDNo
	for _, login := range r.logins(service, otherAccounts, nil) {
		options := func(i int) []string {
			rule := rules[i]
			if i == at {
				return passed
			}
			if o, ok := sssdUserOptions(rule); ok {
				return o
			}
			if o, ok := login.condition(rule); ok {
				return o
			}
			if o, ok := login.plain(rule); ok {
				return o
			}
			return opaqueOptions(rule)
		}
		complete := r.eachCase(rules, options, func(c *pamCase) {
			if answer == hostfs.SSSDYes {
				return
			}
			ok, ran := evaluate(rules, "auth", c.result)
			if !ok || !ran[at] {
				return
			}
			found := hostfs.SSSDYes
			if !slices.Contains(rules[at].Args, "prompt_always") {
				for i, rule := range rules[:at] {
					if !ran[i] || rule.missing() {
						continue
					}
					switch asksPassword(rule) {
					case hostfs.SSSDYes:
						return
					case hostfs.SSSDReview:
						found = hostfs.SSSDReview
					}
				}
			}
			for _, ch := range c.choices {
				rule := rules[ch.rule]
				_, known := sssdUserOptions(rule)
				if _, condition := login.condition(rule); known || condition {
					continue
				}
				if act := rule.action(ch.options[ch.at]); act != "ok" && act != "ignore" { // not as if the module were not there
					found = hostfs.SSSDReview
				}
			}
			answer = found
		})
		if !complete && answer == hostfs.SSSDNo {
			answer = hostfs.SSSDReview
		}
		if answer == hostfs.SSSDYes {
			break
		}
	}
	return answer
}

// asksPassword reports whether a module of an auth stack leaves a password for those after it: "yes", "no", or "review" when vmsctl does not know.
func asksPassword(rule PAMRule) string {
	switch rule.Module {
	case "pam_unix.so":
		if slices.Contains(rule.Args, "use_first_pass") {
			return hostfs.SSSDReview
		}
		return hostfs.SSSDYes
	case "pam_gnome_keyring.so", "pam_kwallet.so", "pam_kwallet5.so": // of pamPlain
		return hostfs.SSSDReview
	case "pam_access.so", "pam_deny.so", "pam_faillock.so", "pam_fprintd.so", "pam_listfile.so", "pam_rootok.so", "pam_selinux_permit.so", "pam_shells.so",
		"pam_sss_gss.so", "pam_succeed_if.so", "pam_tally2.so", "pam_time.so", "pam_u2f.so", "pam_usertype.so", "pam_wheel.so":
		return hostfs.SSSDNo
	case "pam_exec.so":
		if !mayAsk(rule) {
			return hostfs.SSSDNo
		}
		return hostfs.SSSDReview
	}
	if slices.Contains(pamPlain, rule.Module) {
		return hostfs.SSSDNo
	}
	return hostfs.SSSDReview
}

// sssdUserOptions are what modules can give for a user that SSSD may know; ok is false for the other modules.
func sssdUserOptions(rule PAMRule) (options []string, ok bool) {
	switch rule.Module {
	case "pam_deny.so":
		return refused, true
	case "pam_localuser.so": // the user is of the directory, or also in a file
		return []string{"success", "perm_denied", "user_unknown"}, true
	case "pam_unix.so":
		return []string{"success", "auth_err", "user_unknown", "authinfo_unavail"}, true
	case "pam_faillock.so":
		if slices.Contains(rule.Args, "authfail") {
			return refused, true
		}
		return passed, true
	}
	return nil, false
}
