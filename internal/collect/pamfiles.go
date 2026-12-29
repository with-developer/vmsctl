package collect

import (
	"cmp"
	"context"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// PAMFiles are the `pam_files` facts: what the files that the PAM services of Enterprise Linux include, /etc/pam.d/system-auth and
// /etc/pam.d/password-auth, do by themselves, for standards that ask for them by name. The `pam` facts say what the services do. The keys of the
// maps are the names of the files, system-auth and password-auth; a file is read with those that it includes.
type PAMFiles struct {
	// Faillock is "yes" when the file locks accounts with pam_faillock as lockout.enforced of the `pam` facts says, with a preauth line before the
	// first one of pam_unix, an authfail line, and an account line that is reached; otherwise "no", with why as the source.
	Faillock map[string]facts.Setting `json:"faillock"`
	// Pwquality is "yes" when pam_pwquality rejects weak new passwords in the file, not in warning-only mode; otherwise "no", with why as the source.
	Pwquality map[string]facts.Setting `json:"pwquality"`
	// Retry is how often that pam_pwquality asks for another password: the option of its line, or else the setting of the files; "" without the module.
	Retry map[string]facts.Setting `json:"retry"`
	// Hash is the hash of the pam_unix line that sets the password: its last hash option, or else ENCRYPT_METHOD of /etc/login.defs, with
	// explicit false. "" without such a line, "other" for a word of login.defs that is no hash of pam_unix.
	Hash map[string]facts.Setting `json:"hash"`
	// Rounds is the last rounds= of that line, as written. "" without one, "other" when it is no whole number.
	Rounds map[string]facts.Setting `json:"rounds"`
	// Settings are about more than one file:
	//   - nullok: "yes" when a line of the two files, or of the services login, sshd, su, su-l and passwd, has an option with nullok in its name, in
	//     any case, or nullresetok, which lets in with an empty password that has expired; otherwise "no". A comment does not count.
	//   - retry: that of /etc/security/pwquality.conf and pwquality.conf.d, without the options of PAM lines; "" when no file sets it.
	Settings map[string]facts.Setting `json:"settings"`
}

// pamIncluded are the files of `pam_files`.
var pamIncluded = []string{"system-auth", "password-auth"}

type pamFilesCollector struct{}

func (pamFilesCollector) Name() string          { return "pam_files" }
func (pamFilesCollector) Version() int          { return 1 }
func (pamFilesCollector) Access() engine.Access { return engine.AccessFilesystem }
func (pamFilesCollector) Type() reflect.Type    { return reflect.TypeFor[PAMFiles]() }

func (pamFilesCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	out := &PAMFiles{Faillock: map[string]facts.Setting{}, Pwquality: map[string]facts.Setting{}, Retry: map[string]facts.Setting{},
		Hash: map[string]facts.Setting{}, Rounds: map[string]facts.Setting{}, Settings: map[string]facts.Setting{}}
	f := engine.Facts{Value: out, Complete: true}
	unknown := func(field string, why ...string) {
		if !slices.Contains(f.Unknown, field) {
			f.Unknown = append(f.Unknown, field)
		}
		for _, w := range why {
			if !slices.Contains(f.Skipped, w) {
				f.Skipped = append(f.Skipped, w)
			}
		}
	}
	nullok := facts.Setting{Value: "no", Source: "no line has it"}
	var unread []string // why more lines than those that were seen may have nullok
	lookForNullok := func(r *pamReader, rules []PAMRule) {
		if i := slices.IndexFunc(rules, emptyPasswords); i >= 0 && nullok.Value == "no" {
			nullok = facts.Setting{Value: "yes", Explicit: true, Source: rules[i].Source}
		}
		unread = append(unread, r.skipped...)
	}
	there := 0
	for _, name := range pamIncluded {
		file := path.Join(pamDirs[0], name)
		r := newPAMReader(ctx, h.FS)
		rules, err := r.read(file, "", "", 0)
		switch {
		case ctx.Err() != nil:
			return engine.Facts{}, ctx.Err()
		case hostfs.IsMissing(err):
			missing := facts.Setting{Source: file + " is not there"}
			no := facts.Setting{Value: "no", Source: missing.Source}
			out.Faillock[name], out.Pwquality[name] = no, no
			out.Retry[name], out.Hash[name], out.Rounds[name] = missing, missing, missing
			continue
		case err != nil:
			r.skip(err.Error())
		}
		there++
		lookForNullok(r, rules)
		for _, part := range []struct {
			field string
			types []string // of the rules that decide it
			read  func(r *pamReader)
		}{
			{"faillock", []string{"auth", "account"}, func(r *pamReader) { out.Faillock[name] = r.fileFaillock(name, rules) }},
			{"pwquality", []string{"password"}, func(r *pamReader) { out.Pwquality[name], out.Retry[name] = r.fileQuality(file, rules) }},
			{"hash", []string{"password"}, func(r *pamReader) { out.Hash[name], out.Rounds[name] = r.fileHash(file, rules) }},
		} {
			p := newPAMReader(ctx, h.FS)
			p.included = true
			part.read(p)
			why := slices.Concat(r.skipped, p.skipped, p.notesOfUnknown())
			if odd := r.odd.any(part.types...); odd != "" {
				why = append(why, odd)
			}
			for _, rule := range rules {
				if rule.gone && slices.Contains(part.types, rule.Type) {
					why = append(why, rule.Source+": the path of "+rule.Module+" is not there")
				}
			}
			if len(why) == 0 {
				continue
			}
			unknown(part.field+"."+name, why...)
			switch part.field {
			case "pwquality":
				unknown("retry." + name)
			case "hash":
				unknown("rounds." + name)
			}
		}
	}
	for _, service := range append([]string{"sshd"}, pamServices...) {
		r := newPAMReader(ctx, h.FS)
		rules, err := r.stack(service, "")
		if ctx.Err() != nil {
			return engine.Facts{}, ctx.Err()
		}
		if err != nil {
			r.skip(err.Error())
		}
		lookForNullok(r, rules)
	}
	out.Settings["nullok"] = nullok
	switch {
	case nullok.Value == "yes":
	case there == 0:
		unknown("settings.nullok", "neither /etc/pam.d/system-auth nor /etc/pam.d/password-auth is there, so which files the services use instead is not known")
	case len(unread) > 0:
		unknown("settings.nullok", unread...)
	}

	r := newPAMReader(ctx, h.FS)
	out.Settings["retry"] = facts.Setting{Source: "no line of /etc/security/pwquality.conf or pwquality.conf.d sets retry"}
	if lib, ok := r.pwqualityLibrary(); !ok {
		unknown("settings.retry", "libpwquality not found, so its version and configuration files are unknown")
	} else if s, ok := r.pwqualityConf(lib)["retry"]; ok {
		out.Settings["retry"] = s
	}
	if len(r.skipped) > 0 {
		unknown("settings.retry", r.skipped...)
	}
	f.Skipped = append(f.Skipped, r.notes...)
	return f, ctx.Err()
}

func newPAMReader(ctx context.Context, fsys hostfs.FS) *pamReader {
	return &pamReader{ctx: ctx, fsys: fsys, unknown: map[string]bool{}}
}

// notesOfUnknown says why a policy could not be decided; none when it could.
func (r *pamReader) notesOfUnknown() []string {
	if len(r.unknown) == 0 {
		return nil
	}
	return r.notes
}

// emptyPasswords reports whether a rule has an option for empty passwords. pam_unix takes a word that starts with one, in lower case; a standard
// that searches for nullok finds the others too.
func emptyPasswords(rule PAMRule) bool {
	return slices.ContainsFunc(rule.Args, func(a string) bool {
		name, _, _ := strings.Cut(strings.ToLower(a), "=")
		return strings.Contains(name, "nullok") || strings.HasPrefix(name, "nullresetok")
	})
}

// fileFaillock decides whether the rules of a file lock accounts with pam_faillock.
func (r *pamReader) fileFaillock(name string, rules []PAMRule) facts.Setting {
	no := func(why string) facts.Setting { return facts.Setting{Value: "no", Explicit: true, Source: why} }
	first := func(is func(PAMRule) bool) int {
		return slices.IndexFunc(rules, func(rule PAMRule) bool { return rule.Type == "auth" && !rule.missing() && is(rule) })
	}
	mode := func(want string) int {
		return first(func(rule PAMRule) bool { return rule.Module == "pam_faillock.so" && faillockMode(rule) == want })
	}
	file := path.Join(pamDirs[0], name)
	preauth, password := mode("preauth"), first(func(rule PAMRule) bool { return rule.Module == "pam_unix.so" })
	switch {
	case preauth < 0:
		return no(file + " has no preauth line of pam_faillock.so")
	case password >= 0 && password < preauth:
		return no("the preauth line at " + rules[preauth].Source + " comes after the one of pam_unix.so at " + rules[password].Source)
	case mode("authfail") < 0:
		return no(file + " has no authfail line of pam_faillock.so")
	}
	if why := r.accountFaillock(name, rules); why != "" {
		return no(why)
	}
	p := r.lockout(name, name, rules)
	switch deny := p.Settings["deny"]; {
	case !p.Enforced || p.Module != "pam_faillock.so":
		return no(cmp.Or(p.Why, "pam_faillock.so does not lock"))
	case deny.Value == "0":
		return no("pam_faillock.so never locks: deny is 0 at " + deny.Source)
	}
	return facts.Setting{Value: "yes", Explicit: true, Source: rules[preauth].Source}
}

// accountFaillock says why no account line of pam_faillock runs for a login that passes, "" when one does: that line clears the count of failures.
func (r *pamReader) accountFaillock(name string, rules []PAMRule) string {
	line := slices.IndexFunc(rules, func(rule PAMRule) bool {
		return rule.Type == "account" && rule.Module == "pam_faillock.so" && !rule.missing()
	})
	if line < 0 {
		return path.Join(pamDirs[0], name) + " has no account line of pam_faillock.so"
	}
	reached := false
	complete := r.eachCase(rules, func(i int) []string {
		switch rules[i].Module {
		case "pam_deny.so":
			return refused
		case "pam_unix.so", "pam_faillock.so":
			return passed
		}
		return opaqueOptions(rules[i])
	}, func(c *pamCase) {
		ok, ran := evaluate(rules, "account", c.result)
		for i := range ran {
			reached = reached || ok && rules[i].Module == "pam_faillock.so" && !rules[i].missing()
		}
	})
	if !reached && !complete {
		r.unknownField("faillock", rules[line].Source+": too many modules that may or may not keep a login from this account line")
	}
	if !reached {
		return "the account line of pam_faillock.so at " + rules[line].Source + " is not reached: a rule before it ends the stack"
	}
	return ""
}

// fileQuality decides whether pam_pwquality rejects weak passwords in a file, and says how often it asks.
func (r *pamReader) fileQuality(file string, rules []PAMRule) (enforced, retry facts.Setting) {
	p := r.quality(rules)
	why := ""
	switch enforcing := p.Settings["enforcing"]; {
	case p.Module == "" && len(p.Ignored) > 0:
		why = p.Ignored[0]
	case p.Module != "pam_pwquality.so":
		why = file + " has no password line of pam_pwquality.so"
	case enforcing.Value == "0":
		why = "pam_pwquality.so only warns: enforcing is 0 at " + enforcing.Source
	}
	if why != "" {
		return facts.Setting{Value: "no", Explicit: true, Source: why}, facts.Setting{Source: why}
	}
	addDefaults(p.Settings, map[string]string{"retry": "1"}, "default (pwquality.conf(5))")
	i := slices.IndexFunc(rules, func(rule PAMRule) bool { return rule.Type == "password" && rule.Module == p.Module })
	return facts.Setting{Value: "yes", Explicit: true, Source: rules[i].Source}, p.Settings["retry"]
}

var wholeNumber = regexp.MustCompile(`^[-+]?[0-9]+$`)

// fileHash returns the hash and the rounds that the pam_unix line of a file sets.
func (r *pamReader) fileHash(file string, rules []PAMRule) (hash, rounds facts.Setting) {
	if !slices.ContainsFunc(rules, func(rule PAMRule) bool { return rule.Type == "password" && rule.Module == "pam_unix.so" }) {
		none := facts.Setting{Source: file + " has no password line of pam_unix.so"}
		return none, none
	}
	hash, line, state := r.passwordHash(rules)
	switch state {
	case hashDecided, hashNone:
	case hashElsewhere:
		r.unknownField("hash", file+": the password lines do not certainly reach pam_unix.so, so the hash of new passwords may be set elsewhere")
	case hashConflict:
		r.unknownField("hash", file+": more than one pam_unix.so line sets the password, with different hashing options")
	}
	if line == nil {
		none := facts.Setting{Source: file + ": no pam_unix.so line sets the password"}
		return none, none
	}
	if hash.Value != "" && !slices.Contains(pamUnixHashes, hash.Value) {
		hash.Value = "other"
	}
	hash.Source = cmp.Or(hash.Source, line.Source)
	rounds, ok := passwordRounds(line)
	if !ok {
		return hash, facts.Setting{Source: line.Source}
	}
	if rounds.Value = strings.TrimSuffix(rounds.Value, "\r"); !wholeNumber.MatchString(rounds.Value) {
		rounds.Value = "other"
	}
	return hash, rounds
}
