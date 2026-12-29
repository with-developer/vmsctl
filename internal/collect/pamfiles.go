package collect

import (
	"cmp"
	"context"
	"errors"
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

// PAMFiles are the `pam_files` facts: what the files that the PAM services of Enterprise Linux include, /etc/pam.d/system-auth and
// /etc/pam.d/password-auth, do by themselves, for standards that ask for them by name. The `pam` facts say what the services do. The keys of the
// maps are the names of the files, system-auth and password-auth; a file is read with those that it includes.
type PAMFiles struct {
	// Faillock is "yes" when the file locks accounts with pam_faillock as lockout.enforced of the `pam` facts says, with a preauth line before the
	// first one of pam_unix, an authfail line, and an account line that is reached; otherwise "no", with why as the source.
	Faillock map[string]facts.Setting `json:"faillock"`
	// Pwquality is "yes" when pam_pwquality rejects weak new passwords in the file, not in warning-only mode; otherwise "no", with why as the source.
	Pwquality map[string]facts.Setting `json:"pwquality"`
	// Retry is how often pam_pwquality asks for another password, whether it rejects any or not: the option of its line, or else the setting of the
	// files; of several lines, the highest number. "" without the module.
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
		r := newPAMReader(ctx, h)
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
			p := newPAMReader(ctx, h)
			part.read(p)
			why := slices.Concat(r.skipped, p.skipped, p.notesOfUnknown())
			if odd := r.odd.any(part.types...); odd != "" {
				why = append(why, odd)
			}
			for _, rule := range rules {
				switch {
				case !slices.Contains(part.types, rule.Type):
				case rule.gone:
					why = append(why, rule.Source+": the path of "+rule.Module+" is not there")
				case rule.foreign:
					why = append(why, rule.Source+": the path of "+rule.Module+" is outside the directories that the system has for modules, so what it does is not known")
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
		r := newPAMReader(ctx, h)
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

	r := newPAMReader(ctx, h)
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

func newPAMReader(ctx context.Context, h *hostfs.Host) *pamReader {
	r := &pamReader{ctx: ctx, fsys: h.FS, unknown: map[string]bool{}, included: true}
	r.tallies = faillockTallies(r, h)
	return r
}

// faillockTallies returns what pamReader.tallies is on a host.
func faillockTallies(pam *pamReader, h *hostfs.Host) func(dir string) (string, error) {
	look := func(dir string) (string, error) {
		dir = path.Clean(dir)
		inRun := func(dir string) bool { return strings.HasPrefix(strings.TrimPrefix(dir, "/var"), "/run/") }
		if usual := strings.TrimPrefix(dir, "/var") == "/run/faillock"; usual || !h.Live && inRun(dir) && path.Dir(strings.TrimPrefix(dir, "/var")) == "/run" {
			// A running host has /run, with the usual directory from systemd-tmpfiles.
			if fi, err := h.FS.Stat(dir); err == nil && !fi.IsDir() {
				return "it is not a directory", nil
			}
			switch makes, found := pam.moduleReads("pam_faillock.so", "mkdir"); {
			case usual || makes:
				return "", nil
			case !found:
				return "", errors.New("whether pam_faillock.so makes the directory is not known")
			}
			return "it is not there, and this version of pam_faillock does not make it", nil
		}
		r := &mountReader{fsys: h.FS, live: h.Live}
		if h.Live {
			mounts, err := liveMounts(h.FS)
			if err != nil {
				return "", err
			}
			r.table = hostfs.NewMountTable(mounts)
		}
		at, err := r.follow(dir)
		if err != nil {
			return "", err
		}
		if inRun(at) && !h.Live {
			return "", errors.New("the directory is in /run, which is filled when the host starts")
		}
		if fi, err := h.FS.Lstat(dir); err == nil && fi.IsSymlink() && at != dir {
			if _, err := h.FS.Stat(at); hostfs.IsMissing(err) {
				if why := maybeUnmounted(h, at); why != "" {
					return "", errors.New(why)
				}
				return "it is a link that leads nowhere", nil
			}
		}
		ok, why, err := r.takesTallies(h, pam, at)
		if ok {
			why = ""
		}
		return why, err
	}
	type result struct {
		why string
		err error
	}
	known := map[string]result{} // a stack is evaluated for many cases
	return func(dir string) (string, error) {
		if _, ok := known[dir]; !ok {
			why, err := look(dir)
			known[dir] = result{why, err}
		}
		return known[dir].why, known[dir].err
	}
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
	if !p.Enforced || p.Module != "pam_faillock.so" {
		return no(cmp.Or(p.Why, "pam_faillock.so does not lock"))
	}
	if r.tallyUnknown != "" {
		r.unknownField("lockout", r.tallyUnknown)
	}
	return facts.Setting{Value: "yes", Explicit: true, Source: rules[preauth].Source}
}

// accountFaillock says why no account line of pam_faillock runs for some login that passes, "" when one does for all: that line clears the count of
// failures.
func (r *pamReader) accountFaillock(name string, rules []PAMRule) string {
	isLine := func(rule PAMRule) bool {
		return rule.Type == "account" && rule.Module == "pam_faillock.so" && !rule.missing()
	}
	line := slices.IndexFunc(rules, isLine)
	if line < 0 {
		return path.Join(pamDirs[0], name) + " has no account line of pam_faillock.so"
	}
	where := "the account line of pam_faillock.so at " + rules[line].Source
	complete := true
	var skipped, unsure string // the first login that passes without the line, and the first that may
	reached := false
	for _, login := range r.logins(name, r.passwordAccounts(), otherAccounts) {
		complete = r.eachCase(rules, func(i int) []string {
			rule := rules[i]
			if o, ok := login.condition(rule); ok {
				return o
			}
			if o, ok := login.plain(rule); ok && rule.Module != "pam_permit.so" {
				return o
			}
			switch rule.Module {
			case "pam_deny.so":
				return refused
			case "pam_unix.so", "pam_faillock.so", "pam_permit.so":
				return passed
			}
			return opaqueOptions(rule)
		}, func(c *pamCase) {
			ok, ran := evaluate(rules, "account", c.result)
			if !ok {
				return
			}
			for i := range ran {
				if isLine(rules[i]) {
					reached = true
					return
				}
			}
			by, opaque := c.decidedBy(rules, login)
			if by != "" {
				by = ", when " + by
			}
			why := where + " is not reached" + by + login.who() + ": a rule before it ends the stack or jumps over it"
			if opaque || login.user.unsure {
				unsure = cmp.Or(unsure, why)
			} else {
				skipped = cmp.Or(skipped, why)
			}
		}) && complete
	}
	switch {
	case skipped != "":
		return skipped
	case !complete:
		r.unknownField("faillock", rules[line].Source+": too many modules that may or may not keep a login from this account line")
	case unsure != "":
		r.unknownField("faillock", unsure)
	case !reached:
		return where + " is not reached: no login passes the account lines"
	}
	return ""
}

// fileQuality decides whether pam_pwquality rejects weak passwords in a file, and says how often it asks: of several lines, what the one that asks
// most often has.
func (r *pamReader) fileQuality(file string, rules []PAMRule) (enforced, retry facts.Setting) {
	isLine := func(rule PAMRule) bool { return rule.Type == "password" && rule.Module == "pam_pwquality.so" }
	no := func(why string) facts.Setting { return facts.Setting{Value: "no", Explicit: true, Source: why} }
	if !slices.ContainsFunc(rules, isLine) {
		why := file + " has no password line of pam_pwquality.so"
		return no(why), facts.Setting{Source: why}
	}
	lib, ok := r.pwqualityLibrary()
	if !ok {
		r.unknownField("password_quality", "libpwquality not found, so its version, defaults and configuration files are unknown")
	}
	conf := r.pwqualityConf(lib)
	addDefaults(conf, lib.defaults, lib.defaultSource)
	addDefaults(conf, map[string]string{"retry": "1"}, "default (pwquality.conf(5))")
	settings := func(rule PAMRule) map[string]facts.Setting {
		s := maps.Clone(conf)
		// libpwquality reads a number with strtol, which takes the blanks before it: [retry= 9].
		rule.Args = slices.Clone(rule.Args)
		for i, a := range rule.Args {
			if key, value, ok := strings.Cut(a, "="); ok {
				rule.Args[i] = key + "=" + strings.TrimLeft(value, asciiSpace)
			}
		}
		pwqualityArgs(s, lib, rule)
		return s
	}

	retry = facts.Setting{Source: file + ": the module pam_pwquality.so is not installed"}
	warns := ""
	for _, rule := range rules {
		if !isLine(rule) || rule.missing() {
			continue
		}
		s := settings(rule)
		if n := leadingInt(s["retry"].Value); retry.Value == "" || leadingInt(retry.Value) > 0 && (n <= 0 || n > leadingInt(retry.Value)) {
			retry = s["retry"] // no number of times, such as 0, is the worst
		}
		if enforcing := s["enforcing"]; enforcing.Value == "0" {
			warns = cmp.Or(warns, "pam_pwquality.so only warns: enforcing is 0 at "+enforcing.Source)
		}
	}
	p := PasswordPolicy{}
	rule, ok := r.rejecting(rules, func(rule PAMRule) bool { return isLine(rule) && settings(rule)["enforcing"].Value != "0" }, "password_quality", &p)
	switch {
	case ok:
		return facts.Setting{Value: "yes", Explicit: true, Source: rule.Source}, retry
	case len(p.Ignored) > 0:
		return no(p.Ignored[0]), retry
	}
	return no(warns), retry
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
