package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/bits"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// sessionUmask returns the most permissive umask that a login gets: the UMASK
// of login.defs, or what pam_umask sets in the sessions of login, the SSH
// server, su and "su -". unknown says why there may be another.
func sessionUmask(ctx context.Context, h *hostfs.Host, loginDefs facts.Setting) (umask facts.Setting, unknown string, err error) {
	r := &umaskReader{pamReader: *newPAMReader(ctx, h), umask: loginDefs}
	servers, all := sshdPAMServices(ctx, h)
	services := append([]string{"login", "su", "su-l"}, servers...)
	for _, service := range services {
		r.session(service)
	}
	umask, unknown = r.umask, r.why
	if !all && unknown == "" {
		// The SSH server may use any other service: that matters when one of
		// them gives a more permissive umask.
		names, err := r.services()
		for _, service := range names {
			if !slices.Contains(services, service) {
				r.session(service)
			}
		}
		if err != nil || r.why != "" || r.umask != umask {
			unknown = "which PAM service the SSH server uses is not known"
		}
	}
	return umask, unknown, ctx.Err()
}

// umaskReader looks for the most permissive umask of several services.
type umaskReader struct {
	pamReader
	umask facts.Setting
	why   string // why there may be another
	// What pam_umask reads besides its arguments, read once.
	conf *facts.Setting
	// confUnknown says why it is not known what pam_umask finds in login.defs.
	confUnknown string
	gecos       []facts.Setting
}

// services returns the names of the files that are there for PAM services,
// and "other" for those without one.
func (r *umaskReader) services() ([]string, error) {
	names := []string{"other"}
	for _, dir := range pamDirs {
		entries, err := r.fsys.ReadDir(dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return names, err
		}
		for _, e := range entries {
			if name := path.Base(e.Path); !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	return names, nil
}

// session evaluates the session stack of a service.
func (r *umaskReader) session(service string) {
	r.absent, r.skipped, r.odd = false, nil, nil
	rules, err := r.stack(service, "session")
	switch {
	case err != nil:
		r.why = err.Error()
		return
	case r.absent:
		return // libpam fails for a file that is not there, so there are no sessions
	case len(r.skipped) > 0:
		r.why = r.skipped[0]
		return
	case r.odd["session"] != "":
		r.why = r.odd["session"]
		return
	}
	for _, rule := range rules {
		if rule.Module == "pam_umask.so" && rule.foreign {
			r.why = rule.badPath()
		}
	}
	if others, _ := otherModules(rules, "session"); others != nil {
		rules = others
	}
	sets := map[int]*facts.Setting{}
	for i, rule := range rules {
		if rule.Module == "pam_umask.so" {
			sets[i] = r.pamUmask(rule)
		}
	}
	if len(sets) == 0 {
		return
	}
	if len(r.skipped) > 0 {
		r.why = r.skipped[0]
	}
	accounts := append([]pamAccount{r.root()}, otherAccounts...)
	for _, login := range r.logins(service, accounts, accounts) {
		options := func(i int) []string {
			rule := rules[i]
			o, ok := login.condition(rule)
			if !ok {
				o, ok = login.plain(rule)
			}
			switch {
			case ok:
			case slices.Contains(passwordModules, rule.Module):
				return passed
			default:
				o = opaqueOptions(rule)
			}
			return distinctOptions(rule, o)
		}
		if !r.eachCase(rules, options, func(c *pamCase) {
			_, ran := evaluate(rules, "session", c.result)
			var last *facts.Setting
			runs := false
			for i := range rules {
				if set, ok := sets[i]; ok && ran[i] {
					runs = true
					last = cmp.Or(set, last)
				}
			}
			var given []facts.Setting
			if last != nil {
				given = append(given, *last)
			}
			if runs {
				given = append(given, r.gecos...)
			}
			for _, set := range given {
				if permissive(set.Value) <= permissive(r.umask.Value) {
					continue
				}
				if by, opaque := c.decidedBy(rules, login); opaque {
					r.why = r.serviceFile(service) + ": the umask is " + set.Value + " when " + by
					continue
				}
				r.umask = set
			}
		}) {
			r.why = r.serviceFile(service) + ": too many modules that may or may not run"
		}
	}
}

// pamUmask returns the umask that a pam_umask line sets (pam_umask.c), nil
// for none. usergroups is not applied: it gives write permission only to the
// user's own private group.
func (r *umaskReader) pamUmask(rule PAMRule) *facts.Setting {
	if r.conf == nil {
		fallback := r.searchKeyConf("/etc/default/login", []string{"UMASK"})["umask"]
		conf, found, unknown := r.loginDefsKey("UMASK", func(s facts.Setting, found bool) string {
			if !found {
				s = fallback
			}
			mask, ok := octalMask(s.Value)
			return fmt.Sprint(mask, ok)
		})
		if !found {
			conf = fallback
		}
		r.conf, r.confUnknown = &conf, unknown
		r.gecos = r.gecosUmasks()
	}
	set, unknown := *r.conf, r.confUnknown
	for _, a := range rule.Args {
		if k, v, ok := strings.Cut(a, "="); ok && strings.EqualFold(k, "umask") {
			set, unknown = facts.Setting{Value: v, Explicit: true, Source: rule.Source}, ""
		}
	}
	if unknown != "" {
		r.why = unknown
		return nil
	}
	mask, ok := octalMask(set.Value)
	if !ok {
		return nil
	}
	set.Value = fmt.Sprintf("%03o", mask)
	return &set
}

// gecosUmasks returns the umask= entries in the GECOS fields of /etc/passwd,
// which pam_umask applies to those accounts.
func (r *umaskReader) gecosUmasks() []facts.Setting {
	var out []facts.Setting
	data, _ := r.readConf("/etc/passwd")
	line := 0
	for text := range strings.Lines(string(data)) {
		line++
		f := strings.Split(strings.TrimRight(text, "\n"), ":")
		if len(f) < 7 {
			continue
		}
		for entry := range strings.SplitSeq(f[4], ",") {
			if k, v, ok := strings.Cut(entry, "="); ok && strings.EqualFold(k, "umask") {
				mask, _ := octalMask(v) // without a number it is 0
				out = append(out, facts.Setting{Value: fmt.Sprintf("%03o", mask), Explicit: true, Source: fmt.Sprintf("/etc/passwd:%d (the GECOS field of %s)", line, f[0])})
			}
		}
	}
	return out
}

// octalMask reads a umask as strtol does in base 8: the digits at the start
// count, there must be one, and there can be a sign.
func octalMask(value string) (uint64, bool) {
	digits := strings.TrimLeft(value, asciiSpace)
	negative := strings.HasPrefix(digits, "-")
	if negative || strings.HasPrefix(digits, "+") {
		digits = digits[1:]
	}
	end := 0
	for end < len(digits) && digits[end] >= '0' && digits[end] <= '7' {
		end++
	}
	n, err := strconv.ParseUint(digits[:end], 8, 64)
	if negative {
		n = -n
	}
	return n & 0o777, err == nil
}

// permissive ranks a umask by what it leaves to the group and others, the
// permission to write first; -1 for one that is not a number.
func permissive(value string) int {
	n, err := strconv.ParseUint(value, 8, 64)
	if err != nil {
		return -1
	}
	return bits.OnesCount64(^n&0o022)*16 + bits.OnesCount64(^n&0o055)
}
