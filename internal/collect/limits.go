package collect

import (
	"bytes"
	"context"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Limits are the `limits` facts: what /etc/security/limits.conf and the *.conf files of limits.d say about an item, such as core, and whether logins get the
// limits.
type Limits struct {
	// Everyone has for each item (core, maxlogins) the last line for the domain * that sets the hard limit, "" and explicit false without one: the type is hard, or - when no line
	// before it sets the soft limit of a user or group, for whom pam_limits would leave out the hard one. A number, or "unlimited".
	Everyone map[string]facts.Setting `json:"everyone"`
	// Highest has for each item the highest value that any line sets, for whomever and of whatever type. For maxlogins a line for maxsyslogins counts too, as
	// pam_limits keeps one number for both, but not one for * before a line for * with maxlogins, which replaces it. A line without an item ("alice -") takes all limits
	// away from someone, which is "unlimited".
	Highest map[string]facts.Setting `json:"highest"`
	// Sessions has "pam_limits": "yes" when the PAM sessions of login and of the SSH server have pam_limits.so with these files, "no" when one lacks it.
	Sessions map[string]facts.Setting `json:"sessions"`
}

var limitItems = []string{"core", maxLogins}

const (
	limitsConf = "/etc/security/limits.conf"
	limitsDir  = "/etc/security/limits.d"
	unlimited  = "unlimited"

	maxLogins    = "maxlogins"
	maxSysLogins = "maxsyslogins"
)

var limitNumberRe = regexp.MustCompile(`^[0-9]{1,18}$`)

type limitsCollector struct{}

func (limitsCollector) Name() string          { return "limits" }
func (limitsCollector) Version() int          { return 1 }
func (limitsCollector) Access() engine.Access { return engine.AccessFilesystem }
func (limitsCollector) Type() reflect.Type    { return reflect.TypeFor[Limits]() }

func (limitsCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	l := &Limits{Everyone: map[string]facts.Setting{}, Highest: map[string]facts.Setting{}, Sessions: map[string]facts.Setting{}}
	f := engine.Facts{Value: l, Complete: true}
	for _, item := range limitItems {
		none := facts.Setting{Source: "no line of " + limitsConf + " or " + limitsDir + " limits " + item}
		l.Everyone[item], l.Highest[item] = none, none
	}
	files := []string{limitsConf}
	entries, err := h.FS.ReadDir(limitsDir)
	if err != nil && !hostfs.IsMissing(err) {
		f.Skipped = append(f.Skipped, err.Error())
	}
	for _, e := range entries { // sorted by name, as pam_limits reads them
		if name := e.Name(); strings.HasSuffix(name, ".conf") && name[0] != '.' {
			files = append(files, e.Path)
		}
	}
	before := &limitsBefore{soft: map[string]bool{}}
	for _, file := range files {
		data, err := h.FS.ReadFile(file)
		switch {
		case err == nil:
			l.add(file, data, before)
		case !hostfs.IsMissing(err):
			f.Skipped = append(f.Skipped, err.Error())
		}
	}
	if before.sysLogins.Explicit {
		l.higher(maxLogins, before.sysLogins)
	}
	if len(f.Skipped) > 0 {
		f.Unknown = append(f.Unknown, "everyone", "highest")
	}

	applied, unknown := limitedSessions(ctx, h)
	if unknown != "" {
		f.Unknown, f.Skipped = append(f.Unknown, "sessions.pam_limits"), append(f.Skipped, unknown)
	} else {
		l.Sessions["pam_limits"] = applied
	}
	return f, nil
}

// limitsBefore is what the lines so far, also those of earlier files, mean for the next ones.
type limitsBefore struct {
	soft      map[string]bool // items with a line that sets the soft limit of a user or group
	sysLogins facts.Setting   // the line for * with maxsyslogins, when none with maxlogins comes after it
}

// add reads the lines of a file as pam_limits does (compared with Linux-PAM 1.5.1): four words, of which the type, the item and the value can have capital letters.
func (l *Limits) add(file string, data []byte, before *limitsBefore) {
	n := 0
	for line := range bytes.Lines(data) {
		n++
		text, _, _ := strings.Cut(string(line), "#")
		words := fieldsASCII(text)
		source := file + ":" + strconv.Itoa(n)
		if len(words) == 2 && words[1][0] == '-' && words[0] != "*" {
			for _, item := range limitItems {
				l.higher(item, facts.Setting{Value: unlimited, Explicit: true, Source: source})
			}
			continue
		}
		if len(words) < 4 {
			continue
		}
		typ, item, value := strings.ToLower(words[1]), strings.ToLower(words[2]), strings.ToLower(words[3])
		logins := item == maxLogins || item == maxSysLogins // pam_limits takes any word for the type of these
		if !logins && (!slices.Contains(limitItems, item) || !slices.Contains([]string{"hard", "soft", "-"}, typ)) {
			continue
		}
		switch {
		case limitNumberRe.MatchString(value):
			if value = strings.TrimLeft(value, "0"); value == "" {
				value = "0"
			}
		case value == "-" || value == unlimited || value == "infinity" || limitNumberRe.MatchString(strings.TrimPrefix(value, "-")):
			value = unlimited
		default: // pam_limits passes over the line
			value = facts.Invalid("a value that is not shown")
		}
		s := facts.Setting{Value: value, Explicit: true, Source: source}
		everyone := words[0] == "*"
		if logins && everyone {
			before.sysLogins = facts.Setting{}
		}
		if item == maxSysLogins {
			if everyone {
				before.sysLogins = s
			} else {
				l.higher(maxLogins, s)
			}
			continue
		}
		// For the type -, pam_limits sets the soft limit first, and leaves out the hard one when a line for a user or group has already set that user's soft limit.
		// maxlogins is one limit whatever the type is, and a line for * never changes the one of a user or group.
		switch {
		case !everyone:
			before.soft[item] = before.soft[item] || typ != "hard" && item != maxLogins
		case typ == "hard" || typ == "-" && !before.soft[item]:
			l.Everyone[item] = s
		}
		l.higher(item, s)
	}
}

// higher keeps the higher of two limits. One that is no number is higher than any.
func (l *Limits) higher(item string, s facts.Setting) {
	number := func(value string) (int64, bool) {
		n, err := strconv.ParseInt(value, 10, 64)
		return n, err == nil
	}
	had := l.Highest[item]
	old, isNumber := number(had.Value)
	if n, ok := number(s.Value); !had.Explicit || isNumber && (!ok || n > old) {
		l.Highest[item] = s
	}
}

// mayEnd reports whether a line with this control can end a stack, or jump over others, when its module succeeds.
func mayEnd(control string) bool {
	return control == "sufficient" || pamJumpRe.MatchString(control)
}

var pamJumpRe = regexp.MustCompile(`=(?:[1-9][0-9]*|done)\b`)

// limitedSessions looks for pam_limits in the session stacks of login and of the SSH server.
func limitedSessions(ctx context.Context, h *hostfs.Host) (applied facts.Setting, unknown string) {
	servers, all := sshdPAMServices(ctx, h)
	applied = facts.Setting{Value: "no", Explicit: true, Source: "there is no PAM service for logins"}
	for _, service := range append([]string{"login"}, servers...) {
		r := newPAMReader(ctx, h)
		if _, err := h.FS.Stat(r.serviceFile(service)); hostfs.IsMissing(err) {
			continue // such logins get the service "other", which refuses them
		}
		rules, err := r.stack(service, "session")
		switch {
		case err != nil:
			return facts.Setting{}, err.Error()
		case r.absent:
			continue
		}
		i := slices.IndexFunc(rules, func(rule PAMRule) bool {
			return rule.Type == "session" && !rule.foreign && !rule.missing() && rule.Module == "pam_limits.so" &&
				!slices.ContainsFunc(rule.Args, func(a string) bool { return strings.HasPrefix(a, "conf=") })
		})
		other := slices.IndexFunc(rules, func(rule PAMRule) bool {
			return rule.Type == "session" && rule.foreign && rule.Module == "pam_limits.so"
		})
		switch {
		case i >= 0 && slices.ContainsFunc(rules[:i], func(rule PAMRule) bool { return rule.Type == "session" && mayEnd(rule.Control) }):
			return facts.Setting{}, rules[i].Source + ": whether the sessions get to this line depends on the ones before it"
		case i >= 0 && r.odd["session"] != "":
			return facts.Setting{}, r.odd["session"]
		case i >= 0:
			applied = facts.Setting{Value: "yes", Explicit: true, Source: rules[i].Source}
		case len(r.skipped) > 0:
			return facts.Setting{}, r.skipped[0]
		case other >= 0:
			return facts.Setting{}, rules[other].badPath()
		default:
			return facts.Setting{Value: "no", Explicit: true, Source: r.serviceFile(service) + ": the sessions have no pam_limits.so that reads " + limitsConf}, ""
		}
	}
	if !all {
		return facts.Setting{}, "which PAM service the SSH server uses is not known"
	}
	return applied, ""
}
