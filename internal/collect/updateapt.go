package collect

import (
	"cmp"
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file decides whether unattended-upgrades can install security updates with the configuration of apt it has, as
// /usr/bin/unattended-upgrade reads it: the origins it may install from, the packages it must leave alone and the days
// it runs on.

const (
	uuOrigins   = "Unattended-Upgrade::Allowed-Origins"
	uuPatterns  = "Unattended-Upgrade::Origins-Pattern"
	uuBlacklist = "Unattended-Upgrade::Package-Blacklist"
	uuWhitelist = "Unattended-Upgrade::Package-Whitelist"
	uuStrict    = "Unattended-Upgrade::Package-Whitelist-Strict"
	uuDays      = "Unattended-Upgrade::Update-Days"
	uuShutdown  = "Unattended-Upgrade::InstallOnShutdown"
)

// verdict is an answer that may not be known.
type verdict int

const (
	no verdict = iota
	maybe
	yes
)

// aptArchive is what the Release file of an archive says of it: what an origin of unattended-upgrades is compared with.
type aptArchive struct {
	origin, label string
	// suites are those it may have: the suite of a Debian release changes when the next one comes out.
	suites   []string
	codename string
}

// securityArchives are the archives that have the security updates of a distribution, nil when they are not known. On
// Ubuntu the updates are in both: what goes to -security is copied to -updates.
func securityArchives(os hostfs.OS) (distroID string, archives []aptArchive) {
	if os.Codename == "" {
		return "", nil
	}
	switch os.ID {
	case "ubuntu":
		return "Ubuntu", []aptArchive{
			{"Ubuntu", "Ubuntu", []string{os.Codename + "-security"}, os.Codename},
			{"Ubuntu", "Ubuntu", []string{os.Codename + "-updates"}, os.Codename},
		}
	case "debian":
		if os.VersionKnown && os.VersionMajor < 11 { // <codename>/updates before bullseye
			return "Debian", []aptArchive{{"Debian", "Debian-Security", []string{"stable", "oldstable", "oldoldstable"}, os.Codename}}
		}
		return "Debian", []aptArchive{{"Debian", "Debian-Security",
			[]string{"testing-security", "stable-security", "oldstable-security", "oldoldstable-security"}, os.Codename + "-security"}}
	}
	return "", nil
}

// unattendedProblem says why unattended-upgrades installs no security updates, "" when nothing in the configuration
// prevents it. The error says why it is not known. Neither shows text of the configuration, only where it is.
func unattendedProblem(ctx context.Context, h *hostfs.Host, conf *aptItem) (problem string, err error) {
	if problem = daysProblem(conf); problem != "" {
		return problem, nil
	}
	problem, err = originsProblem(h, conf)
	if problem != "" {
		return problem, nil
	}
	problem, err2 := packagesProblem(ctx, h, conf)
	if problem != "" {
		return problem, nil
	}
	return "", cmp.Or(err, err2)
}

// originsProblem judges the origins: Allowed-Origins ("<origin>:<suite>") and Origins-Pattern ("origin=...,label=...").
func originsProblem(h *hostfs.Host, conf *aptItem) (string, error) {
	legacy, patterns := conf.list(uuOrigins), conf.list(uuPatterns)
	if len(legacy)+len(patterns) == 0 {
		return "unattended-upgrades has no origin to install from: " + uuOrigins + " and " + uuPatterns + " are empty", nil
	}
	// The error of an unknown OS is not one of this collector: the scan says it.
	os, _ := hostfs.DetectOS(h.FS)
	distroID, archives := securityArchives(os)
	vars := map[string]string{"distro_id": distroID, "distro_codename": os.Codename}

	var entries [][]aptToken
	var broken error
	for _, item := range legacy {
		tokens, ok := legacyOrigin(item.value, vars)
		if !ok {
			return "unattended-upgrades stops with an error at the origin of " + item.source, nil
		}
		entries = append(entries, tokens)
	}
	for _, item := range patterns {
		value, ok := aptSubstitute(item.value, vars)
		if !ok {
			return "unattended-upgrades stops with an error at the origin of " + item.source, nil
		}
		tokens, ok := patternOrigin(value)
		if !ok {
			// It stops when it compares an archive with this entry, which an entry before it may spare it.
			broken = undecided(item.source + ": unattended-upgrades cannot read this origin, and stops with an error when it comes to it")
			continue
		}
		entries = append(entries, tokens)
	}
	if broken != nil {
		return "", broken
	}
	if archives == nil {
		return "", undecided(fmt.Sprintf("which origin has the security updates of this distribution (%q) is not known; `unattended-upgrade --dry-run --debug` shows what it installs", os.ID))
	}
	best := no
	for _, tokens := range entries {
		for _, a := range archives {
			best = max(best, a.matches(tokens))
		}
	}
	switch best {
	case yes:
		return "", nil
	case no:
		return fmt.Sprintf("no origin of unattended-upgrades is the archive with the security updates of %s %s", distroID, os.Codename), nil
	default:
		return "", undecided("whether an origin of unattended-upgrades is the security archive cannot be told from its configuration (a site=, or an archive= whose name changes with the next release)")
	}
}

// aptToken is one condition of an origin: what it compares, and the pattern.
type aptToken struct{ what, pattern string }

// legacyOrigin reads an entry of Allowed-Origins: two parts around a colon ("\:" is part of one), or else two words.
func legacyOrigin(s string, vars map[string]string) ([]aptToken, bool) {
	const colon = "\x01"
	parts := strings.Split(strings.ReplaceAll(s, `\:`, colon), ":")
	if len(parts) == 1 {
		parts = strings.Fields(s)
	}
	if len(parts) != 2 {
		return nil, false
	}
	origin, ok1 := aptSubstitute(strings.ReplaceAll(parts[0], colon, ":"), vars)
	suite, ok2 := aptSubstitute(strings.ReplaceAll(parts[1], colon, `\:`), vars)
	return []aptToken{{"o", strings.TrimSpace(origin)}, {"a", strings.TrimSpace(suite)}}, ok1 && ok2
}

// patternOrigin reads an entry of Origins-Pattern. An empty one matches nothing.
func patternOrigin(s string) ([]aptToken, bool) {
	if s = strings.TrimSpace(s); s == "" {
		return nil, true
	}
	const comma = "\x01"
	var out []aptToken
	for t := range strings.SplitSeq(strings.ReplaceAll(s, `\,`, comma), ",") {
		what, pattern, ok := strings.Cut(strings.ReplaceAll(t, comma, ","), "=")
		what = strings.TrimSpace(what)
		if !ok || strings.Contains(pattern, "=") || !slices.Contains([]string{"o", "origin", "l", "label", "a", "suite", "archive", "c", "component", "site", "n", "codename"}, what) {
			return nil, false
		}
		out = append(out, aptToken{what, strings.TrimSpace(pattern)})
	}
	return out, true
}

var aptVariable = regexp.MustCompile(`\$(\$|[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|)`)

// aptSubstitute fills in ${distro_id} and ${distro_codename} as Python's string.Template does; ok is false for a variable
// that is not one of them, an error of unattended-upgrades.
func aptSubstitute(s string, vars map[string]string) (string, bool) {
	ok := true
	out := aptVariable.ReplaceAllStringFunc(s, func(m string) string {
		name := strings.Trim(m[1:], "{}")
		if name == "$" {
			return "$"
		}
		v, known := vars[name]
		ok = ok && known
		return v
	})
	return out, ok
}

// matches compares an archive with the conditions of an origin, which all have to hold.
func (a aptArchive) matches(tokens []aptToken) verdict {
	if len(tokens) == 0 {
		return no
	}
	result := yes
	for _, t := range tokens {
		v := maybe // site: which mirror has the archive is not in this configuration
		switch t.what {
		case "o", "origin":
			v = matchesAll(t.pattern, a.origin)
		case "l", "label":
			v = matchesAll(t.pattern, a.label)
		case "a", "suite", "archive":
			v = matchesAll(t.pattern, a.suites...)
		case "n", "codename":
			v = matchesAll(t.pattern, a.codename)
		case "c", "component":
			v = matchesAll(t.pattern, "main")
		case "site":
			if t.pattern == "*" {
				v = yes
			}
		}
		result = min(result, v)
	}
	return result
}

// globDialect finds what path.Match reads in another way than fnmatch, of C or of Python: \ and [^ (which those two do not agree
// on either), a ] that is the first of a set, and [:alpha:].
var globDialect = regexp.MustCompile(`\\|\[\^|\[!?\]|\[!?\[:`)

// matchesAll says whether a pattern of a shell matches all of the values (yes), none (no) or some (maybe).
func matchesAll(pattern string, values ...string) verdict {
	if globDialect.MatchString(pattern) {
		return maybe
	}
	n := 0
	for _, v := range values {
		ok, err := path.Match(strings.ReplaceAll(pattern, "[!", "[^"), v)
		if err != nil {
			return maybe
		}
		if ok {
			n++
		}
	}
	switch n {
	case 0:
		return no
	case len(values):
		return yes
	}
	return maybe
}

// maxUpdatePatterns is how many patterns are compared with every installed package.
const maxUpdatePatterns = 1000

// packagesProblem reports that every installed package is left alone: excluded by name (Package-Blacklist, or a strict
// Package-Whitelist without it) or on hold (apt-mark hold).
func packagesProblem(ctx context.Context, h *hostfs.Host, conf *aptItem) (string, error) {
	excluded, err := pythonPatterns(conf.list(uuBlacklist))
	if err != nil {
		return "", err
	}
	if excluded.broken != "" {
		return "unattended-upgrades stops with an error at the pattern of " + excluded.broken, nil
	}
	data, err := readBig(h.FS, dpkgStatus)
	if hostfs.IsMissing(err) {
		return "", nil // the packages facts say so
	}
	if err != nil {
		return "", err
	}
	entries, err := parseDpkg(dpkgStatus, data)
	if err != nil {
		return "", err
	}
	var only patterns
	if conf.bool(uuStrict, false) || whitelistCounts(entries) {
		if only, err = pythonPatterns(conf.list(uuWhitelist)); err != nil {
			return "", err
		}
		if only.broken != "" {
			return "unattended-upgrades stops with an error at the pattern of " + only.broken, nil
		}
	}
	installed, held := 0, 0
	for _, e := range entries {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		status := strings.Fields(e.status)
		if len(status) != 3 || status[2] == "not-installed" || status[2] == "config-files" {
			continue
		}
		installed++
		switch {
		case status[0] == "hold":
			held++
		case excluded.match(e.name) || len(only.list) > 0 && !only.match(e.name):
		default:
			return "", nil // this one can be updated
		}
	}
	switch installed {
	case 0:
		return "", nil
	case held:
		return "every installed package is on hold (apt-mark showhold)", nil
	}
	where := []string{}
	if len(excluded.list) > 0 {
		where = append(where, "Package-Blacklist, "+excluded.first)
	}
	if len(only.list) > 0 {
		where = append(where, "Package-Whitelist, "+only.first)
	}
	return "every installed package is excluded from unattended-upgrades or on hold (" + strings.Join(where, "; ") + ")", nil
}

// whitelistCounts reports whether the installed unattended-upgrades leaves alone what a Package-Whitelist that is not strict
// does not name (but for the dependencies of what it names): versions 1.16 to 2.13 ignore such a list.
func whitelistCounts(entries []dpkgEntry) bool {
	i := slices.IndexFunc(entries, func(e dpkgEntry) bool { return e.name == "unattended-upgrades" })
	if i < 0 {
		return false
	}
	m := majorMinor.FindStringSubmatch(entries[i].version)
	if m == nil {
		return false
	}
	major, err1 := strconv.Atoi(m[1])
	minor, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return false
	}
	v := []int{major, minor}
	return slices.Compare(v, []int{1, 16}) < 0 || slices.Compare(v, []int{2, 14}) >= 0
}

var majorMinor = regexp.MustCompile(`^(?:\d+:)?(\d+)\.(\d+)`)

// patterns are regular expressions that match the start of a name.
type patterns struct {
	list   []*regexp.Regexp
	first  string // where the first one is
	broken string // where one is that Python refuses
}

func (p patterns) match(name string) bool {
	return slices.ContainsFunc(p.list, func(re *regexp.Regexp) bool { return re.MatchString(name) })
}

// goPattern finds the syntax that Go has and Python does not, or reads in another way.
var goPattern = regexp.MustCompile(`\\[QEpPCz]|\\x\{|\[:|\(\?[a-z]*[U-]`)

// pythonPatterns compiles patterns that unattended-upgrades gives to re.match. The syntax of Go has less than that of
// Python, so one that does not compile is not known to be wrong, but for the common mistake of a shell's "*".
func pythonPatterns(items []*aptItem) (patterns, error) {
	var p patterns
	if len(items) > maxUpdatePatterns {
		return p, undecided("unattended-upgrades has too many patterns of packages")
	}
	for _, i := range items {
		p.first = cmp.Or(p.first, i.source)
		re, err := regexp.Compile("^(?:" + i.value + ")")
		if err != nil && (strings.HasPrefix(i.value, "*") || strings.HasPrefix(i.value, "+") || strings.HasPrefix(i.value, "?")) {
			return patterns{broken: i.source}, nil
		}
		if err != nil || goPattern.MatchString(i.value) {
			return p, undecided(i.source + ": this pattern of packages is not read")
		}
		p.list = append(p.list, re)
	}
	return p, nil
}

// daysProblem judges Update-Days: the days of the week in English, whatever the language of the system is (Mon, Monday), or
// as a number from 0 (Sunday) to 6.
func daysProblem(conf *aptItem) string {
	days := conf.list(uuDays)
	if len(days) == 0 || slices.ContainsFunc(days, func(d *aptItem) bool { return slices.Contains(weekDays, d.value) }) {
		return ""
	}
	return "unattended-upgrades never runs: " + uuDays + " has no day of the week (Mon, Monday or 1; " + days[0].source + ")"
}

var weekDays = []string{
	"0", "1", "2", "3", "4", "5", "6", "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat",
	"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday",
}
