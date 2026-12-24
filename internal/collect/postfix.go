package collect

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Postfix is the `postfix` facts: /etc/postfix/main.cf.
type Postfix struct {
	// Present is false when /etc/postfix/main.cf does not exist.
	Present bool `json:"present"`
	// Settings are the parameters set in main.cf (the last assignment wins,
	// as in Postfix) and the defaults of the ones the checks read.
	Settings map[string]facts.Setting `json:"settings"`
	// RelayProblems say why the configuration lets anyone relay mail
	// through the server, one sentence each; empty when it does not.
	RelayProblems []string `json:"relay_problems"`
}

const postfixMainCF = "/etc/postfix/main.cf"

// postfixParams are the only parameters kept: main.cf can hold credentials
// (smtp_sasl_password_maps = static:user:secret), so nothing else leaves the
// parser.
var postfixParams = []string{"disable_vrfy_command", "mynetworks", "smtpd_relay_restrictions", "smtpd_recipient_restrictions"}

// postfixOverridden are the parameters that a "-o" of master.cf may not change
// without the checks saying so: relay_domains can hold the address of a
// database, so it is read and not kept, and the names of smtpd_restriction_classes
// decide what the restriction lists do.
var postfixOverridden = append(slices.Clone(postfixParams), "relay_domains", "smtpd_restriction_classes")

// postfixDefaults are the defaults of the parameters the checks read
// (postconf(5)): VRFY is allowed unless disabled.
var postfixDefaults = map[string]string{"disable_vrfy_command": "no"}

const (
	postfixMasterCF  = "/etc/postfix/master.cf"
	postfixMaxExpand = 16 << 10 // bytes of a macro-expanded value
)

type postfixCollector struct{}

func (postfixCollector) Name() string          { return "postfix" }
func (postfixCollector) Version() int          { return 2 }
func (postfixCollector) Access() engine.Access { return engine.AccessFilesystem }
func (postfixCollector) Type() reflect.Type    { return reflect.TypeFor[Postfix]() }

func (postfixCollector) Collect(_ context.Context, h *hostfs.Host) (engine.Facts, error) {
	p := &Postfix{Settings: map[string]facts.Setting{}, RelayProblems: []string{}}
	data, err := h.FS.ReadFile(postfixMainCF)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return engine.Facts{Value: p, Complete: true}, nil
	case err != nil:
		return engine.Facts{}, err
	}
	p.Present = true
	conf := parsePostfix(data, p.Settings)
	for name, def := range postfixDefaults {
		if _, ok := p.Settings[name]; !ok {
			p.Settings[name] = facts.Setting{Value: def, Source: "default (postconf(5))"}
		}
	}
	var skipped, unknown, partial []string
	if p.RelayProblems, unknown = postfixRelayProblems(h.FS, conf); len(unknown) > 0 {
		partial = []string{"relay_problems"} // the other facts do not depend on it
	}
	// A "-o name=value" in master.cf overrides main.cf for one service: the
	// checks only read main.cf, so say what they cannot see.
	if master, err := h.FS.ReadFile(postfixMasterCF); err == nil {
		skipped = postfixOverrides(master, conf)
	} else if !errors.Is(err, fs.ErrNotExist) {
		skipped = append(skipped, fmt.Sprintf("%s: %v", postfixMasterCF, err))
	}
	return engine.Facts{Value: p, Complete: len(skipped) == 0, Partial: partial, Skipped: append(skipped, unknown...)}, nil
}

// postfixOption is the option of a service in master.cf that sets a parameter:
// "-o", with flags that take no value before it, and the assignment after it or
// as the next argument.
var postfixOption = regexp.MustCompile(`^-[cdDlSuvVz]*o(.*)$`)

// postfixReference is a parameter that a value names: $name, ${name}, $(name),
// and ${name?value} and the like.
var postfixReference = regexp.MustCompile(`\$[{(]?\s*([A-Za-z_0-9]+)`)

// with returns the parameters and those that their values name, directly or
// through others.
func (c postfixMain) with(params ...string) map[string]bool {
	all := map[string]bool{}
	queue := slices.Clone(params)
	for i := 0; i < len(queue); i++ {
		if all[queue[i]] {
			continue
		}
		all[queue[i]] = true
		for _, m := range postfixReference.FindAllStringSubmatch(c.raw[queue[i]], -1) {
			queue = append(queue, m[1])
		}
	}
	return all
}

// postfixOverrides lists the "-o name=value" options of master.cf that change a
// parameter the checks read, or one that its value in main.cf names, also written
// as "-o { name = value }" (Postfix 3.0).
func postfixOverrides(data []byte, conf postfixMain) []string {
	watched := map[string]bool{} // of a service that is neither of these
	for _, name := range postfixOverridden {
		watched[name] = true
	}
	watchedOf := map[string]map[string]bool{
		"smtpd":           conf.with(slices.DeleteFunc(slices.Clone(postfixOverridden), func(p string) bool { return p == "relay_domains" })...),
		"trivial-rewrite": conf.with("relay_domains"), // smtpd asks it for the relay domains
	}
	var out []string
	var lines [][]string // with the lines that continue them
	var first []int
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), hostfs.MaxReadSize+1) // any line of a file that was read
	for n := 1; sc.Scan(); n++ {
		text := sc.Text()
		trimmed := strings.TrimSpace(text)
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
			continue
		case (text[0] == ' ' || text[0] == '\t') && len(lines) > 0:
			lines[len(lines)-1] = append(lines[len(lines)-1], trimmed)
		default:
			lines = append(lines, []string{trimmed})
			first = append(first, n)
		}
	}
	for i, l := range lines {
		f := postfixFields(strings.Join(l, " "))
		changes := watched
		if len(f) > 7 && watchedOf[f[7]] != nil {
			changes = watchedOf[f[7]]
		}
		for j := 0; j < len(f); j++ {
			m := postfixOption.FindStringSubmatch(f[j])
			if m == nil {
				continue
			}
			assignment := m[1]
			if assignment == "" && j+1 < len(f) {
				j++
				assignment = f[j]
			}
			name, _, _ := strings.Cut(strings.TrimPrefix(assignment, "{"), "=")
			if name = strings.TrimSpace(name); changes[name] {
				if len(out) == postfixMaxProblems {
					return append(out, postfixMasterCF+": more options override parameters")
				}
				out = append(out, fmt.Sprintf("%s:%d: the %s service overrides %s", postfixMasterCF, first[i], f[0], name))
			}
		}
	}
	return out
}

// postfixMain is what main.cf sets: the values as written, and their lines.
type postfixMain struct {
	raw  map[string]string
	line map[string]int
}

// get returns the value of a parameter with its macros expanded, and its source.
func (c postfixMain) get(name string) (value, source string, set bool) {
	v, set := c.raw[name]
	return expandPostfix(v, c.raw), fmt.Sprintf("%s:%d", postfixMainCF, c.line[name]), set
}

// parsePostfix reads main.cf: "name = value" lines, a line starting with
// white space continues the one before, a line whose first non-blank character
// is "#" is a comment. It records the parameters the checks read (the last
// assignment wins).
func parsePostfix(data []byte, settings map[string]facts.Setting) postfixMain {
	conf := postfixMain{raw: map[string]string{}, line: map[string]int{}}
	type entry struct {
		name  string
		value []string // with the lines that continue it
		line  int
	}
	var entries []entry
	continues := false // the line before was an assignment
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), hostfs.MaxReadSize+1) // any line of a file that was read
	for line := 1; sc.Scan(); line++ {
		text := sc.Text()
		trimmed := strings.TrimSpace(text)
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
			continue // blank, or a comment line
		case (text[0] == ' ' || text[0] == '\t') && continues:
			e := &entries[len(entries)-1]
			e.value = append(e.value, trimmed)
			continue
		}
		name, value, ok := strings.Cut(text, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			continues = false // a line that is no assignment ends the one before
			continue
		}
		entries = append(entries, entry{name, []string{strings.TrimSpace(value)}, line})
		continues = true
	}
	for _, e := range entries {
		value := strings.TrimSpace(strings.Join(e.value, " "))
		conf.raw[e.name], conf.line[e.name] = value, e.line
		if slices.Contains(postfixParams, e.name) {
			settings[e.name] = facts.Setting{Value: value, Explicit: true, Source: fmt.Sprintf("%s:%d", postfixMainCF, e.line)}
		}
	}
	if v, ok := settings["disable_vrfy_command"]; ok {
		v.Value = postfixBool(expandPostfix(v.Value, conf.raw))
		settings["disable_vrfy_command"] = v
	}
	return conf
}

// postfixBool normalizes a Postfix boolean (yes, no, on, off, true, false, 1, 0,
// in any case) to yes or no; anything else is left as it is.
func postfixBool(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "on", "true", "1":
		return "yes"
	case "no", "off", "false", "0":
		return "no"
	}
	return v
}

var postfixMacro = regexp.MustCompile(`\$(?:\{([A-Za-z_0-9]+)\}|\(([A-Za-z_0-9]+)\)|([A-Za-z_0-9]+))`)

// postfixMacroDefaults are the defaults of the parameters that name a file or a
// table in the values the checks read ("$config_directory/networks").
var postfixMacroDefaults = map[string]string{"config_directory": "/etc/postfix", "default_database_type": "hash"}

// expandPostfix replaces $name, ${name} and $(name) by the value of a parameter
// set in main.cf; a reference to one that is not set stays as written. The result is
// bounded: a value that refers to itself stops growing at postfixMaxExpand.
func expandPostfix(v string, raw map[string]string) string {
	budget := postfixMaxExpand
	var expand func(string, int) string
	expand = func(v string, depth int) string {
		if depth == 0 || budget <= 0 {
			return v
		}
		return postfixMacro.ReplaceAllStringFunc(v, func(m string) string {
			name := strings.Trim(m, "${}()")
			val, ok := raw[name]
			if !ok {
				val, ok = postfixMacroDefaults[name]
			}
			if !ok || budget <= 0 {
				return m
			}
			budget -= len(val)
			return expand(val, depth-1)
		})
	}
	return expand(v, 5)
}

// postfixFields splits a list of main.cf, or a line of master.cf, at white space
// and commas; "{ ... }" is one field, with what is in it.
func postfixFields(v string) []string {
	var out []string
	start, depth := -1, 0
	for i := range len(v) {
		if depth == 0 && strings.IndexByte(" ,\t\r\n", v[i]) >= 0 {
			if start >= 0 {
				out, start = append(out, v[start:i]), -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
		switch {
		case v[i] == '{':
			depth++
		case v[i] == '}' && depth > 0:
			depth--
		}
	}
	if start >= 0 {
		out = append(out, v[start:])
	}
	return out
}

// postfixWideNetwork reports whether a pattern of mynetworks, or of a cidr
// table, matches every address or so many that the server is as open
// (0.0.0.0/1, 2000::/3).
func postfixWideNetwork(pattern string) bool {
	return hostfs.WideNetwork(strings.NewReplacer("[", "", "]", "").Replace(pattern))
}

const (
	postfixMaxFiles    = 50 // files that one match list may name
	postfixMaxNesting  = 5  // of files that name other files
	postfixMaxProblems = 20 // what is said about one parameter, or about master.cf
)

// postfixMatchList looks for what makes a list of patterns match everything:
// mynetworks (addresses) or relay_domains (domains). A pattern is a network or a
// domain, "/file" with more patterns, or a "type:name" table (postconf(5)).
type postfixMatchList struct {
	fsys      hostfs.FS
	param     string
	addresses bool // the list is of addresses, not of domains
	raw       map[string]string
	files     int
	// everything is the first line that matches everything, or with part a large
	// part of all addresses; unknown says what could not be judged. Neither quotes a file: main.cf may name one that is no list
	// of patterns, with a secret in it.
	everything string
	part       bool
	unknown    []string
}

// matchesEverything notes a line that matches everything, or a large part of it.
func (l *postfixMatchList) matchesEverything(source string, part bool) {
	if l.everything == "" || l.part && !part {
		l.everything, l.part = source, part
	}
}

// matchesNetwork notes a line with a wide network.
func (l *postfixMatchList) matchesNetwork(network, source string) {
	l.matchesEverything(source, !strings.HasSuffix(strings.TrimRight(network, "0"), "/"))
}

// cannotJudge says why; what it says must not hold a part of a pattern.
func (l *postfixMatchList) cannotJudge(format string, args ...any) {
	if len(l.unknown) > postfixMaxProblems {
		return // a file can have any number of them
	}
	msg := l.param + " " + fmt.Sprintf(format, args...)
	if slices.Contains(l.unknown, msg) {
		return
	}
	if len(l.unknown) == postfixMaxProblems {
		msg = l.param + " has more that cannot be followed"
	}
	l.unknown = append(l.unknown, msg)
}

// read looks at one line of patterns. "!" before a pattern excludes what it
// matches, before a file what all of it matches.
func (l *postfixMatchList) read(list, source string, excluded bool, nesting int) {
	for _, tok := range postfixFields(list) {
		if tok[0] == '#' {
			return // Postfix warns, and ignores the rest of the line
		}
		not := excluded
		for strings.HasPrefix(tok, "!") {
			tok, not = tok[1:], !not
		}
		switch {
		case unknownPostfixMacro(tok, l.raw), strings.HasPrefix(tok, "{"):
			l.cannotJudge("has a value that cannot be followed (%s)", source)
		case strings.HasPrefix(tok, "/"):
			l.readFile(tok, source, not, nesting)
		case not: // what is excluded makes the list match less
		case !strings.HasPrefix(tok, "[") && strings.Contains(tok, ":"):
			l.table(tok, source)
		case l.addresses && postfixWideNetwork(tok):
			l.matchesNetwork(tok, source)
		}
	}
}

// unknownPostfixMacro reports whether a macro is left in a pattern or in a
// restriction that decides what it does. One that stands for a parameter main.cf
// does not set, or a part of a domain ("localhost.$mydomain"), does not: no
// default matches everything.
func unknownPostfixMacro(tok string, raw map[string]string) bool {
	if !strings.Contains(tok, "$") {
		return false
	}
	for _, m := range postfixMacro.FindAllString(tok, -1) {
		if _, set := raw[strings.Trim(m, "${}()")]; set {
			return true // the expansion ended before it
		}
	}
	return strings.ContainsAny(postfixMacro.ReplaceAllString(tok, ""), "$/:{(")
}

// readFailure is why a file could not be read, without its name.
func readFailure(err error) error {
	if pe, ok := errors.AsType[*fs.PathError](err); ok {
		return pe.Err
	}
	return errors.New("read error")
}

func (l *postfixMatchList) readFile(name, source string, excluded bool, nesting int) {
	if l.files++; nesting >= postfixMaxNesting || l.files > postfixMaxFiles {
		l.cannotJudge("names too many files (%s)", source)
		return
	}
	name = path.Clean(name)
	data, err := l.fsys.ReadFile(name)
	if err != nil {
		l.cannotJudge("names a file that cannot be read (%s): %v", source, readFailure(err))
		return
	}
	n := 0
	for line := range strings.Lines(string(data)) {
		if n++; !strings.HasPrefix(line, "#") {
			l.read(line, fmt.Sprintf("%s:%d", name, n), excluded, nesting+1)
		}
	}
}

// table judges a "type:name" table: an address or a domain that the table has
// matches, whatever value it has there.
func (l *postfixMatchList) table(tok, source string) {
	for strings.HasPrefix(tok, "proxy:") { // the same table, read by another process
		tok = strings.TrimPrefix(tok, "proxy:")
	}
	kind, name, _ := strings.Cut(tok, ":")
	switch {
	case kind == "static":
		l.matchesEverything(source, false)
	case slices.Contains([]string{"hash", "btree", "lmdb", "cdb", "dbm", "sdbm", "texthash", "inline"}, kind):
		// Exact keys: a list of addresses or domains, however long.
	case kind == "cidr" && l.addresses && strings.HasPrefix(name, "/"):
		l.cidrTable(path.Clean(name), source)
	case slices.Contains(postfixTableTypes, kind):
		l.cannotJudge("has a %s table, which is not followed (%s)", kind, source)
	default:
		l.cannotJudge("has a table that is not followed (%s)", source)
	}
}

// postfixTableTypes are the other types of tables (DATABASE_README), whose names
// may be shown.
var postfixTableTypes = []string{
	"cidr", "environ", "fail", "internal", "ldap", "memcache", "mongodb", "mysql", "netinfo", "nis", "nisplus", "pcre", "pgsql",
	"pipemap", "randmap", "regexp", "socketmap", "sqlite", "tcp", "unionmap", "unix",
}

// cidrTable looks for a pattern that matches everything in a cidr_table(5).
func (l *postfixMatchList) cidrTable(name, source string) {
	data, err := l.fsys.ReadFile(name)
	if err != nil {
		l.cannotJudge("has a cidr table that cannot be read (%s): %v", source, readFailure(err))
		return
	}
	n, conditions := 0, 0
	for line := range strings.Lines(string(data)) {
		n++
		f := strings.Fields(line)
		if len(f) == 0 || f[0][0] == '#' || line[0] == ' ' || line[0] == '\t' {
			continue // blank, a comment, or the rest of the value before it
		}
		switch at := fmt.Sprintf("%s:%d", name, n); {
		case strings.EqualFold(f[0], "if"):
			conditions++
		case strings.EqualFold(f[0], "endif"):
			conditions = max(0, conditions-1)
		case strings.HasPrefix(f[0], "!"):
			l.cannotJudge("has a cidr table with a pattern that is not followed (%s)", at)
		case !postfixWideNetwork(f[0]):
		case conditions > 0:
			l.cannotJudge("has a cidr table with a condition that is not followed (%s)", at)
		default:
			l.matchesNetwork(f[0], at)
		}
	}
}

// postfixDecision is what a restriction list does with mail for any destination.
type postfixDecision int

const (
	postfixRefuses postfixDecision = iota
	postfixUndecided
	postfixPermits
)

// postfixDecides follows a restriction list. Restrictions are tried in order; a list that reaches its
// end without a decision permits (the implicit default), so only a refusal of
// unauthorized destinations (reject_unauth_destination, defer_unauth_destination)
// or a bare reject or defer first makes it safe, and a bare permit first opens it.
// With anyDestination, every destination is authorized: those refusals refuse
// nothing, and permit_auth_destination permits. A restriction class is not followed.
func postfixDecides(list string, raw map[string]string, anyDestination bool) postfixDecision {
	// Also the names in a macro that is not followed: ${x?name}.
	classes := strings.FieldsFunc(expandPostfix(raw["smtpd_restriction_classes"], raw), func(r rune) bool {
		return strings.ContainsRune(" ,\t\r\n${}()?:<>=!", r)
	})
	// After warn_if_reject a refusal is only logged. It counts for the authorized
	// destinations only: smtpd does not run without a real refusal of the others.
	warn := false
	for _, tok := range postfixFields(list) {
		if strings.Contains(tok, "$") {
			// What is left may stand for a restriction, unless it is the name
			// of a table or of a service ("hash:$data_directory/clients").
			rest := postfixMacro.ReplaceAllString(tok, "")
			before, _, _ := strings.Cut(rest, "$")
			if unknownPostfixMacro(tok, raw) && !strings.ContainsAny(before, ":/") {
				return postfixUndecided
			}
			tok = rest // a parameter that is not set, mostly
		}
		warned := warn
		switch warn = false; strings.ToLower(tok) {
		case "warn_if_reject":
			warn = true
		case "reject_unauth_destination", "defer_unauth_destination":
			if !anyDestination {
				return postfixRefuses
			}
		case "permit_auth_destination":
			if anyDestination {
				return postfixPermits
			}
		case "reject", "defer", "reject_all", "defer_all":
			if !warned || !anyDestination {
				return postfixRefuses
			}
		case "permit":
			return postfixPermits
		default:
			if slices.Contains(classes, tok) {
				return postfixUndecided
			}
		}
	}
	return postfixPermits
}

// postfixRelayProblems says why mail can be relayed by anyone, and what could
// not be judged. The defaults are safe (Postfix 2.10 and later:
// smtpd_relay_restrictions ends with defer_unauth_destination, mynetworks is the
// host or its subnet, and relay_domains is empty), so only what main.cf sets can
// make the server an open relay.
func postfixRelayProblems(fsys hostfs.FS, conf postfixMain) (problems, unknown []string) {
	problems = []string{}
	matches := func(param string, addresses bool) *postfixMatchList {
		l := &postfixMatchList{fsys: fsys, param: param, addresses: addresses, raw: conf.raw}
		if list, source, set := conf.get(param); set {
			l.read(list, source, false, 0)
		}
		unknown = append(unknown, l.unknown...)
		return l
	}
	switch l := matches("mynetworks", true); {
	case l.everything == "":
	case l.part:
		problems = append(problems, fmt.Sprintf("mynetworks trusts a large part of all addresses (%s)", l.everything))
	default:
		problems = append(problems, fmt.Sprintf("mynetworks trusts every address (%s)", l.everything))
	}
	// Both lists apply to a recipient, the relay list first: a recipient is
	// relayed for anyone when neither refuses it. Without its own relay list
	// Postfix uses the safe default, which no recipient list can open.
	relay, relaySource, hasRelay := conf.get("smtpd_relay_restrictions")
	rcpt, _, _ := conf.get("smtpd_recipient_restrictions")
	decision := func(anyDestination bool) postfixDecision {
		return min(postfixDecides(relay, conf.raw, anyDestination), postfixDecides(rcpt, conf.raw, anyDestination))
	}
	const undecided = "the restriction lists have a value that cannot be followed (smtpd_relay_restrictions, smtpd_recipient_restrictions)"
	if hasRelay {
		switch decision(false) {
		case postfixPermits:
			problems = append(problems, fmt.Sprintf("smtpd_relay_restrictions lets mail for any destination through (no reject_unauth_destination or defer_unauth_destination before a permit or the end of the list) (%s)", relaySource))
		case postfixUndecided:
			unknown = append(unknown, undecided)
		case postfixRefuses:
		}
	}
	// Mail for relay_domains is relayed for anyone, unless a list refuses
	// everything that it did not permit (a bare reject or defer).
	if d := decision(true); d != postfixRefuses {
		switch at := matches("relay_domains", false).everything; {
		case at == "":
		case d == postfixPermits:
			problems = append(problems, fmt.Sprintf("relay_domains has every domain, so mail for any destination is relayed (%s)", at))
		case !slices.Contains(unknown, undecided):
			unknown = append(unknown, undecided)
		}
	}
	return problems, unknown
}
