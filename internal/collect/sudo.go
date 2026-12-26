package collect

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Sudo are the `sudo` facts: what /etc/sudoers and the files that it reads say about passwords and about who may do everything. No line is in them, only where
// it is. Rules that sudo gets from a directory service (LDAP, SSSD) are not looked at.
type Sudo struct {
	// Present is false when there is no /etc/sudoers: without it, sudo runs nothing.
	Present bool `json:"present"`
	// Defaults are timestamp_timeout, targetpw, rootpw and runaspw as Defaults lines set them: "on", "off" or the number. When the lines do not agree
	// it has all of their values ("0 and 5"). Lines that sudo passes over, for an error of syntax or with their file, are among them. It says so when sudo takes none of the lines, when no line is for all users, or when the lines are in more than one file, for which the three about whose password is asked for count
	// together. A setting without a line has an empty value and explicit false.
	Defaults map[string]facts.Setting `json:"defaults"`
	// Found says whether ("yes" or "no") a line has nopasswd (the tag NOPASSWD), not_authenticate (!authenticate), everyone (all users may
	// run all commands), or pam_succeed_if (in /etc/pam.d/sudo). The first three also look into files of /etc/sudoers.d that sudo passes over for their name, and the
	// first two find the word anywhere outside of a comment.
	Found map[string]facts.Setting `json:"found"`
}

const (
	sudoersFile = "/etc/sudoers"
	sudoersDir  = "/etc/sudoers.d"
	sudoPAM     = "/etc/pam.d/sudo"
	sudoersMax  = 1000 // files
	sudoDepth   = 16   // of files that include each other; sudo allows 128
	sudoNamed   = 3    // lines that are named
	maxDistinct = 10   // values that are named; "others" stands for the rest

	// sudoString is a string in double quotes: all that a backslash does there is to keep the next quote from ending it. sudoGap can be between words.
	sudoString = `"(?:[^"\\]|\\+[^\\])+"`
	sudoGap    = `(?:[ \t]|!!)*`
)

var (
	sudoDefaults = []string{"timestamp_timeout", "targetpw", "rootpw", "runaspw"}

	sudoIncludeRe = regexp.MustCompile(`^(?:[ \t]*@|#)include(dir)?[ \t]+(.*)$`)
	sudoOptionRe  = regexp.MustCompile(`\b(?:CWD|CHROOT|TIMEOUT|NOTBEFORE|NOTAFTER|ROLE|TYPE|APPARMOR_PROFILE|PRIVS|LIMITPRIVS)[ \t]*=[ \t]*` +
		`(?:` + sudoString + `|/(?:\\.|[^,:=\\ \t#])+|(?:\\.|[^#>!=:,() \t\\"])+)`)
	sudoTwoNotsRe  = regexp.MustCompile(`^(?:!!)+`)
	sudoNopasswdRe = regexp.MustCompile(`(?i)NOPASSWD`)
	sudoNoAuthRe   = regexp.MustCompile(`(?i)![ \t]*authenticate`)
	sudoDefaultRe  = regexp.MustCompile(`^` + sudoGap + `(?:!` + sudoGap + `([a-z_]+)|([a-z_]+)` + sudoGap + `(?:([+-]?=)` + sudoGap +
		`(` + sudoString + `|(?:\\.|[^#!=, \t\r\\"])(?:\\.|[^#=, \t\r\\"])*))?)` + sudoGap + `(?:,|$)`)
	sudoTimeoutRe  = regexp.MustCompile(`^-?[0-9]{1,9}(\.[0-9]{1,9})?$`)
	sudoAliasRe    = regexp.MustCompile(`^[ \t]*(?:User|Runas|Host|Cmnd|Cmd)_Alias[ \t]+(.*)$`)
	sudoAliasDefRe = regexp.MustCompile(`(?:^|:)[ \t]*([A-Z][A-Z0-9_]*)[ \t]*=`)
	sudoTagRe      = regexp.MustCompile(`\b(?:NO)?(?:PASSWD|EXEC|SETENV|LOG_INPUT|LOG_OUTPUT|MAIL|FOLLOW|INTERCEPT)[ \t]*:`)
	sudoDigestRe   = regexp.MustCompile(`\bsha[0-9]{3}[ \t]*:[ \t]*[^ \t,]+`)
	sudoParensRe   = regexp.MustCompile(`\((?:[^()"]|"[^"]*")*\)`)
	sudoCommaRe    = regexp.MustCompile(`[ \t]*,[ \t]*`)
)

type sudoCollector struct{}

func (sudoCollector) Name() string          { return "sudo" }
func (sudoCollector) Version() int          { return 1 }
func (sudoCollector) Access() engine.Access { return engine.AccessFilesystem }
func (sudoCollector) Type() reflect.Type    { return reflect.TypeFor[Sudo]() }

func (sudoCollector) Collect(_ context.Context, h *hostfs.Host) (engine.Facts, error) {
	s := &Sudo{Defaults: map[string]facts.Setting{}, Found: map[string]facts.Setting{}}
	f := engine.Facts{Value: s, Complete: true}
	if _, err := h.FS.Stat(sudoersFile); hostfs.IsMissing(err) {
		return f, nil
	}
	s.Present = true
	r := &sudoReader{fsys: h.FS, seen: map[string]bool{}, aliases: map[string][]string{}}
	r.read(sudoersFile, true, 0)
	r.others(sudoersDir, 0)
	r.settings()
	r.otherPolicy()

	set := func(field, key string, values map[string]facts.Setting, v facts.Setting) {
		// What was not read can only add to what fails.
		if len(r.problems) > 0 && (field == "defaults" || v.Value == "no") {
			f.Unknown = append(f.Unknown, field+"."+key)
			return
		}
		values[key] = v
	}
	for name, v := range r.defaults() {
		set("defaults", name, s.Defaults, v)
	}
	set("found", "nopasswd", s.Found, foundLines(r.nopasswd, "no line has NOPASSWD"))
	set("found", "not_authenticate", s.Found, foundLines(r.noAuth, "no line has !authenticate"))
	set("found", "everyone", s.Found, foundLines(r.everyone(), "no line lets all users run all commands"))
	f.Skipped = append(f.Skipped, r.problems...)

	data, err := h.FS.ReadFile(sudoPAM)
	if err != nil && !hostfs.IsMissing(err) {
		f.Unknown, f.Skipped = append(f.Unknown, "found.pam_succeed_if"), append(f.Skipped, err.Error())
	} else {
		var lines []string
		n := 0
		for line := range bytes.Lines(data) {
			n++
			if strings.Contains(stripComment(string(line)), "pam_succeed_if") {
				lines = append(lines, sudoPAM+":"+strconv.Itoa(n))
			}
		}
		s.Found["pam_succeed_if"] = foundLines(lines, "no line of "+sudoPAM+" has pam_succeed_if")
	}
	slices.Sort(f.Unknown)
	return f, nil
}

func foundLines(lines []string, none string) facts.Setting {
	if len(lines) == 0 {
		return facts.Setting{Value: "no", Explicit: true, Source: none}
	}
	return facts.Setting{Value: "yes", Explicit: true, Source: namedLines(lines)}
}

func namedLines(lines []string) string {
	if more := len(lines) - sudoNamed; more > 0 {
		return strings.Join(lines[:sudoNamed], ", ") + fmt.Sprintf(" and %d more", more)
	}
	return strings.Join(lines, ", ")
}

// sudoLine is a line of sudoers without comments, put together from those that a backslash continues.
type sudoLine struct {
	text, file, source string
	active             bool // sudo reads the file
}

// sudoSetting is one setting of a Defaults line.
type sudoSetting struct {
	name, value, file, source string
	active                    bool // sudo takes the line
	all                       bool // and it is for all users, hosts and commands
}

type sudoReader struct {
	fsys             hostfs.FS
	seen             map[string]bool // the files, and whether sudo uses what they say
	lines            []sudoLine
	problems         []string
	set              []sudoSetting
	nopasswd, noAuth []string
	aliases          map[string][]string // the members of all the kinds; their names do not overlap in practice
	all              map[string]bool     // see hasAll
}

func (r *sudoReader) problem(why string) {
	if !slices.Contains(r.problems, why) {
		r.problems = append(r.problems, why)
	}
}

// trusted reports whether sudo takes rules from a file, or from the files of a directory: it passes over one that others than root can write to.
func (r *sudoReader) trusted(name string) bool {
	fi, err := r.fsys.Stat(name)
	return err == nil && fi.UID == 0 && fi.Perm()&0o002 == 0 && (fi.GID == 0 || fi.Perm()&0o020 == 0)
}

// read reads a file and those that it includes, as sudo does (compared with sudo 1.9.17). active is false when sudo does not use what the file says.
func (r *sudoReader) read(file string, active bool, depth int) {
	active = active && r.trusted(file)
	if before, ok := r.seen[file]; ok {
		if before || !active {
			return
		}
		r.lines = slices.DeleteFunc(r.lines, func(l sudoLine) bool { return l.file == file }) // sudo passed over it there, and not here
	}
	if len(r.seen) >= sudoersMax || depth > sudoDepth {
		r.problem(file + ": too many files of sudoers")
		return
	}
	r.seen[file] = active
	for _, l := range r.file(file, active) {
		m := sudoIncludeRe.FindStringSubmatch(l.text)
		if m == nil {
			r.lines = append(r.lines, l)
			continue
		}
		name, ok := sudoIncluded(m[2])
		if !ok {
			r.problem(l.source + ": which file is included is not certain")
			continue
		}
		if !path.IsAbs(name) {
			name = path.Join(path.Dir(file), name)
		}
		name = path.Clean(name)
		if m[1] == "" {
			if _, err := r.fsys.Lstat(name); hostfs.IsMissing(err) {
				r.problem(l.source + ": the included file does not exist")
				continue
			}
			r.read(name, active, depth+1)
			continue
		}
		entries, err := r.fsys.ReadDir(name)
		if err != nil {
			if !hostfs.IsMissing(err) {
				r.problem(err.Error())
			}
			continue
		}
		for _, e := range entries {
			if n := e.Name(); strings.Contains(n, ".") || strings.HasSuffix(n, "~") {
				continue
			}
			if fi, err := r.fsys.Stat(e.Path); err == nil && fi.IsRegular() {
				r.read(e.Path, active && r.trusted(name), depth+1)
			} else if err != nil && !hostfs.IsMissing(err) {
				r.problem(err.Error())
			}
		}
	}
}

// sudoIncluded returns the name in an include line: up to a blank, or in double quotes. Sudo passes over what follows. ok is false when the name depends on
// the host, or goes on in the next line.
func sudoIncluded(text string) (name string, ok bool) {
	if quoted, isQuoted := strings.CutPrefix(text, `"`); isQuoted {
		name, _, ok = strings.Cut(quoted, `"`)
	} else {
		var b strings.Builder
		for i := 0; i < len(text) && text[i] != ' ' && text[i] != '\t'; i++ {
			if text[i] == '\\' {
				if i++; i == len(text) {
					return "", false
				}
			}
			b.WriteByte(text[i])
		}
		name, ok = b.String(), true
	}
	return name, ok && name != "" && !strings.Contains(name, "%")
}

// otherPolicy finds a line of /etc/sudo.conf that has sudo read another file, or ask another plugin. The first plugin for the policy counts.
func (r *sudoReader) otherPolicy() {
	const conf = "/etc/sudo.conf"
	data, err := r.fsys.ReadFile(conf)
	if err != nil && !hostfs.IsMissing(err) {
		r.problem(err.Error())
	}
	n, start, settled := 0, 0, false
	text := ""
	for line := range bytes.Lines(data) {
		n++
		if text == "" {
			start = n
		}
		part, _, _ := strings.Cut(string(bytes.TrimSpace(line)), "#")
		if before, ok := strings.CutSuffix(part, `\`); ok {
			text += before + " "
			continue
		}
		words := fieldsASCII(text + part)
		text = ""
		if len(words) < 3 || !strings.EqualFold(words[0], "Plugin") {
			continue
		}
		symbol, file := words[1], words[2]
		sudoers := file == "sudoers.so" || strings.HasPrefix(file, "/usr/") && path.Base(file) == "sudoers.so"
		if strings.Contains(strings.Join(words[3:], " "), "sudoers_file=") || !settled && (!sudoers || !strings.HasPrefix(symbol, "sudoers_")) {
			r.problem(conf + ":" + strconv.Itoa(start) + ": sudo may not take its rules from " + sudoersFile)
		}
		settled = settled || sudoers && symbol == "sudoers_policy"
	}
}

// others reads the files of /etc/sudoers.d that sudo does not read, such as those with a dot in the name.
func (r *sudoReader) others(dir string, depth int) {
	entries, err := r.fsys.ReadDir(dir)
	if err != nil && !hostfs.IsMissing(err) {
		r.problem(err.Error())
	}
	for _, e := range entries {
		switch {
		case e.IsDir() && depth < sudoDepth:
			r.others(e.Path, depth+1)
		case e.IsDir() || len(r.seen) >= sudoersMax:
			r.problem(e.Path + ": too many files of sudoers")
			return
		case e.IsRegular() || e.IsSymlink():
			if _, ok := r.seen[e.Path]; ok {
				continue
			}
			r.seen[e.Path] = false
			if fi, err := r.fsys.Stat(e.Path); err == nil && fi.IsRegular() || err != nil && !hostfs.IsMissing(err) {
				r.lines = append(r.lines, r.file(e.Path, false)...)
			}
		}
	}
}

// file returns the lines of a file, comments taken out. A # begins one unless a digit follows (the ID of a user) or it is quoted, also in a line that the
// one before continues, and a comment goes on to the end of its line even when that has a backslash (compared with sudo 1.9.17).
func (r *sudoReader) file(file string, active bool) (out []sudoLine) {
	data, err := r.fsys.ReadFile(file)
	if err != nil {
		if !hostfs.IsMissing(err) {
			r.problem(err.Error())
		}
		return nil
	}
	var text strings.Builder
	start, n, quoted := 0, 0, false
	for line := range bytes.Lines(data) {
		n++
		s := strings.TrimRight(string(line), "\r\n")
		if text.Len() == 0 {
			start = n
			if sudoIncludeRe.MatchString(s) {
				out = append(out, sudoLine{s, file, file + ":" + strconv.Itoa(n), active})
				continue
			}
		}
		continued := false
		for i := 0; i < len(s); i++ {
			switch c := s[i]; {
			case c == '\\' && strings.TrimSpace(s[i+1:]) == "":
				continued = true
			case c == '\\' && (!quoted || s[i+1] != '\\'):
				text.WriteByte(c)
				i++
			case c == '"':
				quoted = !quoted
			case c == '#' && !quoted && !sudoIDRe.MatchString(s[i:]):
				s = s[:i]
				continue
			}
			if continued {
				break
			}
			text.WriteByte(s[i])
		}
		if continued {
			text.WriteByte(' ')
			continue
		}
		if t := strings.TrimSpace(text.String()); t != "" {
			out = append(out, sudoLine{t, file, file + ":" + strconv.Itoa(start), active})
		}
		text.Reset()
		quoted = false
	}
	if t := strings.TrimSpace(text.String()); t != "" {
		out = append(out, sudoLine{t, file, file + ":" + strconv.Itoa(start), active})
	}
	return out
}

// sudoIDRe is the ID of a user or group.
var sudoIDRe = regexp.MustCompile(`^#-?[0-9]`)

// settings looks at every line for what the facts have.
func (r *sudoReader) settings() {
	for _, l := range r.lines {
		if sudoNopasswdRe.MatchString(l.text) {
			r.nopasswd = append(r.nopasswd, l.source)
		}
		if sudoNoAuthRe.MatchString(l.text) {
			r.noAuth = append(r.noAuth, l.source)
		}
		if m := sudoAliasRe.FindStringSubmatch(l.text); m != nil {
			defs := sudoAliasDefRe.FindAllStringSubmatchIndex(m[1], -1)
			for i, d := range defs {
				end := len(m[1])
				if i+1 < len(defs) {
					end = defs[i+1][0]
				}
				name := m[1][d[2]:d[3]]
				r.aliases[name] = append(r.aliases[name], strings.Split(m[1][d[1]:end], ",")...)
			}
			continue
		}
		rest, ok := strings.CutPrefix(l.text, "Defaults")
		if !ok || rest == "" || !strings.ContainsRune(" \t:@>!", rune(rest[0])) {
			continue
		}
		all := rest[0] == ' ' || rest[0] == '\t'
		if !all { // Defaults:alice, whose names can be a list in which blanks stand after a comma
			rest = sudoCommaRe.ReplaceAllString(rest, ",")
			rest = strings.TrimLeft(rest[1:], " \t")
			rest = rest[len(splitSudoers(rest, true, isBlank)[0]):]
		}
		first, active := len(r.set), l.active
		for more := true; more; {
			m := sudoDefaultRe.FindStringSubmatch(rest)
			if m == nil { // an error of syntax, for which sudo passes over the whole line, the settings before it too
				active = false
				_, rest, more = strings.Cut(rest, ",")
				continue
			}
			rest, more = rest[len(m[0]):], strings.HasSuffix(m[0], ",")
			off, name := m[1] != "", m[1]+m[2]
			if !slices.Contains(sudoDefaults, name) {
				continue
			}
			value := strings.Trim(m[4], `"`)
			switch {
			case name != "timestamp_timeout" && m[3] == "":
				value = map[bool]string{true: "off", false: "on"}[off]
			case name != "timestamp_timeout" || off || m[3] != "=" || !sudoTimeoutRe.MatchString(value):
				value = facts.Invalid("a value that is not shown")
			}
			r.set = append(r.set, sudoSetting{name: name, value: value, file: l.file, source: l.source})
		}
		for i := range r.set[first:] {
			r.set[first+i].active, r.set[first+i].all = active, active && all
		}
	}
}

// splitSudoers splits text at the characters that at reports, but not after a backslash, nor in double quotes when they count there.
func splitSudoers(text string, quotes bool, at func(c rune) bool) (out []string) {
	quoted, start := false, 0
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\\':
			i++
		case c == '"' && quotes:
			quoted = !quoted
		case !quoted && at(rune(c)):
			out, start = append(out, text[start:i]), i+1
		}
	}
	return append(out, text[start:])
}

func isComma(c rune) bool { return c == ',' }

// defaults sums up the settings.
func (r *sudoReader) defaults() map[string]facts.Setting {
	out := map[string]facts.Setting{}
	files := map[bool]map[string]bool{true: {}, false: {}} // for timestamp_timeout, and for the three about the password
	for _, s := range r.set {
		files[s.name == "timestamp_timeout"][s.file] = true
	}
	for _, name := range sudoDefaults {
		var values, lines []string
		active, all := false, false
		for _, s := range r.set {
			if s.name != name {
				continue
			}
			if value := s.value; !slices.Contains(values, value) {
				if len(values) >= maxDistinct {
					value = "others"
				}
				if !slices.Contains(values, value) {
					values = append(values, value)
				}
			}
			lines, active, all = append(lines, s.source), active || s.active, all || s.all
		}
		if len(lines) == 0 {
			out[name] = facts.Setting{Source: "no Defaults line sets " + name}
			continue
		}
		value := strings.Join(values, " and ")
		if !active {
			value += ", which sudo passes over"
		} else if !all {
			value += ", not for all users"
		}
		if len(files[name == "timestamp_timeout"]) > 1 {
			value += ", in more than one file"
		}
		out[name] = facts.Setting{Value: value, Explicit: true, Source: namedLines(lines)}
	}
	return out
}

// everyone returns the lines that let all users run all commands. Whom they may run them as does not matter.
func (r *sudoReader) everyone() (lines []string) {
	for _, l := range r.lines {
		if strings.HasPrefix(l.text, "Defaults") || sudoAliasRe.MatchString(l.text) {
			continue
		}
		text := strings.TrimSpace(sudoCommaRe.ReplaceAllString(l.text, ","))
		users := splitSudoers(text, true, isBlank)[0]
		if !r.hasAll(strings.Split(users, ",")) {
			continue
		}
		rest := text[len(users):]
		for _, re := range []*regexp.Regexp{sudoOptionRe, sudoDigestRe, sudoParensRe, sudoTagRe} {
			rest = re.ReplaceAllString(rest, " ")
		}
		// Quotes mean nothing in a command, so a comma after one ends it.
		if slices.ContainsFunc(splitSudoers(rest, false, func(c rune) bool { return c == ':' }), func(section string) bool {
			_, commands, _ := strings.Cut(section, "=")
			return slices.ContainsFunc(splitSudoers(commands, false, isComma), func(command string) bool {
				for _, word := range fieldsASCII(command) {
					if !strings.Contains(word, "=") { // ROLE=, CWD= and the like
						return r.hasAll([]string{word}) // what follows are arguments
					}
				}
				return false
			})
		}) {
			lines = append(lines, l.source)
		}
	}
	return lines
}

// hasAll reports whether a list has ALL, also by an alias.
func (r *sudoReader) hasAll(list []string) bool {
	if r.all == nil { // the aliases that lead to ALL, found from there
		r.all = map[string]bool{"ALL": true}
		in := map[string][]string{}
		for name, members := range r.aliases {
			for _, member := range members {
				member = sudoTwoNotsRe.ReplaceAllString(strings.TrimSpace(member), "")
				in[member] = append(in[member], name)
			}
		}
		for next := []string{"ALL"}; len(next) > 0; next = next[1:] {
			for _, name := range in[next[0]] {
				if !r.all[name] {
					r.all[name], next = true, append(next, name)
				}
			}
		}
	}
	return slices.ContainsFunc(list, func(member string) bool {
		return r.all[sudoTwoNotsRe.ReplaceAllString(strings.TrimSpace(member), "")]
	})
}
