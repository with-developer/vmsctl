package collect

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file reads the configuration of dnf-automatic and yum-cron, as each of them does.

// automaticTool is one of the two.
type automaticTool struct {
	file     string   // its configuration
	main     string   // the configuration of dnf or yum, which it reads too
	mainKey  string   // the setting that names another one
	typeKey  string   // the setting that says what is installed
	yes, no  []string // the booleans it takes
	excludes []string // the names of the setting that excludes packages
	// appends is true when the excludes of file are added to those of main, false when they replace them.
	appends bool
	// quotes is true when a value can be in quotes.
	quotes bool
	job    string // the script that cron runs, "" for a tool that a timer starts
	// python is true for a file that Python's ConfigParser reads, see parseINI.
	python bool
}

var (
	dnfTool = automaticTool{file: dnfAutomatic, main: dnfConf, mainKey: "base_config_file", typeKey: "upgrade_type",
		yes: []string{"yes", "true", "on", "1"}, no: []string{"no", "false", "off", "0"},
		excludes: []string{"excludepkgs", "exclude"}, appends: true, quotes: true}
	yumTool = automaticTool{file: yumCron, main: yumConf, mainKey: "yum_config_file", typeKey: "update_cmd",
		yes: []string{"yes", "true", "1"}, no: []string{"no", "false", "0"},
		excludes: []string{"exclude"}, job: yumCronJob, python: true}
)

// updateType is what the type of an update looks like ("security", "security-severity:Critical").
var updateType = regexp.MustCompile(`^[A-Za-z][A-Za-z:,-]{0,63}$`)

// read reads the configuration. The error says why Problem is not known.
func (t automaticTool) read(ctx context.Context, h *hostfs.Host) (Automatic, error) {
	a := Automatic{Settings: map[string]facts.Setting{}}
	data, err := h.FS.ReadFile(t.file)
	if hostfs.IsMissing(err) {
		return a, nil
	}
	a.Present = true
	if err != nil {
		return a, err
	}
	if t.job != "" {
		switch job, err := h.FS.Stat(t.job); {
		case hostfs.IsMissing(err):
			a.Problem = t.job + ", which installs the updates, does not exist"
		case err != nil:
			return a, err
		case job.Mode.Perm()&0o111 == 0:
			a.Problem = t.job + ", which installs the updates, is not executable"
		}
	}
	conf, ok := parseINI(t.file, string(data), t.python)
	if !ok {
		a.Problem = t.file + " cannot be parsed, which stops the program with an error"
		return a, nil
	}
	commands := conf["commands"]
	for _, key := range []string{"apply_updates", "download_updates"} {
		if v, ok := commands[key]; ok {
			a.Settings[key] = facts.Setting{Value: t.boolean(v.text), Explicit: true, Source: v.source}
		}
	}
	if v, ok := commands[t.typeKey]; ok {
		value := t.unquote(v.text)
		if !updateType.MatchString(value) {
			value = "not a type of update"
		}
		a.Settings["upgrade_type"] = facts.Setting{Value: value, Explicit: true, Source: v.source}
	}
	if a.Problem != "" {
		return a, nil
	}
	var unknown error
	if a.Problem, unknown = distributionProblem(h, a.Settings["upgrade_type"]); a.Problem != "" {
		return a, nil
	}
	for _, section := range conf {
		if v, ok := section[t.mainKey]; ok && t.unquote(v.text) != t.main {
			return a, undecided(v.source + ": " + t.mainKey + " names another configuration, which is not read")
		}
	}
	a.Problem, err = t.excludesProblem(ctx, h, conf["base"])
	if a.Problem == "" {
		err = cmp.Or(unknown, err)
	}
	return a, err
}

func (t automaticTool) unquote(v string) string {
	if n := len(v); t.quotes && n >= 2 && v[0] == v[n-1] && (v[0] == '"' || v[0] == '\'') {
		return v[1 : n-1]
	}
	return v
}

// boolean is the value as "yes" or "no". The text of anything else is not shown: it may be a comment, or a line that
// belongs to another setting.
func (t automaticTool) boolean(v string) string {
	switch v = strings.ToLower(t.unquote(v)); {
	case slices.Contains(t.yes, v):
		return "yes"
	case slices.Contains(t.no, v):
		return "no"
	}
	return "not a boolean"
}

// distributionProblem reports what the repositories of a distribution do not have.
func distributionProblem(h *hostfs.Host, upgradeType facts.Setting) (string, error) {
	os, err := hostfs.DetectOS(h.FS)
	if err != nil {
		return "", err
	}
	switch {
	case os.ID == "centos" && strings.Contains(upgradeType.Value, "security"):
		return "the repositories of CentOS do not say which updates are security updates, so none is installed (" + upgradeType.Source + ")", nil
	case os.ID == "amzn" && os.VersionID == "2023":
		// The repositories are those of the release that is installed, which never change (deterministic upgrades).
		repo, err := h.FS.ReadFile("/etc/yum.repos.d/amazonlinux.repo")
		if err != nil && !hostfs.IsMissing(err) {
			return "", err
		}
		if !strings.Contains(string(repo), "$releasever") {
			return "", nil
		}
		for _, dir := range []string{"/etc/dnf/vars/", "/etc/yum/vars/"} {
			v, err := h.FS.ReadFile(dir + "releasever")
			if err != nil && !hostfs.IsMissing(err) {
				return "", err
			}
			if strings.TrimSpace(string(v)) == "latest" {
				return "", nil
			}
		}
		return "the repositories stay at one release of Amazon Linux 2023, which gets no updates, until /etc/dnf/vars/releasever is latest", nil
	}
	return "", nil
}

// excludesProblem reports that every installed package is excluded, in the configuration of dnf or yum or in the [base]
// section of the tool, which overrides it.
func (t automaticTool) excludesProblem(ctx context.Context, h *hostfs.Host, base map[string]iniValue) (string, error) {
	var globs []string
	source := ""
	data, err := h.FS.ReadFile(t.main)
	if err != nil && !hostfs.IsMissing(err) {
		return "", err
	}
	conf, ok := parseINI(t.main, string(data), t.python)
	switch {
	case !ok && t.python: // yum reads yum.conf with another parser than yum-cron.conf
		return "", undecided(t.main + " cannot be parsed")
	case !ok:
		return t.main + " cannot be parsed, which stops the program with an error", nil
	}
	for i, section := range []map[string]iniValue{conf["main"], base} {
		var values []iniValue
		for _, key := range t.excludes {
			if v, ok := section[key]; ok {
				values = append(values, v)
			}
		}
		slices.SortFunc(values, func(a, b iniValue) int { return a.line - b.line })
		for _, v := range values {
			words := strings.FieldsFunc(v.text, func(c rune) bool { return c == ',' || strings.ContainsRune(asciiSpace, c) })
			if i > 0 && !t.appends || len(words) == 0 {
				globs = nil
			}
			if len(words) > 0 {
				globs, source = append(globs, words...), v.source
			}
		}
	}
	if len(globs) == 0 {
		return "", nil
	}
	if len(globs) > maxUpdatePatterns {
		return "", undecided(source + ": too many excluded packages")
	}
	f, err := packagesCollector{}.Collect(ctx, h)
	if err != nil {
		return "", err
	}
	n, unsure := 0, false
	for name, packages := range f.Value.(*Packages).Installed {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if name == "gpg-pubkey" {
			continue // the keys that rpm trusts, which are no package
		}
		n++
		excluded := no
		for _, g := range globs {
			excluded = max(excluded, matchesAll(g, name))
			// Several architectures of a package are excluded when each of them is.
			every := yes
			for _, p := range packages {
				every = min(every, matchesAll(g, name+"."+p.Arch))
			}
			excluded = max(excluded, every)
		}
		if excluded == no {
			return "", nil
		}
		unsure = unsure || excluded == maybe
	}
	switch {
	case n == 0:
		return "", nil
	case unsure:
		return "", undecided(source + ": whether this excludes every package is not known")
	}
	return "every installed package is excluded from updates (" + source + ")", nil
}

// iniValue is a value, with "\n" between the lines it goes on over.
type iniValue struct {
	text, source string
	// line is where the setting is first: dnf reads the settings of a section in that order.
	line int
}

// parseINI reads an INI file as dnf (libdnf's IniParser) and yum (Python's ConfigParser) do: names of sections as they are
// written, a line that starts with white space goes on with the value before it, a comment is a line of its own, and the last
// value of a setting counts. Python also takes "key: value", names of settings in any case and a comment after " ;". ok is
// false for a file they refuse.
func parseINI(file, data string, python bool) (sections map[string]map[string]iniValue, ok bool) {
	sections = map[string]map[string]iniValue{}
	var section map[string]iniValue
	var key string // the setting that a line can go on with, "" when there is none
	var value []string
	line, start := 0, 0
	end := func() {
		if key != "" {
			v := iniValue{strings.Join(value, "\n"), fmt.Sprintf("%s:%d", file, start), start}
			if first, ok := section[key]; ok {
				v.line = first.line
			}
			section[key] = v
		}
		key = ""
	}
	for text := range strings.Lines(strings.TrimPrefix(data, "\ufeff")) {
		line++
		if !python && (text == "\n" || text[0] == '#' || text[0] == ';') {
			end() // to libdnf, an empty line and a comment end a value
		}
		text = strings.TrimRight(text, asciiSpace)
		if text == "" || text[0] == '#' || text[0] == ';' {
			continue
		}
		if text[0] == ' ' || text[0] == '\t' {
			if key == "" {
				return nil, false
			}
			value = append(value, trimASCII(text))
			continue
		}
		end()
		if text[0] == '[' {
			name, _, closed := strings.Cut(text[1:], "]")
			if !closed || name == "" {
				return nil, false
			}
			if sections[name] == nil {
				sections[name] = map[string]iniValue{}
			}
			section = sections[name]
			continue
		}
		separators := "="
		if python {
			separators = "=:"
		}
		i := strings.IndexAny(text, separators)
		if i <= 0 || section == nil {
			return nil, false
		}
		v := text[i+1:]
		key, start = trimASCII(text[:i]), line
		if python {
			key = strings.ToLower(key)
			if i := strings.Index(v, ";"); i > 0 && strings.IndexByte(asciiSpace, v[i-1]) >= 0 {
				v = v[:i]
			}
		}
		value = []string{trimASCII(v)}
	}
	end()
	return sections, true
}
