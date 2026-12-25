// Package engine loads checks and profiles, runs collectors, evaluates checks
// with CEL and aggregates them into control results (ADR 0003, ADR 0006).
package engine

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Severity of a check or control.
type Severity string

// Severities, lowest first.
const (
	SeverityLow    Severity = "low"
	SeverityMedium Severity = "medium"
	SeverityHigh   Severity = "high"
)

// Valid reports whether s is one of the three severities.
func (s Severity) Valid() bool {
	return s == SeverityLow || s == SeverityMedium || s == SeverityHigh
}

// Rank orders severities: low 1, medium 2, high 3, anything else 0.
func (s Severity) Rank() int {
	switch s {
	case SeverityLow:
		return 1
	case SeverityMedium:
		return 2
	case SeverityHigh:
		return 3
	}
	return 0
}

// Check is one check, loaded from rules/<area>/<name>.yaml.
type Check struct {
	ID          string   `yaml:"id"`
	Version     int      `yaml:"version"`
	Title       string   `yaml:"title"`
	TitleKo     string   `yaml:"title_ko"`
	Severity    Severity `yaml:"severity"`
	Description string   `yaml:"description"`
	Rationale   string   `yaml:"rationale"`
	Remediation string   `yaml:"remediation"`
	// The Korean text of the same three: optional, shown where the reader asked for Korean (explain --lang ko, the
	// dashboard, a report) and replaced by the English where a check has none. Prose, like the English: not in the digest.
	DescriptionKo string               `yaml:"description_ko"`
	RationaleKo   string               `yaml:"rationale_ko"`
	RemediationKo string               `yaml:"remediation_ko"`
	Platforms     []string             `yaml:"platforms"`
	Applies       string               `yaml:"applies"`
	Params        map[string]ParamSpec `yaml:"params"`

	// Exactly one kind is set.
	Setting    *SettingSpec    `yaml:"setting"`
	File       *FileSpec       `yaml:"file"`
	Violations *ViolationsSpec `yaml:"violations"`
	Expect     string          `yaml:"expect"`
	Manual     *ManualSpec     `yaml:"manual"`
	// Failure is a sentence an expect check shows first when it fails, for an
	// expression whose own evidence (the values of the paths it reads) does not
	// say what is wrong. It is prose, like the title, and not part of the digest.
	Failure string `yaml:"failure"`

	Tests []TestCase `yaml:"tests"`
}

// ParamSpec declares a tunable parameter.
type ParamSpec struct {
	Type        string `yaml:"type"` // "int" or "string"
	Default     any    `yaml:"default"`
	Stricter    string `yaml:"stricter"` // for int: "lower" or "higher"
	Description string `yaml:"description"`
	// FromProfile marks a string parameter whose check means nothing until a profile says what it looks at or asks for: the check
	// asks for nothing by itself, so no value makes it weaker, and the profile of a policy pack can set it too (ADR 0012). It is
	// "required", "optional", "unless <parameter>" (required without that one) or "with <parameter>" (required beside that one); a
	// profile that leaves out what is required does not load.
	FromProfile string `yaml:"from_profile"`
	// OneOf, Matches (RE2, full match) and Pattern (the value is itself a regular expression) are what a value has to be. They
	// are for mistakes and for the values that a check must not show: a name that no host has would otherwise be found nowhere.
	OneOf   []string `yaml:"one_of"`
	Matches string   `yaml:"matches"`
	Pattern bool     `yaml:"pattern"`
}

// SettingSpec compares one Setting fact.
type SettingSpec struct {
	Fact    string     `yaml:"fact"`
	In      []string   `yaml:"in"`
	Range   *RangeSpec `yaml:"range"`
	Matches string     `yaml:"matches"`
	Absent  string     `yaml:"absent"` // fail | error | default
}

// RangeSpec is a closed integer range; both ends are required.
type RangeSpec struct {
	Min *Bound `yaml:"min"`
	Max *Bound `yaml:"max"`
}

// Bound is an integer literal or a reference to an int parameter.
type Bound struct {
	Value int64
	Param string
}

// UnmarshalYAML accepts an integer or "params.<name>".
func (b *Bound) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode && n.Tag == "!!int" {
		v, err := strconv.ParseInt(n.Value, 0, 64)
		b.Value = v
		return err
	}
	if name, ok := strings.CutPrefix(n.Value, "params."); ok && n.Kind == yaml.ScalarNode && name != "" {
		b.Param = name
		return nil
	}
	return fmt.Errorf("line %d: a bound must be an integer or params.<name>", n.Line)
}

// FileSpec checks ownership and permissions of files.
//
// In a built-in check, mode and missing, and each element of paths, owner, group and group_read, can be "params.<name>": the value of that
// string parameter, for the lists one or more values separated by commas. See withParams.
type FileSpec struct {
	Paths []string `yaml:"paths"`
	Owner []string `yaml:"owner"`
	Group []string `yaml:"group"`
	Mode  string   `yaml:"mode"` // maximum mode, octal string
	// RootGroupWrite lets the group root write although the mode does not, while nobody besides root is in it and no ACL lets others
	// write: a unit that a package ships as root:root 0664. Who is in the group is read as homes.owner-perms does; when that
	// is not known, the check is an error. omitempty keeps the digest of the checks that do not use it.
	RootGroupWrite bool `yaml:"root_group_write" json:",omitempty"`
	// GroupRead are the only groups that may have any permission on the file: when a group bit is set, the file's group
	// must be one of them (a key at root:ssh_keys 0640 passes, root:root 0640 does not, root:wheel 0600 does). omitempty
	// keeps the digest of the checks that do not use it.
	GroupRead []string `yaml:"group_read" json:",omitempty"`
	Missing   string   `yaml:"missing"`  // pass | fail | not_applicable | error
	NoMatch   string   `yaml:"no_match"` // same values; required when a path has a glob
	// SkipNames leaves out the matches of a glob whose file name matches one of these path.Match patterns: the names
	// the program reading the directory skips, such as ".*" for sshd's glob(3) and "*.*" and "*~" for sudo's
	// @includedir. A glob's wildcards match names that start with a dot otherwise. omitempty keeps the digest of the
	// checks that do not use it.
	SkipNames []string `yaml:"skip_names" json:",omitempty"`
	// DeadLinksTo are directories where the missing target of a symbolic link counts as a missing file: a unit that was
	// removed and left the link that enabled it. That holds only while root alone can write the directory and those above
	// it; any other link to a missing target is an error, because whoever creates the target decides what the file is.
	// So is a directory on the way to a path that is a link to a missing target. The directory is compared after
	// following links: /lib/systemd/system on a host with a merged /usr is /usr/lib/systemd/system.
	// omitempty keeps the digest of the checks that do not use it.
	DeadLinksTo []string `yaml:"dead_links_to" json:",omitempty"`
	// EmptyIsUnmounted makes the check an error on a mounted root (--root) when a directory it looks at is empty, or a file is missing
	// from an empty one: that is what the mount point of a file system that nobody mounted looks like, and the real /var/log or
	// /boot is then not what was seen. It says nothing of a running host or a container image. omitempty as above.
	EmptyIsUnmounted bool `yaml:"empty_is_unmounted" json:",omitempty"`
}

const (
	paramRef      = "params."
	maxParamPaths = 10
)

// refs are the names of the parameters that f refers to.
func (f *FileSpec) refs() []string {
	var names []string
	for _, v := range slices.Concat(f.Paths, f.Owner, f.Group, f.GroupRead, []string{f.Mode, f.Missing}) {
		if name, ok := strings.CutPrefix(v, paramRef); ok {
			names = append(names, name)
		}
	}
	return names
}

// withParams is f with the values of the parameters in place of the references to them; f itself when it has none. What comes out is
// validated as a check that has the values itself, and its paths are held to the limits of a pack's check without wildcards: at most
// maxParamPaths names of files, none in the kernel's interfaces. Like any path of a file check they are only looked at, never read.
func (f *FileSpec) withParams(params map[string]any) (*FileSpec, error) {
	if len(f.refs()) == 0 {
		return f, nil
	}
	p := &problems{file: "parameters"}
	one := func(v string) string {
		if name, ok := strings.CutPrefix(v, paramRef); ok {
			s, _ := params[name].(string)
			return s
		}
		return v
	}
	list := func(vs []string) []string {
		var out []string
		for _, v := range vs {
			if !strings.HasPrefix(v, paramRef) {
				out = append(out, v)
				continue
			}
			value := one(v)
			if value == "" {
				continue // not checked
			}
			for _, s := range strings.Split(value, ",") {
				if s = strings.TrimSpace(s); s == "" {
					p.add("%q has an empty element", value)
				}
				out = append(out, s)
			}
		}
		return out
	}
	r := *f
	r.Paths, r.Owner, r.Group, r.GroupRead = list(f.Paths), list(f.Owner), list(f.Group), list(f.GroupRead)
	r.Mode, r.Missing = one(f.Mode), one(f.Missing)
	validateFile(p, &r)
	if len(r.refs()) > 0 {
		p.add("a value cannot refer to a parameter")
	}
	if len(r.Paths) > maxParamPaths {
		p.add("at most %d paths", maxParamPaths)
	}
	for _, fp := range r.Paths {
		if isGlob(fp) {
			p.add("path %q has a wildcard", fp)
		}
		if dir := kernelDir(fp); dir != "" {
			p.add("path %q is under %s", fp, dir)
		}
	}
	if err := p.err(); err != nil {
		return nil, err
	}
	return &r, nil
}

// kernelDir is the directory of the kernel's interfaces that p is in, "" when it is in none.
func kernelDir(p string) string {
	for _, dir := range []string{"/proc", "/sys", "/dev"} {
		if p == dir || strings.HasPrefix(p, dir+"/") {
			return dir
		}
	}
	return ""
}

// skipped reports whether a glob's match is one of the names the check leaves out.
func (f *FileSpec) skipped(p string) bool {
	name := path.Base(p)
	return slices.ContainsFunc(f.SkipNames, func(pat string) bool {
		ok, _ := path.Match(pat, name)
		return ok
	})
}

// ViolationsSpec lists the elements of a population that match a condition.
type ViolationsSpec struct {
	Over       string `yaml:"over"`
	As         string `yaml:"as"`
	Where      string `yaml:"where"`
	Key        string `yaml:"key"`
	Text       string `yaml:"text"`
	AllowEmpty bool   `yaml:"allow_empty"`
}

// ManualSpec is a check that needs a human.
type ManualSpec struct {
	Guidance   string `yaml:"guidance"`
	GuidanceKo string `yaml:"guidance_ko"`
	Show       string `yaml:"show"`
	// ShowPartial shows what was seen, too, when a collector saw only a part of it. It is for a show that lists what there is: one
	// that says that something is missing (a group without accounts) would then say so of what was not seen.
	ShowPartial bool `yaml:"show_partial"`
}

// TestCase is one rule test (ADR 0006 §9).
type TestCase struct {
	Name string `yaml:"name"`
	// Input marks what the case exercises: "" (normal), "absent",
	// "unavailable" or "incomplete".
	Input       string              `yaml:"input"`
	Facts       map[string]any      `yaml:"facts"`
	Files       map[string]TestFile `yaml:"files"`
	OS          string              `yaml:"os"` // family; default "debian"
	Incomplete  []string            `yaml:"incomplete"`
	Unavailable []string            `yaml:"unavailable"`
	Params      map[string]any      `yaml:"params"`
	Want        Status              `yaml:"want"`
}

// TestFile describes one file of a rule test's in-memory host.
type TestFile struct {
	Type   string `yaml:"type"` // file (default), dir, symlink
	Mode   string `yaml:"mode"`
	Owner  string `yaml:"owner"`
	Group  string `yaml:"group"`
	Target string `yaml:"target"`
	// Error "permission": reading it, or looking anything up through it,
	// fails (its own metadata stays visible, as on Linux).
	Error string `yaml:"error"`
}

// Profile maps one standard edition's controls to checks.
type Profile struct {
	ID       string `yaml:"id"`
	Revision int    `yaml:"revision"`
	Title    string `yaml:"title"`
	TitleKo  string `yaml:"title_ko"`
	// OS names the operating systems the profile is for, as ID-VERSION_ID of /etc/os-release (ubuntu-22.04), or ID and the first
	// parts of VERSION_ID for all releases below it (rhel-9 for 9.0 to 9.10). On any other host every
	// control is NOT_APPLICABLE, with the reason: a standard written for one distribution says nothing true about another. Empty: any.
	OS []string `yaml:"os"`
	// StandardControls is how many controls the standard itself has, when the profile maps only some of them (the dashboard says
	// "65 of 188"); 0 for a baseline of vmsctl's own. For reading only: it is not in the profile digest.
	StandardControls int       `yaml:"standard_controls"`
	Controls         []Control `yaml:"controls"`
}

// Control is one control of a profile.
type Control struct {
	ID       string   `yaml:"id"`
	Title    string   `yaml:"title"`
	TitleKo  string   `yaml:"title_ko"`
	Severity Severity `yaml:"severity"`
	// Area groups the control for reading (one of areas); it does not change what is checked, and it is not in the profile digest.
	Area     string                    `yaml:"area"`
	Checks   []string                  `yaml:"checks"`
	Manual   string                    `yaml:"manual"`
	ManualKo string                    `yaml:"manual_ko"`
	Params   map[string]map[string]any `yaml:"params"` // check ID → param → value
}

// Control is the control id of the profile with that ID, or nil when there is no such profile or control.
func (c *Content) Control(profile, id string) *Control {
	if p := c.Profiles[profile]; p != nil {
		for i := range p.Controls {
			if p.Controls[i].ID == id {
				return &p.Controls[i]
			}
		}
	}
	return nil
}

// ValidCheckID reports whether id is written as a check ID (area.name, lowercase words joined by hyphens), and not absurdly long:
// the one grammar of check IDs, for whoever takes one from outside (the server's API).
func ValidCheckID(id string) bool {
	return len(id) <= 200 && checkIDRe.MatchString(id)
}

// areas are the groups a profile's controls can be in, in the order a reader goes through them (the dashboard keeps the same list).
var areas = []string{"accounts", "files", "services", "patches", "logs"}

// ValidArea reports whether a is one of the areas of a profile's controls.
func ValidArea(a string) bool { return slices.Contains(areas, a) }

// Areas are the areas of a profile's controls, in their order.
func Areas() []string { return slices.Clone(areas) }

// Content is the validated set of checks and profiles.
type Content struct {
	Checks   map[string]*Check
	Profiles map[string]*Profile
}

var (
	checkIDRe   = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*\.[a-z0-9]+(-[a-z0-9]+)*$`)
	profileIDRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	profileOSRe = regexp.MustCompile(`^[a-z0-9_.]+-[0-9][0-9.]*$`)
	paramRe     = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	identRe     = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)
	factPathRe  = regexp.MustCompile(`^[a-z_][a-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+(\["[^"\\]+"\])?$|^[a-z_][a-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*\["[^"\\]+"\]$`)
	modeRe      = regexp.MustCompile(`^0?[0-7]{3,4}$`)
	platforms   = map[string]bool{"debian": true, "rhel": true}
	outcomes    = map[string]bool{"pass": true, "fail": true, "not_applicable": true, "error": true}
	absents     = map[string]bool{"fail": true, "error": true, "default": true}
	testInputs  = map[string]bool{"": true, "absent": true, "unavailable": true, "incomplete": true}
)

// Load reads and validates checks from rules (<area>/<name>.yaml) and
// profiles (<id>.yaml). It reports every problem it finds, not just the first.
func Load(rules, profiles fs.FS) (*Content, error) {
	c := &Content{Checks: map[string]*Check{}, Profiles: map[string]*Profile{}}
	var errs []error

	checkFiles, err := fs.Glob(rules, "*/*.yaml")
	if err != nil {
		return nil, err
	}
	for _, name := range checkFiles {
		var ch Check
		if err := decodeFile(rules, name, &ch); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := validateCheck(name, &ch); err != nil {
			errs = append(errs, err)
			continue
		}
		if _, dup := c.Checks[ch.ID]; dup {
			errs = append(errs, fmt.Errorf("%s: duplicate check id %s", name, ch.ID))
			continue
		}
		c.Checks[ch.ID] = &ch
	}

	profileFiles, err := fs.Glob(profiles, "*.yaml")
	if err != nil {
		return nil, err
	}
	for _, name := range profileFiles {
		var p Profile
		if err := decodeFile(profiles, name, &p); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := validateProfile(name, &p, c.Checks); err != nil {
			errs = append(errs, err)
			continue
		}
		c.Profiles[p.ID] = &p
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return c, nil
}

// decodeFile decodes exactly one YAML document, rejecting unknown fields.
func decodeFile(fsys fs.FS, name string, v any) error {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", name, YAMLError(err))
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: more than one YAML document", name)
	}
	return nil
}

// unknownKeyRe is what the YAML decoder says about a key the type it decodes into does not have.
var unknownKeyRe = regexp.MustCompile(`field (.+) not found in type [\w.]+$`)

// YAMLError rewrites the errors of a strict YAML decoder for whoever wrote the file: a key it does not know is named
// as an unknown key ("line 4: unknown key \"mod\""), not as a field missing from a Go type
// ("field mod not found in type engine.FileSpec"). The text is that of a yaml.TypeError, as an errors.Join of its lines:
// whoever prints an error keeps only those line breaks. Other errors are returned unchanged.
func YAMLError(err error) error {
	var te *yaml.TypeError
	if !errors.As(err, &te) {
		return err
	}
	out := []error{errors.New("yaml: unmarshal errors:")} //nolint:revive,staticcheck // the line above the list
	for _, e := range te.Errors {
		if m := unknownKeyRe.FindStringSubmatchIndex(e); m != nil {
			e = e[:m[0]] + fmt.Sprintf("unknown key %q", e[m[2]:m[3]])
		}
		out = append(out, errors.New("  "+e))
	}
	return errors.Join(out...)
}

// problems collects validation errors for one file.
type problems struct {
	file string
	errs []string
}

func (p *problems) add(format string, args ...any) {
	p.errs = append(p.errs, fmt.Sprintf(format, args...))
}

func (p *problems) err() error {
	if len(p.errs) == 0 {
		return nil
	}
	return fmt.Errorf("%s: %s", p.file, strings.Join(p.errs, "; "))
}

func validateCheck(file string, c *Check) error {
	p := &problems{file: file}
	wantID := strings.TrimSuffix(strings.ReplaceAll(file, "/", "."), ".yaml")
	switch {
	case !checkIDRe.MatchString(c.ID):
		p.add("id %q must be <area>.<name> in lowercase kebab case", c.ID)
	case c.ID != wantID:
		p.add("id %q must match its path (%s)", c.ID, wantID)
	}
	if c.Version < 1 {
		p.add("version must be 1 or more")
	}
	if strings.TrimSpace(c.Title) == "" {
		p.add("title is required")
	}
	if !c.Severity.Valid() {
		p.add("severity must be low, medium or high")
	}
	for _, pl := range c.Platforms {
		if !platforms[pl] {
			p.add("unknown platform %q (use debian or rhel)", pl)
		}
	}
	kinds := 0
	for _, set := range []bool{c.Setting != nil, c.File != nil, c.Violations != nil, c.Expect != "", c.Manual != nil} {
		if set {
			kinds++
		}
	}
	if kinds != 1 {
		p.add("exactly one of setting, file, violations, expect or manual is required")
	}
	for name, ps := range c.Params {
		validateParam(p, name, ps, c.Params)
	}
	if c.Failure != "" && (c.Expect == "" || strings.TrimSpace(c.Failure) == "" || len(c.Failure) > 300) {
		p.add("failure is a sentence of at most 300 characters, and only for an expect check")
	}
	switch {
	case c.Setting != nil:
		validateSetting(p, c)
	case c.File != nil:
		for _, name := range c.File.refs() {
			if ps, ok := c.Params[name]; !ok || ps.Type != "string" {
				p.add("file refers to params.%s, which is not a string parameter", name)
			}
		}
		validateFile(p, c.File)
	case c.Violations != nil:
		v := c.Violations
		if !factPathRe.MatchString(v.Over) {
			p.add("violations.over must be a fact path")
		}
		if !identRe.MatchString(v.As) || v.As == "params" {
			p.add("violations.as must be an identifier other than params")
		}
		if v.Where == "" || v.Key == "" || v.Text == "" {
			p.add("violations needs where, key and text")
		}
	case c.Manual != nil:
		if strings.TrimSpace(c.Manual.Guidance) == "" {
			p.add("manual.guidance is required")
		}
	}
	validateTests(p, c)
	return p.err()
}

func validateParam(p *problems, name string, ps ParamSpec, params map[string]ParamSpec) {
	if !paramRe.MatchString(name) {
		p.add("parameter name %q must be lowercase snake case", name)
	}
	switch ps.Type {
	case "int":
		if _, ok := ps.Default.(int); !ok {
			p.add("parameter %s: default must be an integer", name)
		}
		if ps.Stricter != "lower" && ps.Stricter != "higher" {
			p.add("parameter %s: stricter must be lower or higher", name)
		}
	case "string":
		if _, ok := ps.Default.(string); !ok {
			p.add("parameter %s: default must be a string", name)
		}
		if ps.Stricter != "" {
			p.add("parameter %s: stricter applies to int parameters only", name)
		}
	default:
		p.add("parameter %s: type must be int or string", name)
	}
	limited := len(ps.OneOf) > 0 || ps.Matches != "" || ps.Pattern
	if (ps.FromProfile != "" || limited) && (ps.Type != "string" || ps.Default != "") {
		p.add("parameter %s: from_profile, one_of, matches and pattern are for a string parameter with an empty default", name)
	}
	if limited && ps.FromProfile == "" {
		p.add("parameter %s: one_of, matches and pattern need from_profile", name)
	}
	if _, err := ps.matcher(); err != nil {
		p.add("parameter %s: matches: %v", name, err)
	}
	if how, other := ps.fromProfile(); other != "" && (how != "unless" && how != "with" || other == name || params[other].FromProfile == "") ||
		other == "" && !slices.Contains([]string{"", "required", "optional"}, how) {
		p.add("parameter %s: from_profile must be required, optional, or unless or with another such parameter", name)
	}
}

// matcher is Matches as the whole value has to match it.
func (ps ParamSpec) matcher() (*regexp.Regexp, error) {
	return regexp.Compile("^(?:" + ps.Matches + ")$")
}

// fromProfile is FromProfile in its two words.
func (ps ParamSpec) fromProfile() (how, other string) {
	how, other, _ = strings.Cut(ps.FromProfile, " ")
	return how, other
}

// ProfileText says how a profile sets a parameter marked FromProfile, in English or Korean; "" for any other parameter.
func (ps ParamSpec) ProfileText(ko bool) string {
	how, other := ps.fromProfile()
	texts := map[string][2]string{
		"required": {"set by the profile, required", "프로파일이 지정, 필수"},
		"optional": {"set by the profile, optional", "프로파일이 지정, 선택"},
		"unless":   {"set by the profile, required without " + other, "프로파일이 지정, " + other + " 없이 쓰면 필수"},
		"with":     {"set by the profile, required with " + other, "프로파일이 지정, " + other + "와(과) 함께 쓰며 그때는 필수"},
	}
	if ko {
		return texts[how][1]
	}
	return texts[how][0]
}

// missingParams are the parameters that c needs and that a profile which gives it these does not set.
func (c *Check) missingParams(given map[string]any) []string {
	set := func(name string) bool {
		s, _ := given[name].(string)
		return s != ""
	}
	var missing []string
	for _, name := range sortedKeys(c.Params) {
		how, other := c.Params[name].fromProfile()
		if !set(name) && (how == "required" || how == "unless" && !set(other) || how == "with" && set(other)) {
			missing = append(missing, name)
		}
	}
	return missing
}

// Limits of a parameter that is a regular expression. A counted repetition ("(a{100}){10}") makes a short one big.
const (
	maxPatternLen   = 200
	maxPatternInsts = 5000
)

// checkPattern verifies that a parameter is a regular expression that a check can put in one of its own: alone it must be whole, so that
// "no)|(.*" does not close the group around it, and in the group as well (an open \Q would take the end of it).
func checkPattern(s string) error {
	if len(s) > maxPatternLen {
		return fmt.Errorf("a regular expression has at most %d characters", maxPatternLen)
	}
	for _, expr := range []string{s, "^(?i:" + s + ")$"} {
		re, err := syntax.Parse(expr, syntax.Perl)
		if err != nil {
			return fmt.Errorf("not a regular expression: %w", err)
		}
		prog, err := syntax.Compile(re.Simplify())
		if err != nil {
			return fmt.Errorf("not a regular expression: %w", err)
		}
		if len(prog.Inst) > maxPatternInsts {
			return errors.New("the regular expression repeats too much")
		}
	}
	return nil
}

func validateSetting(p *problems, c *Check) {
	s := c.Setting
	if !factPathRe.MatchString(s.Fact) {
		p.add("setting.fact must be a fact path")
	}
	comparisons := 0
	if len(s.In) > 0 {
		comparisons++
	}
	if s.Range != nil {
		comparisons++
		if s.Range.Min == nil || s.Range.Max == nil {
			p.add("setting.range needs both min and max")
		}
		for _, b := range []*Bound{s.Range.Min, s.Range.Max} {
			if b != nil && b.Param != "" {
				if ps, ok := c.Params[b.Param]; !ok || ps.Type != "int" {
					p.add("setting.range refers to params.%s, which is not an int parameter", b.Param)
				}
			}
		}
	}
	if s.Matches != "" {
		comparisons++
		if _, err := regexp.Compile(s.Matches); err != nil {
			p.add("setting.matches: %v", err)
		}
	}
	if comparisons != 1 {
		p.add("setting needs exactly one of in, range or matches")
	}
	if !absents[s.Absent] {
		p.add("setting.absent must be fail, error or default")
	}
}

func validateFile(p *problems, f *FileSpec) {
	isRef := func(v string) bool { return strings.HasPrefix(v, paramRef) }
	if len(f.Paths) == 0 {
		p.add("file.paths is required")
	}
	glob := false
	for _, fp := range f.Paths {
		if isRef(fp) {
			continue
		}
		// The same validation as hostfs.Glob, which reads the pattern.
		if err := hostfs.CheckPattern(fp); err != nil {
			p.add("file path %q must be absolute, clean and a valid pattern: %v", fp, err)
		}
		glob = glob || isGlob(fp)
	}
	if f.Mode != "" && !isRef(f.Mode) && !modeRe.MatchString(f.Mode) {
		p.add("file.mode %q must be an octal string such as \"0644\"", f.Mode)
	}
	if f.Mode == "" && len(f.Owner) == 0 && len(f.Group) == 0 && len(f.GroupRead) == 0 {
		p.add("file needs at least one of owner, group, group_read or mode")
	}
	if m, err := strconv.ParseUint(f.Mode, 8, 32); f.RootGroupWrite && (err != nil || m&0o020 != 0) {
		p.add("file.root_group_write needs a file.mode without write for the group")
	}
	if !isRef(f.Missing) && !outcomes[f.Missing] {
		p.add("file.missing must be pass, fail, not_applicable or error")
	}
	if glob && !outcomes[f.NoMatch] {
		p.add("file.no_match must be pass, fail, not_applicable or error when a path is a glob")
	}
	if !glob && f.NoMatch != "" {
		p.add("file.no_match only applies to globs")
	}
	for _, pat := range f.SkipNames {
		if _, err := path.Match(pat, ""); err != nil || pat == "" || strings.Contains(pat, "/") {
			p.add("file.skip_names %q must be a valid pattern for a file name", pat)
		}
	}
	if !glob && len(f.SkipNames) > 0 {
		p.add("file.skip_names only applies to globs")
	}
	for _, dir := range f.DeadLinksTo {
		if err := hostfs.CheckPattern(dir); err != nil || isGlob(dir) {
			p.add("file.dead_links_to %q must be an absolute, clean path without wildcards", dir)
		}
	}
}

func validateTests(p *problems, c *Check) {
	var pass, fail, guarded bool
	for i, tc := range c.Tests {
		if tc.Name == "" {
			p.add("test %d needs a name", i+1)
		}
		if !testInputs[tc.Input] {
			p.add("test %q: input must be absent, unavailable or incomplete", tc.Name)
		}
		if !tc.Want.valid() {
			p.add("test %q: want must be a status", tc.Name)
		}
		switch {
		case tc.Want == StatusPass:
			pass = true
			if tc.Input != "" {
				p.add("test %q: a test with %s input must not expect PASS", tc.Name, tc.Input)
			}
		case tc.Want == StatusFail && tc.Input == "":
			fail = true
		}
		if tc.Input != "" {
			guarded = true
		}
		// The input label must describe the case, or the gate below proves
		// nothing.
		fileError := false
		for _, f := range tc.Files {
			fileError = fileError || (c.File != nil && f.Error != "")
		}
		switch {
		case tc.Input == "unavailable" && len(tc.Unavailable) == 0 && !fileError:
			p.add("test %q: input unavailable needs an unavailable collector or, in a file check, a file with an error", tc.Name)
		case tc.Input == "incomplete" && len(tc.Incomplete) == 0 && !fileError:
			p.add("test %q: input incomplete needs an incomplete collector or, in a file check, a file with an error", tc.Name)
		case tc.Input == "" && len(tc.Unavailable)+len(tc.Incomplete) > 0:
			p.add("test %q: a case with unavailable or incomplete collectors needs input unavailable or incomplete", tc.Name)
		}
	}
	if c.Manual != nil {
		return
	}
	if !pass || !fail || !guarded {
		p.add("tests need at least one PASS case, one FAIL case and one absent, unavailable or incomplete case (ADR 0006)")
	}
}

func validateProfile(file string, pr *Profile, checks map[string]*Check) error {
	p := &problems{file: file}
	patterns := map[string]error{}
	if !profileIDRe.MatchString(pr.ID) || pr.ID+".yaml" != path.Base(file) {
		p.add("id %q must be lowercase kebab case and match the file name", pr.ID)
	}
	if pr.Revision < 1 {
		p.add("revision must be 1 or more")
	}
	if strings.TrimSpace(pr.Title) == "" {
		p.add("title is required")
	}
	for _, os := range pr.OS {
		if !profileOSRe.MatchString(os) {
			p.add("os %q must be ID-VERSION_ID such as ubuntu-22.04", os)
		}
	}
	if pr.StandardControls != 0 && pr.StandardControls < len(pr.Controls) {
		p.add("standard_controls (%d) is less than the %d controls the profile maps", pr.StandardControls, len(pr.Controls))
	}
	seen := map[string]bool{}
	for _, ctl := range pr.Controls {
		if ctl.ID == "" || seen[ctl.ID] {
			p.add("control id %q is empty or duplicated", ctl.ID)
		}
		seen[ctl.ID] = true
		if strings.TrimSpace(ctl.Title) == "" {
			p.add("%s: title is required", ctl.ID)
		}
		if !ctl.Severity.Valid() {
			p.add("%s: severity must be low, medium or high", ctl.ID)
		}
		if ctl.Area != "" && !ValidArea(ctl.Area) {
			p.add("%s: area must be one of %s", ctl.ID, strings.Join(areas, ", "))
		}
		if (len(ctl.Checks) == 0) == (ctl.Manual == "") {
			p.add("%s: exactly one of checks or manual is required", ctl.ID)
		}
		listed := map[string]bool{}
		for _, id := range ctl.Checks {
			if checks[id] == nil {
				p.add("%s: unknown check %s", ctl.ID, id)
			}
			listed[id] = true
		}
		for id, params := range ctl.Params {
			ch := checks[id]
			if !listed[id] || ch == nil {
				p.add("%s: params for %s, which the control does not list", ctl.ID, id)
				continue
			}
			for _, name := range sortedKeys(params) {
				if err := checkParamValue(ch, name, params[name], patterns); err != nil {
					p.add("%s: %v", ctl.ID, err)
				}
			}
		}
		for _, id := range ctl.Checks {
			ch := checks[id]
			if ch == nil {
				continue
			}
			for _, name := range ch.missingParams(ctl.Params[id]) {
				p.add("%s: %s needs the parameter %s, which only a profile sets", ctl.ID, id, name)
			}
			if ch.File != nil {
				if _, err := ch.File.withParams(effectiveParams(ch, ctl.Params[id])); err != nil {
					p.add("%s: %s: %v", ctl.ID, id, err)
				}
			}
		}
	}
	return p.err()
}

// checkParamValue verifies v suits the declared parameter. patterns are what checkPattern said of the ones seen before, by their text: a
// profile can have the same one in thousands of controls.
func checkParamValue(c *Check, name string, v any, patterns map[string]error) error {
	ps, ok := c.Params[name]
	if !ok {
		return fmt.Errorf("%s has no parameter %s", c.ID, name)
	}
	switch ps.Type {
	case "int":
		if _, ok := v.(int); !ok {
			return fmt.Errorf("%s: parameter %s must be an integer", c.ID, name)
		}
	case "string":
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("%s: parameter %s must be a string", c.ID, name)
		}
		if s == "" {
			return nil // as when it is not set
		}
		if len(ps.OneOf) > 0 && !slices.Contains(ps.OneOf, s) {
			return fmt.Errorf("%s: parameter %s cannot be %q: it is none of the names that the check knows (`vmsctl explain %s` lists them)", c.ID, name, s, c.ID)
		}
		if ps.Matches != "" {
			switch re, err := ps.matcher(); {
			case err != nil:
				return fmt.Errorf("%s: parameter %s: matches: %w", c.ID, name, err)
			case !re.MatchString(s):
				return fmt.Errorf("%s: parameter %s cannot be %q: it must match %s", c.ID, name, s, ps.Matches)
			}
		}
		if ps.Pattern {
			err, seen := patterns[s]
			if !seen {
				err = checkPattern(s)
				patterns[s] = err
			}
			if err != nil {
				return fmt.Errorf("%s: parameter %s: %w", c.ID, name, err)
			}
		}
	}
	return nil
}

// sortedKeys returns the keys of m in order.
func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
