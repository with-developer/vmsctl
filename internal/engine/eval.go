package engine

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
	"github.com/with-developer/vmsctl/internal/panics"
)

// Evidence and reason bounds (ADR 0006 §8).
const (
	maxEvidence       = 50
	maxEvidenceText   = 300
	maxReasonItems    = 5
	maxReasonLen      = 1000
	maxRemediationLen = 1500
	// maxRemediationKoLen is in bytes like the one above; a Korean letter is three bytes, so the room is twice as big.
	maxRemediationKoLen = 3000
	// maxReasonKoLen bounds the Korean reason in bytes: no more than the 1600 characters of the schema, whatever the letters.
	maxReasonKoLen = 1600
	maxSkipped     = 50
	maxShownKeys   = 20
)

// evalEnv is what checks are evaluated against on one host. Evaluation reads
// only collected facts; it does no I/O.
type evalEnv struct {
	ctx       context.Context
	os        hostfs.OS
	collected map[string]*collected
	// files holds the file collector's observations; nil when no planned
	// check is a file check.
	files *collected
	// orders are the orders of the maps in the facts that were needed so far.
	orders mapOrders
}

// outcome is a check's result before waivers and attestations.
type outcome struct {
	status Status
	reason string
	// reasonKo is the reason in Korean, where the rule has it (the guidance of a MANUAL check).
	reasonKo string
	evidence []Evidence
	omitted  int // evidence items not built
	coverage *Coverage
	// evidenceDigest is the digest of the full value a MANUAL check shows.
	evidenceDigest string
	// showErr is a runtime error in a manual check's show expression; the
	// reason mentions it, and rule tests treat it as a failure.
	showErr string
	// panicked is true when the evaluation panicked: a bug of vmsctl, which a waiver does not cover and a rule test reports as a
	// failure.
	panicked bool
}

// note adds a remark to the reason, in Korean to the Korean one when there is one.
func (o *outcome) note(text, textKo string) {
	o.reason += text
	if o.reasonKo != "" {
		o.reasonKo += textKo
	}
}

func errorOutcome(format string, args ...any) outcome {
	return outcome{status: StatusError, reason: fmt.Sprintf(format, args...)}
}

// bindings are the variables of one check evaluation (ADR 0006 §5 step 2).
// strict binds complete facts only: failed, unavailable and incomplete
// collectors, and the fields a collector could not determine, are CEL
// unknowns. partial also binds the facts of incomplete collectors.
type bindings struct {
	strict, partial               cel.PartialActivation
	strictUnknown, partialUnknown []*cel.AttributePatternType
	failed, incomplete            []string // collectors
	unknownFields, partialFields  []string // collector.field
	params                        map[string]any
}

func (e *evalEnv) bind(cc *compiledCheck, params map[string]any) (*bindings, error) {
	b := &bindings{params: params}
	strictVars, partialVars := map[string]any{}, map[string]any{}
	var strictPats, partialPats []unknownPattern
	for name, v := range params {
		strictVars["params."+name] = v
		partialVars["params."+name] = v
	}
	for _, name := range cc.vars {
		c := e.collected[name]
		if c == nil || !c.ok() {
			b.failed = append(b.failed, name)
			whole := wholePattern(name)
			strictPats = append(strictPats, whole)
			partialPats = append(partialPats, whole)
			continue
		}
		partialVars[name] = c.facts.Value
		if c.facts.Complete {
			strictVars[name] = c.facts.Value
		} else {
			b.incomplete = append(b.incomplete, name)
			strictPats = append(strictPats, wholePattern(name))
		}
		for _, field := range c.facts.Unknown {
			pat := fieldPattern(c.facts.Value, name, field)
			strictPats = append(strictPats, pat)
			partialPats = append(partialPats, pat)
			b.unknownFields = append(b.unknownFields, name+"."+field)
		}
		for _, field := range c.facts.Partial {
			// Unknown to the strict activation only: the partial pass of a
			// violations check sees what the field holds.
			strictPats = append(strictPats, fieldPattern(c.facts.Value, name, field))
			b.partialFields = append(b.partialFields, name+"."+field)
		}
	}
	b.strictUnknown = pruneUnknown(strictPats)
	b.partialUnknown = pruneUnknown(partialPats)
	var err error
	if b.strict, err = cel.PartialVars(strictVars, b.strictUnknown...); err != nil {
		return nil, err
	}
	if b.partial, err = cel.PartialVars(partialVars, b.partialUnknown...); err != nil {
		return nil, err
	}
	return b, nil
}

// unknownPattern is an unknown pattern of a binding and the path it matches:
// the variable, then its qualifiers.
type unknownPattern struct {
	path []string
	pat  *cel.AttributePatternType
}

func wholePattern(name string) unknownPattern {
	return unknownPattern{path: []string{name}, pat: cel.AttributePattern(name)}
}

// pruneUnknown drops every pattern that has a proper prefix also in the set.
// cel-go returns the first pattern that matches an attribute, and it goes over
// its candidates in map order: two overlapping patterns (a whole collector and
// one of its unknown fields) would make the unknown trail, and so the reason of
// an ERROR, differ from run to run. The prefix covers the attributes it matches.
func pruneUnknown(ps []unknownPattern) []*cel.AttributePatternType {
	var out []*cel.AttributePatternType
	for _, p := range ps {
		covered := slices.ContainsFunc(ps, func(q unknownPattern) bool {
			return len(q.path) < len(p.path) && slices.Equal(q.path, p.path[:len(q.path)])
		})
		if !covered {
			out = append(out, p.pat)
		}
	}
	return out
}

// fieldPattern matches the dot-separated field of a collector variable whose
// facts are value (fieldQualifiers: a map key is the rest of the path).
func fieldPattern(value any, name, field string) unknownPattern {
	quals, ok := fieldQualifiers(reflect.TypeOf(value).Elem(), field)
	if !ok {
		quals = strings.Split(field, ".") // runCollector rejects such a field; never reached
	}
	pat := cel.AttributePattern(name)
	for _, q := range quals {
		pat = pat.QualString(q)
	}
	return unknownPattern{path: append([]string{name}, quals...), pat: pat}
}

// unknownReason explains an undetermined result v of an expression with these reads. It names the collectors, and the fields that were not
// determined, that it reads and v depends on.
func (e *evalEnv) unknownReason(b *bindings, reads []factRead, v ref.Val) string {
	trails := unknownTrails(v)
	parts := e.unknownParts(b, reads, trails)
	if len(parts) == 0 && trails != nil {
		parts = e.unknownParts(b, reads, nil)
	}
	if len(parts) == 0 {
		parts = e.unknownParts(b, nil, nil) // never reached: something that it reads is unknown
	}
	return strings.Join(parts, "; ")
}

// unknownParts lists the inputs that are unknown, in the order of the bindings. reads limits them to what an expression reads, trails
// to what its result says it depends on; nil limits nothing. Neither is enough: an expression has reads that did not matter, and of a collector,
// or a map, that is itself unknown the trails do not say which part was read (pruneUnknown).
func (e *evalEnv) unknownParts(b *bindings, reads []factRead, trails map[string][][]string) []string {
	relevant := func(name string) bool {
		_, ok := trails[name]
		return (trails == nil || ok) && (reads == nil || slices.ContainsFunc(reads, func(r factRead) bool { return r.name == name }))
	}
	relevantField := func(field string) bool {
		name, rest, _ := strings.Cut(field, ".")
		if !relevant(name) {
			return false
		}
		quals, ok := fieldQualifiers(reflect.TypeOf(e.collected[name].facts.Value).Elem(), rest)
		if !ok {
			return true
		}
		if reads != nil && !slices.ContainsFunc(reads, func(r factRead) bool { return r.name == name && r.covers(quals, b.params) }) {
			return false
		}
		return trails == nil || slices.ContainsFunc(trails[name], func(p []string) bool {
			n := min(len(p), len(quals))
			return slices.Equal(p[:n], quals[:n])
		})
	}
	var parts []string
	for _, name := range b.failed {
		switch c := e.collected[name]; {
		case !relevant(name):
		case c != nil && c.err != nil:
			parts = append(parts, fmt.Sprintf("%s: %v", name, c.err))
		default:
			parts = append(parts, name+": not collected")
		}
	}
	for _, name := range b.incomplete {
		if relevant(name) {
			parts = append(parts, fmt.Sprintf("%s: incomplete observation (%s)", name, summarize(e.collected[name].facts.Skipped)))
		}
	}
	for _, field := range b.unknownFields {
		if relevantField(field) {
			name, _, _ := strings.Cut(field, ".")
			parts = append(parts, fmt.Sprintf("%s: not determined (%s)", field, summarize(e.collected[name].facts.Skipped)))
		}
	}
	for _, field := range b.partialFields {
		if relevantField(field) {
			name, _, _ := strings.Cut(field, ".")
			parts = append(parts, fmt.Sprintf("%s: incomplete observation (%s)", field, summarize(e.collected[name].facts.Skipped)))
		}
	}
	return parts
}

// unknownVars returns the variables an unknown value depends on, or nil.
func unknownVars(v ref.Val) map[string]bool {
	trails := unknownTrails(v)
	if trails == nil {
		return nil
	}
	vars := map[string]bool{}
	for name := range trails {
		vars[name] = true
	}
	return vars
}

// unknownTrails returns the attributes an unknown value depends on: for each
// variable, the qualifier paths read from it (as text). It is nil when v does
// not say.
func unknownTrails(v ref.Val) map[string][][]string {
	u, ok := v.(*types.Unknown)
	if !ok {
		return nil
	}
	trails := map[string][][]string{}
	for _, id := range u.IDs() {
		ts, _ := u.GetAttributeTrails(id)
		for _, t := range ts {
			var path []string
			for _, q := range t.QualifierPath() {
				path = append(path, fmt.Sprint(q))
			}
			trails[t.Variable()] = append(trails[t.Variable()], path)
		}
	}
	if len(trails) == 0 {
		return nil
	}
	return trails
}

// eval evaluates p. The details have its cost, and for an expect expression the values of its parts.
func (e *evalEnv) eval(p *program, act cel.Activation) (ref.Val, *cel.EvalDetails, error) {
	if p.ordersMaps {
		var err error
		if act, err = e.withMapOrders(act); err != nil {
			return nil, nil, err
		}
	}
	v, det, err := p.prg.ContextEval(e.ctx, act)
	if isCELPanic(err) {
		// evaluate makes it the ERROR of the check, whatever the expression is for: an error of a show or a text would leave the
		// check MANUAL or FAIL, with what the panic said (ADR 0026). cel-go does not say where it was: the place is this one and its
		// callers, which tell the expression.
		panic("panic inside CEL")
	}
	return v, det, err
}

// isCELPanic reports whether err is a panic that cel-go recovered from during an evaluation. It gives an error of no type of its own
// with what the panic said; an error of the expression is a *types.Err, and a limit or an interrupt an EvalCancelledError.
func isCELPanic(err error) bool {
	if err == nil || !strings.HasPrefix(err.Error(), "internal error: ") {
		return false
	}
	var exprErr *types.Err
	return !errors.As(err, &exprErr)
}

// evaluate runs one check instance. A panic makes the check an ERROR, and the scan goes on with the others (ADR 0026). The reason
// says where it was, not what the panic said, which can hold a value of the host.
func (e *evalEnv) evaluate(cc *compiledCheck, params map[string]any) (o outcome) {
	defer func() {
		if recover() != nil {
			o = errorOutcome("the evaluation of %s panicked: %s", cc.check.ID, panics.Bug(panics.Site()))
			o.panicked = true
		}
	}()
	o = e.evaluateCheck(cc, params)
	if o.status == StatusPass || o.status == StatusManual {
		o.evidence = append(e.notes(cc), o.evidence...)
	}
	return o
}

// notes are the notes of the collectors about what the check looks at. Of a field that is partial, the reason says what is missing.
func (e *evalEnv) notes(cc *compiledCheck) []Evidence {
	var out []Evidence
	for _, p := range []*program{cc.expect, cc.setting, cc.over, cc.where, cc.show} {
		if p == nil {
			continue
		}
		for _, r := range p.reads {
			c := e.collected[r.name]
			if c == nil || !c.ok() {
				continue
			}
			for _, n := range c.facts.Notes {
				if slices.ContainsFunc(n.Fields, func(f string) bool { return r.covers([]string{f}, nil) && !slices.Contains(c.facts.Partial, f) }) &&
					!slices.ContainsFunc(out, func(ev Evidence) bool { return ev.Key == n.Key }) {
					out = append(out, Evidence{Key: n.Key, Text: n.Text})
				}
			}
		}
	}
	return out
}

// evaluateCheck is evaluate without the guard against panics (ADR 0006 §5).
func (e *evalEnv) evaluateCheck(cc *compiledCheck, params map[string]any) outcome {
	c := cc.check
	if len(c.Platforms) > 0 {
		if e.os.Family == hostfs.FamilyUnknown || e.os.Family == "" {
			return errorOutcome("operating system not recognized; this check applies to %s", strings.Join(c.Platforms, ", "))
		}
		if !slices.Contains(c.Platforms, e.os.Family) {
			return outcome{status: StatusNotApplicable, reason: fmt.Sprintf("applies to %s, not %s", strings.Join(c.Platforms, ", "), e.os.Family)}
		}
	}
	b, err := e.bind(cc, params)
	if err != nil {
		return errorOutcome("%v", err)
	}

	if cc.applies != nil {
		v, _, err := e.eval(cc.applies, b.strict)
		switch {
		case err != nil:
			return errorOutcome("applies: %v", err)
		case types.IsUnknown(v):
			return errorOutcome("cannot decide whether the check applies: %s", e.unknownReason(b, cc.applies.reads, v))
		case v == types.False:
			return outcome{status: StatusNotApplicable, reason: "applies is false: " + cc.applies.source,
				evidence: e.pathEvidence(cc.appliesPaths, b.strict, nil)}
		}
	}

	switch {
	case c.File != nil:
		spec, err := c.File.withParams(params)
		if err != nil {
			return errorOutcome("%v", err)
		}
		return e.evalFile(spec)
	case cc.setting != nil:
		return e.evalSetting(cc, params, b)
	case cc.expect != nil:
		v, det, err := e.eval(cc.expect, b.strict)
		switch {
		case err != nil:
			note := ""
			if _, key, ok := strings.Cut(err.Error(), "no such key: "); ok {
				for _, p := range cc.evidencePaths {
					if p.optional || p.tested {
						continue // it does not fail for a key that is missing
					}
					name, rest, _ := strings.Cut(p.path, ".")
					if index := "[" + strconv.Quote(key) + "]"; slices.Contains(strings.Split(rest, "."), key) || strings.Contains(rest, index) {
						note = e.absentNote(name)
						if p.setting && (strings.HasSuffix(rest, index) || strings.HasSuffix(rest, "."+key)) { // as a setting check says it
							return errorOutcome("%s is not set and its default is not known%s", p.path, note)
						}
					}
				}
			}
			return errorOutcome("expect: %v%s", err, note)
		case types.IsUnknown(v):
			return errorOutcome("%s", e.unknownReason(b, cc.expect.reads, v))
		}
		if v == types.True {
			return outcome{status: StatusPass, evidence: e.pathEvidence(cc.evidencePaths, b.strict, nil)}
		}
		ds := cc.clauses.decided(det.State())
		o := outcome{status: StatusFail, evidence: e.pathEvidence(cc.evidencePaths, b.strict, func(p evidencePath) int {
			return weigh(ds, p, params)
		})}
		if c.Failure != "" {
			o.evidence = append([]Evidence{{Key: failureKey, Text: c.Failure}}, o.evidence...)
		}
		return o
	case cc.over != nil:
		return e.evalViolations(cc, b)
	case c.Manual != nil:
		o := outcome{status: StatusManual, reason: c.Manual.Guidance}
		o.reasonKo = c.Manual.GuidanceKo
		if cc.show != nil {
			v, _, err := e.eval(cc.show, b.strict)
			switch {
			case err != nil:
				note := " (evidence unavailable: " + err.Error() + ")"
				o.note(note, note)
				o.showErr = err.Error()
			case types.IsUnknown(v):
				reason := e.unknownReason(b, cc.show.reads, v)
				if c.Manual.ShowPartial {
					if seen, _, err := e.eval(cc.show, b.partial); err == nil && !types.IsUnknown(seen) {
						// Without the digest: an attestation is for the whole of what there is.
						o.evidence, o.omitted = listEvidence("show", seen)
						o.note(" (only what could be seen is listed, and the rest can change it: "+reason+")",
							" (확인된 것만 표시한 목록이며, 확인하지 못한 부분에 따라 달라질 수 있습니다: "+reason+")")
						break
					}
				}
				note := " (evidence unavailable: " + reason + ")"
				o.note(note, note)
			default:
				o.evidence, o.omitted = listEvidence("show", v)
				o.evidenceDigest, _ = showDigest(v)
			}
		}
		return o
	}
	return errorOutcome("check has no kind")
}

func (e *evalEnv) evalSetting(cc *compiledCheck, params map[string]any, b *bindings) outcome {
	spec := cc.check.Setting
	var lo, hi int64
	if r := spec.Range; r != nil {
		var err error
		if lo, err = r.Min.resolve(params); err == nil {
			hi, err = r.Max.resolve(params)
		}
		if err != nil {
			return errorOutcome("setting.range: %v", err)
		}
	}
	v, _, err := e.eval(cc.setting, b.strict)
	switch {
	case err != nil:
		return errorOutcome("setting.fact: %v", err)
	case types.IsUnknown(v):
		// The unreadable part may hold the value that matters: never decide.
		return errorOutcome("%s", e.unknownReason(b, cc.setting.reads, v))
	}
	opt, ok := v.(*types.Optional)
	if !ok {
		return errorOutcome("setting.fact: unexpected value %v", v)
	}
	key := spec.Fact
	want := describeWant(spec, lo, hi)
	if !opt.HasValue() {
		switch spec.Absent {
		case "fail":
			return outcome{status: StatusFail, evidence: []Evidence{{Key: key, Text: "not set; expected " + want}}}
		default:
			name, _, _ := strings.Cut(key, ".")
			return errorOutcome("%s is not set and its default is not known%s", key, e.absentNote(name))
		}
	}
	s, ok := asSetting(opt.GetValue())
	if !ok {
		return errorOutcome("setting.fact: %s is not a Setting", key)
	}
	state := "explicit"
	if !s.Explicit {
		state = "default"
		switch spec.Absent {
		case "fail":
			return outcome{status: StatusFail, evidence: []Evidence{{Key: key,
				Text: fmt.Sprintf("not set (default %q); expected %s", s.Value, want), Source: s.Source}}}
		case "error":
			return errorOutcome("%s is not set explicitly", key)
		}
	}
	pass, err := compareSetting(spec, lo, hi, s.Value)
	if err != nil {
		return errorOutcome("%s: %v", key, err)
	}
	o := outcome{status: StatusFail, evidence: []Evidence{{Key: key,
		Text: fmt.Sprintf("%q (%s); expected %s", s.Value, state, want), Source: s.Source}}}
	if pass {
		o.status = StatusPass
	}
	return o
}

// absentNote says why the facts of a collector lack a value.
func (e *evalEnv) absentNote(name string) string {
	if c := e.collected[name]; c != nil && c.ok() && c.facts.Absent != "" {
		return " (" + c.facts.Absent + ")"
	}
	return ""
}

func compareSetting(spec *SettingSpec, lo, hi int64, value string) (bool, error) {
	if facts.IsInvalid(value) {
		// A value the program cannot read (login.defs "090") makes it fall
		// back to its default: it never satisfies a check, and it is not an
		// evaluation error. The checks that read such settings want values
		// the default does not meet; a check whose range includes the default
		// would need to compare it instead.
		return false, nil
	}
	switch {
	case len(spec.In) > 0:
		return slices.Contains(spec.In, value), nil
	case spec.Range != nil:
		n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil {
			return false, fmt.Errorf("value %q is not an integer", value)
		}
		return n >= lo && n <= hi, nil
	default:
		re, err := regexp.Compile(`^(?:` + spec.Matches + `)$`)
		if err != nil {
			return false, err
		}
		return re.MatchString(value), nil
	}
}

// resolve returns the bound's value; a parameter must be an int.
func (b *Bound) resolve(params map[string]any) (int64, error) {
	if b.Param == "" {
		return b.Value, nil
	}
	v, ok := params[b.Param].(int64)
	if !ok {
		return 0, fmt.Errorf("params.%s is not an integer", b.Param)
	}
	return v, nil
}

func describeWant(spec *SettingSpec, lo, hi int64) string {
	switch {
	case len(spec.In) > 0:
		return "one of [" + strings.Join(spec.In, ", ") + "]"
	case spec.Range != nil:
		return fmt.Sprintf("%d–%d", lo, hi)
	}
	return "a value matching " + spec.Matches
}

// pathEvidence reports the values of fact paths an expression reads; weight, if set, says how much a path had to do with the result.
func (e *evalEnv) pathEvidence(paths []evidencePath, act cel.Activation, weight func(evidencePath) int) []Evidence {
	var ev []Evidence
	for _, p := range paths {
		v, _, err := e.eval(p.prog, act)
		path := p.path
		if p.param != "" {
			key, ok := paramString(act, p.param)
			if !ok || key == "" {
				continue // a parameter that the profile does not set names nothing
			}
			path = strings.Replace(path, "["+p.param+"]", "["+strconv.Quote(key)+"]", 1)
		}
		item := Evidence{Key: path}
		if weight != nil {
			item.weight = weight(p)
		}
		switch {
		case err != nil && p.mapKey && strings.Contains(err.Error(), "no such key"):
			// Selecting a fact path fails on a map key the host does not have.
			if p.optional {
				continue
			}
			item.Text = path + ": not set"
		case err != nil:
			item.Text = path + ": " + err.Error()
		case types.IsUnknown(v):
			continue
		default:
			if s, ok := v.Value().(string); ok && s == "" && strings.HasSuffix(path, ".why") {
				continue // a "why" says what is wrong, so there is nothing to show without one
			}
			item.Text, item.Source = describeValue(path, v)
		}
		ev = append(ev, item)
	}
	return ev
}

// paramString is the value of the string parameter name ("params.setting") in act.
func paramString(act cel.Activation, name string) (string, bool) {
	v, found := act.ResolveName(name)
	if !found {
		return "", false
	}
	if rv, isVal := v.(ref.Val); isVal {
		v = rv.Value()
	}
	s, ok := v.(string)
	return s, ok
}

// describeValue renders one fact value as evidence text: settings with their
// state and source, maps as their keys, anything else as a literal.
func describeValue(path string, v ref.Val) (text, source string) {
	if s, ok := asSetting(v); ok {
		state := "explicit"
		if !s.Explicit {
			state = "default"
		}
		return fmt.Sprintf("%s = %q (%s)", path, s.Value, state), s.Source
	}
	if m, ok := v.(traits.Mapper); ok {
		var keys []string
		for it := m.Iterator(); it.HasNext() == types.True; {
			keys = append(keys, fmt.Sprint(it.Next().Value()))
		}
		if len(keys) == 0 {
			return path + " is empty", ""
		}
		slices.Sort(keys)
		return path + " has " + strings.Join(boundList(keys, maxShownKeys), ", "), ""
	}
	return path + " = " + render(v), ""
}

func (e *evalEnv) evalViolations(cc *compiledCheck, b *bindings) outcome {
	spec := cc.check.Violations
	over, _, err := e.eval(cc.over, b.strict)
	if err != nil {
		return errorOutcome("violations.over: %v", err)
	}
	if !types.IsUnknown(over) {
		o := e.matchViolations(cc, b, over)
		if o.status == StatusPass && o.coverage.Count == 0 && !spec.AllowEmpty {
			return errorOutcome("%s is empty, so there was nothing to check", spec.Over)
		}
		return o
	}
	reason := e.unknownReason(b, slices.Concat(cc.over.reads, cc.where.reads), over)
	for name := range unknownVars(over) {
		if slices.Contains(b.failed, name) {
			return errorOutcome("%s", reason)
		}
	}
	// Only incomplete facts: the elements that were seen can still fail the
	// check (ADR 0006 §5). matchViolations judges them with complete facts
	// only, so a guess about what was not seen never makes one fail.
	if over, _, err = e.eval(cc.over, b.partial); err != nil || types.IsUnknown(over) {
		return errorOutcome("%s", reason)
	}
	o := e.matchViolations(cc, b, over)
	if o.status != StatusFail {
		return errorOutcome("%s", reason)
	}
	return o
}

// elemActivation binds the violations element on top of the check's other
// variables, so they are bound once per check rather than once per element.
type elemActivation struct {
	base cel.Activation
	name string
	val  ref.Val
}

func (a *elemActivation) ResolveName(name string) (any, bool) {
	if name == a.name {
		return a.val, true
	}
	return a.base.ResolveName(name)
}

func (a *elemActivation) Parent() cel.Activation { return nil }

// matchViolations evaluates where for every element of the population, with
// complete facts only. Together, the evaluations may cost at most
// celCheckBudget.
func (e *evalEnv) matchViolations(cc *compiledCheck, b *bindings, over ref.Val) outcome {
	spec := cc.check.Violations
	list, ok := over.(traits.Lister)
	if !ok {
		return errorOutcome("violations.over is not a list")
	}
	n := int(list.Size().(types.Int))
	elem := &elemActivation{base: b.strict, name: spec.As}
	act, err := cel.PartialVars(elem, b.strictUnknown...)
	if err != nil {
		return errorOutcome("%v", err)
	}
	var spent uint64
	eval := func(p *program) (ref.Val, error) {
		v, det, err := e.eval(p, act)
		if cost := det.ActualCost(); cost != nil {
			spent += *cost
		}
		return v, err
	}
	o := outcome{status: StatusPass}
	var firstErr error
	var firstUnknown ref.Val
	checked := 0
	for ; checked < n && spent <= celCheckBudget; checked++ {
		elem.val = list.Get(types.Int(checked))
		v, err := eval(cc.where)
		switch {
		case err != nil:
			if firstErr == nil {
				firstErr = err
			}
			continue
		case types.IsUnknown(v):
			if firstUnknown == nil {
				firstUnknown = v
			}
			continue
		case v != types.True:
			continue
		}
		o.status = StatusFail
		if len(o.evidence) == maxEvidence {
			o.omitted++
			continue
		}
		o.evidence = append(o.evidence, violation(cc, checked, eval))
	}
	o.coverage = &Coverage{Population: spec.Over, Count: checked}
	switch {
	case o.status == StatusFail:
		return o // what matched fails, whatever else could not be decided
	case checked < n:
		return errorOutcome("stopped after %d of %d elements of %s: the evaluation cost limit was reached", checked, n, spec.Over)
	case firstErr != nil:
		return errorOutcome("violations.where: %v", firstErr)
	case firstUnknown != nil:
		return errorOutcome("%s", e.unknownReason(b, cc.where.reads, firstUnknown))
	}
	return o
}

// violation is the evidence of one matching element. A key or text that
// cannot be evaluated does not undo the match.
func violation(cc *compiledCheck, i int, eval func(*program) (ref.Val, error)) Evidence {
	ev := Evidence{Key: fmt.Sprintf("%s[%d]", cc.check.Violations.Over, i)}
	if k, err := eval(cc.key); err == nil && !types.IsUnknown(k) {
		ev.Key = fmt.Sprint(k.Value())
	}
	switch t, err := eval(cc.text); {
	case err != nil:
		ev.Text = "matched; its text could not be evaluated: " + err.Error()
	case types.IsUnknown(t):
		ev.Text = "matched; its text depends on facts that were not observed"
	default:
		ev.Text = fmt.Sprint(t.Value())
	}
	return ev
}

// asSetting returns v as a Setting: map entries hold Setting values, struct
// fields come back as pointers.
func asSetting(v ref.Val) (facts.Setting, bool) {
	switch x := v.Value().(type) {
	case facts.Setting:
		return x, true
	case *facts.Setting:
		if x != nil {
			return *x, true
		}
	}
	return facts.Setting{}, false
}

// render formats a CEL value for evidence; it shows at most maxShownKeys
// elements of a list.
func render(v ref.Val) string {
	if s, ok := asSetting(v); ok {
		return strconv.Quote(s.Value)
	}
	if x, ok := v.Value().(string); ok {
		return strconv.Quote(x)
	}
	if l, ok := v.(traits.Lister); ok {
		n := int(l.Size().(types.Int))
		parts := make([]string, 0, min(n, maxShownKeys))
		for i := range min(n, maxShownKeys) {
			parts = append(parts, render(l.Get(types.Int(i))))
		}
		if n > maxShownKeys {
			parts = append(parts, fmt.Sprintf("and %d more", n-maxShownKeys))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	return goText(v)
}

// listEvidence turns a show value into evidence items, one per list element
// up to maxEvidence; strings are shown as they are.
func listEvidence(key string, v ref.Val) ([]Evidence, int) {
	l, ok := v.(traits.Lister)
	if !ok {
		return []Evidence{{Key: key, Text: render(v)}}, 0
	}
	n := int(l.Size().(types.Int))
	ev := make([]Evidence, 0, min(n, maxEvidence))
	for i := range min(n, maxEvidence) {
		item := l.Get(types.Int(i))
		text, ok := item.Value().(string)
		if !ok {
			text = render(item)
		}
		ev = append(ev, Evidence{Key: fmt.Sprintf("%s[%d]", key, i), Text: text})
	}
	return ev, n - len(ev)
}

// evalFile evaluates a file check from the file collector's metadata
// (ADR 0006 §3). Only the check's own patterns matter: what the collector
// could not observe elsewhere does not affect it.
func (e *evalEnv) evalFile(spec *FileSpec) outcome {
	switch {
	case e.files == nil:
		return errorOutcome("file metadata was not collected")
	case !e.files.ok():
		return errorOutcome("files: %v", e.files.err)
	}
	ff, ok := e.files.facts.Value.(*fileFacts)
	if !ok {
		return errorOutcome("files: unexpected facts %T", e.files.facts.Value)
	}
	type pathResult struct {
		status Status
		ev     Evidence
	}
	var results []pathResult
	var problems []string
	seen := map[string]bool{} // by where the files are
	add := func(st Status, key, text string) {
		results = append(results, pathResult{st, Evidence{Key: key, Text: text, Source: key}})
	}
	for _, pattern := range spec.Paths {
		po, ok := ff.Patterns[pattern]
		switch {
		case !ok:
			problems = append(problems, pattern+notObserved)
			continue
		case po.Err != "":
			problems = append(problems, po.Err)
			continue
		}
		problems = append(problems, po.Problems...)
		files := po.Files
		if isGlob(pattern) && len(spec.SkipNames) > 0 {
			files = slices.DeleteFunc(slices.Clone(files), func(obs fileObservation) bool { return spec.skipped(obs.Path) })
		}
		if isGlob(pattern) && len(files) == 0 {
			if len(po.Problems) == 0 {
				add(outcomeStatus(spec.NoMatch), pattern, pattern+": no matching files")
			}
			continue
		}
		for _, obs := range files {
			p := obs.Path
			if obs.Real != "" && seen[obs.Real] {
				continue // the same file by another path
			}
			seen[obs.Real] = true
			switch {
			case obs.Err != "":
				problems = append(problems, obs.Err)
			case obs.DanglingLink != "":
				// Not missing: the file appears as soon as the target is
				// created, so this can fail but never pass, except in the
				// directories that the check names (dead_links_to).
				text := fmt.Sprintf("%s: symbolic link to %s, which does not exist", p, obs.DanglingTarget)
				if obs.DanglingLink != p {
					text = fmt.Sprintf("%s: %s is a symbolic link to %s, which does not exist", p, obs.DanglingLink, obs.DanglingTarget)
				}
				switch {
				case obs.DanglingLink == p && slices.Contains(spec.DeadLinksTo, obs.DanglingDir):
					// Only root can create this target, so nobody else decides what appears.
					add(outcomeStatus(spec.Missing), p, text)
				case outcomeStatus(spec.Missing) == StatusFail:
					add(StatusFail, p, text)
				default:
					problems = append(problems, text)
				}
			case obs.Unmounted != "" && spec.EmptyIsUnmounted:
				problems = append(problems, obs.Unmounted)
			case obs.Missing:
				add(outcomeStatus(spec.Missing), p, p+": does not exist")
			case obs.Masked:
				add(outcomeStatus(spec.Missing), p, p+": masked (a symbolic link to /dev/null)")
			default:
				st, text, err := checkFile(spec, obs, ff.IDs)
				if err != nil {
					problems = append(problems, err.Error())
					continue
				}
				if st == StatusPass && obs.Changed {
					problems = append(problems, p+": the command of the image changes its owner, group or mode, which are read as they are in the image")
				}
				add(st, p, text)
			}
		}
	}
	o := outcome{status: StatusNotApplicable}
	for _, r := range results {
		if r.status.precedence() > o.status.precedence() {
			o.status = r.status
		}
	}
	for _, r := range results {
		if r.status == o.status || o.status == StatusPass {
			o.evidence = append(o.evidence, r.ev)
		}
	}
	switch {
	case o.status == StatusFail:
		return o // what was seen fails, whatever could not be seen
	case len(problems) > 0:
		return errorOutcome("%s", summarize(problems))
	case o.status == StatusNotApplicable:
		o.reason = "no matching files exist"
	case o.status == StatusError:
		o.reason = "a required file does not exist"
	}
	return o
}

func outcomeStatus(s string) Status {
	switch s {
	case "pass":
		return StatusPass
	case "fail":
		return StatusFail
	case "not_applicable":
		return StatusNotApplicable
	}
	return StatusError
}

// checkFile compares one file's owner, group and mode with the spec.
func checkFile(spec *FileSpec, obs fileObservation, ids *idMap) (Status, string, error) {
	fi := obs.Info
	var unsure error
	var bad []string
	if len(spec.Owner) > 0 {
		ok, err := ids.matches(spec.Owner, fi.UID, false)
		if err != nil {
			return "", "", err
		}
		if !ok {
			bad = append(bad, fmt.Sprintf("owner %s is not %s", ids.userName(fi.UID), strings.Join(spec.Owner, " or ")))
		}
	}
	if len(spec.Group) > 0 {
		ok, err := ids.matches(spec.Group, fi.GID, true)
		if err != nil {
			return "", "", err
		}
		if !ok {
			bad = append(bad, fmt.Sprintf("group %s is not %s", ids.groupName(fi.GID), strings.Join(spec.Group, " or ")))
		}
	}
	if len(spec.GroupRead) > 0 && fi.Perm()&0o070 != 0 {
		ok, err := ids.matches(spec.GroupRead, fi.GID, true)
		if err != nil {
			return "", "", err
		}
		if !ok {
			bad = append(bad, fmt.Sprintf("group %s has access but only %s may", ids.groupName(fi.GID), strings.Join(spec.GroupRead, " or ")))
		}
	}
	if spec.Mode != "" {
		maxMode, _ := strconv.ParseUint(spec.Mode, 8, 32)
		perm := fi.Perm()
		over := perm &^ uint32(maxMode)
		who := ""
		if spec.RootGroupWrite && over&0o020 != 0 {
			switch {
			case len(obs.Writers) > 0:
				who = " (" + strings.Join(obs.Writers, ", ") + " can write it)"
			case obs.WritersUnsure != "":
				unsure = fmt.Errorf("%s: %s", fi.Path, obs.WritersUnsure)
				over &^= 0o020
			default:
				over &^= 0o020
			}
		}
		if over != 0 {
			// A special bit that the mode allows and the file does not have is left out: 0775 exceeds 0755, not 3755.
			bad = append(bad, fmt.Sprintf("mode %04o exceeds %04o%s", perm, uint32(maxMode)&(perm|0o777), who))
		}
	}
	desc := fmt.Sprintf("%s: %s:%s %04o", fi.Path, ids.userName(fi.UID), ids.groupName(fi.GID), fi.Perm())
	if len(bad) > 0 {
		return StatusFail, desc + " — " + strings.Join(bad, ", "), nil
	}
	if unsure != nil {
		return "", "", unsure
	}
	return StatusPass, desc, nil
}

// limitEvidence sorts evidence by key (ADR 0006 §8) and bounds its size;
// omitted counts items left out before.
func limitEvidence(ev []Evidence, omitted int) ([]Evidence, int) {
	slices.SortStableFunc(ev, func(a, b Evidence) int { return compareKeys(a.Key, b.Key) })
	if len(ev) > maxEvidence {
		omitted += len(ev) - maxEvidence
		ev = ev[:maxEvidence]
	}
	for i := range ev {
		ev[i].Text = truncate(ev[i].Text, maxEvidenceText)
	}
	if ev == nil {
		ev = []Evidence{}
	}
	return ev, omitted
}

// compareKeys orders evidence keys, comparing list indexes as numbers:
// show[2] comes before show[10].
func compareKeys(a, b string) int {
	return strings.Compare(orderKey(a), orderKey(b))
}

// orderKey is the key with a list index padded to a fixed width, so that
// comparing the keys as text puts show[2] before show[10] and stays a total order
// when indexed and other keys mix.
func orderKey(key string) string {
	prefix, index, ok := splitIndex(key)
	if !ok {
		return key
	}
	return prefix + "[" + strings.Repeat("0", max(20-len(index), 0)) + index + "]"
}

// splitIndex splits "name[12]" into "name" and "12".
func splitIndex(key string) (prefix, index string, ok bool) {
	i := strings.LastIndexByte(key, '[')
	if i < 0 || !strings.HasSuffix(key, "]") {
		return "", "", false
	}
	index = strings.TrimLeft(key[i+1:len(key)-1], "0")
	for _, r := range key[i+1 : len(key)-1] {
		if r < '0' || r > '9' {
			return "", "", false
		}
	}
	return key[:i], index, i+2 < len(key)
}

// summarize joins the distinct items, showing at most maxReasonItems.
func summarize(items []string) string {
	return strings.Join(boundList(distinct(items), maxReasonItems), "; ")
}

// distinct returns items without repeats, in their first order.
func distinct(items []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range items {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// boundList keeps the first n items and says how many were left out.
func boundList(items []string, n int) []string {
	if len(items) <= n {
		return items
	}
	return append(items[:n:n], fmt.Sprintf("and %d more", len(items)-n))
}

// truncate shortens s to at most n bytes without splitting a UTF-8 sequence.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
