package engine

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"cel.dev/cel-go/cel"
	celast "cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/ext"

	"github.com/with-developer/vmsctl/internal/facts"
)

// Evaluation limits for every CEL program (ADR 0006 §3). A violations check
// runs where, key and text once per element; together they may cost at most
// celCheckBudget.
const (
	celCostLimit      = 1_000_000
	celCheckBudget    = 10 * celCostLimit
	celInterruptEvery = 100
)

// celTypeName is the CEL name cel-go gives a Go struct type.
func celTypeName(t reflect.Type) string {
	pkg := t.PkgPath()
	return pkg[strings.LastIndex(pkg, "/")+1:] + "." + t.Name()
}

// newBaseEnv declares one variable per collector, with the collector's fact
// type. Fact field names come from their json tags.
func newBaseEnv(collectors map[string]Collector) (*cel.Env, error) {
	nativeArgs := []any{types.ParseStructTag("json")}
	var vars []cel.EnvOption
	for _, name := range sortedKeys(collectors) {
		c := collectors[name]
		t := c.Type()
		if t.Kind() != reflect.Struct {
			return nil, fmt.Errorf("collector %s: facts must be a struct, not %s", name, t)
		}
		if err := facts.CheckType(t); err != nil {
			return nil, fmt.Errorf("collector %s: %w", name, err)
		}
		nativeArgs = append(nativeArgs, t)
		vars = append(vars, cel.Variable(name, cel.ObjectType(celTypeName(t))))
	}
	opts := []cel.EnvOption{
		cel.OptionalTypes(),
		ext.Strings(), ext.Lists(), ext.Sets(), ext.Math(),
		ext.NativeTypes(nativeArgs...),
	}
	return cel.NewEnv(append(opts, vars...)...)
}

// compiledCheck holds a check's CEL programs, ready to evaluate.
type compiledCheck struct {
	check   *Check
	env     *cel.Env // base env plus params
	elemEnv *cel.Env // env plus the violations element variable
	applies *program
	expect  *program
	setting *program // the Setting fact, optionally selected
	over    *program
	where   *program
	key     *program
	text    *program
	show    *program
	// evidencePaths are the fact paths an expect expression reads, and
	// appliesPaths those applies reads.
	evidencePaths, appliesPaths []evidencePath
	// clauses is the boolean structure of expect.
	clauses *clause
	// vars are the collector variables any expression references.
	vars []string
}

// evidencePath is a fact path compiled for evidence.
type evidencePath struct {
	factPath
	prog *program
}

// program is one compiled expression.
type program struct {
	source string
	ast    *cel.Ast
	prg    cel.Program
	vars   []string // referenced collector variables
	reads  []factRead
	// ordersMaps is true when a macro of the expression may go over a map (orderedMaps).
	ordersMaps bool
}

// compileCheck compiles every expression of c against base, which declares
// the collectors in known.
func compileCheck(base *cel.Env, known map[string]Collector, c *Check) (*compiledCheck, error) {
	var paramVars []cel.EnvOption
	for _, name := range sortedKeys(c.Params) {
		t := cel.IntType
		if c.Params[name].Type == "string" {
			t = cel.StringType
		}
		paramVars = append(paramVars, cel.Variable("params."+name, t))
	}
	env, err := base.Extend(paramVars...)
	if err != nil {
		return nil, err
	}
	cc := &compiledCheck{check: c, env: env}
	compile := func(e *cel.Env, what, src string, want *cel.Type) (*program, error) {
		return compileExpr(e, known, what, src, want)
	}

	if c.Applies != "" {
		if cc.applies, err = compile(env, "applies", c.Applies, cel.BoolType); err != nil {
			return nil, err
		}
		if cc.appliesPaths, err = compilePaths(env, known, cc.applies); err != nil {
			return nil, err
		}
	}
	switch {
	case c.Expect != "":
		// The values of its parts say which of them decided.
		if cc.expect, err = compileExpr(env, known, "expect", c.Expect, cel.BoolType, cel.OptTrackState); err != nil {
			return nil, err
		}
		if hasComprehension(cc.expect) {
			return nil, fmt.Errorf("expect: comprehensions (all, exists, filter, map) belong in a violations check")
		}
		if cc.evidencePaths, err = compilePaths(env, known, cc.expect); err != nil {
			return nil, err
		}
		cc.clauses = clauses(cc.expect, known)
	case c.Setting != nil:
		src, err := optionalLast(c.Setting.Fact)
		if err != nil {
			return nil, err
		}
		settingT := cel.OptionalType(cel.ObjectType(celTypeName(reflect.TypeFor[facts.Setting]())))
		if cc.setting, err = compile(env, "setting.fact", src, settingT); err != nil {
			return nil, err
		}
	case c.Violations != nil:
		v := c.Violations
		if cc.over, err = compile(env, "violations.over", v.Over, nil); err != nil {
			return nil, err
		}
		elem, ok := listElem(cc.over)
		if !ok {
			return nil, fmt.Errorf("violations.over must be a list, not %s", cc.over.outputType())
		}
		envElem, err := env.Extend(cel.Variable(v.As, elem))
		if err != nil {
			return nil, err
		}
		cc.elemEnv = envElem
		if cc.where, err = compile(envElem, "violations.where", v.Where, cel.BoolType); err != nil {
			return nil, err
		}
		if cc.key, err = compile(envElem, "violations.key", v.Key, cel.StringType); err != nil {
			return nil, err
		}
		if cc.text, err = compile(envElem, "violations.text", v.Text, cel.StringType); err != nil {
			return nil, err
		}
	case c.Manual != nil && c.Manual.Show != "":
		if cc.show, err = compile(env, "manual.show", c.Manual.Show, nil); err != nil {
			return nil, err
		}
	}

	seen := map[string]bool{}
	for _, p := range []*program{cc.applies, cc.expect, cc.setting, cc.over, cc.where, cc.key, cc.text, cc.show} {
		if p == nil {
			continue
		}
		for _, v := range p.vars {
			seen[v] = true
		}
	}
	cc.vars = sortedKeys(seen)
	return cc, nil
}

// compilePaths compiles the fact paths p reads, for evidence.
func compilePaths(env *cel.Env, known map[string]Collector, p *program) ([]evidencePath, error) {
	var out []evidencePath
	for _, fp := range factPaths(p, known) {
		pp, err := compileExpr(env, known, "evidence", fp.path, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, evidencePath{fp, pp})
	}
	return out, nil
}

// compileExpr type-checks src and builds a cost-limited program that supports
// partial evaluation. want, if set, is the required output type.
func compileExpr(env *cel.Env, known map[string]Collector, what, src string, want *cel.Type, extra ...cel.EvalOption) (*program, error) {
	ast, iss := env.Compile(src)
	if iss.Err() != nil {
		// The expression and a caret under the column are on lines of their own, which stay when the error is printed.
		var errs []error
		for _, l := range strings.Split(iss.Err().Error(), "\n") {
			errs = append(errs, errors.New(l))
		}
		return nil, fmt.Errorf("%s: %w", what, errors.Join(errs...))
	}
	if want != nil && !ast.OutputType().IsExactType(want) {
		return nil, fmt.Errorf("%s: must be %s, not %s", what, want, ast.OutputType())
	}
	opts := []cel.ProgramOption{
		cel.EvalOptions(append(extra, cel.OptPartialEval)...),
		cel.CostLimit(celCostLimit),
		cel.InterruptCheckFrequency(celInterruptEvery),
	}
	ordered := orderedMaps(ast.NativeRep())
	if ordered != nil {
		opts = append(opts, ordered)
	}
	prg, err := env.Program(ast, opts...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	p := &program{source: src, prg: prg, ast: ast, ordersMaps: ordered != nil}
	seen := map[string]bool{}
	for _, ref := range ast.NativeRep().ReferenceMap() {
		if _, ok := known[ref.Name]; ok && !seen[ref.Name] {
			seen[ref.Name] = true
			p.vars = append(p.vars, ref.Name)
		}
	}
	sort.Strings(p.vars)
	p.reads = exprReads(ast.NativeRep(), ast.NativeRep().Expr(), known, false)
	return p, nil
}

// hasComprehension reports whether the expression uses a macro that iterates.
func hasComprehension(p *program) bool {
	found := false
	celast.PreOrderVisit(p.ast.NativeRep().Expr(), celast.NewExprVisitor(func(e celast.Expr) {
		if e.Kind() == celast.ComprehensionKind {
			found = true
		}
	}))
	return found
}

// factPath is a fact path an expression reads, e.g. sshd.config.permitrootlogin.
type factPath struct {
	path string
	// mapKey is true when a step selects a map key, which the host may not
	// have; selecting the path then fails.
	mapKey bool
	// param is the string parameter (e.g. "params.setting") whose value is the
	// key of a step, as in settings[params.setting]; the evidence shows the
	// value in its place.
	param string
	// setting is true when the path leads to a facts.Setting.
	setting bool
	// optional is true for a key that the expression reads as optional
	// (map[?"key"]) wherever it reads it: without it there is nothing to show.
	optional bool
	// tested is true for a key that the expression only asks for (has(), in).
	tested bool
}

// factPaths returns the distinct fact paths an expression reads, sorted,
// without paths contained in others. A key of a map that it only asks for is one when the map itself, whose keys the evidence lists,
// is none.
func factPaths(p *program, known map[string]Collector) []factPath {
	ast := p.ast.NativeRep()
	isMap := func(e celast.Expr) bool { return ast.GetType(e.ID()).Kind() == types.MapKind }
	settingName := celTypeName(reflect.TypeFor[facts.Setting]())
	isSetting := func(e celast.Expr) bool {
		t := ast.GetType(e.ID())
		if t.TypeName() == "optional_type" {
			t = t.Parameters()[0]
		}
		return t.Kind() == types.StructKind && t.TypeName() == settingName
	}
	var walk func(e celast.Expr) (factPath, bool)
	walk = func(e celast.Expr) (factPath, bool) {
		switch e.Kind() {
		case celast.IdentKind:
			name := e.AsIdent()
			_, ok := known[name]
			return factPath{path: name}, ok
		case celast.SelectKind:
			sel := e.AsSelect()
			if sel.IsTestOnly() {
				return factPath{}, false
			}
			base, ok := walk(sel.Operand())
			if isSetting(sel.Operand()) {
				// Report the whole setting, so the evidence keeps its value, its
				// source and whether it was set explicitly, whichever of them the
				// expression reads.
				return base, ok
			}
			return factPath{path: base.path + "." + sel.FieldName(), mapKey: base.mapKey || isMap(sel.Operand()), param: base.param, setting: isSetting(e), optional: base.optional}, ok
		case celast.CallKind:
			call := e.AsCall()
			if f := call.FunctionName(); (f == "_[?_]" || f == "_?._") && len(call.Args()) == 2 {
				operand := call.Args()[0]
				if isSetting(operand) { // the whole setting, as above
					return walk(operand)
				}
				if key := call.Args()[1]; key.Kind() == celast.LiteralKind && isMap(operand) {
					if s, isStr := key.AsLiteral().Value().(string); isStr {
						base, ok := walk(operand)
						return factPath{path: base.path + "[" + strconv.Quote(s) + "]", mapKey: true, param: base.param, setting: isSetting(e), optional: true}, ok
					}
				}
				return factPath{}, false
			}
			if call.FunctionName() == "_[_]" && len(call.Args()) == 2 && call.Args()[1].Kind() == celast.LiteralKind {
				if s, isStr := call.Args()[1].AsLiteral().Value().(string); isStr {
					base, ok := walk(call.Args()[0])
					return factPath{path: base.path + "[" + strconv.Quote(s) + "]", mapKey: base.mapKey || isMap(call.Args()[0]), param: base.param, setting: isSetting(e), optional: base.optional}, ok
				}
			}
			if call.FunctionName() == "_[_]" && len(call.Args()) == 2 && isMap(call.Args()[0]) {
				// A key named by a string parameter: a profile says which.
				key := call.Args()[1]
				if ref, found := ast.ReferenceMap()[key.ID()]; found && strings.HasPrefix(ref.Name, "params.") &&
					ast.GetType(key.ID()).Kind() == types.StringKind {
					base, ok := walk(call.Args()[0])
					if base.param != "" {
						return factPath{}, false
					}
					return factPath{path: base.path + "[" + ref.Name + "]", mapKey: true, param: ref.Name, setting: isSetting(e)}, ok
				}
			}
		default:
		}
		return factPath{}, false
	}
	// asked is the key of has(map.key) and of "key" in map, and the path of the map.
	asked := func(e celast.Expr) (key factPath, of string, ok bool) {
		var m celast.Expr
		var step string
		switch e.Kind() {
		case celast.SelectKind:
			if !e.AsSelect().IsTestOnly() {
				return factPath{}, "", false
			}
			m, step = e.AsSelect().Operand(), "."+e.AsSelect().FieldName()
		case celast.CallKind:
			call := e.AsCall()
			if call.FunctionName() != operators.In || call.Args()[0].Kind() != celast.LiteralKind {
				return factPath{}, "", false
			}
			s, isStr := call.Args()[0].AsLiteral().Value().(string)
			if !isStr {
				return factPath{}, "", false
			}
			m, step = call.Args()[1], "["+strconv.Quote(s)+"]"
		default:
			return factPath{}, "", false
		}
		if !isMap(m) {
			return factPath{}, "", false
		}
		base, ok := walk(m)
		return factPath{path: base.path + step, mapKey: true, param: base.param, tested: true}, base.path, ok
	}
	type test struct {
		key factPath
		of  string
	}
	var tests []test
	var paths []factPath
	seen := map[string]int{} // the index in paths
	celast.PreOrderVisit(ast.Expr(), celast.NewExprVisitor(func(e celast.Expr) {
		if e.Kind() != celast.SelectKind && e.Kind() != celast.CallKind {
			return
		}
		if key, of, ok := asked(e); ok {
			tests = append(tests, test{key, of})
			return
		}
		fp, ok := walk(e)
		if !ok || !strings.ContainsAny(fp.path, ".[") {
			return
		}
		if i, ok := seen[fp.path]; ok {
			paths[i].optional = paths[i].optional && fp.optional
			return
		}
		seen[fp.path] = len(paths)
		paths = append(paths, fp)
	}))
	// Keep only maximal paths: drop "a.b" when "a.b.c" is also read.
	sort.Slice(paths, func(i, j int) bool { return len(paths[i].path) > len(paths[j].path) })
	var out []factPath
	for _, p := range paths {
		contained := false
		for _, q := range out {
			if strings.HasPrefix(q.path, p.path+".") || strings.HasPrefix(q.path, p.path+"[") {
				contained = true
				break
			}
		}
		if !contained {
			out = append(out, p)
		}
	}
	for _, t := range tests {
		key, of := dotted(t.key.path), dotted(t.of)
		if !slices.ContainsFunc(out, func(q factPath) bool {
			path := dotted(q.path)
			return path == of || path == key || strings.HasPrefix(path, key+".") || strings.HasPrefix(path, key+"[")
		}) {
			out = append(out, t.key)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

var wordIndexRe = regexp.MustCompile(`\["([A-Za-z_][A-Za-z0-9_]*)"\]`)

// dotted is a fact path in one spelling: a.b["c"] is a.b.c.
func dotted(path string) string { return wordIndexRe.ReplaceAllString(path, ".$1") }

// factRead is a place in the facts that an expression reads: a collector variable, then fields and map keys. It ends where the
// expression does not say which element it takes, so it stands for everything below it.
type factRead struct {
	name  string
	quals []readQual
}

// readQual is a field or a key, or the string parameter that has the key.
type readQual struct{ text, param string }

// resolve is the field or the key, with the parameters of the check.
func (q readQual) resolve(params map[string]any) string {
	if name, ok := strings.CutPrefix(q.param, "params."); ok {
		s, _ := params[name].(string)
		return s
	}
	return q.text
}

// exprReads returns what an expression, or a part of one, reads of the facts, for the reason of a result that is not determined.
// Unlike factPaths, which is for the evidence, it has every read: also the ones of has(), of an optional selection, and of a whole
// map (in, size()) next to one of its keys. With inKeys, "k" in m is a read of that key and not of the map.
func exprReads(ast *celast.AST, expr celast.Expr, known map[string]Collector, inKeys bool) []factRead {
	// step is the operand and the qualifier of a selection. dynamic is true when the expression computes the qualifier.
	step := func(e celast.Expr) (operand celast.Expr, q readQual, dynamic, ok bool) {
		switch e.Kind() {
		case celast.SelectKind:
			return e.AsSelect().Operand(), readQual{text: e.AsSelect().FieldName()}, false, true
		case celast.CallKind:
			call := e.AsCall()
			if len(call.Args()) != 2 {
				return nil, q, false, false
			}
			from, key := call.Args()[0], call.Args()[1]
			switch f := call.FunctionName(); {
			case f == "_[_]" || f == "_[?_]" || f == "_?._":
			case inKeys && f == operators.In && ast.GetType(key.ID()).Kind() == types.MapKind:
				from, key = key, from
			default:
				return nil, q, false, false
			}
			if key.Kind() == celast.LiteralKind {
				if s, isStr := key.AsLiteral().Value().(string); isStr {
					return from, readQual{text: s}, false, true
				}
			}
			if ref, found := ast.ReferenceMap()[key.ID()]; found && strings.HasPrefix(ref.Name, "params.") {
				return from, readQual{param: ref.Name}, false, true
			}
			return from, q, true, true
		default:
			return nil, q, false, false
		}
	}
	// chain is the read that a chain of selections makes.
	var chain func(e celast.Expr) (r factRead, closed, ok bool)
	chain = func(e celast.Expr) (r factRead, closed, ok bool) {
		if e.Kind() == celast.IdentKind {
			_, ok := known[e.AsIdent()]
			return factRead{name: e.AsIdent()}, false, ok
		}
		operand, q, dynamic, isStep := step(e)
		if !isStep {
			return factRead{}, false, false
		}
		if r, closed, ok = chain(operand); !ok || closed || dynamic {
			return r, true, ok
		}
		r.quals = append(r.quals, q)
		return r, false, true
	}
	var reads []factRead
	inner := map[int64]bool{} // the operands of a selection: the whole chain is the read
	celast.PreOrderVisit(expr, celast.NewExprVisitor(func(e celast.Expr) {
		if operand, _, _, ok := step(e); ok {
			inner[operand.ID()] = true
		}
		if inner[e.ID()] {
			return
		}
		if r, _, ok := chain(e); ok {
			reads = append(reads, r)
		}
	}))
	return reads
}

// covers reports whether the read needs the field with these qualifiers, a part of it, or something it is a part of.
func (r factRead) covers(quals []string, params map[string]any) bool {
	for i, q := range quals {
		if i < len(r.quals) && r.quals[i].resolve(params) != q {
			return false
		}
	}
	return true
}

var lastIndexRe = regexp.MustCompile(`^(.*)\[("[^"\\]+")\]$`)

// optionalLast turns a fact path into an optional selection of its last
// element: a.b.c → a.b.?c, a.b["k"] → a.b[?"k"].
func optionalLast(path string) (string, error) {
	if m := lastIndexRe.FindStringSubmatch(path); m != nil {
		return m[1] + "[?" + m[2] + "]", nil
	}
	i := strings.LastIndex(path, ".")
	if i < 0 {
		return "", fmt.Errorf("fact path %q needs at least one field", path)
	}
	return path[:i] + ".?" + path[i+1:], nil
}

// listElem returns the element type of a list-typed program.
func listElem(p *program) (*cel.Type, bool) {
	t := p.outputType()
	if t.Kind() != types.ListKind || len(t.Parameters()) != 1 {
		return nil, false
	}
	return t.Parameters()[0], true
}

func (p *program) outputType() *cel.Type { return p.ast.OutputType() }
