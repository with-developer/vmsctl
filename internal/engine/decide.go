package engine

import (
	"cmp"
	"math"
	"slices"

	celast "cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"
)

// clause is a part of the boolean structure of an expect expression: an operator with its operands, or a comparison (op is "") with
// what it reads of the facts. Together with the values that the evaluation gave the parts, it tells which facts decided.
type clause struct {
	id    int64
	op    string
	args  []*clause
	reads []factRead
}

// clauses is the boolean structure of p. A chain of && or of || is one clause: how the parser nests it means nothing.
func clauses(p *program, known map[string]Collector) *clause {
	ast := p.ast.NativeRep()
	var build func(e celast.Expr) *clause
	build = func(e celast.Expr) *clause {
		c := &clause{id: e.ID()}
		if e.Kind() == celast.CallKind {
			switch call := e.AsCall(); call.FunctionName() {
			case operators.LogicalAnd, operators.LogicalOr:
				c.op = call.FunctionName()
				for _, a := range call.Args() {
					if arg := build(a); arg.op == c.op {
						c.args = append(c.args, arg.args...)
					} else {
						c.args = append(c.args, arg)
					}
				}
				return c
			case operators.LogicalNot, operators.Conditional:
				c.op = call.FunctionName()
				for _, a := range call.Args() {
					c.args = append(c.args, build(a))
				}
				return c
			}
		}
		c.reads = exprReads(ast, e, known, true)
		return c
	}
	return build(ast.Expr())
}

// decisive is a comparison that decided, with how far the evaluation had come when it did: the conditions around it that held
// before it. Of several alternatives that all failed, the one that came the furthest is the one the host uses.
type decisive struct {
	*clause
	depth int
	// held is true for a comparison that did not fail but led to the one that did, at that one's depth: in
	// x == "a" || (x == "b" && y), y failed because of what x is.
	held bool
}

// decided returns the comparisons that made the clause what it was in the evaluation that left state: for a false && the operand
// that was false, for a false || every operand. An operand that was not evaluated has no value, and decided nothing.
func (c *clause) decided(state interpreter.EvalState) []decisive {
	var out []decisive
	add := func(arg *clause, depth int) {
		for _, d := range arg.decided(state) {
			d.depth += depth
			out = append(out, d)
		}
	}
	switch c.op {
	case "":
		return []decisive{{clause: c}}
	case operators.LogicalNot:
		return c.args[0].decided(state)
	case operators.Conditional:
		add(c.args[0], 0)
		if c.args[0].value(state) == types.True {
			add(c.args[1], 1)
		} else {
			add(c.args[2], 1)
		}
	default:
		// One operand is enough for a false && and a true ||; a true && and a false || need them all.
		enough := types.Bool(c.op == operators.LogicalOr)
		one := slices.ContainsFunc(c.args, func(a *clause) bool { return a.value(state) == enough })
		var held []*clause
		for _, arg := range c.args {
			switch v := arg.value(state); {
			case !one, v == enough:
				add(arg, len(held))
			case v == types.True:
				held = append(held, arg)
			}
		}
		deepest := 0
		for _, d := range out {
			deepest = max(deepest, d.depth)
		}
		for _, arg := range held {
			for _, d := range arg.decided(state) {
				out = append(out, decisive{clause: d.clause, depth: deepest, held: true})
			}
		}
	}
	return out
}

// value is what the evaluation made of the clause, nil when it did not get to it.
func (c *clause) value(state interpreter.EvalState) ref.Val {
	v, _ := state.Value(c.id)
	return v
}

// weigh is how much a path of the evidence had to do with the result: 0 for a path that no comparison that failed reads. One that also
// led to a deeper failure comes right after that.
func weigh(ds []decisive, p evidencePath, params map[string]any) int {
	if len(p.prog.reads) != 1 {
		return 0 // never reached: a path is one read
	}
	path := p.prog.reads[0]
	var quals []string
	for _, q := range path.quals {
		quals = append(quals, q.resolve(params))
	}
	if n := len(quals) - 1; n > 0 && quals[n] == "why" {
		quals = quals[:n] // it says why the values next to it are what they are (pathEvidence)
	}
	failed, led := 0, 0
	for _, d := range ds {
		switch {
		case !slices.ContainsFunc(d.reads, func(r factRead) bool { return r.name == path.name && r.covers(quals, params) }):
		case d.held:
			led = max(led, 2*d.depth+1)
		default:
			failed = max(failed, 2*d.depth+2)
		}
	}
	if failed == 0 {
		return 0
	}
	return max(failed, led)
}

// failureKey is the key of the evidence that a failing expect check starts with, its failure sentence.
const failureKey = "failure"

// DecisiveFirst is the evidence in the order for output that shows only the first lines of it: the failure sentence of the rule,
// the values that decided a failing expect check, those of the closest alternative first, then the rest in the order of Evidence. Which values decided is known only
// to the scan itself: a result that was read from its JSON has them in their usual order.
func (c CheckResult) DecisiveFirst() []Evidence {
	ev := slices.Clone(c.Evidence)
	weight := func(e Evidence) int {
		if e.Key == failureKey && c.Coverage == nil { // the keys of a violations check, which has a coverage, are of the host
			return math.MaxInt
		}
		return e.weight
	}
	slices.SortStableFunc(ev, func(a, b Evidence) int { return cmp.Compare(weight(b), weight(a)) })
	return ev
}
