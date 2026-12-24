package engine

import (
	"cmp"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"cel.dev/cel-go/cel"
	celast "cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"cel.dev/cel-go/interpreter"
)

// CEL leaves the order in which a macro goes over a map open, and cel-go takes that of Go's maps, which is another one every time.
// An expression whose result depends on it, such as m.map(k, k).slice(0, 1), would give the same facts another verdict from run to
// run. Here a macro goes over a map in the order of its keys (compareValues).

// orderedMaps makes the macros of ast go over maps in the order of their keys, whatever the map comes from: a fact, a literal
// or another expression. It does the same for format, which sorts a map by the text of its keys: a literal can have several keys
// of one text, such as 1 and "1". It is nil when ast has none of these maps.
func orderedMaps(ast *celast.AST) cel.ProgramOption {
	ids := map[int64]bool{}
	celast.PreOrderVisit(ast.Expr(), celast.NewExprVisitor(func(e celast.Expr) {
		switch e.Kind() {
		case celast.ComprehensionKind:
			if r := e.AsComprehension().IterRange(); ast.GetType(r.ID()).Kind() != types.ListKind {
				ids[r.ID()] = true
			}
		case celast.MapKind:
			switch ast.GetType(e.ID()).Parameters()[0].Kind() {
			case types.StringKind, types.IntKind, types.UintKind, types.BoolKind: // no two keys have the same text
			default:
				ids[e.ID()] = true
			}
		default:
		}
	}))
	if len(ids) == 0 {
		return nil
	}
	// This runs before cel-go's decorator that lets a macro be interrupted, which does not find a macro in an orderedExpr. A macro
	// gets into one only when it is what another macro goes over and makes a map: rules have no such macro (transformMap).
	return cel.CustomDecoratorV2(func(i interpreter.InterpretableV2) (interpreter.InterpretableV2, error) {
		if !ids[i.ID()] {
			return i, nil
		}
		// The planner goes on to add qualifiers to an attribute, so what replaces one has to be one.
		if attr, ok := i.(interpreter.InterpretableAttribute); ok {
			return orderedAttribute{attr}, nil
		}
		return orderedExpr{i}, nil
	})
}

// orderedExpr is an expression whose value, when it is a map, has its entries in the order of their keys.
type orderedExpr struct{ interpreter.InterpretableV2 }

func (r orderedExpr) Exec(frame *interpreter.ExecutionFrame) ref.Val {
	return ordered(frame, r.InterpretableV2.Exec(frame))
}

func (r orderedExpr) Eval(act interpreter.Activation) ref.Val {
	return interpreter.EvalActivation(act, r.Exec)
}

// orderedAttribute is an orderedExpr that reads a variable, a field or an element.
type orderedAttribute struct {
	interpreter.InterpretableAttribute
}

func (r orderedAttribute) Exec(frame *interpreter.ExecutionFrame) ref.Val {
	return ordered(frame, r.InterpretableAttribute.Exec(frame))
}

func (r orderedAttribute) Eval(act interpreter.Activation) ref.Val {
	return interpreter.EvalActivation(act, r.Exec)
}

func ordered(frame *interpreter.ExecutionFrame, v ref.Val) ref.Val {
	m, ok := v.(traits.Mapper)
	if !ok {
		return v
	}
	orders, _ := frame.ResolveName(mapOrdersName)
	known, _ := orders.(mapOrders)
	return orderedMap{m, known}
}

// mapOrders keeps the ordered entries of the maps in the facts, so that a macro that runs once per element (in where, or in another
// macro) does not order the same map every time. The facts of an evalEnv do not change.
type mapOrders map[mapOrderKey]mapOrder

type mapOrderKey struct {
	address uintptr
	keyOnly bool
}

type mapOrder struct {
	of      any // the map, so that its address stays its own
	entries []mapEntry
}

// mapOrdersName is the variable with the mapOrders of an evaluation. An expression cannot name it.
const mapOrdersName = "@map_orders"

// withMapOrders adds the mapOrders to the variables of a program that needs them.
func (e *evalEnv) withMapOrders(act cel.Activation) (cel.Activation, error) {
	if e.orders == nil {
		e.orders = mapOrders{}
	}
	orders, err := cel.NewActivation(map[string]any{mapOrdersName: e.orders})
	if err != nil {
		return nil, err
	}
	return interpreter.NewHierarchicalActivation(act, orders), nil
}

func (o mapOrders) entries(m traits.Mapper, keyOnly bool) []mapEntry {
	native := reflect.ValueOf(m.Value())
	_, literal := m.Value().(map[ref.Val]ref.Val) // another one at each evaluation, and as small as the expression
	if o == nil || literal || native.Kind() != reflect.Map {
		return mapEntries(m, keyOnly)
	}
	key := mapOrderKey{native.Pointer(), keyOnly}
	order, ok := o[key]
	if !ok {
		order = mapOrder{m.Value(), mapEntries(m, keyOnly)}
		o[key] = order
	}
	return order.entries
}

// orderedMap is a map whose entries come in the order of their keys, for a macro (Fold) and for the functions (Iterator).
type orderedMap struct {
	traits.Mapper
	orders mapOrders
}

func (m orderedMap) Fold(f traits.Folder) {
	keyOnly := false
	if kf, ok := f.(interface{ FoldKeyOnly() bool }); ok {
		keyOnly = kf.FoldKeyOnly()
	}
	for _, e := range m.orders.entries(m.Mapper, keyOnly) {
		if !f.FoldEntry(e.key, e.val) {
			return
		}
	}
}

func (m orderedMap) Iterator() traits.Iterator {
	entries := mapEntries(m.Mapper, false)
	keys := make([]ref.Val, 0, len(entries))
	for _, e := range entries {
		keys = append(keys, e.key)
	}
	return types.NewRefValList(types.DefaultTypeAdapter, keys).Iterator()
}

// IsZeroValue is what optional.ofNonZeroValue asks a map, and String what an error message with a map does.
func (m orderedMap) IsZeroValue() bool { return m.Size() == types.IntZero }

func (m orderedMap) String() string { return valueText(m.Mapper) }

type mapEntry struct {
	key ref.Val
	val any // as cel-go gives it: a ref.Val or a Go value; nil when only the keys were asked for
}

// entryCollector is the traits.Folder that keeps the entries of a map.
type entryCollector struct {
	entries []mapEntry
	keyOnly bool
}

func (c *entryCollector) FoldKeyOnly() bool { return c.keyOnly }

func (c *entryCollector) FoldEntry(key, val any) bool {
	c.entries = append(c.entries, mapEntry{asVal(key), val})
	return true
}

func asVal(v any) ref.Val {
	if rv, ok := v.(ref.Val); ok {
		return rv
	}
	return types.DefaultTypeAdapter.NativeToValue(v)
}

// mapEntries are the entries of m in the order of their keys.
func mapEntries(m traits.Mapper, keyOnly bool) []mapEntry {
	n, _ := m.Size().(types.Int)
	c := &entryCollector{keyOnly: keyOnly, entries: make([]mapEntry, 0, n)}
	types.ToFoldableMap(m).Fold(c)
	slices.SortFunc(c.entries, compareEntries)
	return c.entries
}

func compareEntries(a, b mapEntry) int {
	if order := compareValues(a.key, b.key); order != 0 {
		return order
	}
	// Only keys that are not equal to themselves come twice, such as the NaN or the list of a literal, whose values are ref.Vals.
	x, okX := a.val.(ref.Val)
	y, okY := b.val.(ref.Val)
	if !okX || !okY {
		return 0
	}
	return compareValues(x, y)
}

// compareValues orders the keys of a map, which can be of several types: booleans, integers, unsigned integers, doubles, strings,
// durations, timestamps, lists, maps, then any other type by its name. Values of one type are in their usual order. Only values that
// are the same in every part are equal.
func compareValues(a, b ref.Val) int {
	if order := cmp.Compare(typeRank(a), typeRank(b)); order != 0 {
		return order
	}
	switch x := a.(type) {
	case types.Bool:
		switch {
		case x == b:
			return 0
		case bool(x):
			return 1
		}
		return -1
	case types.Int:
		return cmp.Compare(x, b.(types.Int))
	case types.Uint:
		return cmp.Compare(x, b.(types.Uint))
	case types.Double:
		return cmp.Compare(x, b.(types.Double))
	case types.String:
		return cmp.Compare(x, b.(types.String))
	case types.Duration:
		return cmp.Compare(x.Duration, b.(types.Duration).Duration)
	case types.Timestamp:
		return x.Time.Compare(b.(types.Timestamp).Time)
	case traits.Lister:
		return slices.CompareFunc(elems(x), elems(b.(traits.Lister)), compareValues)
	case traits.Mapper:
		return slices.CompareFunc(mapEntries(x, false), mapEntries(b.(traits.Mapper), false), compareEntries)
	case *types.Optional:
		y, ok := b.(*types.Optional)
		if ok && x.HasValue() && y.HasValue() {
			return compareValues(x.GetValue(), y.GetValue())
		}
	}
	return cmp.Or(strings.Compare(a.Type().TypeName(), b.Type().TypeName()),
		strings.Compare(fmt.Sprintf("%#v", a.Value()), fmt.Sprintf("%#v", b.Value())))
}

func typeRank(v ref.Val) int {
	switch v.(type) {
	case types.Bool:
		return 0
	case types.Int:
		return 1
	case types.Uint:
		return 2
	case types.Double:
		return 3
	case types.String:
		return 4
	case types.Duration:
		return 5
	case types.Timestamp:
		return 6
	case traits.Lister:
		return 7
	case traits.Mapper:
		return 8
	}
	return 9
}

// goText is fmt.Sprint(v.Value()), except that a map inside another value has its keys in order too and a struct inside another
// value has its fields: cel-go writes such a map in the order of Go's maps, and fmt writes the address of such a struct.
func goText(v ref.Val) string {
	if o, ok := v.(*types.Optional); ok && o.HasValue() {
		return goText(o.GetValue())
	}
	switch x := v.(type) {
	case traits.Mapper:
		return "map[" + strings.Join(entryTexts(x, ":"), " ") + "]"
	case traits.Lister:
		return "[" + strings.Join(elemTexts(x), " ") + "]"
	}
	return fmt.Sprint(v.Value())
}

// valueText is the text of a value inside another one: a ref.Val, as cel-go writes it, or a Go value.
func valueText(v any) string {
	switch x := v.(type) {
	case traits.Mapper:
		return "{" + strings.Join(entryTexts(x, ": "), ", ") + "}"
	case traits.Lister:
		return "[" + strings.Join(elemTexts(x), ", ") + "]"
	case *types.Optional:
		if x.HasValue() {
			return "optional(" + valueText(x.GetValue()) + ")"
		}
	case ref.Val:
		if native := reflect.Indirect(reflect.ValueOf(x.Value())); native.Kind() == reflect.Struct {
			return fmt.Sprint(native.Interface())
		}
	}
	return fmt.Sprint(v)
}

func entryTexts(m traits.Mapper, sep string) []string {
	entries := mapEntries(m, false)
	texts := make([]string, 0, len(entries))
	for _, e := range entries {
		texts = append(texts, valueText(e.key)+sep+valueText(e.val))
	}
	return texts
}

func elemTexts(l traits.Lister) []string {
	var texts []string
	for _, v := range elems(l) {
		texts = append(texts, valueText(v))
	}
	return texts
}

func elems(l traits.Lister) []ref.Val {
	n, _ := l.Size().(types.Int)
	vals := make([]ref.Val, 0, n)
	for i := range n {
		vals = append(vals, l.Get(i))
	}
	return vals
}
