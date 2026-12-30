package engine

import (
	"context"
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/ext"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// mapRuns is how often an expression over a map is evaluated: Go goes over a map in another order each time.
const mapRuns = 1000

// shuffledConfig is a map with the settings a00 to a11 (value "v00" and so on), filled in another order each time.
func shuffledConfig() map[string]facts.Setting {
	m := map[string]facts.Setting{}
	for _, i := range rand.Perm(12) {
		m[fmt.Sprintf("a%02d", i)] = facts.Setting{Value: fmt.Sprintf("v%02d", i), Explicit: true, Source: "/etc/svc.conf"}
	}
	return m
}

// The same facts give a check the same outcome every time, also when it makes a list of a map and takes a part of it (#560).
func TestMapOrderDoesNotChangeTheOutcome(t *testing.T) {
	t.Parallel()
	over := func(over, where string) *Check {
		return &Check{Violations: &ViolationsSpec{Over: over, As: "k", Where: where, Key: `"x"`, Text: "k"}}
	}
	const keys = "svc.config.map(k, k)"
	tests := []struct {
		name             string
		check            *Check
		incomplete       bool
		unknown, partial []string
		status           Status
		evidence         string // the texts, with | between them
	}{
		{name: "a part of the keys", check: over(keys+".slice(0, 1)", `k == "a01"`), status: StatusPass},
		{name: "the part that fails", check: over(keys+".slice(0, 1)", `k == "a00"`), status: StatusFail, evidence: "a00"},
		{name: "every key", check: over(keys, `k <= "a03"`), status: StatusFail, evidence: "a00|a01|a02|a03"},
		{name: "a part of a filter", check: over(`svc.config.filter(k, k > "a05").slice(1, 3)`, "true"), status: StatusFail, evidence: "a07|a08"},
		{name: "a map in where", check: over("svc.users.map(u, u.name)", keys+`[0] == "a00"`), status: StatusFail, evidence: "root|toor"},
		{name: "a map in key and text", check: &Check{Violations: &ViolationsSpec{Over: "svc.users", As: "u", Where: "u.name == 'root'",
			Key: keys + "[1]", Text: keys + `.join(",")`}}, status: StatusFail, evidence: "a00,a01,a02,a03,a04,a05,a06,a07,a08,a09,a10,a11"},
		{name: "applies", check: &Check{Applies: keys + `[0] == "a00"`, Expect: "!svc.present"}, status: StatusFail, evidence: "svc.present = true"},
		{name: "the first of two errors", check: over(keys, `k == "a00" ? 1 / 0 > 0 : svc.config["no" + k].explicit`), status: StatusError},
		{name: "an error in applies", check: &Check{Applies: `svc.config.map(k, k == "a00" ? 1 : 1 / 0).size() > 0`, Expect: "true"}, status: StatusError},
		{name: "show", check: &Check{Manual: &ManualSpec{Guidance: "g", Show: `svc.config.filter(k, k < "a03")`}}, status: StatusManual, evidence: "a00|a01|a02"},
		{name: "show a map of maps", check: &Check{Manual: &ManualSpec{Guidance: "g",
			Show: `svc.config.filter(k, k < "a02").map(k, {"name": k, "of": {"b": 1, "a": 2}, "set": svc.config[k]})`}}, status: StatusManual,
			evidence: "map[name:a00 of:{a: 2, b: 1} set:{v00 true /etc/svc.conf}]|map[name:a01 of:{a: 2, b: 1} set:{v01 true /etc/svc.conf}]"},
		// What could not be observed.
		{name: "an incomplete collector, what was seen fails", incomplete: true, check: over(keys+".slice(0, 2)", `k == "a01"`), status: StatusFail, evidence: "a01"},
		{name: "an incomplete collector, nothing seen fails", incomplete: true, check: over(keys+".slice(0, 2)", `k == "a02"`), status: StatusError},
		{name: "a field seen in part", partial: []string{"config"}, check: over(keys+".slice(0, 2)", `k == "a01"`), status: StatusFail, evidence: "a01"},
		{name: "an unknown field", unknown: []string{"config"}, check: over(keys+".slice(0, 2)", `k == "a01"`), status: StatusError},
		{name: "an unknown key", unknown: []string{"config.a05"}, check: over(keys+".slice(0, 2)", `svc.config[k].value == "v01"`), status: StatusError},
		{name: "an unknown key of a literal", unknown: []string{"config.a05"},
			check: over(`{"b": "a05", "a": "a01"}.map(k, k)`, `k == "a" || svc.config.a05.value == "v05"`), status: StatusFail, evidence: "a"},
		{name: "an unknown field in where", unknown: []string{"why"}, check: over(keys, `k < "a02" || svc.why == ""`), status: StatusFail, evidence: "a00|a01"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.check.ID = "x.y"
			svc := demoSvc()
			e, err := New(&Content{Checks: map[string]*Check{"x.y": tt.check}}, svc)
			if err != nil {
				t.Fatal(err)
			}
			evaluate := func() outcome {
				svc.facts.Config = shuffledConfig()
				env := &evalEnv{ctx: context.Background(), os: hostfs.OS{ID: "debian", Family: hostfs.FamilyDebian}, collected: map[string]*collected{
					"svc": {facts: Facts{Value: svc.facts, Complete: !tt.incomplete, Unknown: tt.unknown, Partial: tt.partial, Skipped: []string{"test"}}},
				}}
				return env.evaluate(e.compiled["x.y"], nil)
			}
			first := evaluate()
			var texts []string
			for _, ev := range first.evidence {
				texts = append(texts, ev.Text)
			}
			if got := strings.Join(texts, "|"); first.status != tt.status || got != tt.evidence {
				t.Errorf("%s (%q) with %q, want %s with %q", first.status, first.reason, got, tt.status, tt.evidence)
			}
			for range mapRuns {
				if o := evaluate(); !reflect.DeepEqual(o, first) {
					t.Fatalf("another outcome for the same facts:\n%+v\n%+v", o, first)
				}
			}
		})
	}
}

// mapsFacts have maps at more depths than svcFacts.
type mapsFacts struct {
	Stacks map[string]map[string]string `json:"stacks"`
	Hosts  []mapsHost                   `json:"hosts"`
}

type mapsHost struct {
	Tags map[string]string `json:"tags"`
}

type mapsCollector struct{ fakeCollector }

func (*mapsCollector) Type() reflect.Type { return reflect.TypeFor[mapsFacts]() }

// Every macro goes over every map in the order of its keys, wherever the map comes from.
func TestMacrosGoOverMapsInKeyOrder(t *testing.T) {
	t.Parallel()
	known := map[string]Collector{"svc": demoSvc(), "maps": &mapsCollector{fakeCollector{name: "maps"}}}
	env, err := newBaseEnv(known)
	if err != nil {
		t.Fatal(err)
	}
	// Rules do not have the macros with two variables; if they get them, these are in order too.
	if env, err = env.Extend(ext.TwoVarComprehensions()); err != nil {
		t.Fatal(err)
	}
	const mixed = `{"b": 1, "10": 2, "9": 3, 10: 4, 9: 5, 9u: 6, 10u: 7, 2.5: 8, -1.0: 9, true: 10, false: 11}`
	tests := []struct{ expr, want string }{
		// The macros. A slice, an index or an error makes the result depend on the order.
		{`svc.config.map(k, k)[0]`, `"a00"`},
		{`svc.config.map(k, k > "a03", svc.config[k].value).slice(0, 2)`, `["v04", "v05"]`},
		{`svc.config.filter(k, k != "a00")[0]`, `"a01"`},
		{`svc.config.all(k, k < "a03" || 1 / 0 > 0)`, "division by zero"},
		{`svc.config.exists(k, k == "a00" || [1][k == "a01" ? 1 : 2] == 1)`, "true"},
		{`svc.config.exists_one(k, k == "a01" ? 1 / 0 > 0 : svc.config["no" + k].explicit)`, "no such key: noa11"}, // it goes over all of them: the last error
		{`svc.config.map(k, [k]).map(l, l[0])[11]`, `"a11"`},
		{`svc.config.transformList(k, v, k + v.value)[0]`, `"a00v00"`},
		{`svc.config.transformList(k, v, k > "a04", v.value).slice(0, 2)`, `["v05", "v06"]`},
		{`svc.config.transformMap(k, v, v.value).map(k, k)[0]`, `"a00"`},
		{`svc.config.transformMapEntry(k, v, {v.value: k}).transformList(k, v, k + v)[0]`, `"v00a00"`},
		{`svc.config.exists(k, v, k == "a01" ? 1 / 0 > 0 : svc.config["no" + k].explicit)`, "no such key: noa00"},
		{`svc.config.all(k, v, k == "a01" ? 1 / 0 > 0 : svc.config["no" + k].explicit)`, "no such key: noa00"},
		{`svc.config.existsOne(k, v, k == "a01" ? 1 / 0 > 0 : svc.config["no" + k].explicit)`, "no such key: noa11"},
		// Where a map can come from.
		{`maps.stacks.map(s, maps.stacks[s].map(k, s + k))`, `[["login1", "login2", "login3"], ["ssh1", "ssh2", "ssh3"]]`},
		{`maps.stacks.login.map(k, k)`, `["1", "2", "3"]`},
		{`maps.stacks["log" + "in"].map(k, k)`, `["1", "2", "3"]`},
		{`maps.stacks[maps.stacks.map(s, s)[0]].map(k, k)`, `["1", "2", "3"]`},
		{`maps.stacks[?"login"].orValue({}).map(k, k)`, `["1", "2", "3"]`},
		{`maps.stacks.?none.orValue({"b": "", "a": ""}).map(k, k)`, `["a", "b"]`},
		{`maps.stacks.?login.optMap(m, m.map(k, k)).value()`, `["1", "2", "3"]`},
		{`maps.hosts.map(h, h.tags.map(k, h.tags[k]))`, `[["x", "y", "z"]]`},
		{`maps.hosts[0].tags.map(k, k)`, `["a", "b", "c"]`},
		{`(maps.hosts.size() > 0 ? maps.hosts[0].tags : maps.stacks.ssh).map(k, k)`, `["a", "b", "c"]`},
		{`dyn(maps.hosts[0].tags).map(k, k)`, `["a", "b", "c"]`},
		{`[maps.stacks.ssh, maps.hosts[0].tags].map(m, m.map(k, k))`, `[["1", "2", "3"], ["a", "b", "c"]]`},
		{`{"c": 1, "a": 2, "b": 3}.map(k, k)`, `["a", "b", "c"]`},
		{`{"x": {"c": 1, "a": 2, "b": 3}}.x.map(k, k)`, `["a", "b", "c"]`},
		{`[{"c": 1, "a": 2}, {"d": 1, "b": 2}].map(m, m.map(k, m[k]))`, `[[2, 1], [2, 1]]`},
		// Keys of every type.
		{`{10: 1, 9: 2, -1: 3}.map(k, k)`, `[-1, 9, 10]`},
		{`{10u: 1, 9u: 2}.map(k, k)`, `[9, 10]`},
		{`{true: 1, false: 2}.map(k, k)`, `[false, true]`},
		{mixed + `.map(k, k)`, `[false, true, 9, 10, 9, 10, -1, 2.5, "10", "9", "b"]`},
		{mixed + `.transformList(k, v, v)`, `[11, 10, 5, 4, 6, 7, 9, 8, 2, 3, 1]`},
		{`{timestamp(2): 2, duration("1s"): 1, timestamp(1): 3, [2]: 4, [1, 1]: 5}.transformList(k, v, v)`, `[1, 3, 2, 5, 4]`},
		{`{[1]: 3, [1]: 1, [1]: 2, 0.0 / 0.0: 5, 0.0 / 0.0: 4}.transformList(k, v, v)`, `[4, 5, 1, 2, 3]`},
		{`{[1]: 1, ["1"]: 2}.map(k, type(k[0]) == int)`, `[true, false]`},
		{`{[{"a": 1}]: 1, [{"a": "1"}]: 2, [1, 2]: 3, [1]: 4}.transformList(k, v, v)`, `[4, 3, 1, 2]`},
		{`{[1]: ["1"], [1]: [1]}.transformList(k, v, type(v[0]) == int)`, `[true, false]`},
		{`{duration("10s"): 1, duration("9s"): 2}.map(k, string(k))`, `["9s", "10s"]`},
		{`{svc.users[0]: "root", svc.users[1]: "toor"}.transformList(k, v, v)`, `["root", "toor"]`},
		{`{optional.of(1): 1, optional.of("1"): 2, optional.none(): 3}.transformList(k, v, v).size()`, `3`},
		// Functions that write a map.
		{`"%s".format([{1: "int", "1": "string", 1u: "uint"}])`, `"{1: int, 1: uint, 1: string}"`},
		{`"%s".format([svc.config.filter(k, k < "a02").transformMap(i, k, k)])`, `"{0: a00, 1: a01}"`},
		// A map that has an order is still the same map.
		{`{1: "int", "1": "string"} == {"1": "string", 1: "int"}`, "true"},
		{`{1: "int", "1": "string"}["1"]`, `"string"`},
		{`{1: "int", "1": "string"}.size() == 2 && "1" in {1: "int", "1": "string"}`, "true"},
		{`{1: "int", "a": "string"}.a`, `"string"`},
		{`[optional.ofNonZeroValue({}).hasValue(), optional.ofNonZeroValue({1: 1, "1": 2}).hasValue()]`, `[false, true]`},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			p, err := compileExpr(env, known, "x", tt.expr, nil)
			if err != nil {
				t.Fatal(err)
			}
			for range mapRuns / 2 {
				svc := demoSvc()
				svc.facts.Config = shuffledConfig()
				act, err := cel.PartialVars(map[string]any{"svc": svc.facts, "maps": &mapsFacts{
					Stacks: map[string]map[string]string{"ssh": {"3": "", "1": "", "2": ""}, "login": {"2": "", "3": "", "1": ""}},
					Hosts:  []mapsHost{{Tags: map[string]string{"c": "z", "a": "x", "b": "y"}}},
				}})
				if err != nil {
					t.Fatal(err)
				}
				v, _, err := (&evalEnv{ctx: context.Background()}).eval(p, act)
				got := ""
				if err != nil {
					got = err.Error()
				} else {
					got = render(v)
				}
				if got != tt.want {
					t.Fatalf("%s, want %s", got, tt.want)
				}
			}
		})
	}
}

// A map is shown, and its digest taken, in one way.
func TestMapsAreShownInKeyOrder(t *testing.T) {
	t.Parallel()
	known := map[string]Collector{"svc": demoSvc()}
	env, err := newBaseEnv(known)
	if err != nil {
		t.Fatal(err)
	}
	const setting = `{75 true /etc/svc.conf:9}`
	tests := []struct{ expr, want string }{
		{`{[1]: 3, [1]: 1, [1]: 2}`, "map[[1]:1 [1]:2 [1]:3]"},
		{`{"b": 1, "a": "x"}`, "map[a:x b:1]"},
		{`{"z": {"b": 1, "a": [{"d": 1, "c": true}]}}`, "map[z:{a: [{c: true, d: 1}], b: 1}]"},
		{`{1: "int", "1": "string"}`, "map[1:int 1:string]"},
		{`svc.config`, "map[PASS_MAX_DAYS:" + setting + " permitrootlogin:{no true /etc/svc.conf:3}]"},
		{`{"all": svc.config, "one": svc.config.PASS_MAX_DAYS}`,
			"map[all:{PASS_MAX_DAYS: " + setting + ", permitrootlogin: {no true /etc/svc.conf:3}} one:" + setting + "]"},
		{`{"user": svc.users[0], "users": svc.users}`, "map[user:{root 0} users:[{root 0}, {toor 0}]]"},
		{`optional.of({"z": {"b": 1, "a": 2}})`, "map[z:{a: 2, b: 1}]"},
		{`{"o": optional.of({"b": 1, "a": 2}), "n": optional.none()}`, "map[n:optional.none() o:optional({a: 2, b: 1})]"},
		{`optional.of([{"b": 1, "a": 2}, {"c": 1}])`, "[{a: 2, b: 1} {c: 1}]"},
	}
	for _, tt := range tests {
		p, err := compileExpr(env, known, "x", tt.expr, nil)
		if err != nil {
			t.Fatal(err)
		}
		digests := map[string]bool{}
		for range mapRuns / 2 {
			act, err := cel.PartialVars(map[string]any{"svc": demoSvc().facts})
			if err != nil {
				t.Fatal(err)
			}
			v, _, err := (&evalEnv{ctx: context.Background()}).eval(p, act)
			if err != nil {
				t.Fatal(err)
			}
			if got := render(v); got != tt.want {
				t.Fatalf("%s: %s, want %s", tt.expr, got, tt.want)
			}
			digest, _ := showDigest(v)
			digests[digest] = true
		}
		if len(digests) != 1 {
			t.Errorf("%s: %d digests of one value", tt.expr, len(digests))
		}
	}
}

// The digest of a map covers every value, also of keys with the same text, and that of any other map is what it was.
func TestShowDigestOfMaps(t *testing.T) {
	t.Parallel()
	known := map[string]Collector{"svc": demoSvc()}
	env, err := newBaseEnv(known)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(expr string) string {
		p, err := compileExpr(env, known, "x", expr, nil)
		if err != nil {
			t.Fatal(err)
		}
		v, _, err := (&evalEnv{ctx: context.Background()}).eval(p, cel.NoVars())
		if err != nil {
			t.Fatal(err)
		}
		d, _ := showDigest(v)
		return d
	}
	seen := map[string]string{}
	for _, expr := range []string{`{1: "a", "1": "b"}`, `{1: "x", "1": "b"}`, `{1: "b", "1": "a"}`, `{1: "a", "1": "x"}`,
		`{[1]: 1, ["1"]: 2}`, `{[1]: 2, ["1"]: 1}`} {
		d := digest(expr)
		if other, ok := seen[d]; ok {
			t.Errorf("%s and %s have one digest", expr, other)
		}
		seen[d] = expr
	}
	for expr, want := range map[string]string{ // taken with v1.3.0
		`{"b": 1, "a": {"d": [true], "c": 2.5}}`: "sha256:bdab13be1874124912b65d8024f0ea5d7e7bf4d291bff9a667d101f866cdc8d7",
		`{1: "a", 2: "b"}`:                       "sha256:a71fc868af5e004c2efbfdf16bb2b679c348f2e25065b30b06df846eb32074a5",
	} {
		if got := digest(expr); got != want {
			t.Errorf("%s: %s, want %s", expr, got, want)
		}
	}
}

// bigConfig are facts with a map of n settings.
func bigConfig(n int) *fakeCollector {
	svc := demoSvc()
	svc.facts.Config = map[string]facts.Setting{}
	for i := range n {
		svc.facts.Config[fmt.Sprintf("a%05d", i)] = facts.Setting{Value: "x"}
	}
	return svc
}

// A macro that stops at the first key does not order the map each time it runs: only once in an evaluation.
func TestMapsOfFactsAreOrderedOnce(t *testing.T) {
	t.Parallel()
	svc := bigConfig(5000)
	c := &Check{ID: "x.y", Violations: &ViolationsSpec{Over: "svc.config.map(k, k)", As: "k",
		Where: `!svc.config.exists(o, svc.config[o].value == "x")`, Key: "k", Text: "k"}}
	e, err := New(&Content{Checks: map[string]*Check{"x.y": c}}, svc)
	if err != nil {
		t.Fatal(err)
	}
	env := &evalEnv{ctx: context.Background(), collected: map[string]*collected{"svc": {facts: Facts{Value: svc.facts, Complete: true}}}}
	if o := env.evaluate(e.compiled["x.y"], nil); o.status != StatusPass || o.coverage.Count != 5000 {
		t.Fatalf("%s (%q)", o.status, o.reason)
	}
	if len(env.orders) != 1 {
		t.Errorf("%d maps were ordered, want 1", len(env.orders))
	}
	// A literal is not kept: there is another one at each evaluation.
	c = &Check{ID: "x.y", Violations: &ViolationsSpec{Over: "svc.config.map(k, k)", As: "k", Where: `{k: 1}.exists(o, o == "")`, Key: "k", Text: "k"}}
	if e, err = New(&Content{Checks: map[string]*Check{"x.y": c}}, svc); err != nil {
		t.Fatal(err)
	}
	if o := env.evaluate(e.compiled["x.y"], nil); o.status != StatusPass || len(env.orders) != 1 {
		t.Errorf("%s (%q), %d maps kept, want 1", o.status, o.reason, len(env.orders))
	}
}

// A macro over a map costs what it did, and stops where it did when it costs too much.
func TestOrderedMapsKeepTheCostLimit(t *testing.T) {
	t.Parallel()
	svc := bigConfig(2000)
	got := scanOne(t, &Check{ID: "x.y", Violations: &ViolationsSpec{Over: "svc.users", As: "u",
		Where: `svc.config.exists(a, svc.config.exists(b, a + b == u.name))`, Key: "u.name", Text: "u.name"}}, svc, demoHost())
	if got.Status != StatusError || !strings.Contains(got.Reason, "cost limit") {
		t.Errorf("%s (%q), want ERROR at the cost limit", got.Status, got.Reason)
	}
}
