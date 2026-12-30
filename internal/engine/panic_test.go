package engine

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// panicText stands for a value of the host that ends up in what a panic says.
const panicText = "s3cret-of-the-host"

const panicReason = "the evaluation of x.boom panicked: this is a bug of vmsctl, please report it"

// checkPanicText checks that text is want and, after it, where the panic was: functions of vmsctl with a file and a line, the innermost
// first, which is one of this file or of the engine.
func checkPanicText(t *testing.T, text, want, innermost string) {
	t.Helper()
	at, ok := strings.CutPrefix(text, want+" (at ")
	if !ok || !regexp.MustCompile(`^((engine|hostfs)\.[\w.()*]+ \w+\.go:\d+(, |\)$))+$`).MatchString(at) || !strings.HasPrefix(at, innermost+" ") {
		t.Errorf("%q, want %q and where the panic was, first %s", text, want, innermost)
	}
	if strings.Contains(text, panicText) {
		t.Errorf("it has what the panic said: %q", text)
	}
}

// panicVal is a value that code after CEL panics on.
type panicVal struct{ ref.Val }

func (panicVal) Value() any { panic(panicText) }

// afterCEL is a program that gives such a value.
type afterCEL struct{ cel.Program }

func (afterCEL) ContextEval(context.Context, any) (ref.Val, *cel.EvalDetails, error) {
	return panicVal{types.String("")}, nil, nil
}

// aroundCEL is a program that panics itself.
type aroundCEL struct{ cel.Program }

func (aroundCEL) ContextEval(context.Context, any) (ref.Val, *cel.EvalDetails, error) {
	panic(errors.New(panicText))
}

// insideCEL is a real program with a function that panics, which cel-go recovers from itself.
func insideCEL(t *testing.T) cel.Program {
	t.Helper()
	env, err := cel.NewEnv(cel.Function("boom", cel.Overload("boom", nil, cel.BoolType,
		cel.FunctionBinding(func(...ref.Val) ref.Val { panic(panicText) }))))
	if err != nil {
		t.Fatal(err)
	}
	ast, iss := env.Compile("boom()")
	if iss.Err() != nil {
		t.Fatal(iss.Err())
	}
	prg, err := env.Program(ast)
	if err != nil {
		t.Fatal(err)
	}
	return prg
}

// panicEngine has the check x.boom between two others, each its own control; C-04 maps the first two.
func panicEngine(t *testing.T, boom *Check, breakIt func(*compiledCheck)) *Engine {
	t.Helper()
	boom.ID = "x.boom"
	content := &Content{Checks: map[string]*Check{}, Profiles: map[string]*Profile{"p": {ID: "p", Revision: 1, Title: "P"}}}
	p := content.Profiles["p"]
	for i, c := range []*Check{{ID: "x.a", Expect: "svc.present"}, boom, {ID: "x.z", Expect: "!svc.present"}} {
		c.Version, c.Title, c.Severity = 1, "T", SeverityLow
		content.Checks[c.ID] = c
		p.Controls = append(p.Controls, Control{ID: "C-0" + string(rune('1'+i)), Title: "C", Severity: SeverityLow, Checks: []string{c.ID}})
	}
	p.Controls = append(p.Controls, Control{ID: "C-04", Title: "C", Severity: SeverityLow, Checks: []string{"x.a", "x.boom"}})
	e, err := New(content, demoSvc())
	if err != nil {
		t.Fatal(err)
	}
	if breakIt != nil {
		breakIt(e.compiled["x.boom"])
	}
	return e
}

func panicScan(t *testing.T, e *Engine, opts Options) *Result {
	t.Helper()
	opts.Profile = "p"
	opts.Now = func() time.Time { return time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC) }
	res, err := e.Scan(context.Background(), hostfs.NewTestHost(demoHost(), nil, false), opts)
	if err != nil {
		t.Fatal(err)
	}
	validateSchema(t, res)
	return res
}

func manualShowing() *Check {
	return &Check{Manual: &ManualSpec{Guidance: "look", GuidanceKo: "확인하세요", Show: "svc.users.map(u, u.name)"}}
}

func violationsCheck() *Check {
	return &Check{Violations: &ViolationsSpec{Over: "svc.users", As: "u", Where: "u.uid == 0", Key: "u.name", Text: "u.name"}}
}

// A panic while one check is evaluated makes that check an ERROR and leaves the others as they are.
func TestPanicOfACheckIsItsError(t *testing.T) {
	t.Parallel()
	around := func(p *program) { p.prg = aroundCEL{} }
	after := func(p *program) { p.prg = afterCEL{} }
	inside := func(p *program) { p.prg = insideCEL(t) }
	tests := []struct {
		name    string
		check   *Check
		breakIt func(*compiledCheck)
		at      string
	}{
		{"expect", &Check{Expect: "svc.present"}, func(cc *compiledCheck) { around(cc.expect) }, "engine.aroundCEL.ContextEval"},
		{"expect, inside CEL", &Check{Expect: "svc.present"}, func(cc *compiledCheck) { inside(cc.expect) }, "engine.(*evalEnv).eval"},
		{"applies", &Check{Applies: "svc.present", Expect: "svc.present"}, func(cc *compiledCheck) { around(cc.applies) }, "engine.aroundCEL.ContextEval"},
		{"applies, inside CEL", &Check{Applies: "svc.present", Expect: "svc.present"}, func(cc *compiledCheck) { inside(cc.applies) }, "engine.(*evalEnv).eval"},
		{"evidence of a pass", &Check{Expect: "svc.present"}, func(cc *compiledCheck) { after(cc.evidencePaths[0].prog) }, "engine.panicVal.Value"},
		{"evidence of a pass, inside CEL", &Check{Expect: "svc.present"}, func(cc *compiledCheck) { inside(cc.evidencePaths[0].prog) }, "engine.(*evalEnv).eval"},
		{"setting", &Check{Setting: &SettingSpec{Fact: "svc.config.PASS_MAX_DAYS", In: []string{"75"}, Absent: "fail"}}, func(cc *compiledCheck) { around(cc.setting) }, "engine.aroundCEL.ContextEval"},
		{"violations.over", violationsCheck(), func(cc *compiledCheck) { inside(cc.over) }, "engine.(*evalEnv).eval"},
		{"violations.where", violationsCheck(), func(cc *compiledCheck) { inside(cc.where) }, "engine.(*evalEnv).eval"},
		{"violations.key", violationsCheck(), func(cc *compiledCheck) { after(cc.key) }, "engine.panicVal.Value"},
		// The elements match, but the check is an ERROR all the same (ADR 0026).
		{"violations.text, inside CEL", violationsCheck(), func(cc *compiledCheck) { inside(cc.text) }, "engine.(*evalEnv).eval"},
		{"manual.show", manualShowing(), func(cc *compiledCheck) { after(cc.show) }, "engine.panicVal.Value"},
		{"manual.show, inside CEL", manualShowing(), func(cc *compiledCheck) { inside(cc.show) }, "engine.(*evalEnv).eval"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := panicScan(t, panicEngine(t, tt.check, tt.breakIt), Options{})
			got := checkOf(t, res, "x.boom")
			checkPanicText(t, got.Reason, panicReason, tt.at)
			if got.Status != StatusError || got.ReasonKo != "" || len(got.Evidence) != 0 || got.EvidenceDigest != "" {
				t.Errorf("x.boom: %+v, want ERROR with only a reason", got)
			}
			want := map[string]Status{"x.a": StatusPass, "x.boom": StatusError, "x.z": StatusFail,
				"C-01": StatusPass, "C-02": StatusError, "C-03": StatusFail, "C-04": StatusError}
			if st := statuses(res); !reflect.DeepEqual(st, want) {
				t.Errorf("statuses %v, want %v", st, want)
			}
			data, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), panicText) {
				t.Errorf("the result has what the panic said: %s", data)
			}
		})
	}
}

// Neither an attestation nor a waiver, of the check or of its control, hides that a check panicked: errors: true accepts that a
// check cannot run on a host, not a bug.
func TestPanicOfACheckIsNotHidden(t *testing.T) {
	t.Parallel()
	base := checkOf(t, panicScan(t, panicEngine(t, manualShowing(), nil), Options{}), "x.boom")
	if base.Status != StatusManual || base.EvidenceDigest == "" {
		t.Fatalf("without the panic: %+v", base)
	}
	expires := day("2026-12-31")
	att := Attestation{Check: "x.boom", Status: StatusPass, Digest: base.Digest, EvidenceDigest: base.EvidenceDigest,
		By: "alice", At: day("2026-11-01"), Expires: expires, Note: "looked"}
	tests := []struct {
		name string
		opts Options
		note string
	}{
		{"attestation", Options{Attestations: []Attestation{att}}, "the check is ERROR"},
		{"check waiver", Options{Waivers: []Waiver{{Check: "x.boom", Reason: "r", Expires: expires}}}, "the evaluation of the check panicked"},
		{"check waiver with errors", Options{Waivers: []Waiver{{Check: "x.boom", Reason: "r", Expires: expires, Errors: true}}}, "the evaluation of the check panicked"},
		{"control waiver", Options{Waivers: []Waiver{{Control: "C-02", Revision: 1, Reason: "r", Expires: expires}}}, "a check of the control is ERROR"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := panicScan(t, panicEngine(t, manualShowing(), func(cc *compiledCheck) { cc.show.prg = afterCEL{} }), tt.opts)
			if st := statuses(res); st["x.boom"] != StatusError || st["C-02"] != StatusError {
				t.Errorf("x.boom %s, C-02 %s, want ERROR", st["x.boom"], st["C-02"])
			}
			var problems []string
			for _, n := range res.Attestations {
				problems = append(problems, n.Problem)
			}
			for _, n := range res.Waivers {
				problems = append(problems, n.Problem)
			}
			if len(problems) != 1 || !strings.Contains(problems[0], tt.note) {
				t.Errorf("notes %q, want one mentioning %q", problems, tt.note)
			}
		})
	}
}

// panicsForTwo is a program that panics when params.n is 2.
type panicsForTwo struct{ cel.Program }

func (p panicsForTwo) ContextEval(ctx context.Context, input any) (ref.Val, *cel.EvalDetails, error) {
	if n, _ := input.(cel.Activation).ResolveName("params.n"); n == int64(2) {
		panic(panicText)
	}
	return p.Program.ContextEval(ctx, input)
}

// A waiver that covers one instance of a check says which other one it does not cover because it panicked.
func TestWaiverNamesTheInstanceThatPanicked(t *testing.T) {
	t.Parallel()
	boom := &Check{Expect: "size(svc.users) < params.n", Params: map[string]ParamSpec{"n": {Type: "int", Default: 1, Stricter: "lower"}}}
	e := panicEngine(t, boom, func(cc *compiledCheck) { cc.expect.prg = panicsForTwo{cc.expect.prg} })
	p := e.content.Profiles["p"]
	p.Controls = append(p.Controls, Control{ID: "C-05", Title: "C", Severity: SeverityLow, Checks: []string{"x.boom"},
		Params: map[string]map[string]any{"x.boom": {"n": 2}}})
	res := panicScan(t, e, Options{Waivers: []Waiver{{Check: "x.boom", Reason: "r", Expires: day("2026-12-31"), Errors: true}}})
	if st := statuses(res); st["C-02"] != StatusWaived || st["C-05"] != StatusError {
		t.Errorf("C-02 %s, C-05 %s, want WAIVED and ERROR", st["C-02"], st["C-05"])
	}
	if len(res.Waivers) != 1 || !strings.HasPrefix(res.Waivers[0].Problem, "not applied to x.boom#") {
		t.Errorf("notes %+v, want one that names the instance", res.Waivers)
	}
}

// A rule test whose evaluation panics fails, also when it wants an ERROR, and the other tests run.
func TestPanicFailsARuleTest(t *testing.T) {
	t.Parallel()
	boom := &Check{Expect: "svc.present", Tests: []TestCase{
		{Name: "pass", Facts: map[string]any{"svc": map[string]any{"present": true}}, Want: StatusPass},
		{Name: "error", Input: "unavailable", Unavailable: []string{"svc"}, Want: StatusError},
	}}
	e := panicEngine(t, boom, func(cc *compiledCheck) { cc.expect.prg = aroundCEL{} })
	failures := e.RunRuleTests(context.Background())
	if len(failures) != 2 {
		t.Fatalf("failures %+v, want both tests", failures)
	}
	for _, f := range failures {
		checkPanicText(t, f.Detail, panicReason, "engine.aroundCEL.ContextEval")
	}
}

// panicFS is a host whose file at name makes the code that observes it panic.
type panicFS struct {
	hostfs.FS
	name string
}

func (f panicFS) check(name string) {
	if name == f.name {
		panic(panicText)
	}
}

func (f panicFS) Stat(name string) (hostfs.FileInfo, error)  { f.check(name); return f.FS.Stat(name) }
func (f panicFS) Lstat(name string) (hostfs.FileInfo, error) { f.check(name); return f.FS.Lstat(name) }
func (f panicFS) ReadFile(name string) ([]byte, error)       { f.check(name); return f.FS.ReadFile(name) }

// The file collector works in goroutines of its own: a panic in one is the error of the collector, not the end of vmsctl with what
// the panic said on standard error.
func TestPanicInAWorkerOfTheFileCollector(t *testing.T) {
	t.Parallel()
	const want = "the files collector panicked: this is a bug of vmsctl, please report it"
	for _, name := range []string{"/etc/demo.conf", "/etc/passwd"} {
		t.Run(name, func(t *testing.T) {
			e := newDemoEngine(t, demoSvc())
			res, err := e.Scan(context.Background(), hostfs.NewTestHost(panicFS{demoHost(), name}, nil, false), Options{Profile: "demo-1"})
			if err != nil {
				t.Fatal(err)
			}
			validateSchema(t, res)
			if got := checkOf(t, res, "demo.conf-perms"); got.Status != StatusError || !strings.Contains(got.Reason, want) {
				t.Errorf("demo.conf-perms: %s %q, want ERROR with %q", got.Status, got.Reason, want)
			}
			if got := checkOf(t, res, "demo.root-login"); got.Status != StatusPass {
				t.Errorf("demo.root-login, which reads no file: %s %q, want PASS", got.Status, got.Reason)
			}
			if doc := mustJSON(t, res); strings.Contains(doc, panicText) {
				t.Errorf("the result has what the panic said: %s", doc)
			}
		})
	}
}

// A rule test whose files make the file collector panic fails, even one that wants ERROR.
func TestPanicOfTheFileCollectorFailsARuleTest(t *testing.T) {
	t.Parallel()
	c, err := observeTestFiles(context.Background(), &FileSpec{Paths: []string{"/etc/demo.conf"}}, nil, panicEveryFS{demoHost()})
	if c != nil || err == nil {
		t.Fatalf("observeTestFiles = %v, %v, want only an error", c, err)
	}
	checkPanicText(t, err.Error(), panickedError{collector: fileCollectorName}.Error(), "engine.panicEveryFS.Lstat")
}

// A panic is not a collector that ran out of time, also when the time is over.
func TestPanicAfterTheTimeIsAPanic(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := runCollector(ctx, &fakeCollector{name: "svc", access: AccessFilesystem, panics: true}, hostfs.NewTestHost(demoHost(), nil, false), time.Minute)
	if got.err == nil {
		t.Fatal("no error")
	}
	checkPanicText(t, got.err.Error(), panickedError{collector: "svc"}.Error(), "engine.(*fakeCollector).Collect")
}

// More panics than the file collector has workers do not hold it until its time runs out.
func TestPanicInEveryWorkerOfTheFileCollector(t *testing.T) {
	// Not parallel: it depends on time.
	var patterns []string
	for i := range 3 * fileWorkers {
		patterns = append(patterns, "/etc/"+strings.Repeat("x", i+1))
	}
	start := time.Now()
	got := runCollector(context.Background(), &fileCollector{patterns: patterns}, hostfs.NewTestHost(panicEveryFS{demoHost()}, nil, false), time.Minute)
	if got.err == nil {
		t.Fatal("no error")
	}
	checkPanicText(t, got.err.Error(), panickedError{collector: fileCollectorName}.Error(), "engine.panicEveryFS.Lstat")
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("the collector took %s", d)
	}
}

type panicEveryFS struct{ hostfs.FS }

func (panicEveryFS) Stat(string) (hostfs.FileInfo, error)  { panic(panicText) }
func (panicEveryFS) Lstat(string) (hostfs.FileInfo, error) { panic(panicText) }
