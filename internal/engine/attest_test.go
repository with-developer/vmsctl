package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// attestScan scans demoHost (hostname web-01) on 2026-11-03 with MANUAL checks
// that show a value (x.show), show nothing (x.plain) and show a value that
// cannot be computed (x.broken), and a check that FAILs (x.fail).
func attestScan(t *testing.T, opts Options) *Result {
	t.Helper()
	return attestScanOf(t, opts, demoSvc())
}

func attestScanOf(t *testing.T, opts Options, svc *fakeCollector) *Result {
	t.Helper()
	checks := []*Check{
		{ID: "x.show", Manual: &ManualSpec{Guidance: "look", Show: "svc.users.map(u, u.name)"}},
		{ID: "x.plain", Manual: &ManualSpec{Guidance: "look", GuidanceKo: "확인하세요"}},
		{ID: "x.broken", Manual: &ManualSpec{Guidance: "look", Show: "svc.config.nosuchkey.value"}},
		{ID: "x.fail", Expect: `svc.config.permitrootlogin.value == "yes"`},
	}
	content := &Content{Checks: map[string]*Check{}, Profiles: map[string]*Profile{"p": {ID: "p", Revision: 1, Title: "P"}}}
	for i, c := range checks {
		c.Version, c.Title, c.Severity = 1, "T", SeverityLow
		content.Checks[c.ID] = c
		content.Profiles["p"].Controls = append(content.Profiles["p"].Controls,
			Control{ID: "C-0" + string(rune('1'+i)), Title: "C", Severity: SeverityLow, Checks: []string{c.ID}})
	}
	e, err := New(content, svc)
	if err != nil {
		t.Fatal(err)
	}
	opts.Profile = "p"
	opts.Now = func() time.Time { return time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC) }
	res, err := e.Scan(context.Background(), hostfs.NewTestHost(demoHost(), nil, false), opts)
	if err != nil {
		t.Fatal(err)
	}
	validateSchema(t, res)
	return res
}

func checkOf(t *testing.T, res *Result, id string) CheckResult {
	t.Helper()
	for _, c := range res.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no result for %s", id)
	return CheckResult{}
}

func TestAttestations(t *testing.T) {
	t.Parallel()
	base := attestScan(t, Options{})
	show, plain, fail := checkOf(t, base, "x.show"), checkOf(t, base, "x.plain"), checkOf(t, base, "x.fail")
	if show.Status != StatusManual || !strings.HasPrefix(show.EvidenceDigest, "sha256:") {
		t.Fatalf("x.show: %s, digest %q", show.Status, show.EvidenceDigest)
	}
	if plain.EvidenceDigest != "" || checkOf(t, base, "x.broken").EvidenceDigest != "" {
		t.Error("a check that shows nothing, or whose value cannot be computed, has no evidence digest")
	}

	attest := func(id string, c CheckResult) Attestation {
		return Attestation{Check: id, Status: StatusPass, Digest: c.Digest, EvidenceDigest: c.EvidenceDigest,
			By: "alice", At: day("2026-11-01"), Expires: day("2026-12-31"), Note: "reviewed the list"}
	}
	tests := []struct {
		name   string
		att    Attestation
		check  string
		want   Status
		source string
		note   string
	}{
		{"applies", attest("x.show", show), "x.show", StatusPass, "attested", ""},
		{"attested FAIL", func() Attestation { a := attest("x.show", show); a.Status = StatusFail; return a }(), "x.show", StatusFail, "attested", ""},
		{"nothing to show: until it expires", attest("x.plain", plain), "x.plain", StatusPass, "attested", ""},
		{"expires today still applies", func() Attestation { a := attest("x.show", show); a.Expires = day("2026-11-03"); return a }(), "x.show", StatusPass, "attested", ""},
		{"expired", func() Attestation { a := attest("x.show", show); a.Expires = day("2026-11-02"); return a }(), "x.show", StatusManual, "observed", "expired"},
		{"the check changed", func() Attestation {
			a := attest("x.show", show)
			a.Digest = "sha256:" + strings.Repeat("0", 64)
			return a
		}(), "x.show", StatusManual, "observed", "logic changed"},
		{"the observed value changed", func() Attestation {
			a := attest("x.show", show)
			a.EvidenceDigest = "sha256:" + strings.Repeat("1", 64)
			return a
		}(), "x.show", StatusManual, "observed", "observed value changed"},
		{"evidence incomplete", attest("x.broken", checkOf(t, base, "x.broken")), "x.broken", StatusManual, "observed", "incomplete"},
		{"never a result that is not MANUAL", attest("x.fail", fail), "x.fail", StatusFail, "observed", "only a MANUAL result"},
		{"the check now shows a value", func() Attestation { a := attest("x.show", show); a.EvidenceDigest = ""; return a }(), "x.show", StatusManual, "observed", "now shows a value"},
		{"the check no longer shows a value", func() Attestation { a := attest("x.plain", plain); a.EvidenceDigest = show.EvidenceDigest; return a }(), "x.plain", StatusManual, "observed", "no longer shows a value"},
		{"dated in the future", func() Attestation { a := attest("x.show", show); a.At = day("2026-11-04"); return a }(), "x.show", StatusManual, "observed", "in the future"},
		{"other host", func() Attestation { a := attest("x.show", show); a.Hosts = []string{"db-*"}; return a }(), "x.show", StatusManual, "observed", ""},
		{"matching host", func() Attestation { a := attest("x.show", show); a.Hosts = []string{"web-*"}; return a }(), "x.show", StatusPass, "attested", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := attestScan(t, Options{Attestations: []Attestation{tt.att}})
			got := checkOf(t, res, tt.check)
			if got.Status != tt.want || got.StatusSource != tt.source {
				t.Errorf("status %s (%s), want %s (%s); reason %q", got.Status, got.StatusSource, tt.want, tt.source, got.Reason)
			}
			if tt.check == "x.plain" && (tt.source == "attested") != (got.ReasonKo == "") {
				t.Errorf("reasonKo = %q for an %s result", got.ReasonKo, tt.source) // the review's guidance is not an attested check's reason
			}
			if tt.source == "attested" {
				if got.OriginalStatus != StatusManual || got.Attestation == nil || got.Attestation.By != "alice" || !strings.Contains(got.Reason, "reviewed the list") {
					t.Errorf("attested result: original %s, attestation %+v, reason %q", got.OriginalStatus, got.Attestation, got.Reason)
				}
			}
			switch {
			case tt.note == "" && len(res.Attestations) != 0:
				t.Errorf("notes %+v, want none", res.Attestations)
			case tt.note != "" && (len(res.Attestations) != 1 || !strings.Contains(res.Attestations[0].Problem, tt.note)):
				t.Errorf("notes %+v, want one mentioning %q", res.Attestations, tt.note)
			}
		})
	}

	t.Run("a control passes through an attested check", func(t *testing.T) {
		res := attestScan(t, Options{Attestations: []Attestation{attest("x.show", show)}})
		if res.Controls[0].Status != StatusPass {
			t.Errorf("control C-01 is %s, want PASS", res.Controls[0].Status)
		}
	})
	t.Run("a waiver still applies to an attested FAIL", func(t *testing.T) {
		a := attest("x.show", show)
		a.Status = StatusFail
		res := attestScan(t, Options{Attestations: []Attestation{a}, Waivers: []Waiver{{Check: "x.show", Reason: "accepted", Expires: day("2026-12-31")}}})
		if got := checkOf(t, res, "x.show"); got.Status != StatusWaived || got.StatusSource != "attested" {
			t.Errorf("status %s (%s), want WAIVED (attested)", got.Status, got.StatusSource)
		}
	})
	t.Run("one attestation at a time", func(t *testing.T) {
		second := attest("x.show", show)
		second.By = "bob"
		res := attestScan(t, Options{Attestations: []Attestation{attest("x.show", show), second}})
		if got := checkOf(t, res, "x.show"); got.Attestation == nil || got.Attestation.By != "alice" {
			t.Errorf("attestation %+v, want alice's", got.Attestation)
		}
		if len(res.Attestations) != 1 || !strings.Contains(res.Attestations[0].Problem, "already applies") {
			t.Errorf("notes %+v", res.Attestations)
		}
	})
}

// The evidence digest covers the whole value, including where a setting came
// from: a change a reviewer would care about changes it.
func TestEvidenceDigestCoversTheWholeValue(t *testing.T) {
	t.Parallel()
	digest := func(mutate func(*svcFacts)) string {
		svc := demoSvc()
		mutate(svc.facts)
		res := attestScanOf(t, Options{}, svc)
		return checkOf(t, res, "x.show").EvidenceDigest
	}
	base := digest(func(*svcFacts) {})
	if again := digest(func(*svcFacts) {}); again != base {
		t.Errorf("the digest changes between scans: %s and %s", base, again)
	}
	if digest(func(f *svcFacts) { f.Users = append(f.Users, svcUser{"carol", 1001}) }) == base {
		t.Error("a new account does not change the digest")
	}
}

func TestShowDigestIsFalseWhenPartOfTheValueIsUnknown(t *testing.T) {
	t.Parallel()
	adapter := types.DefaultTypeAdapter
	whole := types.NewStringList(adapter, []string{"root", "toor"})
	if d, ok := showDigest(whole); !ok || !strings.HasPrefix(d, "sha256:") {
		t.Fatalf("digest %q, ok %v", d, ok)
	}
	partial := types.NewRefValList(adapter, []ref.Val{types.String("root"), types.NewUnknown(1, nil)})
	if d, ok := showDigest(partial); ok {
		t.Errorf("digest %q of a list with an unknown element", d)
	}
	nested := types.NewRefValList(adapter, []ref.Val{whole, partial})
	if _, ok := showDigest(nested); ok {
		t.Error("a nested unknown element must make the value incomplete")
	}
}

// showOf evaluates expr as the show of a manual check without facts.
func showOf(t *testing.T, expr string) ref.Val {
	t.Helper()
	env, err := newBaseEnv(nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := compileExpr(env, nil, "x", expr, nil)
	if err != nil {
		t.Fatal(err)
	}
	v, _, err := (&evalEnv{ctx: context.Background()}).eval(p, cel.NoVars())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// JSON has no NaN and no infinities, but a show can give them: each has a digest of its own, not that of
// another number or of a text, wherever it is in the value.
func TestShowDigestOfNumbersThatJSONDoesNotHave(t *testing.T) {
	t.Parallel()
	for _, form := range []string{`%s`, `[%s]`, `[1.5, [%s]]`, `{"a": %s}`, `{"a": [{"b": %s}]}`, `{1: "x", "1": %s}`, `optional.of(%s)`} {
		seen := map[string]string{}
		for _, number := range []string{`0.0 / 0.0`, `1.0 / 0.0`, `-1.0 / 0.0`, `0.0`, `1.7976931348623157e308`, `"NaN"`, `"float64:NaN"`, `"0e999"`, `"+Inf"`, `"1e999"`} {
			expr := fmt.Sprintf(form, number)
			d, ok := showDigest(showOf(t, expr))
			if !ok {
				t.Errorf("%s has no digest", expr)
			}
			if again, _ := showDigest(showOf(t, expr)); again != d {
				t.Errorf("%s: digests %s and %s", expr, d, again)
			}
			if other, dup := seen[d]; dup {
				t.Errorf("%s and %s have one digest", expr, other)
			}
			seen[d] = expr
		}
	}
	// A NaN key cannot be looked up, so what it holds is not covered: no digest, rather than one that misses it.
	if d, ok := showDigest(showOf(t, `{0.0 / 0.0: 1}`)); ok {
		t.Errorf("digest %s of a map with a key that cannot be looked up", d)
	}
}

// Every other value keeps the digest it had: the attestations made with an earlier version stay valid.
func TestShowDigestStaysTheSame(t *testing.T) {
	t.Parallel()
	for expr, want := range map[string]string{ // taken before NaN had a digest
		`[0.0, -0.0, 1.0, 2.5, 1e21, 1e-7, 1.7976931348623157e308]`: "sha256:d036cd39c6a6dd2167411f6e64d5f83b77f79d0858b0f02ed3bef816466cf734",
		`2.5`: "sha256:b8736b999909049671d0ea075a42b308a5fbe2df1854899123fe09eb0ee9de61",
		`[1, 2u, true, "x", b"x", null, duration("5s")]`: "sha256:1b832057f75d934644fce540bed4d206c6c6f63fc594a1b51765c8079c968bb7",
		`["float64:NaN", "NaN", "+Inf"]`:                 "sha256:99bbc278168bb9f41aacc898be92d95acae7f6b57f2b76593ebbf8cb8acafd8f",
	} {
		if got, ok := showDigest(showOf(t, expr)); !ok || got != want {
			t.Errorf("%s: %s, want %s", expr, got, want)
		}
	}
}

// One manual check that shows such a number neither ends the scan nor keeps the result from being written, and can be attested.
func TestScanWithAShowOfNaN(t *testing.T) {
	t.Parallel()
	content := &Content{Checks: map[string]*Check{}, Profiles: map[string]*Profile{"p": {ID: "p", Revision: 1, Title: "P"}}}
	for id, c := range map[string]*Check{
		"x.nan":   {Manual: &ManualSpec{Guidance: "look", Show: `[0.0 / 0.0, 1.0 / 0.0, -1.0 / 0.0]`}},
		"x.other": {Expect: `svc.config.permitrootlogin.value == "no"`},
	} {
		c.ID, c.Version, c.Title, c.Severity = id, 1, "T", SeverityLow
		content.Checks[id] = c
		content.Profiles["p"].Controls = append(content.Profiles["p"].Controls, Control{ID: "C-" + id, Title: "C", Severity: SeverityLow, Checks: []string{id}})
	}
	e, err := New(content, demoSvc())
	if err != nil {
		t.Fatal(err)
	}
	scan := func(atts ...Attestation) *Result {
		t.Helper()
		res, err := e.Scan(context.Background(), hostfs.NewTestHost(demoHost(), nil, false), Options{Profile: "p", Attestations: atts,
			Now: func() time.Time { return time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC) }})
		if err != nil {
			t.Fatal(err)
		}
		validateSchema(t, res)
		return res
	}
	res := scan()
	nan := checkOf(t, res, "x.nan")
	var shown []string
	for _, ev := range nan.Evidence {
		shown = append(shown, ev.Text)
	}
	if nan.Status != StatusManual || nan.EvidenceDigest == "" || !slices.Equal(shown, []string{"NaN", "+Inf", "-Inf"}) {
		t.Errorf("%s, digest %q, evidence %q", nan.Status, nan.EvidenceDigest, shown)
	}
	if other := checkOf(t, res, "x.other"); other.Status != StatusPass {
		t.Errorf("the other check is %s (%s)", other.Status, other.Reason)
	}
	res = scan(Attestation{Check: "x.nan", Status: StatusPass, Digest: nan.Digest, EvidenceDigest: nan.EvidenceDigest,
		By: "alice", At: day("2026-11-02"), Expires: day("2026-12-31"), Note: "reviewed"})
	if got := checkOf(t, res, "x.nan"); got.Status != StatusPass || got.StatusSource != "attested" {
		t.Errorf("attested: %s (%s), %+v", got.Status, got.StatusSource, res.Attestations)
	}
}

// An attestation covers every instance of its check, and says when it did not.
func TestAttestationNamesInstancesItDidNotCover(t *testing.T) {
	t.Parallel()
	manual := func(ref, evidence string) *CheckResult {
		return &CheckResult{Ref: ref, ID: "x.show", Digest: "sha256:" + strings.Repeat("a", 64), Status: StatusManual, StatusSource: "observed", EvidenceDigest: evidence, shows: true}
	}
	checks := map[string]*CheckResult{"x.show#1": manual("x.show#1", "sha256:one"), "x.show#2": manual("x.show#2", "sha256:two")}
	a := Attestation{Check: "x.show", Status: StatusPass, Digest: "sha256:" + strings.Repeat("a", 64), EvidenceDigest: "sha256:one",
		By: "alice", At: day("2026-11-01"), Expires: day("2026-12-31"), Note: "n"}
	notes := attestChecks([]Attestation{a}, checks, "web-01", day("2026-11-03"))
	if checks["x.show#1"].StatusSource != "attested" || checks["x.show#2"].StatusSource != "observed" {
		t.Errorf("sources %s and %s", checks["x.show#1"].StatusSource, checks["x.show#2"].StatusSource)
	}
	if len(notes) != 1 || !strings.Contains(notes[0].Problem, "observed value changed") {
		t.Errorf("notes %+v, want one about the second instance", notes)
	}
}
