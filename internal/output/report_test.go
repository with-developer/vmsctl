package output

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/with-developer/vmsctl/internal/engine"
)

// The fixtures: web-01, an older scan of web-01 that the report leaves out,
// and db-01 (not root, a newer profile revision with another control, waived
// results, a waiver that did not apply, a failed collector, and evidence that
// tries to break out of the page's data element).
var reportFixtures = []string{"web-01.json", "db-01.json", "web-01-old.json"}

var reportOpts = ReportOptions{Tool: "v0.1.0", Now: time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC)}

func reportInputs(t *testing.T) []ReportInput {
	t.Helper()
	var inputs []ReportInput
	for _, name := range reportFixtures {
		f, err := os.Open(filepath.Join("testdata", "report", name))
		if err != nil {
			t.Fatal(err)
		}
		res, err := ReadResult(f)
		_ = f.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		inputs = append(inputs, ReportInput{Name: name, Result: res})
	}
	return inputs
}

func TestReportFixturesMatchSchema(t *testing.T) {
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	sch, err := c.Compile("../../schema/result-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range reportFixtures {
		f, err := os.Open(filepath.Join("testdata", "report", name))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := sch.Validate(doc); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The golden data is also what web/src/report.test.ts renders with the page's script: a kind of text that the fixtures lack is not
// covered there.
func TestReportData(t *testing.T) {
	inputs := reportInputs(t)
	if err := inputs[1].WaiveOnServer(ServerWaiver{Profile: "kisa-2026", Control: "U-08", ID: 7, Reason: "SEC-142", Expires: "2027-03-31", By: "kim"}); err != nil {
		t.Fatal(err)
	}
	data, err := buildReport(inputs, reportOpts)
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	golden := filepath.Join("testdata", "report", "data.golden.json")
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/output -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("report data differs from %s; run go test ./internal/output -update and review the diff\n%s", golden, got)
	}
}

func TestReportPage(t *testing.T) {
	opts := reportOpts
	opts.Title = `Q4 <b>audit</b>`
	var buf bytes.Buffer
	if err := WriteReport(&buf, reportInputs(t), opts); err != nil {
		t.Fatal(err)
	}
	page := buf.String()

	if n := strings.Count(page, "</script"); n != 2 {
		t.Errorf("%d </script in the page; want 2, the data and the code", n)
	}
	for _, bad := range []string{"<script>alert", "<!--", "<b>audit"} {
		if strings.Contains(page, bad) {
			t.Errorf("%q reached the page unescaped", bad)
		}
	}
	if !strings.Contains(page, "<title>Q4 &lt;b&gt;audit&lt;/b&gt;</title>") {
		t.Error("title not escaped as text")
	}

	// The data element holds the report data, and nothing else.
	m := regexp.MustCompile(`(?s)<script id="report-data" type="application/json">(.*?)</script>`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no data element")
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(m[1]), &got); err != nil {
		t.Fatal(err)
	}
	data, err := buildReport(reportInputs(t), opts)
	if err != nil {
		t.Fatal(err)
	}
	wantJSON, _ := json.Marshal(data)
	var want map[string]any
	_ = json.Unmarshal(wantJSON, &want)
	gotJSON, _ := json.Marshal(got)
	if !bytes.Equal(gotJSON, mustJSON(t, want)) {
		t.Error("the embedded data differs from the report data")
	}
	// Every < and > is escaped, and so are the JavaScript line terminators
	// U+2028 and U+2029, yet the hostile evidence arrives intact.
	if strings.ContainsAny(m[1], "<>\xe2\x80\xa8\xe2\x80\xa9") {
		t.Error("the embedded data has an unescaped <, > or line terminator")
	}
	hostile := "x</script><script>alert(1)</script><!-- & \"quoted\" \xe2\x80\xa8"
	if strs, _ := got["strings"].([]any); !slices.Contains(strs, any(hostile)) {
		t.Error("the hostile evidence did not survive the round trip")
	}

	// The policy allows exactly the inline style and script of the page,
	// and no other source.
	style := regexp.MustCompile(`(?s)<style>(.*?)</style>`).FindStringSubmatch(page)
	script := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindStringSubmatch(page)
	csp := regexp.MustCompile(`<meta http-equiv="Content-Security-Policy" content="([^"]*)">`).FindStringSubmatch(page)
	if style == nil || script == nil || csp == nil {
		t.Fatal("style, script or policy missing")
	}
	wantCSP := "default-src 'none'; style-src '" + cspHash(style[1]) + "'; script-src '" + cspHash(script[1]) +
		"'; img-src data:; base-uri 'none'; form-action 'none'"
	if csp[1] != wantCSP {
		t.Errorf("policy %q\nwant   %q", csp[1], wantCSP)
	}
	if strings.Index(page, "Content-Security-Policy") > strings.Index(page, "<style>") {
		t.Error("the policy must come before the style and script it governs")
	}
	if regexp.MustCompile(`(?i)\b(src|href|action)\s*=\s*"(https?:)?//`).MatchString(page) {
		t.Error("the page refers to another site")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// On paper the report has the light colors, and the statuses keep theirs: browsers leave backgrounds out of print.
func TestReportInPrint(t *testing.T) {
	_, paper, ok := strings.Cut(reportCSS, "\n@media print {\n")
	if !ok {
		t.Fatal("the style sheet has no part for print")
	}
	paper, _, _ = strings.Cut(paper, "\n}\n")
	for _, rule := range []string{
		":root { color-scheme: light; }",
		".bar, .badge { -webkit-print-color-adjust: exact; print-color-adjust: exact; }",
		"#toolbar, .matrix-wrap { display: none; }",
		"h3:has(+ .matrix-wrap) { display: none; }", // no heading over nothing
	} {
		if !strings.Contains(paper, rule) {
			t.Errorf("the part for print lacks %q", rule)
		}
	}
	if n := strings.Count(reportCSS, " print-color-adjust:"); n != 1 {
		t.Errorf("print-color-adjust is set %d times, want once: the page and its panels would waste ink", n)
	}
	dark := regexp.MustCompile(`@media [^{]*prefers-color-scheme: dark[^{]*`).FindAllString(reportCSS, -1)
	if len(dark) != 1 || !strings.HasPrefix(dark[0], "@media screen and ") {
		t.Errorf("the dark colors are for the screen alone, got %q", dark)
	}
}

func TestReadResultRejects(t *testing.T) {
	base, err := os.ReadFile(filepath.Join("testdata", "report", "web-01.json"))
	if err != nil {
		t.Fatal(err)
	}
	edit := func(f func(doc map[string]any)) string {
		var doc map[string]any
		if err := json.Unmarshal(base, &doc); err != nil {
			t.Fatal(err)
		}
		f(doc)
		return string(mustJSON(t, doc))
	}
	first := func(doc map[string]any, key string) map[string]any { return doc[key].([]any)[0].(map[string]any) }
	tests := []struct{ name, doc, want string }{
		{"not JSON", "<html>", "not a vmsctl result"},
		{"no version", `{"scan": {}}`, "no schemaVersion"},
		{"newer version", `{"schemaVersion": 2}`, "schema version 2 is not supported"},
		{"no host name", edit(func(d map[string]any) { d["host"].(map[string]any)["hostname"] = "" }), "no host name"},
		{"unknown control status", edit(func(d map[string]any) { first(d, "controls")["status"] = "OK" }), `unknown status "OK"`},
		{"unknown check status", edit(func(d map[string]any) { first(d, "checks")["status"] = "<b>" }), "unknown status"},
		{"unknown original status", edit(func(d map[string]any) { first(d, "checks")["originalStatus"] = "MAYBE" }), "unknown original status"},
		{"unknown check", edit(func(d map[string]any) { first(d, "controls")["checks"] = []any{"nope"} }), `unknown check "nope"`},
		{"unknown profile", edit(func(d map[string]any) { first(d, "controls")["profile"] = "other" }), `unknown profile "other"`},
		{"control twice", edit(func(d map[string]any) {
			d["controls"] = append(d["controls"].([]any), first(d, "controls"))
		}), "listed twice"},
		{"scan time not a timestamp", edit(func(d map[string]any) { d["scan"].(map[string]any)["startedAt"] = "yesterday" }), "is not a timestamp"},
		{"severity that is a class list", edit(func(d map[string]any) { first(d, "checks")["severity"] = "high s-FAIL" }), "unknown severity"},
		{"control severity unknown", edit(func(d map[string]any) { first(d, "controls")["severity"] = "critical" }), "unknown severity"},
		{"no privileges", edit(func(d map[string]any) { delete(d["scan"].(map[string]any), "privileges") }), "no scan.privileges.euid"},
		{"profile twice", edit(func(d map[string]any) {
			d["profiles"] = append(d["profiles"].([]any), first(d, "profiles"))
		}), `profile "kisa-2026" listed twice`},
		{"wrong type", edit(func(d map[string]any) { d["checks"] = "all good" }), "not a valid vmsctl result: checks cannot be a JSON string"},
		{"a long key", edit(func(d map[string]any) { d["summary"] = map[string]any{strings.Repeat("K", 5000): "x"} }), "cannot be a JSON string"},
		{"a list", `[{"schemaVersion": 1}]`, "not a vmsctl result: it is a JSON array and not an object"},
		{"a number", "1" + strings.Repeat("0", 100), "not a vmsctl result: it is a JSON number"},
		{"null", "null", "no schemaVersion"},
		{"a version of another type", `{"schemaVersion": "1"}`, "not a vmsctl result: schemaVersion cannot be a JSON string"},
		{"privileges of another type", `{"schemaVersion": 1, "scan": {"privileges": []}}`, "not a vmsctl result: scan.privileges cannot be a JSON array"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ReadResult(strings.NewReader(tt.doc)); err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "Go ") || len(err.Error()) > 200 {
				t.Errorf("err = %v; want %q", err, tt.want)
			}
		})
	}
}

// A waiver of the server covers what the host reported as FAIL or MANUAL and nothing else, whatever the server says, and the report
// tells it apart from what the host sent.
func TestReportWaivedOnServer(t *testing.T) {
	input := func(status engine.Status) ReportInput {
		return ReportInput{Name: "h", Result: &engine.Result{
			Host:     engine.HostInfo{Hostname: "h"},
			Profiles: []engine.ProfileInfo{{ID: "p", Revision: 1}},
			Controls: []engine.ControlResult{{Profile: "p", ID: "C-1", Status: status, Severity: engine.SeverityHigh, Reason: "found"}, {Profile: "p", ID: "C-2", Status: engine.StatusFail, Severity: engine.SeverityHigh}},
		}}
	}
	good := ServerWaiver{Profile: "p", Control: "C-1", ID: 7, Reason: "SEC-142", Expires: "2027-03-31", By: "kim"}
	for _, status := range engine.Statuses() {
		in := input(status)
		err := in.WaiveOnServer(good)
		data, berr := buildReport([]ReportInput{in}, reportOpts)
		if berr != nil {
			t.Fatal(berr)
		}
		c, other := data.Hosts[0].Controls[0], data.Hosts[0].Controls[1]
		if covered := status == engine.StatusFail || status == engine.StatusManual; covered {
			if err != nil || c.Status != engine.StatusWaived || c.Original != status || c.Server == nil || c.Server.ID != 7 || c.Server.Expires != "2027-03-31" ||
				data.Strings[c.Server.Reason] != "SEC-142" || data.Strings[c.Server.By] != "kim" || data.Strings[c.Reason] != "found" || c.Waiver != nil {
				t.Errorf("%s: %v, %+v", status, err, c)
			}
			if len(data.Notes) != 1 || !strings.Contains(data.Notes[0], "1 control(s) on 1 host(s) read WAIVED because of a waiver kept by the fleet server") {
				t.Errorf("%s: notes %q", status, data.Notes)
			}
		} else if err == nil || c.Status != status || c.Server != nil || c.Original != "" || len(data.Notes) != 0 {
			t.Errorf("%s: %v, %+v, notes %q", status, err, c, data.Notes)
		}
		if in.Result.Controls[0].Status != status || other.Status != engine.StatusFail || other.Server != nil {
			t.Errorf("%s: the host's own result, or another control, changed", status)
		}
	}
	for name, edit := range map[string]func(w *ServerWaiver){
		"another control":   func(w *ServerWaiver) { w.Control = "C-9" },
		"another profile":   func(w *ServerWaiver) { w.Profile = "q" },
		"no ID":             func(w *ServerWaiver) { w.ID = 0 },
		"no reason":         func(w *ServerWaiver) { w.Reason = " \n\t" },
		"no last day":       func(w *ServerWaiver) { w.Expires = "" },
		"a day that is not": func(w *ServerWaiver) { w.Expires = "2027-02-30" },
		"a time":            func(w *ServerWaiver) { w.Expires = "2027-03-31T00:00:00Z" },
	} {
		in, w := input(engine.StatusFail), good
		edit(&w)
		if err := in.WaiveOnServer(w); err == nil || len(in.waived) != 0 {
			t.Errorf("%s: applied", name)
		}
	}
	in := input(engine.StatusFail)
	if err := in.WaiveOnServer(good); err != nil {
		t.Fatal(err)
	}
	if err := in.WaiveOnServer(good); err == nil {
		t.Error("two waivers for one control")
	}
	// The server's text cannot end the page's data element, hide in control characters or fill the page.
	in = input(engine.StatusFail)
	hostile := good
	hostile.Reason, hostile.By = "a\u202eb\x1b[2J\nc </script><script>alert(1)</script>"+strings.Repeat("x", 5000), strings.Repeat("관", 5000)
	if err := in.WaiveOnServer(hostile); err != nil {
		t.Fatal(err)
	}
	got := in.waived[controlKey{"p", "C-1"}]
	if !strings.HasPrefix(got.Reason, `a\u202eb\x1b[2J c </script>`) || len([]rune(got.Reason)) != maxWaiverReason+1 || got.By != strings.Repeat("관", maxWaiverBy)+"…" {
		t.Errorf("the reason %.80q (%d), by %.20q (%d)", got.Reason, len(got.Reason), got.By, len(got.By))
	}
	var page bytes.Buffer
	if err := WriteReport(&page, []ReportInput{in}, reportOpts); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(page.String(), "<script>alert") {
		t.Error("the reason reached the page unescaped")
	}
}

func TestReportNeedsResults(t *testing.T) {
	if err := WriteReport(&bytes.Buffer{}, nil, reportOpts); err == nil {
		t.Error("a report without results was written")
	}
}

func TestNaturalCompare(t *testing.T) {
	ordered := []string{"", "db", "db-1", "db-01a", "web-2", "web-9", "web-10", "web-10a", "web-100", "web-a"}
	for i := range ordered {
		for j := range ordered {
			got := naturalCompare(ordered[i], ordered[j])
			if (i < j && got >= 0) || (i > j && got <= 0) || (i == j && got != 0) {
				t.Errorf("naturalCompare(%q, %q) = %d", ordered[i], ordered[j], got)
			}
		}
	}
}

// Two scans of a host with the same time: the report does not depend on the argument order.
func TestNewestPerHostTieDoesNotDependOnOrder(t *testing.T) {
	in := reportInputs(t)[0]
	a := ReportInput{Name: "a.json", Result: in.Result}
	b := ReportInput{Name: "b.json", Result: in.Result}
	first, _ := newestPerHost([]ReportInput{a, b})
	second, _ := newestPerHost([]ReportInput{b, a})
	if len(first) != 1 || len(second) != 1 || first[0].Name != second[0].Name {
		t.Errorf("kept %v then %v", first[0].Name, second[0].Name)
	}
}

func TestReportWarnsAboutContent(t *testing.T) {
	a, b := readFixture(t, "web-01.json"), readFixture(t, "web-01.json")
	b.Host.Hostname = "web-02"
	in := []ReportInput{{Name: "a.json", Result: a}, {Name: "b.json", Result: b}}
	d, err := buildReport(in, ReportOptions{Now: time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Notes) != 0 {
		t.Fatalf("notes = %v", d.Notes)
	}
	b.Profiles[0].Digest = "sha256:" + strings.Repeat("c", 64)
	b.Scan.Packs = []engine.PackInfo{{Name: "acme", Version: "1", Digest: "sha256:" + strings.Repeat("d", 64)}}
	d, _ = buildReport(in, ReportOptions{Now: time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)})
	joined := strings.Join(d.Notes, "\n")
	if !strings.Contains(joined, "was scanned with 2 different contents") || !strings.Contains(joined, "different policy packs") {
		t.Errorf("notes = %v", d.Notes)
	}
}

func TestResultWithPacksMatchesSchema(t *testing.T) {
	res := readFixture(t, "web-01.json")
	res.Scan.Packs = []engine.PackInfo{{Name: "acme", Version: "1.0.0", Digest: "sha256:" + strings.Repeat("e", 64)}}
	var buf bytes.Buffer
	if err := Write(&buf, res, "json", Options{}); err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	sch, err := c.Compile("../../schema/result-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(doc); err != nil {
		t.Error(err)
	}
	// A pack without a digest is not a pack.
	res.Scan.Packs[0].Digest = "x"
	buf.Reset()
	_ = Write(&buf, res, "json", Options{})
	doc, _ = jsonschema.UnmarshalJSON(&buf)
	if err := sch.Validate(doc); err == nil {
		t.Error("a pack with a bad digest passed the schema")
	}
}

// The report shows how to fix a check once, whichever host failed it first: the first host to scan it may have passed.
func TestReportKeepsTheFixHintOfAFailingHost(t *testing.T) {
	inputs := reportInputs(t)
	var hint string
	for _, in := range inputs {
		for i := range in.Result.Checks {
			c := &in.Result.Checks[i]
			c.Remediation = ""
			if c.Status == engine.StatusFail && hint == "" {
				hint = "Fix " + c.ID
				c.Remediation = hint
			}
		}
	}
	if hint == "" {
		t.Skip("no failing check in the fixtures")
	}
	data, err := buildReport(inputs, reportOpts)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range data.Checks {
		if c.Remediation != "" {
			n++
			if c.Remediation != hint {
				t.Errorf("remediation of %s = %q", c.ID, c.Remediation)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d checks carry a hint, want 1", n)
	}
}

// Results come from hosts that were scanned: reading one is an error or a result, never a panic.
func FuzzReadResult(f *testing.F) {
	if data, err := os.ReadFile(filepath.Join("testdata", "report", "web-01.json")); err == nil {
		f.Add(data)
	}
	f.Add([]byte(`{"schemaVersion":1,"scan":{"privileges":{"euid":0}}}`))
	f.Add([]byte(`{`))
	f.Fuzz(func(_ *testing.T, data []byte) {
		res, err := ReadResult(bytes.NewReader(data))
		if err == nil && res != nil {
			// A result that was accepted can be turned into every output without a panic.
			for _, format := range Formats {
				_ = Write(io.Discard, res, format, Options{})
			}
		}
	})
}
