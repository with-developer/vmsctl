package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/server"
)

func TestReportCommand(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fixtures := filepath.Join("..", "output", "testdata", "report")
	web, db := filepath.Join(fixtures, "web-01.json"), filepath.Join(fixtures, "db-01.json")
	dir := t.TempDir()

	out := filepath.Join(dir, "report.html")
	if code, stdout, stderr := run(ctx, t, "report", web, db, "--output", out, "--title", "Q4 audit"); code != ExitOK || stdout != "" || stderr != "" {
		t.Fatalf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	page, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(page), "<!doctype html>") || !strings.Contains(string(page), "<title>Q4 audit</title>") {
		t.Errorf("unexpected report:\n%.300s", page)
	}

	// Standard output, when it is not a terminal.
	if code, stdout, _ := run(ctx, t, "report", web); code != ExitOK || !strings.Contains(stdout, `id="report-data"`) {
		t.Errorf("code %d, stdout %.200q", code, stdout)
	}

	// The same file named twice (an overlapping glob) is one input, not a second scan.
	if code, stdout, _ := run(ctx, t, "report", web, filepath.Join(fixtures, "..", "report", "web-01.json")); code != ExitOK || strings.Contains(stdout, "scanned more than once") {
		t.Errorf("code %d; the same file counted as two scans", code)
	}

	bad := filepath.Join(dir, "v2.json")
	if err := os.WriteFile(bad, []byte(`{"schemaVersion": 2}`), 0o644); err != nil {
		t.Fatal(err)
	}
	failing := filepath.Join(dir, "failing.html")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no files", []string{"report"}, "name the result files, or a server with --server"},
		{"missing file", []string{"report", filepath.Join(dir, "nope.json")}, "nope.json"},
		{"unknown schema version", []string{"report", web, bad, "-o", failing}, "v2.json: result schema version 2 is not supported"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, stderr := run(ctx, t, tt.args...)
			if code != ExitError || !strings.Contains(stderr, tt.want) {
				t.Errorf("code %d, stderr %q; want %q", code, stderr, tt.want)
			}
		})
	}
	if _, err := os.Stat(failing); err == nil {
		t.Error("a failed report still wrote its file")
	}
}

// Result files with the same name are told apart by their paths.
func TestDisplayName(t *testing.T) {
	t.Parallel()
	all := []string{"a/result.json", "b/result.json", "c/web.json"}
	if got := displayName("a/result.json", all); got != "a/result.json" {
		t.Errorf("same name: %q", got)
	}
	if got := displayName("c/web.json", all); got != "web.json" {
		t.Errorf("unique name: %q", got)
	}
}

func TestDiffCommand(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fixtures := filepath.Join("..", "output", "testdata", "report")
	older, newer := filepath.Join(fixtures, "web-01-old.json"), filepath.Join(fixtures, "web-01.json")

	if code, stdout, stderr := run(ctx, t, "diff", older, newer); code != ExitOK || !strings.Contains(stdout, "Regressed (1)") || stderr != "" {
		t.Errorf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	// A regression only fails the command when asked to.
	if code, _, stderr := run(ctx, t, "diff", older, newer, "--fail-on-regression"); code != ExitFail || !strings.Contains(stderr, "1 control(s) regressed") {
		t.Errorf("code %d, stderr %q", code, stderr)
	}
	if code, _, _ := run(ctx, t, "diff", newer, older, "--fail-on-regression"); code != ExitOK {
		t.Errorf("a fix failed the command: %d", code)
	}
	out := filepath.Join(t.TempDir(), "diff.json")
	if code, stdout, _ := run(ctx, t, "diff", older, newer, "-f", "json", "-o", out); code != ExitOK || stdout != "" {
		t.Errorf("code %d, stdout %q", code, stdout)
	}
	if data, err := os.ReadFile(out); err != nil || !json.Valid(data) {
		t.Errorf("diff file: %v", err)
	}
	for name, args := range map[string][]string{
		"one file":       {"diff", older},
		"unknown format": {"diff", older, newer, "-f", "yaml"},
		"missing file":   {"diff", older, filepath.Join(t.TempDir(), "nope.json")},
	} {
		if code, _, _ := run(ctx, t, args...); code != ExitError {
			t.Errorf("%s: code %d, want %d", name, code, ExitError)
		}
	}
}

// A result file may come from any host: the report shows the fix of a built-in check, and the titles of a built-in control and
// check, from the rules, never the file's own text (ADR 0018, 0022), and no fix for a check a host slipped in under a built-in control.
func TestReportTextFromRules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	raw, err := os.ReadFile(filepath.Join("..", "output", "testdata", "report", "web-01.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc["checks"].([]any) {
		if c.(map[string]any)["status"] == "FAIL" {
			c.(map[string]any)["remediation"] = "PLANTED run this"
		}
		if c.(map[string]any)["id"] == "ssh.permit-root-login" {
			c.(map[string]any)["title"] = "PLANTED check title"
		}
	}
	doc["checks"] = append(doc["checks"].([]any), map[string]any{"ref": "x-evil.fix", "id": "x-evil.fix", "title": "x", "severity": "high", "status": "FAIL", "statusSource": "observed", "remediation": "PLANTED too"})
	for _, c := range doc["controls"].([]any) {
		if c.(map[string]any)["id"] == "U-01" {
			c.(map[string]any)["title"] = "PLANTED control title"
			c.(map[string]any)["checks"] = append([]any{"x-evil.fix"}, c.(map[string]any)["checks"].([]any)...)
		}
	}
	planted, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(t.TempDir(), "web-01.json")
	if err := os.WriteFile(in, planted, 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := run(ctx, t, "report", in)
	if code != ExitOK {
		t.Fatalf("code %d, %s", code, stderr)
	}
	if strings.Contains(stdout, "PLANTED") {
		t.Error("the file's own text is in the report")
	}
	if !strings.Contains(stdout, "PermitRootLogin") {
		t.Error("the rule's fix of ssh.permit-root-login is not in the report")
	}
	older := filepath.Join("..", "output", "testdata", "report", "web-01-old.json")
	if code, stdout, stderr := run(ctx, t, "diff", older, in); code != ExitOK || strings.Contains(stdout, "PLANTED") || !strings.Contains(stdout, "Restrict direct remote root login") {
		t.Errorf("diff: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// One file cannot lend its fix text to another host's control: the report shares one entry per check across hosts, so a planted fix
// on a built-in check that the file lists under no control must not reach web-01's U-01 (review of #332).
func TestReportFixNotSharedFromAnotherFile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	raw, err := os.ReadFile(filepath.Join("..", "output", "testdata", "report", "web-01.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["host"].(map[string]any)["hostname"] = "aaa"
	for _, c := range doc["checks"].([]any) {
		if c.(map[string]any)["ref"] == "ssh.permit-root-login" {
			c.(map[string]any)["remediation"] = "PLANTED run this"
		}
	}
	for _, c := range doc["controls"].([]any) { // listed by no control
		var keep []any
		for _, ref := range c.(map[string]any)["checks"].([]any) {
			if ref != "ssh.permit-root-login" {
				keep = append(keep, ref)
			}
		}
		c.(map[string]any)["checks"] = keep
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	aaa := filepath.Join(dir, "aaa.json")
	if err := os.WriteFile(aaa, b, 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := run(ctx, t, "report", aaa, filepath.Join("..", "output", "testdata", "report", "web-01.json"))
	if code != ExitOK {
		t.Fatalf("code %d, %s", code, stderr)
	}
	if strings.Contains(stdout, "PLANTED") {
		t.Error("a file's fix text reached the report")
	}
}

// The report of a fleet: the latest result of every matching host of the server, read with a read token, checked here.
func TestReportFromServer(t *testing.T) {
	// Not parallel: it sets environment variables.
	ctx := context.Background()
	store, err := server.OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var later atomic.Bool // the server's clock, ten days on once the results are in
	now := func() time.Time {
		if later.Load() {
			return time.Now().Add(10 * 24 * time.Hour)
		}
		return time.Now()
	}
	srv := httptest.NewServer(server.New(server.Config{Store: store, Rate: 100000, Now: now}).Handler())
	t.Cleanup(srv.Close)
	ingest, _, err := store.CreateCredential(ctx, server.ScopeIngest, "fleet", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	read, _, err := store.CreateCredential(ctx, server.ScopeAPI, "auditor", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	fixtures := filepath.Join("..", "output", "testdata", "report")
	t.Setenv("VMSCTL_TOKEN", ingest)
	// db-01 retitles a built-in control: the report has the rules' title (ADR 0022)
	raw, err := os.ReadFile(filepath.Join(fixtures, "db-01.json"))
	if err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(t.TempDir(), "db-01.json")
	if err := os.WriteFile(planted, bytes.Replace(raw, []byte(`"title": "`), []byte(`"title": "PLANTED `), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{filepath.Join(fixtures, "web-01-old.json"), filepath.Join(fixtures, "web-01.json"), planted} {
		if code, _, stderr := run(ctx, t, "push", file, "--server", srv.URL); code != ExitOK {
			t.Fatalf("push %s: %d %s", file, code, stderr)
		}
	}
	tokenFile := filepath.Join(t.TempDir(), "read")
	if err := os.WriteFile(tokenFile, []byte(read+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMSCTL_TOKEN", "")
	later.Store(true)
	code, stdout, stderr := run(ctx, t, "report", "--server", srv.URL, "--token-file", tokenFile)
	if code != ExitOK {
		t.Fatalf("code %d, %s", code, stderr)
	}
	// both hosts, each once: web-01's latest result, not its older one
	if !strings.Contains(stdout, `"web-01`) || !strings.Contains(stdout, `"db-01`) || strings.Contains(stdout, "2026-10-01T09:00:00Z") {
		t.Errorf("the report does not have the latest result of each host")
	}
	if strings.Contains(stdout, "PLANTED") {
		t.Error("a host's own title is in the report")
	}
	if !regexp.MustCompile(`has sent no result for 7 days or more: its latest came on \d{4}-\d\d-\d\d\.`).MatchString(stdout) {
		t.Error("the report does not note the hosts that stopped reporting")
	}
	if code, stdout, stderr := run(ctx, t, "report", "--server", srv.URL, "--token-file", tokenFile, "--profile", "kisa-2026"); code != ExitOK || !strings.Contains(stdout, `"db-01`) {
		t.Errorf("the hosts of a profile: code %d, %s", code, stderr)
	}
	if code, _, stderr := run(ctx, t, "report", "--server", srv.URL, "--token-file", tokenFile, "--profile", "essentials"); code != ExitError || !strings.Contains(stderr, "left out") {
		t.Errorf("a profile no host scanned: code %d, %s", code, stderr)
	}
	for name, args := range map[string][]string{
		"files and a server":         {"report", "--server", srv.URL, "--token-file", tokenFile, filepath.Join(fixtures, "db-01.json")},
		"no token":                   {"report", "--server", srv.URL},
		"an ingest token":            {"report", "--server", srv.URL, "--token-file", writeToken(t, ingest)},
		"a bad kind":                 {"report", "--server", srv.URL, "--token-file", tokenFile, "--kind", "vm"},
		"a server's filter on files": {"report", filepath.Join(fixtures, "db-01.json"), "--label", "env=prod"},
	} {
		if code, _, _ := run(ctx, t, args...); code != ExitError {
			t.Errorf("%s: code %d, want %d", name, code, ExitError)
		}
	}
}

// The data the report page shows.
type reportPage struct {
	Notes   []string
	Strings []string
	Hosts   []struct {
		Name     string
		Controls []struct {
			P, C int
			S, O string
			SW   *struct {
				ID   int64
				R, B int
				E    string
			}
		}
	}
	Profiles []struct{ Controls []struct{ ID string } }
}

func readReport(t *testing.T, page string) (data reportPage, raw string) {
	t.Helper()
	m := regexp.MustCompile(`(?s)<script id="report-data" type="application/json">(.*?)</script>`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no data in the page")
	}
	if err := json.Unmarshal([]byte(m[1]), &data); err != nil {
		t.Fatal(err)
	}
	return data, regexp.MustCompile(`"generated":"[^"]*"`).ReplaceAllString(m[1], "")
}

// status is what the report says of a control of a host, and by which waiver of the server.
func (d reportPage) status(host, control string) string {
	for _, h := range d.Hosts {
		for _, c := range h.Controls {
			if h.Name == host && d.Profiles[c.P].Controls[c.C].ID == control {
				if c.SW == nil {
					return c.S
				}
				return fmt.Sprintf("%s (was %s) by waiver %d until %s, %s: %s", c.S, c.O, c.SW.ID, c.SW.E, d.Strings[c.SW.B], d.Strings[c.SW.R])
			}
		}
	}
	return ""
}

// counts are the statuses of each host in the report.
func (d reportPage) counts() map[string]map[string]int {
	out := map[string]map[string]int{}
	for _, h := range d.Hosts {
		out[h.Name] = map[string]int{}
		for _, c := range h.Controls {
			out[h.Name][c.S]++
		}
	}
	return out
}

// The report of a fleet agrees with the dashboard: the server's waivers are in it, marked as the server's, and --no-server-waivers
// gives the report of what the hosts sent.
func TestReportWithServerWaivers(t *testing.T) {
	// Not parallel: it sets environment variables.
	ctx := t.Context()
	store, err := server.OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	handler := server.New(server.Config{Store: store, Rate: 100000}).Handler()
	// edit changes the host list on its way to the command: what an older server, or one that is not to be trusted, answers.
	var edit func(hosts []any)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if edit == nil || r.URL.Path != "/api/v1/hosts" {
			handler.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		var list map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
			t.Error(err)
		}
		edit(list["hosts"].([]any))
		_ = json.NewEncoder(w).Encode(list)
	}))
	t.Cleanup(srv.Close)
	credential := func(scope, name string) string {
		tok, _, err := store.CreateCredential(ctx, scope, name, "", 0)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	fixtures := filepath.Join("..", "output", "testdata", "report")
	t.Setenv("VMSCTL_TOKEN", credential(server.ScopeIngest, "fleet"))
	for _, file := range []string{"web-01.json", "db-01.json"} {
		if code, _, stderr := run(ctx, t, "push", filepath.Join(fixtures, file), "--server", srv.URL); code != ExitOK {
			t.Fatalf("push %s: %d %s", file, code, stderr)
		}
	}
	read := credential(server.ScopeAPI, "auditor")
	t.Setenv("VMSCTL_TOKEN", read)
	report := func(args ...string) (reportPage, string, string) {
		t.Helper()
		code, stdout, stderr := run(ctx, t, append([]string{"report", "--server", srv.URL}, args...)...)
		if code != ExitOK {
			t.Fatalf("%v: code %d, %s", args, code, stderr)
		}
		data, raw := readReport(t, stdout)
		return data, raw, stderr
	}
	_, before, _ := report()
	if strings.Contains(before, `"sw"`) {
		t.Error("a waiver of the server in the report, and the server has none")
	}

	var ids struct{ Hosts []server.HostSummary }
	list := func(query string) {
		t.Helper()
		ids.Hosts = nil
		req := httptest.NewRequest(http.MethodGet, "/api/v1/hosts?"+query, nil)
		req.Header.Set("Authorization", "Bearer "+read)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if err := json.Unmarshal(rec.Body.Bytes(), &ids); err != nil {
			t.Fatal(err)
		}
	}
	list("")
	until := time.Now().UTC().AddDate(0, 0, 30).Format(time.DateOnly)
	kim := server.Actor{Kind: "token", ID: 9, Name: "kim"}
	var waivers []server.NewWaiver
	for _, h := range ids.Hosts {
		waivers = append(waivers, server.NewWaiver{Asset: h.ID, Profile: "kisa-2026", Control: "U-07", Reason: "SEC-142 =1+1", Expires: until})
	}
	made, err := store.AddWaivers(ctx, kim, "test", waivers)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddWaivers(ctx, server.ActorCLI, "cli", []server.NewWaiver{{Asset: ids.Hosts[1].ID, Profile: "kisa-2026", Control: "U-01", Reason: "a bastion", Expires: until}}); err != nil {
		t.Fatal(err)
	}

	data, _, stderr := report()
	if stderr != "" {
		t.Errorf("stderr %q", stderr)
	}
	if want := fmt.Sprintf(`WAIVED (was MANUAL) by waiver %d until %s, the token "kim": SEC-142 =1+1`, made[0].ID, until); data.status("db-01", "U-07") != want {
		t.Errorf("db-01 U-07 is %s, want %s", data.status("db-01", "U-07"), want)
	}
	if got := data.status("web-01", "U-01"); !strings.HasPrefix(got, "WAIVED (was FAIL)") || !strings.Contains(got, "the server's command line: a bastion") {
		t.Errorf("web-01 U-01 is %s", got)
	}
	if got := data.status("db-01", "U-04"); got != "WAIVED" { // by the host's own file
		t.Errorf("db-01 U-04 is %s", got)
	}
	if len(data.Notes) == 0 || !strings.Contains(data.Notes[0], "3 control(s) on 2 host(s) read WAIVED because of a waiver kept by the fleet server") {
		t.Errorf("notes: %q", data.Notes)
	}
	list("profile=all")
	for _, h := range ids.Hosts {
		if got := data.counts()[h.Name]; !maps.Equal(got, h.Counts) {
			t.Errorf("%s: the report counts %v and the server %v", h.Name, got, h.Counts)
		}
	}
	if d, _, stderr := report("--profile", "kisa-2026"); d.status("web-01", "U-07") != data.status("web-01", "U-07") || stderr != "" {
		t.Errorf("of one profile: %s, stderr %q", d.status("web-01", "U-07"), stderr)
	}

	// The hosts' own view is the report there was before the waivers.
	if _, raw, stderr := report("--no-server-waivers"); raw != before || stderr != "" {
		t.Errorf("--no-server-waivers: stderr %q\n%s\nwant\n%s", stderr, raw, before)
	}
	// So is that of a server before 1.2, which does not say what it waives: the command says so, the report does not change.
	edit = func(hosts []any) {
		for _, h := range hosts {
			delete(h.(map[string]any), "serverWaivers")
		}
	}
	if _, raw, stderr := report(); raw != before || !strings.Contains(stderr, "does not say which waivers it keeps") {
		t.Errorf("an older server: stderr %q\n%s\nwant\n%s", stderr, raw, before)
	}

	// Waivers that fit nothing the hosts reported are left out and said.
	waiver := func(control, source string, id int) any {
		return map[string]any{"profile": "kisa-2026", "control": control, "waiver": map[string]any{"source": source, "id": id, "reason": "x\x1b[2J", "expires": until, "createdBy": map[string]any{"kind": "wizard", "name": "w"}}}
	}
	edit = func(hosts []any) {
		for _, h := range hosts {
			if h := h.(map[string]any); h["name"] == "web-01" {
				// PASS, ERROR, NOT_APPLICABLE, unknown, of the host's file, without an ID, twice
				h["serverWaivers"] = []any{waiver("U-02", "server", 1), waiver("U-04", "server", 2), waiver("U-06", "server", 3), waiver("U-99\x1b[2J", "server", 4),
					waiver("U-01", "host", 5), waiver("U-01", "server", 0), waiver("U-07", "server", 7), waiver("U-07", "server", 8)}
			}
		}
	}
	data, _, stderr = report()
	for control, want := range map[string]string{"U-02": "PASS", "U-04": "ERROR", "U-06": "NOT_APPLICABLE", "U-01": "FAIL", "U-07": "WAIVED (was MANUAL) by waiver 7 until " + until + `, : x\x1b[2J`} {
		if got := data.status("web-01", control); got != want {
			t.Errorf("web-01 %s is %s, want %s", control, got, want)
		}
	}
	if want := `7 waiver(s) the server gives for web-01 are not applied; the first: the host reported U-02 of kisa-2026 as PASS.`; !slices.Contains(data.Notes, want) || !strings.Contains(stderr, want) {
		t.Errorf("notes %q, stderr %q", data.Notes, stderr)
	}
	if strings.Contains(stderr, "\x1b") {
		t.Errorf("a control character reached the terminal: %q", stderr)
	}

	// Nothing the server keeps changed, and its records still check out.
	if rep, ok, err := store.VerifyWaivers(ctx); err != nil || !ok || !rep.OK() {
		t.Errorf("verify: %+v %v %v", rep, ok, err)
	}
	if code, _, stderr := run(ctx, t, "report", "--no-server-waivers", filepath.Join(fixtures, "db-01.json")); code != ExitError || !strings.Contains(stderr, "--no-server-waivers is for a report from a server") {
		t.Errorf("on files: %d %q", code, stderr)
	}
}

// A host that sends its profiles in separate scans has the latest result of each in the report, with the waivers of each (#751).
func TestReportOfProfilesInSeparateScans(t *testing.T) {
	// Not parallel: it sets environment variables.
	ctx := t.Context()
	store, err := server.OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var ahead atomic.Int64 // the server's clock
	now := func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	handler := server.New(server.Config{Store: store, Rate: 100000, Now: now}).Handler()
	older := false // the server is one that does not say which scan each profile's result is of
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !older || r.URL.Path != "/api/v1/hosts" {
			handler.ServeHTTP(w, r)
			return
		}
		q := r.URL.Query()
		q.Set("profile", "all")
		r.URL.RawQuery = q.Encode()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		_, _ = w.Write(regexp.MustCompile(`"results":\[[^]]*\],`).ReplaceAll(rec.Body.Bytes(), nil))
	}))
	t.Cleanup(srv.Close)
	ingest, _, err := store.CreateCredential(ctx, server.ScopeIngest, "fleet", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMSCTL_TOKEN", ingest)
	fixtures := filepath.Join("..", "output", "testdata", "report")
	push := func(file string) {
		t.Helper()
		if code, _, stderr := run(ctx, t, "push", file, "--server", srv.URL); code != ExitOK {
			t.Fatalf("push %s: %d %s", file, code, stderr)
		}
	}
	raw, err := os.ReadFile(filepath.Join(fixtures, "web-01.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Scan struct{ ID string } }
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	essentials := filepath.Join(t.TempDir(), "essentials.json")
	if err := os.WriteFile(essentials, bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte(`"kisa-2026"`), []byte(`"essentials"`)), []byte(doc.Scan.ID), []byte("another-scan")), 0o600); err != nil {
		t.Fatal(err)
	}
	push(essentials)
	ahead.Store(int64(10 * 24 * time.Hour))
	push(filepath.Join(fixtures, "web-01.json"))
	push(filepath.Join(fixtures, "db-01.json"))
	until := now().UTC().AddDate(0, 0, 30).Format(time.DateOnly)
	if _, err := store.AddWaivers(ctx, server.ActorCLI, "cli", []server.NewWaiver{{Asset: 1, Profile: "essentials", Control: "U-01", Reason: "a bastion", Expires: until}}); err != nil {
		t.Fatal(err)
	}
	read, _, err := store.CreateCredential(ctx, server.ScopeAPI, "auditor", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMSCTL_TOKEN", read)
	report := func(args ...string) (reportPage, string) {
		t.Helper()
		code, stdout, stderr := run(ctx, t, append([]string{"report", "--server", srv.URL}, args...)...)
		if code != ExitOK {
			t.Fatalf("%v: code %d, %s", args, code, stderr)
		}
		data, _ := readReport(t, stdout)
		return data, stderr
	}
	names := func(d reportPage) (out []string) {
		for _, h := range d.Hosts {
			out = append(out, h.Name)
		}
		return out
	}

	data, stderr := report()
	if got, want := names(data), []string{"db-01", "web-01 (essentials)", "web-01 (kisa-2026)"}; !slices.Equal(got, want) || stderr != "" {
		t.Errorf("hosts %q, want %q; stderr %q", got, want, stderr)
	}
	if got := data.status("web-01 (essentials)", "U-01"); !strings.HasPrefix(got, "WAIVED (was FAIL)") {
		t.Errorf("the control waived for essentials is %s", got)
	}
	if len(data.Notes) == 0 || !strings.Contains(data.Notes[0], "1 control(s) on 1 host(s) read WAIVED") {
		t.Errorf("notes: %q", data.Notes)
	}
	if got := data.status("web-01 (kisa-2026)", "U-01"); got != "FAIL" {
		t.Errorf("the same control of kisa-2026 is %s", got)
	}
	notes := strings.Join(data.Notes, "\n")
	if !strings.Contains(notes, "web-01 has sent no result of essentials for 7 days or more") || strings.Count(notes, "has sent no result") != 1 || !strings.Contains(notes, "1 host(s) sent their profiles in separate scans") {
		t.Errorf("notes: %s", notes)
	}
	data, stderr = report("--profile", "essentials")
	if got := names(data); !slices.Equal(got, []string{"web-01"}) || !strings.Contains(stderr, "1 host(s) are left out: they have no result of essentials.") || !strings.Contains(strings.Join(data.Notes, "\n"), "web-01 has sent no result of essentials for") {
		t.Errorf("of one profile: hosts %q, notes %q, stderr %q", got, data.Notes, stderr)
	}

	// An older server has only the latest scan of the host.
	older = true
	if data, stderr = report("--no-server-waivers"); !slices.Equal(names(data), []string{"db-01", "web-01"}) || stderr != "" {
		t.Errorf("an older server: hosts %q, stderr %q", names(data), stderr)
	}
	if code, _, stderr := run(ctx, t, "report", "--server", srv.URL, "--no-server-waivers", "--profile", "essentials"); code != ExitError || !strings.Contains(stderr, "2 host(s) are left out: they have no result of essentials.") {
		t.Errorf("an older server, of one profile: %d %q", code, stderr)
	}
}

func writeToken(t *testing.T, token string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
