package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/server"
)

func TestReportCommand(t *testing.T) {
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
	all := []string{"a/result.json", "b/result.json", "c/web.json"}
	if got := displayName("a/result.json", all); got != "a/result.json" {
		t.Errorf("same name: %q", got)
	}
	if got := displayName("c/web.json", all); got != "web.json" {
		t.Errorf("unique name: %q", got)
	}
}

func TestDiffCommand(t *testing.T) {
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

func writeToken(t *testing.T, token string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
