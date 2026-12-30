package cli

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/server"
)

// Waivers through the commands, on the database of a running server: made, listed, replaced and revoked, what the read API answers
// after each, and verify, which finds one that was changed by hand.
func TestServerWaivers(t *testing.T) {
	// Not parallel: it sets environment variables.
	db := filepath.Join(t.TempDir(), "s.db")
	srv := func(args ...string) (int, string, string) {
		t.Helper()
		return runIn(t, "", append([]string{"server", "--db", db}, args...)...)
	}
	ok := func(want string, args ...string) string {
		t.Helper()
		code, out, errOut := srv(args...)
		if code != ExitOK || !strings.Contains(out, want) {
			t.Fatalf("%v: %d %q %q, want %q", args, code, out, errOut, want)
		}
		return out
	}
	refused := func(want string, args ...string) {
		t.Helper()
		if code, out, errOut := srv(args...); code != ExitError || !strings.Contains(errOut, want) {
			t.Errorf("%v: %d %q %q, want %q", args, code, out, errOut, want)
		}
	}
	ingest := tokenRe.FindString(ok("hlt_ing_", "token", "create", "--name", "hosts", "--any-host"))
	api := tokenRe.FindString(ok("hlt_api_", "token", "create", "--name", "dash", "--scope", "api"))
	store, err := server.OpenStore(db)
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(server.New(server.Config{Store: store, Rate: 100000}).Handler())
	t.Cleanup(func() { web.Close(); _ = store.Close() })
	for _, name := range []string{"web-01.json", "db-01.json"} {
		if code, out, errOut := runIn(t, ingest, "push", filepath.Join("..", "output", "testdata", "report", name), "--server", web.URL); code != ExitOK {
			t.Fatalf("push %s: %d %q %q", name, code, out, errOut)
		}
	}
	status := func(control string) (out string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, web.URL+"/api/v1/hosts/1", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+api)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		var d server.HostDetail
		if err := json.Unmarshal(body, &d); err != nil {
			t.Fatalf("%v: %s", err, body)
		}
		for _, c := range d.Controls {
			if c.ID == control {
				return c.Status
			}
		}
		return ""
	}
	last, later := time.Now().UTC().AddDate(0, 0, 30).Format(time.DateOnly), time.Now().UTC().AddDate(0, 0, 90).Format(time.DateOnly)

	refused("--host, --profile and --control", "waiver", "add", "--host", "1", "--reason", "x", "--expires", last)
	refused("a reason is required", "waiver", "add", "--host", "1", "--profile", "kisa-2026", "--control", "U-01", "--expires", last)
	refused("is required", "waiver", "add", "--host", "1", "--profile", "kisa-2026", "--control", "U-01", "--reason", "x")
	refused("U-02 is PASS", "waiver", "add", "--host", "1", "--profile", "kisa-2026", "--control", "U-02", "--reason", "x", "--expires", last)
	refused("has revision", "waiver", "add", "--host", "1", "--profile", "kisa-2026", "--control", "U-01", "--revision", "9", "--reason", "x", "--expires", last)
	if got := status("U-01"); got != "FAIL" {
		t.Fatalf("U-01 is %s", got)
	}

	out := ok("waiver 1: U-07 (kisa-2026, revision 1) on web-01 until "+last, "waiver", "add", "--host", "1,2,1", "--profile", "kisa-2026", "--control", "U-07", "--reason", "Reviewed in SEC-1", "--expires", last)
	batch := regexp.MustCompile(`(?m)^batch ([0-9a-f]{16})$`).FindStringSubmatch(out)
	if batch == nil || !strings.Contains(out, "waiver 2: U-07 (kisa-2026, revision 2) on db-01") {
		t.Fatalf("add: %q", out)
	}
	ok("waiver 3: U-01", "waiver", "add", "--host", "1", "--profile", "kisa-2026", "--control", "U-01", "--reason", "Accepted in SEC-2", "--expires", last)
	if a, b := status("U-01"), status("U-07"); a != "WAIVED" || b != "WAIVED" {
		t.Errorf("U-01 is %s and U-07 is %s", a, b)
	}
	refused("replace it to change it", "waiver", "add", "--host", "1", "--profile", "kisa-2026", "--control", "U-01", "--reason", "x", "--expires", last)

	refused("leave --host out", "waiver", "add", "--replace", "3", "--host", "1", "--expires", later)
	refused("--replace needs", "waiver", "add", "--replace", "3")
	ok("waiver 4: U-01 (kisa-2026, revision 1) on web-01 until "+later+", in place of waiver 3", "waiver", "add", "--replace", "3,3", "--expires", later)
	list := ok("Accepted in SEC-2", "waiver", "list")
	if lines := strings.Split(strings.TrimSpace(list), "\n"); len(lines) != 4 || !strings.HasPrefix(lines[1], "1 ") || !strings.HasPrefix(lines[3], "4 ") || !strings.Contains(lines[3], "active") {
		t.Errorf("list: %q", list)
	}
	ok("revoked: replaced by waiver 4", "waiver", "list", "--all")

	refused("--reason is required", "waiver", "revoke", "4")
	refused("or --batch", "waiver", "revoke", "--reason", "x")
	refused("or --batch", "waiver", "revoke", "4", "--batch", batch[1], "--reason", "x")
	refused("not a waiver ID", "waiver", "revoke", "U-01", "--reason", "x")
	refused("was revoked already", "waiver", "revoke", "4", "3", "--reason", "x")
	ok("waiver 4 revoked: U-01 (kisa-2026) on web-01", "waiver", "revoke", "4", "4", "--reason", "Fixed")
	if a, b := status("U-01"), status("U-07"); a != "FAIL" || b != "WAIVED" {
		t.Errorf("U-01 is %s and U-07 is %s", a, b)
	}
	if out := ok("waiver 2 revoked", "waiver", "revoke", "--batch", batch[1], "--reason", "Withdrawn"); !strings.Contains(out, "waiver 1 revoked") {
		t.Errorf("revoke the batch: %q", out)
	}
	if got := status("U-07"); got != "MANUAL" {
		t.Errorf("U-07 is %s", got)
	}
	ok("waiver 5", "waiver", "add", "--host", "1", "--profile", "kisa-2026", "--control", "U-01", "--reason", "Accepted again", "--expires", last)
	ok("waivers OK: 5 are as they were recorded", "verify")

	raw, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, tc := range []struct{ do, want, undo string }{
		{`UPDATE waivers SET expires = '2099-12-31' WHERE id = 5`, "1 waivers differ from what was recorded when they were made or revoked (waiver IDs 5)", `UPDATE waivers SET expires = '` + last + `' WHERE id = 5`},
		{`UPDATE waivers SET id = 99 WHERE id = 2`, "1 recorded waivers are gone (waiver IDs 2)", `UPDATE waivers SET id = 2 WHERE id = 99`},
		{`UPDATE hosts SET name = 'web-02' WHERE id = 1`, "1 waivers in force are of a host that is gone or has another name or host ID (waiver IDs 5)", `UPDATE hosts SET name = 'web-01' WHERE id = 1`},
	} {
		if _, err := raw.Exec(tc.do); err != nil {
			t.Fatal(err)
		}
		refused(tc.want, "verify")
		if _, err := raw.Exec(tc.undo); err != nil {
			t.Fatal(err)
		}
	}
	ok("waivers OK", "verify")
	ok("deleted", "host", "delete", "1", "--yes")
	ok("revoked: host deleted", "waiver", "list", "--all")
	ok("waivers OK: 5", "verify")

	// A waivers table made by hand, with a NULL in it: that waiver is a finding, beside the others and those of the scans.
	exec := func(q string) {
		t.Helper()
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	const changedScan = "vmsctl: 1 stored scans differ from what was recorded when they were received (document, signature, key or time) (scan IDs 2): the database was changed afterwards; "
	exec(`UPDATE scans SET doc = x'00'; ALTER TABLE waivers RENAME TO made; CREATE TABLE waivers AS SELECT * FROM made; UPDATE waivers SET reason = NULL WHERE id = 1; UPDATE waivers SET reason = 'x' WHERE id = 3`)
	refused(changedScan+"2 waivers differ from what was recorded when they were made or revoked (waiver IDs 1, 3)", "verify")
	// An error in one of the checks does not hide what the other one found.
	exec(`ALTER TABLE waivers RENAME TO loose`)
	refused(changedScan+"and the check did not finish: SQL logic error: no such table: waivers", "verify")
	exec(`ALTER TABLE loose RENAME TO waivers; ALTER TABLE hosts RENAME COLUMN labels TO gone`)
	refused("vmsctl: 2 waivers differ from what was recorded when they were made or revoked (waiver IDs 1, 3): the database was changed afterwards; and the check did not finish: SQL logic error: no such column: h.labels", "verify")
	exec(`DROP TABLE waivers`)
	refused("vmsctl: SQL logic error: no such column: h.labels (1); SQL logic error: no such table: waivers (1)", "verify")
	exec(`ALTER TABLE made RENAME TO waivers`)
	refused("vmsctl: SQL logic error: no such column: h.labels (1)\n", "verify")
}
