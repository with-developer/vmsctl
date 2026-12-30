package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/with-developer/vmsctl/internal/server"
)

var publicKeyRe = regexp.MustCompile(`public key: (\S+)`)

// publicKeyOf reads the public key that `key generate` prints.
func publicKeyOf(output string) string {
	if m := publicKeyRe.FindStringSubmatch(output); m != nil {
		return m[1]
	}
	return ""
}

var tokenRe = regexp.MustCompile(`hlt_(ing|api|opr|adm)_[A-Za-z0-9_-]{20,}`)

// runIn runs vmsctl with the VMSCTL_TOKEN given.
func runIn(t *testing.T, token string, args ...string) (int, string, string) {
	t.Helper()
	t.Setenv("VMSCTL_TOKEN", token)
	return run(context.Background(), t, args...)
}

// The administration of a server through its commands, with real files and a real result pushed through the CLI: tokens are shown
// once and kept only as hashes; a backup is private and does not overwrite; the audit chain verifies; a host is listed, its key
// reset and the host deleted; a revoked token stops working.
func TestServerAdministration(t *testing.T) {
	// Not parallel: it sets environment variables.
	dir := t.TempDir()
	db := filepath.Join(dir, "s.db")
	srv := func(args ...string) (int, string, string) {
		return runIn(t, "", append([]string{"server", "--db", db}, args...)...)
	}

	// Tokens: shown once, and the database never holds one in the clear.
	code, out, errOut := srv("token", "create", "--name", "web-01", "--host", "web-01")
	ingest := tokenRe.FindString(out)
	if code != ExitOK || !strings.HasPrefix(ingest, "hlt_ing_") || !strings.Contains(errOut, "only time it is shown") {
		t.Fatalf("create: %d %q %q", code, out, errOut)
	}
	code, out, _ = srv("token", "create", "--name", "dash", "--scope", "api")
	api := tokenRe.FindString(out)
	if code != ExitOK || !strings.HasPrefix(api, "hlt_api_") {
		t.Fatalf("create api: %d %q", code, out)
	}
	if code, out, errOut := srv("token", "create", "--name", "kim", "--scope", "admin"); code != ExitOK || !strings.HasPrefix(tokenRe.FindString(out), "hlt_adm_") {
		t.Fatalf("create admin: %d %q %q", code, out, errOut)
	}
	if code, out, errOut := srv("token", "create", "--name", "kim", "--scope", "admin", "--host", "web-01"); code == ExitOK || tokenRe.MatchString(out) || !strings.Contains(errOut, "cannot be bound to a host") {
		t.Errorf("an admin token was bound to a host: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := srv("token", "create", "--name", "x", "--scope", "root"); code == ExitOK {
		t.Errorf("an unknown scope was accepted: %q", errOut)
	}
	if code, _, _ := srv("token", "create", "--host", "web-01"); code == ExitOK {
		t.Error("a token without a name was made")
	}
	_, list, _ := srv("token", "list")
	for _, tok := range []string{ingest, api} {
		if strings.Contains(list, tok) {
			t.Errorf("the list shows a whole token: %q", list)
		}
		if raw, err := os.ReadFile(db); err != nil || strings.Contains(string(raw), tok) {
			t.Errorf("the database holds a token in the clear (%v)", err)
		}
	}
	if !strings.Contains(list, "web-01") || !strings.Contains(list, "dash") || !strings.Contains(list, "active") {
		t.Errorf("list: %q", list)
	}

	// A result pushed through the CLI to a server on the same database.
	store, err := server.OpenStore(db)
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(server.New(server.Config{Store: store, Rate: 100000}).Handler())
	t.Cleanup(func() { web.Close(); _ = store.Close() })
	result := filepath.Join("..", "output", "testdata", "report", "web-01.json")
	if code, out, errOut := runIn(t, ingest, "push", result, "--server", web.URL); code != ExitOK || !strings.Contains(out+errOut, "web-01") {
		t.Fatalf("push: %d %q %q", code, out, errOut)
	}
	if code, out, errOut := runIn(t, ingest, "push", filepath.Join("..", "output", "testdata", "report", "db-01.json"), "--server", web.URL); code == ExitOK {
		t.Errorf("a token bound to web-01 sent the result of db-01: %q %q", out, errOut)
	}
	if _, out, _ := srv("host", "list"); !strings.Contains(out, "web-01") {
		t.Errorf("host list: %q", out)
	}
	if _, out, _ := srv("stats"); !strings.Contains(out, "hosts: 1") || !strings.Contains(out, "scans: 1") {
		t.Errorf("stats: %q", out)
	}
	if code, out, _ := srv("verify"); code != ExitOK || !strings.Contains(out, "audit chain OK") {
		t.Errorf("verify: %d %q", code, out)
	}

	// A backup is private, is not written over an existing file, and holds the same data.
	backup := filepath.Join(dir, "b.db")
	if code, _, errOut := srv("backup", backup); code != ExitOK {
		t.Fatalf("backup: %d %q", code, errOut)
	}
	if fi, err := os.Stat(backup); err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("the backup is readable by others: %v %v", fi, err)
	}
	if code, _, _ := srv("backup", backup); code == ExitOK {
		t.Error("a backup overwrote an existing file")
	}
	if _, out, _ := runIn(t, "", "server", "--db", backup, "stats"); !strings.Contains(out, "scans: 1") {
		t.Errorf("the backup does not hold the scan: %q", out)
	}

	// Nothing older than a long time is deleted, and the latest scan of a host is always kept.
	if code, out, _ := srv("prune", "--older-than", "1h"); code != ExitOK || !strings.Contains(out, "0 scans deleted") {
		t.Errorf("prune: %d %q", code, out)
	}

	// A retention that is refused deletes nothing, and says nothing of scans.
	if code, out, errOut := srv("prune", "--older-than", "0s"); code != ExitError || out != "" || !strings.Contains(errOut, "longer than zero") {
		t.Errorf("prune with no retention: %d %q %q", code, out, errOut)
	}

	// A host is deleted only when asked twice (--yes), and its results go with it.
	if code, _, _ := srv("host", "delete", "1"); code == ExitOK {
		t.Error("a host was deleted without --yes")
	}
	if code, _, errOut := srv("host", "delete", "1", "--yes"); code != ExitOK {
		t.Fatalf("host delete: %d %q", code, errOut)
	}
	if _, out, _ := srv("stats"); !strings.Contains(out, "hosts: 0") {
		t.Errorf("stats after the delete: %q", out)
	}

	// A revoked token stops working.
	if code, _, _ := srv("token", "revoke", "1"); code != ExitOK {
		t.Error("revoke failed")
	}
	if code, _, _ := runIn(t, ingest, "push", result, "--server", web.URL); code == ExitOK {
		t.Error("a revoked token was accepted")
	}
	if code, _, _ := srv("token", "revoke", "99"); code == ExitOK {
		t.Error("an unknown token was revoked")
	}
}

// Signed results through the commands: a key made by `key generate` binds a token, the host's results must carry that key's
// signature (an unsigned one is refused), `server verify` checks the stored signature, and reset-key replaces the registered key.
func TestServerSignedResultsAndResetKey(t *testing.T) {
	// Not parallel: it sets environment variables.
	dir := t.TempDir()
	db := filepath.Join(dir, "s.db")
	srv := func(args ...string) (int, string, string) {
		return runIn(t, "", append([]string{"server", "--db", db}, args...)...)
	}

	keyFile := filepath.Join(dir, "sign.key")
	code, out, errOut := run(context.Background(), t, "key", "generate", keyFile)
	pub := publicKeyOf(out + errOut)
	if code != ExitOK || pub == "" {
		t.Fatalf("key generate: %d %q %q", code, out, errOut)
	}
	if fi, err := os.Stat(keyFile); err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("the private key is readable by others: %v %v", fi, err)
	}
	if code, _, _ := run(context.Background(), t, "key", "generate", keyFile); code == ExitOK {
		t.Error("a key was written over an existing key")
	}
	_, out, _ = srv("token", "create", "--name", "web-01", "--host", "web-01", "--key", pub)
	ingest := tokenRe.FindString(out)
	if ingest == "" {
		t.Fatalf("token: %q", out)
	}
	if code, _, _ := srv("token", "create", "--name", "bad", "--host", "web-01", "--key", "not-a-key"); code == ExitOK {
		t.Error("a token was bound to a key that is not one")
	}

	store, err := server.OpenStore(db)
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(server.New(server.Config{Store: store, Rate: 100000}).Handler())
	t.Cleanup(func() { web.Close(); _ = store.Close() })
	result := filepath.Join("..", "output", "testdata", "report", "web-01.json")
	if code, out, errOut := runIn(t, ingest, "push", result, "--server", web.URL); code == ExitOK {
		t.Errorf("an unsigned result was accepted from a token bound to a key: %q %q", out, errOut)
	}
	if code, out, errOut := runIn(t, ingest, "push", result, "--server", web.URL, "--sign-key", keyFile); code != ExitOK {
		t.Fatalf("a signed result: %d %q %q", code, out, errOut)
	}
	if code, out, _ := srv("verify"); code != ExitOK || !strings.Contains(out, "1 signed scans verify") {
		t.Errorf("verify: %d %q", code, out)
	}
	if _, out, _ := srv("host", "list"); !strings.Contains(out, "web-01") {
		t.Errorf("host list: %q", out)
	}

	// What is wrong with a stored scan is an error that says which scan, and nothing of what is stored.
	raw, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var startedAt string
	if err := raw.QueryRow(`SELECT started_at FROM scans`).Scan(&startedAt); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ do, want, undo string }{
		{`UPDATE scans SET host_row = 999`, "1 scans are of a host that does not exist (scan IDs 1); 1 hosts have another time of the last scan, operating system, labels or kind than their last result says, or their last result is gone (host IDs 1)", `UPDATE scans SET host_row = 1`},
		{`UPDATE scans SET started_at = '2020-01-01T00:00:00Z'`, "1 scans have other controls, checks, profile revisions, packs, marks of an ERROR check, scan ID, start time, versions or image, or another host, than their stored document says (scan IDs 1)", `UPDATE scans SET started_at = '` + startedAt + `'`},
		{`UPDATE hosts SET os = 'x'`, "1 hosts have another time of the last scan, operating system, labels or kind than their last result says, or their last result is gone (host IDs 1)", `UPDATE hosts SET os = 'Ubuntu 24.04.1 LTS'`},
		{`UPDATE scans SET tool_version = CAST(tool_version AS BLOB)`, "1 scans have a value of a type the server never writes (NULL or another one) in their row or their host's (scan IDs 1)", `UPDATE scans SET tool_version = CAST(tool_version AS TEXT)`},
	} {
		if _, err := raw.Exec(tc.do); err != nil {
			t.Fatal(err)
		}
		if code, out, errOut := srv("verify"); code != ExitError || strings.Contains(out, "signatures OK") || strings.TrimSpace(errOut) != "vmsctl: "+tc.want {
			t.Errorf("verify after %s: %d %q %q", tc.do, code, out, errOut)
		}
		if _, err := raw.Exec(tc.undo); err != nil {
			t.Fatal(err)
		}
	}
	if code, out, _ := srv("verify"); code != ExitOK || !strings.Contains(out, "1 signed scans verify") {
		t.Errorf("verify after all was put back: %d %q", code, out)
	}

	// reset-key: a malformed key is refused, a good one is registered at once.
	if code, _, _ := srv("host", "reset-key", "1", "--key", "nope"); code == ExitOK {
		t.Error("a malformed key was registered")
	}
	otherKey := filepath.Join(dir, "other.key")
	_, out, errOut = run(context.Background(), t, "key", "generate", otherKey)
	newPub := publicKeyOf(out + errOut)
	if code, _, errOut := srv("host", "reset-key", "1", "--key", newPub); code != ExitOK {
		t.Fatalf("reset-key: %d %q", code, errOut)
	}
	if code, _, _ := srv("host", "reset-key", "99", "--key", newPub); code == ExitOK {
		t.Error("the key of an unknown host was reset")
	}
}

// checkContext calls check every time something asks whether it ended, until stop: the driver does so from goroutines too,
// which can come late.
type checkContext struct {
	context.Context
	mu    sync.Mutex
	check func()
}

func (c *checkContext) checked() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.check != nil {
		c.check()
	}
}

func (c *checkContext) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.check = nil
}

func (c *checkContext) Done() <-chan struct{} { c.checked(); return c.Context.Done() }
func (c *checkContext) Err() error            { c.checked(); return c.Context.Err() }

// A prune that is interrupted or fails after its first batch says how many scans are gone, and ends with the exit code of
// what stopped it.
func TestServerPruneThatStopsSaysWhatItDeleted(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		interrupt bool
		code      int
		stderr    string
	}{
		{"interrupted", true, ExitInterrupted, "vmsctl: interrupted"},
		{"failed", false, ExitError, "no more"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.db")
			schemaDB(t, path, latestSchema(t))
			db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			// Old scans of the host of schemaDB, more than one batch of them.
			const old = 1000
			if _, err := db.Exec(`WITH RECURSIVE n(i) AS (SELECT 2 UNION ALL SELECT i + 1 FROM n WHERE i <= ?)
				INSERT INTO scans (id, host_row, received_at, scan_id, started_at, schema_version, tool_version, digest, doc)
				SELECT i, 1, '2026-01-01T00:00:00Z', 'old-' || i, '2026-01-01T00:00:00Z', 1, 'x', 'x', x'' FROM n`, old); err != nil {
				t.Fatal(err)
			}
			left := func() int {
				var n int
				if err := db.QueryRow(`SELECT count(*) FROM scans WHERE id > 1`).Scan(&n); err != nil {
					t.Error(err)
				}
				return n
			}
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx := &checkContext{Context: parent}
			if tc.interrupt {
				ctx.check = func() { // often: the audit table has few rows, the scans many
					var batches int
					if parent.Err() != nil {
						return
					}
					if err := db.QueryRow(`SELECT count(*) FROM audit WHERE action = 'prune'`).Scan(&batches); err != nil {
						t.Error(err)
					} else if batches > 0 {
						cancel()
					}
				}
			} else if _, err := db.Exec(`CREATE TRIGGER stop BEFORE DELETE ON scans WHEN (SELECT count(*) FROM audit WHERE action = 'prune') = 1
				BEGIN SELECT RAISE(ABORT, 'no more'); END`); err != nil {
				t.Fatal(err)
			}
			code, out, errOut := run(ctx, t, "server", "--db", path, "prune", "--older-than", "1h")
			ctx.stop()
			gone := old - left()
			if gone == 0 || gone == old {
				t.Fatalf("%d of %d scans are gone: the prune did not stop half way (%d %q %q)", gone, old, code, out, errOut)
			}
			if code != tc.code || !strings.Contains(errOut, tc.stderr) {
				t.Errorf("exit code %d, want %d: %q", code, tc.code, errOut)
			}
			if want := fmt.Sprintf("%d scans deleted before it stopped\n", gone); out != want {
				t.Errorf("said %q, want %q", out, want)
			}
		})
	}
}

// What "server verify" says of scans whose check panicked: which, and where in the code, beside what else was found. It is not a success.
func TestVerifyErrorOfAPanic(t *testing.T) {
	t.Parallel()
	rep := server.SignatureReport{Signed: 3, Panicked: []int64{4, 7}, PanickedAt: "server.factsOf facts.go:42"}
	const panicked = "the check of 2 stored scans panicked (scan IDs 4, 7), so they are not verified: this is a bug of vmsctl, please report it (at server.factsOf facts.go:42)"
	if err := verifyError(rep, server.WaiverReport{}, nil); err == nil || err.Error() != panicked {
		t.Errorf("%v, want %q", err, panicked)
	}
	rep.NoHost, rep.Undecided = []int64{5}, []int64{2}
	if err := verifyError(rep, server.WaiverReport{}, errors.New("locked")); err == nil ||
		err.Error() != "1 scans are of a host that does not exist (scan IDs 5); "+panicked+"; 1 scans without a host ID could not be checked against such a scan of their host (scan IDs 2); and the check did not finish: locked" {
		t.Error(err)
	}
	if err := verifyError(server.SignatureReport{Signed: 3}, server.WaiverReport{}, nil); err != nil {
		t.Error(err)
	}
}

// "server host delete --profile" deletes the results of one profile, once it is confirmed, and never the whole host.
func TestServerHostDeleteProfile(t *testing.T) {
	// Not parallel: it sets environment variables.
	db := filepath.Join(t.TempDir(), "s.db")
	srv := func(args ...string) (int, string, string) {
		return runIn(t, "", append([]string{"server", "--db", db}, args...)...)
	}
	_, out, _ := srv("token", "create", "--name", "web-01", "--host", "web-01")
	ingest := tokenRe.FindString(out)
	store, err := server.OpenStore(db)
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(server.New(server.Config{Store: store, Rate: 100000}).Handler())
	t.Cleanup(func() { web.Close(); _ = store.Close() })
	raw, err := os.ReadFile(filepath.Join("..", "output", "testdata", "report", "web-01.json"))
	if err != nil {
		t.Fatal(err)
	}
	other := strings.ReplaceAll(string(raw), `"kisa-2026"`, `"essentials"`)
	other = regexp.MustCompile(`("scan":\s*\{\s*"id":\s*")[^"]+`).ReplaceAllString(other, "${1}0190aaaa-0000-7000-8000-000000000001")
	file := filepath.Join(t.TempDir(), "other.json")
	if err := os.WriteFile(file, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{file, filepath.Join("..", "output", "testdata", "report", "web-01.json")} {
		if code, out, errOut := runIn(t, ingest, "push", name, "--server", web.URL); code != ExitOK {
			t.Fatalf("push: %d %q %q", code, out, errOut)
		}
	}
	for _, tc := range []struct {
		args []string
		says string
	}{
		{[]string{"1", "--profile", "essentials"}, "add --yes to confirm"},
		{[]string{"1", "--profile", "", "--yes"}, "--profile is empty"},
		{[]string{"1", "--profile", "kisa-2026", "--yes"}, "latest scan was made with this profile"},
		{[]string{"1", "--profile", "nothing", "--yes"}, "has no result of this profile"},
		{[]string{"7", "--profile", "essentials", "--yes"}, "no host 7"},
	} {
		if code, out, errOut := srv(append([]string{"host", "delete"}, tc.args...)...); code != ExitError || out != "" || !strings.Contains(errOut, tc.says) {
			t.Errorf("%q: %d %q %q", tc.args, code, out, errOut)
		}
	}
	if _, out, _ := srv("stats"); !strings.Contains(out, "hosts: 1") || !strings.Contains(out, "scans: 2") {
		t.Errorf("stats after the refusals: %q", out)
	}
	if code, out, errOut := srv("host", "delete", "1", "--profile", "essentials", "--yes"); code != ExitOK || !strings.Contains(out, `profile "essentials" of host 1 were deleted: 1 scans, and 0 more`) {
		t.Errorf("delete: %d %q %q", code, out, errOut)
	}
	if _, out, _ := srv("stats"); !strings.Contains(out, "hosts: 1") || !strings.Contains(out, "scans: 1") {
		t.Errorf("stats: %q", out)
	}
	if code, out, errOut := srv("verify"); code != ExitOK {
		t.Errorf("verify: %d %q %q", code, out, errOut)
	}
}
