package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
)

const (
	fixtureDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	packProfile   = "x-acme-baseline"
)

// factsDoc is a result of web-01.json as the host name, changed by edit (nil: as it is).
func factsDoc(t *testing.T, name string, edit func(doc map[string]any)) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(hostDoc(t, name, "facts-"+name, 0), &doc); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(doc)
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func firstOf(doc map[string]any, list string) map[string]any {
	return doc[list].([]any)[0].(map[string]any)
}

// factsCases are results and what the server keeps of them. web-01.json has U-01 FAIL, U-02 PASS, U-04 ERROR (its check
// is), U-06 NOT_APPLICABLE and U-07 MANUAL, of kisa-2026 revision 1.
var factsCases = []struct {
	name     string
	edit     func(doc map[string]any)
	profiles string // of scan_profiles: "profile revision digest"
	marked   string // the controls whose error_check is not 0
}{
	{"plain", nil, "kisa-2026 1 " + fixtureDigest, "U-04=1"},
	{"failing-with-an-error-check", func(doc map[string]any) {
		// U-01 stays FAIL: a failure outweighs the ERROR of its other check.
		firstOf(doc, "controls")["checks"] = []any{"ssh.permit-root-login", "accounts.shadow-file"}
	}, "kisa-2026 1 " + fixtureDigest, "U-01=1 U-04=1"},
	{"error-check-waived-by-the-host", func(doc map[string]any) {
		for _, c := range doc["checks"].([]any) {
			if c := c.(map[string]any); c["status"] == "ERROR" {
				c["status"], c["originalStatus"] = "WAIVED", "ERROR"
			}
		}
	}, "kisa-2026 1 " + fixtureDigest, ""},
	{"no-revision", func(doc map[string]any) { delete(firstOf(doc, "profiles"), "revision") }, "", "U-04=1"},
	{"no-digest", func(doc map[string]any) { delete(firstOf(doc, "profiles"), "digest") }, "kisa-2026 1 NULL", "U-04=1"},
	{"a-digest-that-is-not-one", func(doc map[string]any) { firstOf(doc, "profiles")["digest"] = "sha256:x" }, "kisa-2026 1 NULL", "U-04=1"},
	{"no-list-of-checks", func(doc map[string]any) { delete(firstOf(doc, "controls"), "checks") }, "kisa-2026 1 " + fixtureDigest, "U-01=NULL U-04=1"},
	{"an-empty-list-of-checks", func(doc map[string]any) { firstOf(doc, "controls")["checks"] = []any{} }, "kisa-2026 1 " + fixtureDigest, "U-04=1"},
	{"a-profile-without-controls", func(doc map[string]any) { namePackProfile(doc, "essentials") }, "kisa-2026 1 " + fixtureDigest, "U-04=1"},
	{"a-pack", func(doc map[string]any) {
		doc["scan"].(map[string]any)["packs"] = []any{onePack("acme", "1.2.0", goodDigest)}
		namePackProfile(doc, packProfile)
		firstOf(doc, "controls")["profile"] = packProfile
		doc["profiles"].([]any)[1].(map[string]any)["revision"] = 7
	}, "kisa-2026 1 " + fixtureDigest + ", x-acme-baseline 7 " + fixtureDigest, "U-04=1"},
}

// checkFacts compares the stored facts of the host's only scan.
func checkFacts(t *testing.T, store *Store, host, profiles, marked string) {
	t.Helper()
	var gotProfiles, gotMarked string
	if err := store.db.QueryRow(`SELECT
		(SELECT coalesce(group_concat(profile || ' ' || revision || ' ' || coalesce(digest, 'NULL'), ', '), '') FROM (SELECT * FROM scan_profiles WHERE scan_row = s.id ORDER BY profile)),
		(SELECT coalesce(group_concat(control_id || '=' || coalesce(error_check, 'NULL'), ' '), '') FROM (SELECT * FROM scan_controls WHERE scan_row = s.id AND error_check IS NOT 0 ORDER BY control_id))
		FROM scans s JOIN hosts h ON h.id = s.host_row WHERE h.name = ?`, host).Scan(&gotProfiles, &gotMarked); err != nil {
		t.Fatalf("%s: %v", host, err)
	}
	if gotProfiles != profiles || gotMarked != marked {
		t.Errorf("%s: profiles %q, want %q; marked controls %q, want %q", host, gotProfiles, profiles, gotMarked, marked)
	}
}

// setDoc replaces the stored document of the host's only scan.
func setDoc(t *testing.T, store *Store, host string, gz []byte) {
	t.Helper()
	r, err := store.db.Exec(`UPDATE scans SET doc = ? WHERE host_row = (SELECT id FROM hosts WHERE name = ?)`, gz, host)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := r.RowsAffected(); n != 1 {
		t.Fatalf("%s has %d scans", host, n)
	}
}

func gzipped(t *testing.T, doc string) []byte {
	t.Helper()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write([]byte(doc)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return gz.Bytes()
}

// oldStore makes a database file of v1.1.1 that received the results of factsCases.
func oldStore(t *testing.T) (path string, old *Store) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "old.db")
	old, err := openStore(path, true, lastVersionWithoutScanFacts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = old.Close() })
	postCases(t, old)
	return path, old
}

func postCases(t *testing.T, store *Store) {
	t.Helper()
	f := storeFixture(store)
	ingest := token(t, store, ScopeIngest, "")
	for _, tc := range factsCases {
		if code, out := post(t, f.srv, ingest, factsDoc(t, tc.name, tc.edit)); code != http.StatusCreated {
			t.Fatalf("%s: %d %v", tc.name, code, out)
		}
	}
}

// Ingest keeps the facts of a new result, and an upgrade gives a stored one the same.
func TestScanFactsOfNewAndStoredResults(t *testing.T) {
	t.Run("ingest", func(t *testing.T) {
		store, err := OpenStore(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		postCases(t, store)
		for _, tc := range factsCases {
			checkFacts(t, store, tc.name, tc.profiles, tc.marked)
		}
		if rep, err := store.VerifySignatures(t.Context()); err != nil || !rep.OK() {
			t.Errorf("verify: %+v %v", rep, err)
		}
	})
	t.Run("upgrade", func(t *testing.T) {
		path, old := oldStore(t)
		// A server from before migration 0008 kept no packs of a result that names one.
		if _, err := old.db.Exec(`UPDATE scans SET packs = ''`); err != nil {
			t.Fatal(err)
		}
		_ = old.Close()
		store, err := OpenStore(path)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		for _, tc := range factsCases {
			checkFacts(t, store, tc.name, tc.profiles, tc.marked)
		}
		if n := count(t, store, `SELECT count(*) FROM scans WHERE packs != ''`); n != 1 {
			t.Errorf("%d scans have packs, want 1", n)
		}
		if rep, err := store.VerifySignatures(t.Context()); err != nil || !rep.OK() {
			t.Errorf("verify: %+v %v", rep, err)
		}
	})
}

// A database of v1.1.1, with what its server writes, keeps every row through the upgrade, which adds only the facts, and
// the read API answers the same as before the results are read.
func TestScanFactsUpgradeKeepsEveryRowAndAnswer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	old, err := openStore(path, true, lastVersionWithoutScanFacts)
	if err != nil {
		t.Fatal(err)
	}
	f, ingest := fillOldStore(t, old)
	if code, out := post(t, f.srv, ingest, factsDoc(t, "packed", factsCases[len(factsCases)-1].edit)); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	paths := []string{"/api/v1/profiles", "/api/v1/overview", "/api/v1/trend?days=7", "/api/v1/hosts", "/api/v1/hosts?format=csv", "/api/v1/images", "/api/v1/controls",
		"/api/v1/controls/kisa-2026/U-01", "/api/v1/controls/kisa-2026/U-04", "/api/v1/matrix"}
	for id := 1; id <= count(t, old, `SELECT max(id) FROM hosts`); id++ {
		paths = append(paths, fmt.Sprintf("/api/v1/hosts/%d", id))
	}
	for id := 1; id <= count(t, old, `SELECT max(id) FROM scans`); id++ {
		paths = append(paths, fmt.Sprintf("/api/v1/scans/%d", id), fmt.Sprintf("/api/v1/scans/%d?format=csv", id))
	}
	answers := func(store *Store) map[string]string {
		g := storeFixture(store)
		g.clock = f.clock
		out := map[string]string{}
		for _, p := range paths {
			code, body := g.get(t, f.api, p)
			out[p] = fmt.Sprintf("%d %s", code, body)
		}
		return out
	}
	// This vmsctl answers from the tables later migrations add: on a copy that has them, before the stored results are read for
	// their facts.
	unread := filepath.Join(t.TempDir(), "unread.db")
	if err := old.Backup(t.Context(), unread); err != nil {
		t.Fatal(err)
	}
	tables, err := openStore(unread, false, lastVersionWithoutScanFacts)
	if err != nil {
		t.Fatal(err)
	}
	defer tables.Close()
	upgradeTables(t, tables)
	answered := answers(tables)
	before := dump(t, old, "credentials")
	_ = old.Close()

	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if n := count(t, store, `SELECT count(*) FROM scans WHERE id NOT IN (SELECT scan_row FROM scan_profiles)`); n != 0 {
		t.Errorf("%d scans have no facts", n)
	}
	if n := count(t, store, `SELECT count(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Errorf("%d rows refer to missing rows", n)
	}
	if on := count(t, store, `PRAGMA foreign_keys`); on != 1 {
		t.Error("foreign keys are off after the migration")
	}
	if rep, err := store.VerifySignatures(t.Context()); err != nil || !rep.OK() {
		t.Errorf("verify: %+v %v", rep, err)
	}
	// Without what the migration adds, the database is what it was.
	copied := filepath.Join(t.TempDir(), "copy.db")
	if err := store.Backup(t.Context(), copied); err != nil {
		t.Fatal(err)
	}
	stripped, err := OpenStore(copied)
	if err != nil {
		t.Fatal(err)
	}
	defer stripped.Close()
	for _, q := range []string{`DROP INDEX audit_profile_deleted`, `DROP TRIGGER profile_scans_add`, `DROP TABLE profile_scans`, `DROP TRIGGER scan_facts_todo_add`, `DROP TABLE scan_facts_todo`, `DROP TABLE scan_profiles`, `ALTER TABLE scan_controls DROP COLUMN error_check`, `DROP TABLE waivers`} {
		if _, err := stripped.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	compareDumps(t, before, dump(t, stripped, "credentials")) // rebuilt by 0014
	// Whether a control may be waived is one of the facts: only it is new in the answers.
	waivable := regexp.MustCompile(`,"waivable":\{"revision":\d+\}`)
	for p, got := range answers(store) {
		if waivable.MatchString(answered[p]) {
			t.Errorf("%s offers a waiver for a result that was not read: %s", p, answered[p])
		}
		if got = waivable.ReplaceAllString(got, ""); got != answered[p] {
			t.Errorf("%s answers differently after the upgrade:\nbefore %s\nafter  %s", p, answered[p], got)
		}
	}
}

// Documents the server cannot read, alone in a batch or among others, do not stop the upgrade: nothing is known of them.
func TestScanFactsOfUnreadableDocumentsAreUnknown(t *testing.T) {
	unreadable := map[string][]byte{
		"plain":                       []byte("not gzip"),
		"failing-with-an-error-check": gzipped(t, `{"schemaVersion": 1`),
		"no-digest":                   gzipped(t, `{"schemaVersion": 2, "scan": {"privileges": {"euid": 0}}}`),
		"a-pack":                      {},
	}
	whole := gzipped(t, string(factsDoc(t, "an-empty-list-of-checks", nil)))
	unreadable["an-empty-list-of-checks"] = whole[:len(whole)/2]
	for _, batch := range []int{1, 2, fillBatch} {
		t.Run(fmt.Sprintf("batches of %d", batch), func(t *testing.T) {
			ctx := t.Context()
			_, old := oldStore(t)
			for host, gz := range unreadable {
				setDoc(t, old, host, gz)
			}
			if err := old.migrateTo(ctx, 0); err != nil {
				t.Fatal(err)
			}
			conn, err := old.db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			err = fillScanFacts(ctx, &factsFill{conn: conn, batch: batch})
			_ = conn.Close()
			if err != nil {
				t.Fatal(err)
			}
			all := "U-01=NULL U-02=NULL U-04=NULL U-06=NULL U-07=NULL"
			for _, tc := range factsCases {
				if _, ok := unreadable[tc.name]; ok {
					checkFacts(t, old, tc.name, "", all)
				} else {
					checkFacts(t, old, tc.name, tc.profiles, tc.marked)
				}
			}
			if n := count(t, old, `SELECT count(*) FROM scan_facts_todo`); n != 0 {
				t.Errorf("%d scans are still to be read", n)
			}
		})
	}
}

// upgradeTables applies the migrations to a store of an older schema without reading its stored results: where an upgrade
// that is stopped at once leaves it.
func upgradeTables(t *testing.T, old *Store) {
	t.Helper()
	if err := old.migrateTo(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
}

func verifyOK(t *testing.T, store *Store, what string) {
	t.Helper()
	if rep, err := store.VerifySignatures(t.Context()); err != nil || !rep.OK() || rep.Unsigned != count(t, store, `SELECT count(*) FROM scans`) {
		t.Errorf("verify %s: %+v %v", what, rep, err)
	}
}

// An upgrade stopped on the way leaves a whole database, and the next start goes on where it stopped.
func TestScanFactsUpgradeGoesOnAfterAStop(t *testing.T) {
	ctx := t.Context()
	path, old := oldStore(t)
	total := count(t, old, `SELECT count(*) FROM scans`)
	upgradeTables(t, old)
	conn, err := old.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := fillSomeFacts(ctx, &factsFill{conn: conn, batch: 3}); err != nil || n != 3 {
		t.Fatalf("the first batch: %d %v", n, err)
	}
	// Stopped within the second batch: none of it is kept.
	if _, err := conn.ExecContext(ctx, `CREATE TEMP TRIGGER stop BEFORE DELETE ON scan_facts_todo WHEN (SELECT count(*) FROM scan_facts_todo) = `+itoa(int64(total-4))+` BEGIN SELECT RAISE(ABORT, 'stopped'); END`); err != nil {
		t.Fatal(err)
	}
	if err := fillScanFacts(ctx, &factsFill{conn: conn, batch: 3}); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("the second batch: %v", err)
	}
	if _, err := conn.ExecContext(ctx, `DROP TRIGGER stop`); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if n, last := count(t, old, `SELECT count(*) FROM scan_facts_todo`), count(t, old, `SELECT max(scan_row) FROM scan_profiles`); n != total-3 || last != 3 {
		t.Errorf("after the stop %d scans are to be read, want %d, and there are facts up to scan %d, want 3", n, total-3, last)
	}
	if n := count(t, old, `SELECT count(*) FROM scan_controls WHERE scan_row > 3 AND error_check IS NOT 0`); n != 0 {
		t.Errorf("%d controls of the batch that was stopped are marked", n)
	}
	// What only reads opens it, and does not take the missing facts for a changed database.
	ro, err := OpenStoreReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	verifyOK(t, ro, "of the unfinished upgrade")
	_ = ro.Close()
	_ = old.Close()

	// A start that is stopped (a signal ends its context) fails, and changes nothing that is not whole.
	stopped, cancel := context.WithCancel(ctx)
	if s, err := OpenStore(path, WithContext(stopped), OnReadingResults(func(int) { cancel() })); !errors.Is(err, context.Canceled) {
		t.Fatalf("a stopped upgrade: %v %v", s, err)
	}
	var reading []int
	store, err := OpenStore(path, OnReadingResults(func(n int) { reading = append(reading, n) }))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if len(reading) != 1 || reading[0] != total-3 {
		t.Errorf("the next start was to read %v results, want %d", reading, total-3)
	}
	for _, tc := range factsCases {
		checkFacts(t, store, tc.name, tc.profiles, tc.marked)
	}
	verifyOK(t, store, "after the upgrade")
}

// While the stored results are read, another process can write: also a server that prunes the scans being read.
func TestScanFactsUpgradeLetsOthersWrite(t *testing.T) {
	ctx := t.Context()
	path, old := oldStore(t)
	upgradeTables(t, old)
	conn, err := old.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	scans, err := readSomeFacts(ctx, &factsFill{conn: conn, batch: fillBatch})
	if err != nil || len(scans) != len(factsCases) {
		t.Fatalf("%d scans read: %v", len(scans), err)
	}
	other, err := OpenStoreReadOnly(path) // as another process, without the upgrade
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.db.Exec(`PRAGMA query_only = 0`); err != nil {
		t.Fatal(err)
	}
	if _, err := other.db.Exec(`DELETE FROM hosts WHERE id = 2`); err != nil { // and its scan
		t.Fatalf("another process could not write: %v", err)
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	w, err := newFactsWriter(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	for _, sc := range scans {
		if err := w.write(ctx, sc.id, sc.facts); err != nil {
			t.Fatalf("scan %d: %v", sc.id, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if n := count(t, other, `SELECT (SELECT count(*) FROM scan_profiles WHERE scan_row = 2) + (SELECT count(*) FROM scan_facts_todo)`); n != 0 {
		t.Errorf("%d rows of a deleted scan", n)
	}
	verifyOK(t, other, "after a scan was deleted meanwhile")
}

// A server of v1.1.1 that is still running on the upgraded database stores results without their facts: they are not taken
// for changed ones, no waiver matches them, and the next start of this version reads them.
func TestScanFactsOfResultsAnOlderServerStoresAfterTheUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	running, err := openStore(path, true, lastVersionWithoutScanFacts) // keeps ingesting as v1.1.1 does
	if err != nil {
		t.Fatal(err)
	}
	defer running.Close()
	upgraded, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = upgraded.Close()
	postCases(t, running)
	if n := count(t, running, `SELECT count(*) FROM scan_profiles`); n != 0 {
		t.Fatalf("the older server wrote %d facts", n)
	}
	verifyOK(t, running, "before the next start")
	// Nor does a scan that waits to be read hide facts made up by hand.
	if _, err := running.db.Exec(`INSERT INTO scan_profiles (scan_row, profile, revision) VALUES (1, 'kisa-2026', 1)`); err != nil {
		t.Fatal(err)
	}
	if rep, err := running.VerifySignatures(t.Context()); err != nil || len(rep.Derived) != 1 || rep.Derived[0] != 1 {
		t.Errorf("verify of facts made up: %+v %v", rep, err)
	}
	if _, err := running.db.Exec(`DELETE FROM scan_profiles`); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, tc := range factsCases {
		checkFacts(t, store, tc.name, tc.profiles, tc.marked)
	}
	verifyOK(t, store, "after the next start")
}

// "vmsctl server verify" with this release reads a database of v1.1.1 as it is.
func TestVerifyOfADatabaseWithoutScanFacts(t *testing.T) {
	path, old := oldStore(t)
	_ = old.Close()
	ro, err := OpenStoreReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if rep, err := ro.VerifySignatures(t.Context()); err != nil || !rep.OK() || rep.Unsigned != len(factsCases) {
		t.Errorf("verify: %+v %v", rep, err)
	}
}

// Facts changed by hand, in any way, are found: each would make a waiver apply, or not, against what the host sent.
func TestVerifyFindsChangedScanFacts(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	postCases(t, store)
	for name, tc := range map[string]struct{ host, change string }{
		"another revision":        {"plain", `UPDATE scan_profiles SET revision = 2 WHERE scan_row = ?`},
		"a revision that is text": {"plain", `UPDATE scan_profiles SET revision = 'x' WHERE scan_row = ?`},
		"another digest":          {"a-pack", `UPDATE scan_profiles SET digest = 'sha256:00' WHERE scan_row = ? AND profile = 'x-acme-baseline'`},
		"a digest removed":        {"plain", `UPDATE scan_profiles SET digest = NULL WHERE scan_row = ?`},
		"a digest made up":        {"no-digest", `UPDATE scan_profiles SET digest = 'sha256:00' WHERE scan_row = ?`},
		"a profile removed":       {"plain", `DELETE FROM scan_profiles WHERE scan_row = ?`},
		"a revision made up":      {"no-revision", `INSERT INTO scan_profiles (scan_row, profile, revision) VALUES (?, 'kisa-2026', 1)`},
		"an ERROR check hidden":   {"failing-with-an-error-check", `UPDATE scan_controls SET error_check = 0 WHERE scan_row = ? AND control_id = 'U-01'`},
		"an ERROR check unknown":  {"plain", `UPDATE scan_controls SET error_check = NULL WHERE scan_row = ? AND control_id = 'U-04'`},
		"an ERROR check made up":  {"plain", `UPDATE scan_controls SET error_check = 1 WHERE scan_row = ? AND control_id = 'U-01'`},
		"an unknown one hidden":   {"no-list-of-checks", `UPDATE scan_controls SET error_check = 0 WHERE scan_row = ? AND control_id = 'U-01'`},
		"a pack removed":          {"a-pack", `UPDATE scans SET packs = '' WHERE id = ?`},
		"another pack":            {"a-pack", `UPDATE scans SET packs = replace(packs, 'acme', 'other') WHERE id = ?`},
		"a pack made up":          {"plain", `UPDATE scans SET packs = '[{"name":"acme","version":"1","digest":"x"}]' WHERE id = ?`},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "changed.db")
			if err := store.Backup(t.Context(), path); err != nil {
				t.Fatal(err)
			}
			changed, err := OpenStore(path)
			if err != nil {
				t.Fatal(err)
			}
			defer changed.Close()
			id := int64(count(t, changed, `SELECT s.id FROM scans s JOIN hosts h ON h.id = s.host_row WHERE h.name = '`+tc.host+`'`))
			r, err := changed.db.Exec(tc.change, id)
			if err != nil {
				t.Fatal(err)
			}
			if n, _ := r.RowsAffected(); n != 1 {
				t.Fatalf("%d rows changed", n)
			}
			rep, err := changed.VerifySignatures(t.Context())
			if err != nil || len(rep.Derived) != 1 || rep.Derived[0] != id || rep.OK() {
				t.Errorf("verify: %+v %v, want scan %d in Derived", rep, err, id)
			}
		})
	}
}

// A database that cannot be read is an error of verify, not a changed scan.
func TestVerifyOfScanFactsReportsADatabaseError(t *testing.T) {
	f := newAPIFixture(t)
	if _, err := f.store.db.Exec(`DROP TABLE scan_profiles`); err != nil {
		t.Fatal(err)
	}
	if rep, err := f.store.VerifySignatures(t.Context()); err == nil || len(rep.Derived) != 0 {
		t.Errorf("verify: %+v %v", rep, err)
	}
}

// The condition of a server waiver (ADR 0023 §1) is a join over what is stored: FAIL or MANUAL, no ERROR check, the
// revision, and the digest for a pack's profile. What is not known never matches.
func TestScanFactsDecideWhatAWaiverCovers(t *testing.T) {
	_, old := oldStore(t)
	setDoc(t, old, "an-empty-list-of-checks", []byte("damaged"))
	upgradeTables(t, old)
	if err := old.fillFacts(t.Context(), func(int) {}, noPanic(t)); err != nil {
		t.Fatal(err)
	}
	covered := func(profile string, revision int, digest any) string {
		t.Helper()
		var out string
		if err := old.db.QueryRow(`SELECT coalesce(group_concat(x, ' '), '') FROM (SELECT h.name || '/' || c.control_id AS x
			FROM scan_controls c JOIN scan_profiles p ON p.scan_row = c.scan_row AND p.profile = c.profile
			JOIN scans s ON s.id = c.scan_row JOIN hosts h ON h.id = s.host_row
			WHERE c.status IN ('FAIL', 'MANUAL') AND c.error_check = 0 AND c.profile = ?1 AND p.revision = ?2
			  AND (substr(?1, 1, 2) != 'x-' OR p.digest = ?3) ORDER BY x)`, profile, revision, digest).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	want := "a-digest-that-is-not-one/U-01 a-digest-that-is-not-one/U-07 a-pack/U-07 a-profile-without-controls/U-01 a-profile-without-controls/U-07 " +
		"error-check-waived-by-the-host/U-01 error-check-waived-by-the-host/U-07 failing-with-an-error-check/U-07 no-digest/U-01 no-digest/U-07 no-list-of-checks/U-07 plain/U-01 plain/U-07"
	if got := covered("kisa-2026", 1, nil); got != want {
		t.Errorf("kisa-2026 revision 1:\n%s\nwant\n%s", got, want)
	}
	for _, tc := range []struct {
		profile  string
		revision int
		digest   any
		want     string
	}{
		{"kisa-2026", 2, nil, ""},
		{packProfile, 7, fixtureDigest, "a-pack/U-01"},
		{packProfile, 7, goodDigest[:len(goodDigest)-1] + "0", ""},
		{packProfile, 7, nil, ""},
		{packProfile, 1, fixtureDigest, ""},
	} {
		if got := covered(tc.profile, tc.revision, tc.digest); got != tc.want {
			t.Errorf("%s revision %d %v: %q, want %q", tc.profile, tc.revision, tc.digest, got, tc.want)
		}
	}
}

// The facts of a scan go with it, when it is pruned and when its host is deleted.
func TestScanFactsAreDeletedWithTheirScan(t *testing.T) {
	f := newAPIFixture(t)
	orphans := `SELECT count(*) FROM scan_profiles WHERE scan_row NOT IN (SELECT id FROM scans)`
	before := count(t, f.store, `SELECT count(*) FROM scan_profiles`)
	f.clock = f.clock.Add(48 * time.Hour)
	if n, err := f.store.Prune(context.Background(), time.Hour); err != nil || n == 0 {
		t.Fatalf("pruned %d: %v", n, err)
	}
	deleteHost(t, f.store, hostRow(t, f.store, "db-01"))
	if n, left := count(t, f.store, orphans), count(t, f.store, `SELECT count(*) FROM scan_profiles`); n != 0 || left != 1 || before != 3 {
		t.Errorf("%d facts of deleted scans, %d left of %d", n, left, before)
	}
}

// Facts changed by hand are not hidden by taking away the list of the scans that wait to be read: the database is refused.
func TestScanFactsNeedTheirList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	postCases(t, store)
	for _, q := range []string{`UPDATE scan_profiles SET revision = 99`, `DROP TRIGGER scan_facts_todo_add`, `DROP TABLE scan_facts_todo`} {
		if _, err := store.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if rep, err := store.VerifySignatures(t.Context()); err == nil {
		t.Errorf("verify: %+v", rep)
	}
	_ = store.Close()
	if s, err := OpenStore(path); err == nil {
		_ = s.Close()
		t.Error("a database without the list was opened to change it")
	}
}

// A verify that runs while another process reads the stored results does not take a scan for a changed one when its facts
// are written between two of the queries.
func TestVerifyDuringTheScanFactsUpgrade(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "s.db")
	filling, err := openStore(path, true, lastVersionWithoutScanFacts)
	if err != nil {
		t.Fatal(err)
	}
	defer filling.Close()
	f := storeFixture(filling)
	ingest := token(t, filling, ScopeIngest, "")
	for i := range 60 {
		addHost(t, f, ingest, fmt.Sprintf("h-%d", i))
	}
	upgradeTables(t, filling)
	ro, err := OpenStoreReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	conn, err := filling.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for range 5 {
		done := make(chan error, 1)
		go func() { done <- fillScanFacts(ctx, &factsFill{conn: conn, batch: 1}) }()
		for reading := true; reading; {
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
				reading = false
			default:
			}
			if rep, err := ro.VerifySignatures(ctx); err != nil || !rep.OK() {
				t.Fatalf("verify: %+v %v", rep, err)
			}
		}
		// Back to where the upgrade starts.
		for _, q := range []string{`INSERT INTO scan_facts_todo SELECT id FROM scans`, `DELETE FROM scan_profiles`, `UPDATE scan_controls SET error_check = 0`} {
			if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE; `+q+`; COMMIT`); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A scan deleted with foreign keys off (the sqlite3 shell's default) stays on the list: there is nothing to read of it.
func TestScanFactsOfADeletedScanAreNotAnnounced(t *testing.T) {
	path, old := oldStore(t)
	upgradeTables(t, old)
	for _, q := range []string{`PRAGMA foreign_keys = OFF`, `DELETE FROM scans WHERE id = 1`, `PRAGMA foreign_keys = ON`} {
		if _, err := old.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = old.Close()
	for i, want := range []string{fmt.Sprint([]int{len(factsCases) - 1}), "[]"} {
		var reading []int
		s, err := OpenStore(path, OnReadingResults(func(n int) { reading = append(reading, n) }))
		if err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
		if fmt.Sprint(reading) != want {
			t.Errorf("start %d was to read %v results, want %s", i+1, reading, want)
		}
	}
}

// noPanic is what an upgrade tells of the results whose reading panicked: none here.
func noPanic(t *testing.T) func(int, string) {
	return func(n int, at string) { t.Errorf("reading %d results panicked at %s", n, at) }
}

// A stored result whose reading panics does not end the process (it is read in a goroutine), nor keep the database from opening: it
// stays on the list with nothing guessed about it, more of them than there are workers too, and the next opening reads it.
func TestScanFactsUpgradeGoesOnAfterAPanic(t *testing.T) {
	ctx := t.Context()
	path, old := oldStore(t)
	upgradeTables(t, old)
	total := count(t, old, `SELECT count(*) FROM scans`)
	for _, tc := range []struct { // one after the other, on the same database
		name string
		boom func(host string) bool
		left int
	}{
		{"every result", func(string) bool { return true }, total},
		{"one of them", func(host string) bool { return host == "plain" }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := old.db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			fill := &factsFill{conn: conn, batch: 3, factsOf: func(res *engine.Result) *scanFacts {
				if tc.boom(res.Host.Hostname) {
					panic("s3cret of " + res.Host.Hostname)
				}
				return factsOf(res)
			}}
			if err := fillScanFacts(ctx, fill); err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
			if n := count(t, old, `SELECT count(*) FROM scan_facts_todo`); n != tc.left || fill.panicked != tc.left {
				t.Errorf("%d results are left and %d panicked, want %d", n, fill.panicked, tc.left)
			}
			if !strings.HasPrefix(fill.at, "server.TestScanFactsUpgradeGoesOnAfterAPanic.") || !strings.Contains(fill.at, ", server.(*factsFill).readDoc facts.go:") || strings.Contains(fill.at, "s3cret") {
				t.Errorf("at %q", fill.at)
			}
			checkFacts(t, old, "plain", "", "")
			verifyOK(t, old, "with results that are left")
		})
	}
	_ = old.Close()
	store, err := OpenStore(path, OnPanickedResults(noPanic(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, tc := range factsCases {
		checkFacts(t, store, tc.name, tc.profiles, tc.marked)
	}
}
