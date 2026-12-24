package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/output"
)

// ingestAt stores a result of web-01 with a scan ID, received at the given time.
func ingestAt(t *testing.T, f *apiFixture, ingest string, id int, at time.Time) {
	t.Helper()
	f.clock = at
	doc := bytes.ReplaceAll(fixture(t, "web-01.json"), []byte(`019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f10`), []byte("m-"+strconv.Itoa(id)))
	doc = bytes.ReplaceAll(doc, []byte(`"startedAt": "2026-11-02T12:00:00Z"`), []byte(`"startedAt": "`+at.Add(-time.Minute).Format(time.RFC3339)+`"`))
	if code, out := post(t, f.srv, ingest, doc); code != 201 {
		t.Fatalf("scan %d: %d %v", id, code, out)
	}
}

func TestPruneKeepsTheLatestScanOfEveryHost(t *testing.T) {
	f := newAPIFixture(t) // three scans an hour apart, from testNow
	ingest := token(t, f.store, ScopeIngest, "")
	day := 24 * time.Hour
	base := testNow.Add(10 * time.Hour)
	for i := range 5 {
		ingestAt(t, f, ingest, i, base.Add(time.Duration(i)*day))
	}
	f.clock = base.Add(5 * day)
	ctx := context.Background()
	before := count(t, f.store, `SELECT COUNT(*) FROM scans`)
	n, err := f.store.Prune(ctx, 2*day+time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 || count(t, f.store, `SELECT COUNT(*) FROM scans`) != before-n {
		t.Fatalf("pruned %d of %d", n, before)
	}
	// Every host still has its latest scan, and nothing derived is left without its scan.
	if got := count(t, f.store, `SELECT COUNT(*) FROM hosts h WHERE EXISTS (SELECT 1 FROM scans s WHERE s.host_row = h.id)`); got != count(t, f.store, `SELECT COUNT(*) FROM hosts`) {
		t.Error("a host lost all its scans")
	}
	if got := count(t, f.store, `SELECT COUNT(*) FROM scan_controls WHERE scan_row NOT IN (SELECT id FROM scans)`); got != 0 {
		t.Errorf("%d orphan control rows", got)
	}
	// Retention so short that everything is old still keeps one scan per host.
	if _, err := f.store.Prune(ctx, time.Nanosecond); err != nil {
		t.Fatal(err)
	}
	if hosts, scans := count(t, f.store, `SELECT COUNT(*) FROM hosts`), count(t, f.store, `SELECT COUNT(*) FROM scans`); hosts != scans {
		t.Errorf("%d hosts, %d scans: one latest scan per host expected", hosts, scans)
	}
	if count(t, f.store, `SELECT COUNT(*) FROM audit WHERE action = 'prune'`) == 0 {
		t.Error("the pruning was not audited")
	}
	if _, _, err := f.store.VerifyAudit(ctx); err != nil {
		t.Errorf("the audit chain broke: %v", err)
	}
	if _, err := f.store.Prune(ctx, 0); err == nil {
		t.Error("a zero retention was accepted")
	}
}

// oldScans adds n scans of web-01 that a prune deletes, and returns how many scans there are then.
func oldScans(t *testing.T, store *Store, n int) int {
	t.Helper()
	if _, err := store.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO scans (id, host_row, received_at, scan_id, started_at, schema_version, tool_version, digest, doc)
		SELECT (SELECT last FROM scan_id_mark) + i, (SELECT id FROM hosts WHERE name = 'web-01'), '2026-01-01T00:00:00Z', 'old-' || i, '2026-01-01T00:00:00Z', 1, 'x', 'x', x'' FROM n ORDER BY i`, n); err != nil {
		t.Fatal(err)
	}
	return count(t, store, `SELECT count(*) FROM scans`)
}

// checkPruned checks that n scans of all are gone and that the audit table says so.
func checkPruned(t *testing.T, store *Store, all, n int) {
	t.Helper()
	if gone := all - count(t, store, `SELECT count(*) FROM scans`); gone != n {
		t.Errorf("%d scans are gone, Prune says %d", gone, n)
	}
	// CAST reads the digits the detail starts with.
	if got := count(t, store, `SELECT coalesce(sum(CAST(detail AS INTEGER)), 0) FROM audit WHERE action = 'prune' AND detail LIKE '% scans received before %'`); got != n {
		t.Errorf("the audit table says %d scans were deleted, want %d", got, n)
	}
	if _, _, err := store.VerifyAudit(t.Context()); err != nil {
		t.Errorf("audit chain: %v", err)
	}
}

// lookContext calls look every time something asks whether it ended, until stop: the driver does so from goroutines too,
// which can come late.
type lookContext struct {
	context.Context
	mu   sync.Mutex
	look func()
}

func (c *lookContext) looked() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.look()
}

func (c *lookContext) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.look = func() {}
}

func (c *lookContext) Done() <-chan struct{} { c.looked(); return c.Context.Done() }
func (c *lookContext) Err() error            { c.looked(); return c.Context.Err() }

// A prune whose context ends after a batch, as when the server stops, stops there, and the audit table says how many
// scans are gone.
func TestPruneStoppedHalfWayIsAudited(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	addHost(t, storeFixture(store), token(t, store, ScopeIngest, ""), "web-01")
	all := oldScans(t, store, 3*pruneBatch)
	watch, err := OpenStoreReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer watch.Close()
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx := &lookContext{Context: parent, look: func() {
		var left int
		if err := watch.db.QueryRow(`SELECT count(*) FROM scans`).Scan(&left); err != nil {
			t.Error(err)
		} else if left < all {
			cancel()
		}
	}}
	n, err := store.Prune(ctx, 24*time.Hour)
	ctx.stop()
	if !errors.Is(err, context.Canceled) {
		t.Errorf("pruned %d: %v, want the context's error", n, err)
	}
	if gone := all - count(t, store, `SELECT count(*) FROM scans`); gone != pruneBatch {
		t.Errorf("%d scans are gone, want one batch", gone)
	}
	checkPruned(t, store, all, all-count(t, store, `SELECT count(*) FROM scans`))
	// The next one deletes and records the rest.
	if n, err := store.Prune(t.Context(), 24*time.Hour); err != nil || n != 2*pruneBatch {
		t.Errorf("the rest: pruned %d: %v", n, err)
	}
	checkPruned(t, store, all, 3*pruneBatch)
}

// What is deleted is recorded, also when the database refuses a later batch, or the audit row itself.
func TestPruneThatFailsIsAudited(t *testing.T) {
	for _, tc := range []struct {
		name, trigger string
		pruned        int
	}{
		{"in the second batch", `BEFORE DELETE ON scans WHEN (SELECT count(*) FROM audit WHERE action = 'prune') = 1`, pruneBatch},
		{"at the first audit row", `BEFORE INSERT ON audit WHEN NEW.action = 'prune'`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAPIFixture(t)
			all := oldScans(t, f.store, 2*pruneBatch)
			if _, err := f.store.db.Exec(`CREATE TEMP TRIGGER stop ` + tc.trigger + ` BEGIN SELECT RAISE(ABORT, 'stopped'); END`); err != nil {
				t.Fatal(err)
			}
			n, err := f.store.Prune(t.Context(), 24*time.Hour)
			if err == nil || !strings.Contains(err.Error(), "stopped") || n != tc.pruned {
				t.Errorf("pruned %d: %v", n, err)
			}
			checkPruned(t, f.store, all, tc.pruned)
		})
	}
}

// A stored document that expands to more than the limit is an error of that scan, never a document that is cut off.
func TestStoredDocumentOverTheLimit(t *testing.T) {
	f := newAPIFixture(t)
	var logged bytes.Buffer
	f.srv.cfg.Logger = slog.New(slog.NewTextHandler(&logged, nil))
	if f.store.maxDoc != output.MaxResultSize {
		t.Errorf("the limit is %d bytes, but a result of %d is accepted", f.store.maxDoc, output.MaxResultSize)
	}
	// Every fixture fits; that of web-01 does with the spaces after it up to the limit, and not with one more. Cut off
	// there, it would read as a whole result.
	f.store.maxDoc = 1 << 20
	doc := fixture(t, "web-01.json")
	atLimit := string(doc) + strings.Repeat(" ", int(f.store.maxDoc)-len(doc))
	paths := []string{"/api/v1/scans/2", "/api/v1/scans/2?format=csv", "/api/v1/diff?old=1&new=2"}
	store := func(doc string) {
		t.Helper()
		if _, err := f.store.db.Exec(`UPDATE scans SET doc = ? WHERE id = 2`, gzipped(t, doc)); err != nil {
			t.Fatal(err)
		}
	}
	store(atLimit)
	for _, path := range paths {
		if code, _ := f.get(t, f.api, path); code != http.StatusOK {
			t.Errorf("%s at the limit: %d", path, code)
		}
	}
	if code, body := f.get(t, f.api, paths[0]); code != http.StatusOK || string(body) != atLimit {
		t.Errorf("at the limit: %d with %d bytes, want the %d stored", code, len(body), len(atLimit))
	}
	store(atLimit + " ")
	for _, path := range paths {
		logged.Reset()
		code, body := f.get(t, f.api, path)
		if code != http.StatusInternalServerError || len(body) > 1000 {
			t.Errorf("%s: %d with %d bytes, want 500", path, code, len(body))
		}
		if !strings.Contains(logged.String(), "scan 2: the stored document is larger than 1048576 bytes") {
			t.Errorf("%s: logged %q", path, logged.String())
		}
	}
	if rep, err := f.store.VerifySignatures(t.Context()); err != nil || rep.OK() || !slices.Equal(rep.Mismatched, []int64{2}) {
		t.Errorf("verify: %+v %v, want scan 2 in Mismatched", rep, err)
	}
}

func TestBackupIsConsistentPrivateAndNeverOverwrites(t *testing.T) {
	f := newAPIFixture(t)
	path := filepath.Join(t.TempDir(), "copy.db")
	ctx := context.Background()
	if err := f.store.Backup(ctx, path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("backup: %v, mode %v", err, fi)
	}
	copyStore, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer copyStore.Close()
	if a, b := count(t, f.store, `SELECT COUNT(*) FROM scans`), count(t, copyStore, `SELECT COUNT(*) FROM scans`); a != b || a == 0 {
		t.Errorf("%d scans in the original, %d in the copy", a, b)
	}
	if _, _, err := copyStore.VerifyAudit(ctx); err != nil {
		t.Errorf("the copy's audit chain: %v", err)
	}
	if err := f.store.Backup(ctx, path); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Errorf("an existing file was overwritten: %v", err)
	}
}

func TestStats(t *testing.T) {
	f := newAPIFixture(t)
	st, err := f.store.Stats(context.Background())
	if err != nil || st.Hosts != 2 || st.Scans != 3 || st.Credentials < 2 || st.Oldest == "" || st.Newest < st.Oldest {
		t.Errorf("stats = %+v, %v", st, err)
	}
}

// A re-installed machine (new host ID, same name) is refused until the old host is deleted.
func TestDeleteHostLetsAReinstalledMachineStartAgain(t *testing.T) {
	f := newAPIFixture(t)
	ingest := token(t, f.store, ScopeIngest, "")
	web := fixture(t, "web-01.json")
	variant := func(hostID, scanID string) []byte {
		out := bytes.ReplaceAll(web, []byte(`"hostname": "web-01"`), []byte(`"hostname": "reinstalled", "hostId": "`+hostID+`"`))
		return bytes.ReplaceAll(out, []byte(`019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f10`), []byte(scanID))
	}
	if code, out := post(t, f.srv, ingest, variant("old", "r-1")); code != 201 {
		t.Fatalf("%d %v", code, out)
	}
	code, out := post(t, f.srv, ingest, variant("new", "r-2"))
	if code != 409 || !strings.Contains(out["error"].(string), "host delete") {
		t.Fatalf("the new host ID: %d %v (the message should say how to resolve it)", code, out)
	}
	ctx := context.Background()
	hosts, err := f.store.HostList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	for _, h := range hosts {
		if h.Name == "reinstalled" {
			id = h.ID
		}
	}
	if id == 0 {
		t.Fatal("the host is not in the list")
	}
	if ok, err := f.store.DeleteHost(ctx, id); !ok || err != nil {
		t.Fatalf("delete: %v %v", ok, err)
	}
	if ok, _ := f.store.DeleteHost(ctx, id); ok {
		t.Error("a host was deleted twice")
	}
	if n := count(t, f.store, `SELECT COUNT(*) FROM scans WHERE scan_id = 'r-1'`); n != 0 {
		t.Errorf("%d scans of the deleted host remain", n)
	}
	if code, out := post(t, f.srv, ingest, variant("new", "r-3")); code != 201 {
		t.Errorf("after the deletion: %d %v", code, out)
	}
	if n := count(t, f.store, `SELECT COUNT(*) FROM audit WHERE action = 'host-deleted'`); n != 1 {
		t.Errorf("%d audit rows for the deletion", n)
	}
	if _, _, err := f.store.VerifyAudit(ctx); err != nil {
		t.Errorf("audit chain: %v", err)
	}
}

// hookContext calls hook at the at-th look at its Done channel. database/sql looks at it before and during every query,
// so counting at up from 1 reaches every moment between two queries of what runs with it.
type hookContext struct {
	context.Context
	mu        sync.Mutex
	looks, at int
	hook      func()
}

func (c *hookContext) Done() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.looks++; c.looks == c.at {
		c.hook()
	}
	return c.Context.Done()
}

// stop ends the counting and reports whether the hook was called.
func (c *hookContext) stop() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	called := c.at <= c.looks
	c.at = -1
	return called
}

// A host deleted and a result received while verify runs, at any moment of it, are no error and no finding, and the rest
// is checked: the damaged document after them is still reported.
func TestVerifyWhileScansComeAndGo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	f := storeFixture(store)
	ingest := token(t, store, ScopeIngest, "")
	ro, err := OpenStoreReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()

	called := true
	at := 1
	for ; called; at += 5 { // every query looks more often than that
		if at > 5000 {
			t.Fatal("verify never ends")
		}
		addHost(t, f, ingest, "stays")
		goes := addHost(t, f, ingest, "goes")
		damaged := addHost(t, f, ingest, "damaged")
		setDoc(t, store, "damaged", []byte("damaged"))
		id := int64(count(t, store, `SELECT id FROM scans WHERE host_row = `+itoa(damaged)))
		ctx := &hookContext{Context: t.Context(), at: at, hook: func() {
			if ok, err := store.DeleteHost(context.Background(), goes); !ok || err != nil {
				t.Errorf("delete: %v %v", ok, err)
			}
			if code, out := post(t, f.srv, ingest, hostDoc(t, "comes", "first", 0)); code != 201 {
				t.Errorf("ingest: %d %v", code, out)
			}
		}}
		rep, err := ro.VerifySignatures(ctx)
		called = ctx.stop()
		if err != nil || len(rep.Mismatched) != 1 || rep.Mismatched[0] != id || len(rep.Derived)+len(rep.Unrecorded) != 0 || rep.Unsigned < 3 {
			t.Errorf("changed at look %d: verify: %+v %v, want only scan %d in Mismatched", at, rep, err, id)
		}
		if _, err := store.db.Exec(`DELETE FROM hosts; DELETE FROM audit`); err != nil {
			t.Fatal(err)
		}
	}
	if at < 100 {
		t.Errorf("verify looked at its context %d times only: were all its queries reached?", at)
	}
}

// Whatever was made of a stored document, verify reports that scan and checks the others.
func TestVerifyReportsAnUnreadableDocument(t *testing.T) {
	f := newAPIFixture(t)
	db := f.store.db
	ingest := token(t, f.store, ScopeIngest, "")
	damaged := int64(count(t, f.store, `SELECT id FROM scans WHERE host_row = `+itoa(addHost(t, f, ingest, "damaged"))))
	changed := int64(count(t, f.store, `SELECT id FROM scans WHERE host_row = `+itoa(addHost(t, f, ingest, "changed after it"))))
	var whole []byte
	if err := db.QueryRow(`SELECT doc FROM scans WHERE id = ?`, damaged).Scan(&whole); err != nil {
		t.Fatal(err)
	}
	// The column is NOT NULL: only who edits the schema too can store a NULL.
	for _, q := range []string{
		`UPDATE scans SET doc = x'00' WHERE id = ` + itoa(changed),
		`PRAGMA writable_schema = ON`,
		`UPDATE sqlite_schema SET sql = replace(sql, 'BLOB NOT NULL', 'BLOB') WHERE name = 'scans'`,
		`PRAGMA writable_schema = RESET`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	docs := map[string]any{
		"empty": []byte{}, "empty text": "", "NULL": nil, "a number": 7, "not gzip": []byte("a stored document"),
		"with more after it": append(slices.Clone(whole), 0), "two of them": append(slices.Clone(whole), whole...),
		"an unknown compression": append([]byte{0x1f, 0x8b, 9}, whole[3:]...), "an unknown block": append(slices.Clone(whole[:10]), 0xff, 0xff),
	}
	for _, n := range []int{1, 9, 10, 11, len(whole) / 2, len(whole) - 8, len(whole) - 1} {
		docs[fmt.Sprintf("cut to %d bytes", n)] = whole[:n]
	}
	for name, doc := range docs {
		t.Run(name, func(t *testing.T) {
			if _, err := db.Exec(`UPDATE scans SET doc = ? WHERE id = ?`, doc, damaged); err != nil {
				t.Fatal(err)
			}
			rep, err := f.store.VerifySignatures(t.Context())
			if err != nil || !slices.Equal(rep.Mismatched, []int64{damaged, changed}) || len(rep.Derived)+len(rep.Unrecorded) != 0 {
				t.Errorf("verify: %+v %v, want scans %d and %d in Mismatched", rep, err, damaged, changed)
			}
		})
	}
}

// looseColumns takes NOT NULL off the columns of tables, as only who edits the schema by hand can.
func looseColumns(t *testing.T, store *Store, tables ...string) {
	t.Helper()
	list := `('` + strings.Join(tables, `', '`) + `')`
	for _, q := range []string{
		`PRAGMA writable_schema = ON`,
		`UPDATE sqlite_schema SET sql = replace(sql, ' NOT NULL', '') WHERE type = 'table' AND name IN ` + list,
		`PRAGMA writable_schema = RESET`,
	} {
		if _, err := store.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

// A scan of a host that is not there is reported. Neither that nor a value of another type hides what else is wrong with it.
func TestVerifyReportsAScanWithoutAHost(t *testing.T) {
	for _, tc := range []struct {
		name, sql                             string
		noHost, mismatched, derived, mistyped []int64
	}{
		{"as received", ``, nil, nil, nil, nil},
		{"moved to a host that does not exist", `UPDATE scans SET host_row = 999 WHERE id = 1`, []int64{1}, nil, nil, nil},
		{"the host is gone", `DELETE FROM hosts WHERE name = 'second'`, []int64{2}, nil, nil, nil},
		{"every host is gone", `DELETE FROM hosts`, []int64{1, 2, 3}, nil, nil, nil},
		{"no host", `UPDATE scans SET host_row = NULL WHERE id = 1`, []int64{1}, nil, nil, nil},
		{"text for a host", `UPDATE scans SET host_row = 'first' WHERE id = 1`, []int64{1}, nil, nil, nil},
		{"a part of a host", `UPDATE scans SET host_row = 1.5 WHERE id = 1`, []int64{1}, nil, nil, nil},
		{"and a changed document", `UPDATE scans SET host_row = 999, doc = x'00' WHERE id = 1; UPDATE scans SET doc = x'00' WHERE id = 3`, []int64{1}, []int64{1, 3}, nil, nil},
		{"and other controls", `UPDATE scans SET host_row = 999 WHERE id = 1; UPDATE scan_controls SET status = 'PASS' WHERE scan_row IN (1, 3)`, []int64{1}, nil, []int64{1, 3}, nil},
		{"and a value of another type", `UPDATE scans SET host_row = 999, tool_version = NULL WHERE id = 1`, []int64{1}, nil, nil, []int64{1}},
		{"a value of another type and other controls", `UPDATE hosts SET labels = CAST(labels AS BLOB) WHERE name = 'first'; UPDATE scan_controls SET status = 'PASS' WHERE scan_row = 1`, nil, nil, []int64{1}, []int64{1}},
		{"no packs and other controls", `UPDATE scans SET packs = NULL WHERE id = 1; UPDATE scan_controls SET status = 'PASS' WHERE scan_row = 1`, nil, nil, []int64{1}, []int64{1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "s.db")
			store, err := OpenStore(path)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			f := storeFixture(store)
			ingest := token(t, store, ScopeIngest, "")
			for _, name := range []string{"first", "second", "third"} {
				addHost(t, f, ingest, name)
			}
			looseColumns(t, store, "scans")
			if _, err := store.db.Exec(`PRAGMA foreign_keys = OFF; ` + tc.sql); err != nil {
				t.Fatal(err)
			}
			ro, err := OpenStoreReadOnly(path)
			if err != nil {
				t.Fatal(err)
			}
			defer ro.Close()
			rep, err := ro.VerifySignatures(t.Context())
			if err != nil || !slices.Equal(rep.NoHost, tc.noHost) || !slices.Equal(rep.Mismatched, tc.mismatched) ||
				!slices.Equal(rep.Derived, tc.derived) || !slices.Equal(rep.Mistyped, tc.mistyped) || len(rep.Unrecorded) != 0 || rep.OK() != (tc.sql == "") || rep.Unsigned != 3 {
				t.Errorf("verify: %+v %v, want %v in NoHost, %v in Mismatched, %v in Derived, %v in Mistyped", rep, err, tc.noHost, tc.mismatched, tc.derived, tc.mistyped)
			}
		})
	}
}

// A value that the server never writes, in any column of a scan or of its host, or in the rows derived from it, is a finding of
// that scan and not the end of the check: the damaged scan after it is still reported.
func TestVerifyReportsAValueOfAnotherType(t *testing.T) {
	nullable := map[string]bool{"hosts.last_scan_at": true, "hosts.agent_seen_at": true, "scan_profiles.digest": true, "scan_controls.error_check": true}
	base := filepath.Join(t.TempDir(), "s.db")
	store, err := OpenStore(base)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	f := storeFixture(store)
	ingest := token(t, store, ScopeIngest, "")
	id := int64(count(t, store, `SELECT id FROM scans WHERE host_row = `+itoa(addHost(t, f, ingest, "edited"))))
	damaged := int64(count(t, store, `SELECT id FROM scans WHERE host_row = `+itoa(addHost(t, f, ingest, "damaged"))))
	setDoc(t, store, "damaged", []byte("damaged"))
	if _, err := store.db.Exec(`UPDATE hosts SET agent_seen_at = created_at`); err != nil {
		t.Fatal(err)
	}
	tables := map[string]string{"scans": "id", "hosts": "id", "scan_controls": "scan_row", "scan_profiles": "scan_row", "scan_checks": "scan_row"}
	looseColumns(t, store, slices.Collect(maps.Keys(tables))...)
	// The key of a table WITHOUT ROWID is never NULL, whatever the schema says: only a table made anew lets it be.
	if _, err := store.db.Exec(`CREATE TABLE copy (scan_row INTEGER, profile TEXT, revision INTEGER, digest TEXT); INSERT INTO copy SELECT * FROM scan_profiles;
		DROP TABLE scan_profiles; ALTER TABLE copy RENAME TO scan_profiles`); err != nil {
		t.Fatal(err)
	}

	tried := 0
	for table, key := range tables {
		rs, err := store.db.Query(`SELECT name, type FROM pragma_table_info(?) WHERE name != ?`, table, key)
		if err != nil {
			t.Fatal(err)
		}
		types := map[string]string{}
		for rs.Next() {
			var name, typ string
			if err := rs.Scan(&name, &typ); err != nil {
				t.Fatal(err)
			}
			types[name] = typ
		}
		if err := rs.Err(); err != nil {
			t.Fatal(err)
		}
		_ = rs.Close()
		for column, typ := range types {
			values := map[string]string{"NULL": "NULL", "a blob": "x'00ff'", "the same as a blob": "CAST(" + column + " AS BLOB)"}
			switch typ {
			case "INTEGER":
				values["text"], values["a fraction"] = "'x'", "1.5"
			case "BLOB":
				values = map[string]string{"NULL": "NULL", "the same as text": "CAST(doc AS TEXT)"}
			}
			if nullable[table+"."+column] {
				delete(values, "NULL")
			}
			for what, value := range values {
				tried++
				t.Run(table+"."+column+" is "+what, func(t *testing.T) {
					path := filepath.Join(t.TempDir(), "changed.db")
					if err := store.Backup(t.Context(), path); err != nil {
						t.Fatal(err)
					}
					raw, err := sql.Open("sqlite", path)
					if err != nil {
						t.Fatal(err)
					}
					defer raw.Close()
					where := `scan_row = ` + itoa(id)
					switch table {
					case "scans":
						where = `id = ` + itoa(id)
					case "hosts":
						where = `name = 'edited'`
					case "scan_controls", "scan_checks": // one of them
						where = `rowid = (SELECT min(rowid) FROM ` + table + ` WHERE ` + where + `)`
					}
					r, err := raw.Exec(`UPDATE ` + table + ` SET ` + column + ` = ` + value + ` WHERE ` + where)
					if err != nil {
						t.Fatal(err)
					}
					if n, _ := r.RowsAffected(); n != 1 {
						t.Fatalf("%d rows changed", n)
					}
					ro, err := OpenStoreReadOnly(path)
					if err != nil {
						t.Fatal(err)
					}
					defer ro.Close()
					rep, err := ro.VerifySignatures(t.Context())
					found := slices.Concat(rep.Mismatched, rep.Derived, rep.Unrecorded, rep.NoHost, rep.Mistyped)
					slices.Sort(found)
					found = slices.Compact(found)
					if err != nil || rep.OK() || !slices.Equal(found, []int64{id, damaged}) || !slices.Contains(rep.Mismatched, damaged) {
						t.Errorf("verify: %+v %v, want scan %d, and scan %d in Mismatched", rep, err, id, damaged)
					}
				})
			}
		}
	}
	if tried < 95 {
		t.Errorf("only %d values were tried", tried)
	}
}

// A document that the database does not give is an error of verify, not a changed scan.
func TestVerifyOfADocumentReportsADatabaseError(t *testing.T) {
	f := newAPIFixture(t)
	if _, err := f.store.db.Exec(`ALTER TABLE scans RENAME COLUMN doc TO gone`); err != nil {
		t.Fatal(err)
	}
	if rep, err := f.store.VerifySignatures(t.Context()); err == nil || !strings.Contains(err.Error(), "no such column: s.doc") || !rep.OK() {
		t.Errorf("verify: %+v %v", rep, err)
	}
	if _, err := storedDoc(t.Context(), f.store.db, 1); err == nil || !strings.Contains(err.Error(), "no such column: doc") {
		t.Errorf("the document: %v", err)
	}
}

// verify asks a database of an earlier release only for the columns it has, and every one since the signatures finds a scan
// without a host.
func TestVerifyOfTheDatabaseOfEveryRelease(t *testing.T) {
	latest, err := knownSchema()
	if err != nil {
		t.Fatal(err)
	}
	for version := 4; version <= latest; version++ {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "s.db")
			old, err := openStore(path, true, version)
			if err != nil {
				t.Fatal(err)
			}
			defer old.Close()
			ro, err := OpenStoreReadOnly(path)
			if err != nil {
				t.Fatal(err)
			}
			defer ro.Close()
			if rep, err := ro.VerifySignatures(t.Context()); err != nil || !rep.OK() {
				t.Errorf("nothing in it: %+v %v", rep, err)
			}
			if _, err := old.db.Exec(`PRAGMA foreign_keys = OFF; INSERT INTO scans (id, host_row, received_at, scan_id, started_at, schema_version, tool_version, digest, doc)
				VALUES (7, 999, 'x', 'x', 'x', 1, 'x', 'x', x'00')`); err != nil {
				t.Fatal(err)
			}
			if rep, err := ro.VerifySignatures(t.Context()); err != nil || !slices.Equal(rep.NoHost, []int64{7}) || !slices.Equal(rep.Unrecorded, []int64{7}) {
				t.Errorf("a scan without a host: %+v %v", rep, err)
			}
		})
	}
}

// The scans of a host known without a host ID stay as they are when it starts to send one: their documents say none. Only
// those are let through: an ID that no stored document says, another one, none after the host had one, or none from an
// earlier host of that name is reported.
func TestVerifyOfAHostThatGotItsIDLater(t *testing.T) {
	const name = "late with 2 scans" // reads as the end of the audit row of a deletion
	doc := func(id int, hostID string) []byte {
		out := bytes.ReplaceAll(hostDoc(t, name, "late-"+strconv.Itoa(id), id), []byte(`"hostId":"id-`+name+`"`), []byte(`"hostId":"`+hostID+`"`))
		if hostID == "" {
			out = bytes.ReplaceAll(out, []byte(`"hostId":"",`), nil)
		}
		return out
	}
	for _, tc := range []struct {
		name    string
		sql     string
		derived []int64
	}{
		{"as received", ``, nil},
		{"the scans with the ID are gone", `DELETE FROM scans WHERE id IN (4, 5)`, []int64{2, 3}},
		{"another ID", `UPDATE hosts SET host_id = 'y' WHERE id = 2`, []int64{2, 3, 4, 5}},
		{"no ID", `UPDATE hosts SET name = 'x' WHERE id = 4; UPDATE hosts SET host_id = '' WHERE id = 2`, []int64{4, 5, 7}},
		{"another name", `UPDATE hosts SET name = 'x' WHERE id = 2`, []int64{2, 3, 4, 5}},
		{"other controls in a scan without the ID", `UPDATE scan_controls SET status = 'PASS' WHERE scan_row = 2`, []int64{2}},
		{"other controls, and the scans with the ID are gone", `DELETE FROM scans WHERE id IN (4, 5); UPDATE scan_controls SET status = 'PASS' WHERE scan_row = 2`, []int64{2, 3}},
		{"the document that says the ID is damaged", `DELETE FROM scans WHERE id = 5; UPDATE scans SET doc = x'00' WHERE id = 4`, []int64{2, 3}},
		{"a scan with another ID moved here", `UPDATE scans SET host_row = 2 WHERE id = 6`, []int64{6}},
		{"a later scan without an ID moved here", `UPDATE scans SET host_row = 2 WHERE id = 7`, []int64{7}},
		{"a later scan without an ID moved here and numbered before", `PRAGMA foreign_keys = OFF; UPDATE scan_controls SET scan_row = -1 WHERE scan_row = 7; UPDATE scan_profiles SET scan_row = -1 WHERE scan_row = 7; UPDATE scans SET host_row = 2, id = -1 WHERE id = 7`, []int64{-1}},
		{"a scan of the deleted host put back here", `UPDATE old_scans SET id = 8, host_row = 2; UPDATE old_controls SET scan_row = 8; UPDATE old_profiles SET scan_row = 8; INSERT INTO scans SELECT * FROM old_scans;
			INSERT INTO scan_controls SELECT * FROM old_controls; INSERT INTO scan_profiles SELECT * FROM old_profiles; DELETE FROM scan_facts_todo`, []int64{8}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := OpenStore(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			f := storeFixture(store)
			ingest := token(t, store, ScopeIngest, "")
			send := func(id int, hostID string, minute int) {
				t.Helper()
				f.clock = testNow.Add(time.Duration(minute) * time.Minute)
				store.now = func() time.Time { return f.clock }
				if code, out := post(t, f.srv, ingest, doc(id, hostID)); code != 201 {
					t.Fatalf("scan %d: %d %v", id, code, out)
				}
			}
			exec := func(q string) {
				t.Helper()
				if _, err := store.db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			// Host 1 is deleted, and host 2 gets its ID with scan 4, when the server's clock was set back.
			send(1, "", 20)
			exec(`CREATE TEMP TABLE old_scans AS SELECT * FROM scans; CREATE TEMP TABLE old_controls AS SELECT * FROM scan_controls; CREATE TEMP TABLE old_profiles AS SELECT * FROM scan_profiles`)
			deleteHost(t, store, 1)
			send(2, "", 21)
			send(3, "", 22)
			send(4, "x", 11)
			send(5, "x", 12)
			// Two more hosts sent results under the same name, which the server refuses while it knows host 2 by it.
			exec(`UPDATE hosts SET name = 'hidden-2' WHERE id = 2`)
			send(6, "other", 13)
			exec(`UPDATE hosts SET name = 'hidden-3' WHERE id = 3`)
			send(7, "", 14)
			exec(`UPDATE hosts SET name = '` + name + `' WHERE id IN (2, 3)`)
			exec(tc.sql)
			rep, err := store.VerifySignatures(t.Context())
			if err != nil || !slices.Equal(rep.Derived, tc.derived) || len(rep.Unrecorded) != 0 {
				t.Errorf("verify: %+v %v, want %v in Derived", rep, err, tc.derived)
			}
		})
	}
}

// migratedAt says when the migrations that added what a scan's document says of a host and of an image were applied. (The tests
// receive their results at testNow, which is before the database was made.)
func migratedAt(t *testing.T, store *Store, at string) {
	t.Helper()
	if _, err := store.db.Exec(`UPDATE schema_migrations SET applied_at = ? WHERE version IN (?, ?)`, at, hostInfoVersion, imagesVersion); err != nil {
		t.Fatal(err)
	}
}

const (
	beforeTheScans = "2026-01-01T00:00:00.000000000Z"
	afterTheScans  = "2027-01-01T00:00:00.000000000Z"
)

// Every column that is read from a result is compared with the stored document. A column of these tables that is not in this
// test, as one a migration adds, has to be put in it.
func TestVerifyComparesEveryColumnOfTheDocument(t *testing.T) {
	const (
		recorded = "compared with what the audit table recorded" // see SignatureReport.Mismatched
		identity = "a key or a reference"
		servers  = "the server's own"
		rules    = "of the rules of the release that received the scan"
	)
	// The scans: 1 and 2 are of a host (row 1), 3 of a host with a policy pack (row 2) and 4 of an image (row 3).
	text := map[string]string{"empty": `''`, "another": `'other'`}
	columns := map[string]struct {
		not     string            // why it is not compared, or where else
		values  map[string]string // what is put in
		where   string
		derived []int64
		hosts   []int64
	}{
		"scans.id":             {not: identity},
		"scans.host_row":       {not: identity},
		"scans.received_at":    {not: recorded},
		"scans.digest":         {not: recorded},
		"scans.doc":            {not: recorded},
		"scans.pubkey":         {not: recorded},
		"scans.signature":      {not: recorded},
		"scans.scan_id":        {values: text, where: `id = 1`, derived: []int64{1}},
		"scans.started_at":     {values: map[string]string{"empty": `''`, "later": `'2026-11-02T13:00:00Z'`, "the same moment": `'2026-11-02T12:00:00+00:00'`}, where: `id = 1`, derived: []int64{1}},
		"scans.schema_version": {values: map[string]string{"another": `2`}, where: `id = 1`, derived: []int64{1}},
		"scans.tool_version":   {values: text, where: `id = 1`, derived: []int64{1}},
		"scans.packs":          {values: text, where: `id = 3`, derived: []int64{3}},
		"scans.image_ref":      {values: text, where: `id = 4`, derived: []int64{4}},
		"scans.image_digest":   {values: text, where: `id = 4`, derived: []int64{4}},

		"hosts.id":             {not: identity},
		"hosts.name":           {values: text, where: `id = 1`, derived: []int64{1, 2}},
		"hosts.host_id":        {values: text, where: `id = 1`, derived: []int64{1, 2}},
		"hosts.created_at":     {not: servers},
		"hosts.pubkey":         {not: servers},
		"hosts.agent_seen_at":  {not: servers},
		"hosts.agent_profiles": {not: servers},
		"hosts.last_scan_at":   {values: map[string]string{"empty": `''`, "NULL": `NULL`, "of the scan before": `(SELECT received_at FROM scans WHERE id = 1)`, "later": `'2026-12-01T00:00:00.000000000Z'`, "earlier": `'2026-10-01T00:00:00.000000000Z'`}, where: `id = 1`, hosts: []int64{1}},
		"hosts.os":             {values: text, where: `id = 1`, hosts: []int64{1}},
		"hosts.labels":         {values: map[string]string{"empty": `''`, "another": `'{"env":"test"}'`, "of the scan before": `'{"run":"1"}'`}, where: `id = 1`, hosts: []int64{1}},
		"hosts.kind":           {values: map[string]string{"empty": `''`, "another": `'image'`}, where: `id = 1`, hosts: []int64{1}},

		"scan_controls.scan_row":    {not: identity},
		"scan_controls.profile":     {values: text, where: `scan_row = 1 AND control_id = 'U-01'`, derived: []int64{1}},
		"scan_controls.control_id":  {values: text, where: `scan_row = 1 AND control_id = 'U-01'`, derived: []int64{1}},
		"scan_controls.status":      {values: map[string]string{"another": `'PASS'`}, where: `scan_row = 1 AND control_id = 'U-01'`, derived: []int64{1}},
		"scan_controls.error_check": {values: map[string]string{"another": `1`, "not known": `NULL`}, where: `scan_row = 1 AND control_id = 'U-01'`, derived: []int64{1}},
		"scan_controls.severity":    {values: map[string]string{"another": `'low'`}, where: `scan_row = 3 AND control_id = 'U-01'`, derived: []int64{3}},
		"scan_controls.title":       {values: text, where: `scan_row = 3 AND control_id = 'U-01'`, derived: []int64{3}},

		"scan_checks.scan_row": {not: identity},
		"scan_checks.ref":      {values: text, where: `scan_row = 1 AND status = 'FAIL'`, derived: []int64{1}},
		"scan_checks.status":   {values: map[string]string{"another": `'MANUAL'`, "one that has no row": `'PASS'`}, where: `scan_row = 1 AND status = 'FAIL'`, derived: []int64{1}},
		"scan_checks.severity": {values: map[string]string{"another": `'low'`}, where: `scan_row = 3 AND ref = 'x-acme.check'`, derived: []int64{3}},

		"scan_profiles.scan_row": {not: identity},
		"scan_profiles.profile":  {values: text, where: `scan_row = 1`, derived: []int64{1}},
		"scan_profiles.revision": {values: map[string]string{"another": `9`}, where: `scan_row = 1`, derived: []int64{1}},
		"scan_profiles.digest":   {values: text, where: `scan_row = 1`, derived: []int64{1}},
	}
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	migratedAt(t, store, beforeTheScans)
	f := storeFixture(store)
	ingest := token(t, store, ScopeIngest, "")
	for i, doc := range [][]byte{
		factsDoc(t, "web", func(doc map[string]any) { doc["host"].(map[string]any)["labels"] = map[string]any{"run": "1"} }),
		bytes.ReplaceAll(factsDoc(t, "web", func(doc map[string]any) { doc["host"].(map[string]any)["labels"] = map[string]any{"run": "2"} }), []byte("facts-web"), []byte("facts-web-2")),
		factsDoc(t, "pack", func(doc map[string]any) {
			doc["scan"].(map[string]any)["packs"] = []any{onePack("acme", "1.2.0", goodDigest)}
			namePackProfile(doc, packProfile)
			control, check := firstOf(doc, "controls"), firstOf(doc, "checks")
			control["profile"], control["title"], control["severity"] = packProfile, "\x00"+strings.Repeat("가", 100), "high"
			for _, c := range doc["controls"].([]any) {
				for i, ref := range c.(map[string]any)["checks"].([]any) {
					if ref == check["ref"] {
						c.(map[string]any)["checks"].([]any)[i] = "x-acme.check"
					}
				}
			}
			check["ref"], check["id"], check["severity"], check["status"] = "x-acme.check", "x-acme.check", "high", "FAIL"
		}),
		imageDoc(t, "ghcr.io/acme/app", "ghcr.io/acme/app:1.4", imageDigest1, "img", 10),
	} {
		f.clock = f.clock.Add(time.Minute)
		if code, out := post(t, f.srv, ingest, doc); code != 201 {
			t.Fatalf("scan %d: %d %v", i+1, code, out)
		}
	}
	rs, err := store.db.Query(`SELECT t.name || '.' || c.name FROM sqlite_schema t, pragma_table_info(t.name) c WHERE t.name IN ('scans', 'hosts', 'scan_controls', 'scan_checks', 'scan_profiles')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	var all []string
	for rs.Next() {
		var name string
		if err := rs.Scan(&name); err != nil {
			t.Fatal(err)
		}
		all = append(all, name)
	}
	if err := rs.Err(); err != nil {
		t.Fatal(err)
	}
	_ = rs.Close()
	if got := slices.Sorted(maps.Keys(columns)); !slices.Equal(got, slices.Sorted(slices.Values(all))) {
		t.Errorf("the test has the columns %v, the tables %v", got, all)
	}
	// try verifies a copy of the database after a change.
	try := func(t *testing.T, change string, derived, hosts []int64) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "changed.db")
		if err := store.Backup(t.Context(), path); err != nil {
			t.Fatal(err)
		}
		changed, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer changed.Close()
		if change != "" {
			r, err := changed.Exec(change)
			if err != nil {
				t.Fatal(err)
			}
			if n, _ := r.RowsAffected(); n != 1 {
				t.Fatalf("%d rows changed", n)
			}
		}
		ro, err := OpenStoreReadOnly(path)
		if err != nil {
			t.Fatal(err)
		}
		defer ro.Close()
		rep, err := ro.VerifySignatures(t.Context())
		if err != nil || !slices.Equal(rep.Derived, derived) || !slices.Equal(rep.Hosts, hosts) || len(rep.Mismatched)+len(rep.Unrecorded)+len(rep.NoHost)+len(rep.Mistyped) != 0 ||
			rep.OK() != (derived == nil && hosts == nil) {
			t.Errorf("verify: %+v %v, want %v in Derived and %v in Hosts", rep, err, derived, hosts)
		}
	}
	t.Run("as received", func(t *testing.T) { try(t, "", nil, nil) })
	for name, c := range columns {
		table, column, _ := strings.Cut(name, ".")
		for what, value := range c.values {
			t.Run(name+" is "+what, func(t *testing.T) {
				try(t, `UPDATE `+table+` SET `+column+` = `+value+` WHERE `+c.where, c.derived, c.hosts)
			})
		}
	}
	// Whole rows.
	for name, change := range map[string]string{
		"a check removed":        `DELETE FROM scan_checks WHERE scan_row = 1 AND status = 'FAIL'`,
		"a check made up":        `INSERT INTO scan_checks (scan_row, ref, severity, status) VALUES (1, 'other', 'high', 'FAIL')`,
		"a check that passed":    `INSERT INTO scan_checks (scan_row, ref, severity, status) SELECT 1, 'accounts.password-files-owner', 'high', 'PASS'`,
		"a control removed":      `DELETE FROM scan_controls WHERE scan_row = 1 AND control_id = 'U-01'`,
		"a second one by a blob": `INSERT INTO scan_checks (scan_row, ref, severity, status) SELECT 1, CAST(ref AS BLOB), severity, status FROM scan_checks WHERE scan_row = 1 AND status = 'FAIL'`,
	} {
		t.Run(name, func(t *testing.T) { try(t, change, []int64{1}, nil) })
	}
	// The title and the severity of a built-in control are not the document's for sure: another release had other ones.
	t.Run(rules, func(t *testing.T) {
		try(t, `UPDATE scan_controls SET title = 'of another release', severity = 'low' WHERE scan_row = 1 AND control_id = 'U-01'`, nil, nil)
		try(t, `UPDATE scan_checks SET severity = 'low' WHERE scan_row = 1 AND status = 'FAIL'`, nil, nil)
	})
}

// What a release that did not know images, or did not keep a host's operating system, left empty is not taken for a change: only of a
// scan from before the migration that added the columns, and only when all of it is empty.
func TestVerifyOfRowsFromBeforeTheirColumns(t *testing.T) {
	const left = `UPDATE hosts SET os = '', labels = '', kind = 'host'; UPDATE scans SET image_ref = '', image_digest = ''`
	for _, tc := range []struct {
		name, migrated, sql string
		derived, hosts      []int64
	}{
		{"before", afterTheScans, left, nil, nil},
		{"after", beforeTheScans, left, []int64{2}, []int64{1, 2}},
		{"as a later release stores them", afterTheScans, ``, nil, nil},
		{"another operating system", afterTheScans, left + `; UPDATE hosts SET os = 'other' WHERE id = 1`, nil, []int64{1}},
		{"other labels", afterTheScans, left + `; UPDATE hosts SET labels = '{"a":"b"}' WHERE id = 1`, nil, []int64{1}},
		{"another image", afterTheScans, left + `; UPDATE scans SET image_ref = 'other' WHERE id = 2`, []int64{2}, nil},
		{"a host as an image", afterTheScans, left + `; UPDATE hosts SET kind = 'image' WHERE id = 1`, nil, []int64{1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := OpenStore(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			f := storeFixture(store)
			ingest := token(t, store, ScopeIngest, "")
			addHost(t, f, ingest, "web")
			if code, out := post(t, f.srv, ingest, imageDoc(t, "app", "app:1", imageDigest1, "img", 1)); code != 201 {
				t.Fatalf("%d %v", code, out)
			}
			migratedAt(t, store, tc.migrated)
			if _, err := store.db.Exec(tc.sql); err != nil {
				t.Fatal(err)
			}
			rep, err := store.VerifySignatures(t.Context())
			if err != nil || !slices.Equal(rep.Derived, tc.derived) || !slices.Equal(rep.Hosts, tc.hosts) {
				t.Errorf("verify: %+v %v, want %v in Derived and %v in Hosts", rep, err, tc.derived, tc.hosts)
			}
		})
	}
}

// The last result received is not always the latest by the server's clock, which can be set back: the host's row is of the former,
// and a prune keeps the latter.
func TestVerifyOfAHostWhoseLastResultIsGone(t *testing.T) {
	for _, tc := range []struct {
		name  string
		back  bool // the clock was set back between the two results
		prune bool
		sql   string
		hosts []int64
	}{
		{"the clock went on", false, false, ``, nil},
		{"and a prune", false, true, ``, nil},
		{"and the last result was deleted by hand", false, false, `DELETE FROM scans WHERE id = 2`, []int64{1}},
		{"deleted, and the host as the one before left it", false, false, `DELETE FROM scans WHERE id = 2; UPDATE hosts SET os = 'first', last_scan_at = (SELECT received_at FROM scans WHERE id = 1) WHERE id = 1`, []int64{1}},
		{"and every result was", false, false, `DELETE FROM scans WHERE host_row = 1`, []int64{1}},
		{"the clock was set back", true, false, ``, nil},
		{"back, and a prune", true, true, ``, nil},
		{"back, a prune and another time", true, true, `UPDATE hosts SET last_scan_at = '2026-11-01T00:00:00.000000000Z' WHERE id = 1`, []int64{1}},
		{"back, a prune and the time of another host", true, true, `UPDATE hosts SET last_scan_at = (SELECT last_scan_at FROM hosts WHERE id = 2) WHERE id = 1`, []int64{1}},
		{"back, a prune and another kind", true, true, `UPDATE hosts SET kind = 'image' WHERE id = 1`, []int64{1}},
		{"back, a prune and the time of the one that is left", true, true, `UPDATE hosts SET last_scan_at = (SELECT received_at FROM scans WHERE host_row = 1) WHERE id = 1`, []int64{1}},
		{"back, and the operating system of the latest", true, false, `UPDATE hosts SET os = 'first' WHERE id = 1`, []int64{1}},
		{"the last document is damaged", false, false, `UPDATE scans SET doc = x'00' WHERE id = 2`, nil}, // the scan is a finding
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := OpenStore(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			migratedAt(t, store, beforeTheScans)
			f := storeFixture(store)
			ingest := token(t, store, ScopeIngest, "")
			second := testNow.Add(time.Hour)
			if tc.back {
				second = testNow.Add(-time.Hour)
			}
			for i, r := range []struct {
				host, os string
				at       time.Time
			}{{"web", "first", testNow}, {"web", "second", second}, {"other", "x", testNow.Add(-30 * time.Minute)}} {
				f.clock = r.at
				doc := factsDoc(t, r.host, func(doc map[string]any) {
					doc["host"].(map[string]any)["os"].(map[string]any)["name"] = r.os
					doc["scan"].(map[string]any)["id"] = strconv.Itoa(i)
					doc["scan"].(map[string]any)["startedAt"] = r.at.Format(time.RFC3339)
				})
				if code, out := post(t, f.srv, ingest, doc); code != 201 {
					t.Fatalf("scan %d: %d %v", i, code, out)
				}
			}
			if tc.prune {
				f.clock = testNow.AddDate(0, 0, 9)
				if n, err := store.Prune(t.Context(), 24*time.Hour); n != 1 || err != nil {
					t.Fatalf("pruned %d: %v", n, err)
				}
			}
			if _, err := store.db.Exec(tc.sql); err != nil {
				t.Fatal(err)
			}
			rep, err := store.VerifySignatures(t.Context())
			if err != nil || !slices.Equal(rep.Hosts, tc.hosts) || len(rep.Derived)+len(rep.Unrecorded)+len(rep.NoHost) != 0 {
				t.Errorf("verify: %+v %v, want %v in Hosts", rep, err, tc.hosts)
			}
		})
	}
}

// The detail of an ingest's audit row does not always say where the host's name ends. A row that can be another host's is no
// finding of this one.
func TestVerifyOfNamesThatReadAsTwo(t *testing.T) {
	for detail, want := range map[string][]string{
		ingestDetail("web", "1"):             {"web"},
		ingestDetail("web scan x", "1"):      {"web", "web scan x"},
		ingestDetail("web", "x scan 1"):      {"web", "web scan x"},
		ingestDetail("web scan scan x", "1"): {"web", "web scan", "web scan scan x"},
		ingestDetail("host web", "host 1"):   {"host web"},
		"":                                   nil,
	} {
		if got := ingestedNames(detail); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", detail, got, want)
		}
	}
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	f := storeFixture(store)
	ingest := token(t, store, ScopeIngest, "")
	for _, name := range []string{"web", "web scan x"} {
		f.clock = f.clock.Add(time.Minute)
		addHost(t, f, ingest, name)
	}
	deleteHost(t, store, 2)
	if rep, err := store.VerifySignatures(t.Context()); err != nil || !rep.OK() {
		t.Errorf("verify: %+v %v", rep, err)
	}
}
