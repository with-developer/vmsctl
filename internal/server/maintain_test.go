package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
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

// A document that the database does not give is an error of verify, not a changed scan.
func TestVerifyOfADocumentReportsADatabaseError(t *testing.T) {
	f := newAPIFixture(t)
	if _, err := f.store.db.Exec(`ALTER TABLE scans RENAME COLUMN doc TO gone`); err != nil {
		t.Fatal(err)
	}
	if rep, err := f.store.VerifySignatures(t.Context()); err == nil || !strings.Contains(err.Error(), "no such column: doc") || len(rep.Mismatched) != 0 {
		t.Errorf("verify: %+v %v", rep, err)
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
