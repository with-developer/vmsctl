package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/signing"
)

// lastVersionWithReusedHostIDs is the schema of the releases whose hosts table gave a deleted host's ID to the next host.
const lastVersionWithReusedHostIDs = 9

// hostDoc is a result of web-01.json as the host name, with the host ID "id-"+name and the scan ID.
func hostDoc(t *testing.T, name, scanID string, startMinute int) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(fixture(t, "web-01.json"), &doc); err != nil {
		t.Fatal(err)
	}
	host := doc["host"].(map[string]any)
	host["hostname"] = name
	host["hostId"] = "id-" + name
	scan := doc["scan"].(map[string]any)
	scan["id"] = scanID
	scan["startedAt"] = fmt.Sprintf("2026-11-02T12:%02d:00Z", startMinute)
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// storeFixture is an apiFixture over a given store.
func storeFixture(store *Store) *apiFixture {
	f := &apiFixture{clock: testNow, store: store}
	f.srv = New(Config{Store: store, Rate: 100000, Now: func() time.Time { return f.clock }})
	return f
}

// addHost stores a result of a new host and returns the host's ID.
func addHost(t *testing.T, f *apiFixture, ingest, name string) int64 {
	t.Helper()
	if code, out := post(t, f.srv, ingest, hostDoc(t, name, "first-"+name, 0)); code != http.StatusCreated {
		t.Fatalf("%s: %d %v", name, code, out)
	}
	return hostRow(t, f.store, name)
}

func hostRow(t *testing.T, store *Store, name string) int64 {
	t.Helper()
	var id int64
	if err := store.db.QueryRow(`SELECT id FROM hosts WHERE name = ?`, name).Scan(&id); err != nil {
		t.Fatalf("host %s: %v", name, err)
	}
	return id
}

func deleteHost(t *testing.T, store *Store, id int64) {
	t.Helper()
	if ok, err := store.DeleteHost(context.Background(), id); !ok || err != nil {
		t.Fatalf("delete host %d: %v %v", id, ok, err)
	}
}

// dump is every row of every table (but the record of the migrations), and the schema of everything but hosts, as text.
func dump(t *testing.T, store *Store) map[string]string {
	t.Helper()
	out := map[string]string{}
	var tables []string
	rs, err := store.db.Query(`SELECT type, name, coalesce(sql, '') FROM sqlite_master ORDER BY type, name`)
	if err != nil {
		t.Fatal(err)
	}
	for rs.Next() {
		var typ, name, sql string
		if err := rs.Scan(&typ, &name, &sql); err != nil {
			t.Fatal(err)
		}
		// hosts is the table rebuilt: its columns are compared below; the other two change by design.
		if name != "hosts" && name != "schema_migrations" && name != "sqlite_sequence" {
			out["schema "+typ+" "+name] = sql
		}
		if typ == "table" && name != "schema_migrations" && name != "sqlite_sequence" {
			tables = append(tables, name)
		}
	}
	if err := rs.Err(); err != nil {
		t.Fatal(err)
	}
	_ = rs.Close()
	cols, err := store.db.Query(`SELECT cid, name, type, "notnull", coalesce(dflt_value, 'NULL'), pk FROM pragma_table_info('hosts')`)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for cols.Next() {
		var cid, notnull, pk int
		var name, typ, dflt string
		if err := cols.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%d %s %s %d %s %d\n", cid, name, typ, notnull, dflt, pk)
	}
	_ = cols.Close()
	out["columns hosts"] = b.String()
	for _, table := range tables {
		rows, err := store.db.Query(`SELECT * FROM "` + table + `" ORDER BY rowid`)
		if err != nil {
			t.Fatal(err)
		}
		names, _ := rows.Columns()
		var b strings.Builder
		for rows.Next() {
			vals := make([]any, len(names))
			ptrs := make([]any, len(names))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%q\n", vals)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		_ = rows.Close()
		out["rows "+table] = b.String()
	}
	return out
}

func hostSequence(t *testing.T, store *Store) int64 {
	t.Helper()
	var seq int64
	if err := store.db.QueryRow(`SELECT seq FROM sqlite_sequence WHERE name = 'hosts'`).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	return seq
}

// A database of an earlier release, with what its server writes, keeps every row, ID and relation through the
// rebuild of hosts; from then on no host gets the ID of one deleted before or after the upgrade.
func TestHostRebuildKeepsEveryRowAndNeverReusesAnID(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	old, err := openStore(path, true, lastVersionWithReusedHostIDs)
	if err != nil {
		t.Fatal(err)
	}
	f := storeFixture(old)
	ingest := token(t, old, ScopeIngest, "")
	_ = token(t, old, ScopeAPI, "")
	operatorToken := token(t, old, ScopeOperator, "")
	agentToken := token(t, old, ScopeIngest, "agent-host")
	for _, name := range []string{"web-01-old.json", "web-01.json", "db-01.json"} {
		if code, out := post(t, f.srv, ingest, fixture(t, name)); code != http.StatusCreated {
			t.Fatalf("%s: %d %v", name, code, out)
		}
		f.clock = f.clock.Add(time.Hour)
	}
	// A signed host, an image, and a host with an agent that was asked for a scan and answered.
	keyPath := filepath.Join(t.TempDir(), "host.key")
	if _, err := signing.Generate(keyPath); err != nil {
		t.Fatal(err)
	}
	signed := hostDoc(t, "signer", "s-1", 1)
	key, sig := signedDoc(t, keyPath, signed)
	if code, out := postSigned(t, f, ingest, signed, key, sig); code != http.StatusCreated {
		t.Fatalf("signed: %d %v", code, out)
	}
	if code, out := post(t, f.srv, ingest, imageDoc(t, "registry.example/app", "registry.example/app:1", imageDigest1, "i-1", 2)); code != http.StatusCreated {
		t.Fatalf("image: %d %v", code, out)
	}
	agentRow := addHost(t, f, agentToken, "agent-host")
	agentCred, err := old.Authenticate(ctx, agentToken, ScopeIngest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.AgentSeen(ctx, agentCred, []string{"kisa-2026"}); err != nil {
		t.Fatal(err)
	}
	operator, err := old.Authenticate(ctx, operatorToken, ScopeOperator)
	if err != nil {
		t.Fatal(err)
	}
	job, err := old.CreateJob(ctx, operator, "test", agentRow, "kisa-2026")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.ClaimJob(ctx, agentRow); err != nil {
		t.Fatal(err)
	}
	if err := old.FinishJob(ctx, job.ID, agentRow, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := old.CreateSession(ctx, operator.ID); err != nil {
		t.Fatal(err)
	}
	if err := old.setState(ctx, "scans", "cursor"); err != nil {
		t.Fatal(err)
	}
	// The host with the highest ID is deleted before the upgrade: with the old schema its ID would go to the next host.
	gone := addHost(t, f, ingest, "gone")
	deleteHost(t, old, gone)
	if remaining := int64(count(t, old, `SELECT max(id) FROM hosts`)); remaining >= gone {
		t.Fatalf("the deleted host %d is not the highest (%d remain)", gone, remaining)
	}
	before := dump(t, old)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	// A newer release starts on the database.
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	after := dump(t, store)
	for key, want := range before {
		if got := after[key]; got != want {
			t.Errorf("%s changed:\nbefore %s\nafter  %s", key, want, got)
		}
	}
	for key := range after {
		if _, ok := before[key]; !ok {
			t.Errorf("%s is new", key)
		}
	}
	if sql := count(t, store, `SELECT count(*) FROM sqlite_master WHERE name = 'hosts' AND sql LIKE '%AUTOINCREMENT%'`); sql != 1 {
		t.Error("hosts is not AUTOINCREMENT")
	}
	if on := count(t, store, `PRAGMA foreign_keys`); on != 1 {
		t.Error("foreign keys are off after the migration")
	}
	if n := count(t, store, `SELECT count(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Errorf("%d rows refer to missing rows", n)
	}
	if seq := hostSequence(t, store); seq != gone {
		t.Errorf("the host sequence is %d, want the ID of the host deleted before the upgrade (%d)", seq, gone)
	}
	if _, _, err := store.VerifyAudit(ctx); err != nil {
		t.Errorf("the audit chain: %v", err)
	}
	if rep, err := store.VerifySignatures(ctx); err != nil || !rep.OK() || rep.Signed != 1 {
		t.Errorf("stored scans against the audit chain: %+v %v", rep, err)
	}

	// The scans still belong to their hosts: deleting the host with the highest ID deletes them, and its ID is not given
	// again, nor the one deleted before the upgrade.
	f = storeFixture(store)
	highest := int64(count(t, store, `SELECT max(id) FROM hosts`))
	deleteHost(t, store, highest)
	if n := count(t, store, fmt.Sprintf(`SELECT count(*) FROM scans WHERE host_row = %d`, highest)); n != 0 {
		t.Errorf("%d scans of the deleted host remain", n)
	}
	if n := count(t, store, `SELECT count(*) FROM scan_controls WHERE scan_row NOT IN (SELECT id FROM scans)`); n != 0 {
		t.Errorf("%d control rows of deleted scans remain", n)
	}
	if id := addHost(t, f, ingest, "new"); id != gone+1 {
		t.Errorf("the next host got ID %d, want %d (above %d deleted after and %d before the upgrade)", id, gone+1, highest, gone)
	}

	// Retention and backups work on the rebuilt table, and a restored backup does not reuse IDs either.
	f.clock = testNow.Add(48 * time.Hour)
	if _, err := store.Prune(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	if hosts, scans := count(t, store, `SELECT count(*) FROM hosts`), count(t, store, `SELECT count(DISTINCT host_row) FROM scans`); hosts != scans {
		t.Errorf("%d hosts, %d with scans after pruning", hosts, scans)
	}
	newest := hostRow(t, store, "new")
	deleteHost(t, store, newest)
	backup := filepath.Join(t.TempDir(), "backup.db")
	if err := store.Backup(ctx, backup); err != nil {
		t.Fatal(err)
	}
	restored, err := OpenStore(backup)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if id := addHost(t, storeFixture(restored), ingest, "after-restore"); id != newest+1 {
		t.Errorf("the restored database gave ID %d, want %d", id, newest+1)
	}
}

// Every way a host can be the last one deleted: on a new database and on one upgraded from the old schema, the next host
// gets a new ID. The old schema is checked too, to show what the test would catch.
func TestHostIDsAreNeverReused(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int // 0: every migration
		reused  bool
	}{
		{"old schema", lastVersionWithReusedHostIDs, true},
		{"new database", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := openStore(":memory:", true, tc.version)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			f := storeFixture(store)
			ingest := token(t, store, ScopeIngest, "")
			a := addHost(t, f, ingest, "a")
			// More results of a known host take no ID: the next new host gets the one after it.
			for i := 1; i <= 3; i++ {
				if code, out := post(t, f.srv, ingest, hostDoc(t, "a", fmt.Sprintf("again-%d", i), i)); code != http.StatusCreated {
					t.Fatalf("result %d of a: %d %v", i, code, out)
				}
			}
			b := addHost(t, f, ingest, "b")
			if b != a+1 {
				t.Errorf("after host %d and more of its results the next host got %d", a, b)
			}
			deleteHost(t, store, b)
			if c := addHost(t, f, ingest, "c"); (c == b) != tc.reused {
				t.Errorf("after deleting host %d the next host got %d", b, c)
			}
			// With every host deleted, the next one still gets a new ID.
			for _, name := range []string{"a", "c"} {
				deleteHost(t, store, hostRow(t, store, name))
			}
			if d := addHost(t, f, ingest, "d"); (d <= b+1) != tc.reused {
				t.Errorf("after deleting every host up to %d the next host got %d", b+1, d)
			}
		})
	}
}

// An upgraded database whose hosts were all deleted starts above the highest ID the audit table recorded as deleted.
func TestHostRebuildOfAnEmptyTableStartsAboveDeletedHosts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	old, err := openStore(path, true, lastVersionWithReusedHostIDs)
	if err != nil {
		t.Fatal(err)
	}
	f := storeFixture(old)
	ingest := token(t, old, ScopeIngest, "")
	var last int64
	for _, name := range []string{"a", "b", "c"} {
		last = addHost(t, f, ingest, name)
	}
	for _, name := range []string{"c", "a", "b"} {
		deleteHost(t, old, hostRow(t, old, name))
	}
	_ = old.Close()
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if id := addHost(t, storeFixture(store), ingest, "d"); id != last+1 {
		t.Errorf("the next host got %d, want %d", id, last+1)
	}
}

// The rebuild of hosts drops the table and renames its copy: the database is still a vmsctl database to every way of
// opening it (#481), and an earlier release, which knows the migrations only up to lastVersionWithReusedHostIDs, refuses
// it as newer (#479) rather than as another application's file or not at all.
func TestHostRebuildKeepsTheDatabaseAVmsctlOne(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "server.db")
	old, err := openStore(path, true, lastVersionWithReusedHostIDs)
	if err != nil {
		t.Fatal(err)
	}
	addHost(t, storeFixture(old), token(t, old, ScopeIngest, ""), "a")
	_ = old.Close()
	upgraded, err := OpenExistingStore(path)
	if err != nil {
		t.Fatalf("the upgrade: %v", err)
	}
	if have, _, err := upgraded.checkSchema(ctx, false); err != nil || have <= lastVersionWithReusedHostIDs {
		t.Fatalf("after the rebuild: schema %d, %v", have, err)
	}
	_ = upgraded.Close()
	for name, open := range map[string]func(string) (*Store, error){"OpenStore": OpenStore, "OpenExistingStore": OpenExistingStore, "OpenStoreReadOnly": OpenStoreReadOnly} {
		s, err := open(path)
		if err != nil {
			t.Errorf("%s refused the rebuilt database: %v", name, err)
			continue
		}
		_ = s.Close()
	}
	ro, err := OpenStoreReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if _, err := ro.schemaVersionKnowing(ctx, lastVersionWithReusedHostIDs); !errors.Is(err, ErrSchemaNewer) {
		t.Errorf("an earlier release decided %v, want ErrSchemaNewer", err)
	}
}

// A migration that would leave rows referring to missing ones is rolled back, and foreign keys are on again after it.
func TestMigrationLeavingBrokenReferencesIsRolledBack(t *testing.T) {
	f := newAPIFixture(t)
	ctx := context.Background()
	scans := count(t, f.store, `SELECT count(*) FROM scans`)
	conn, err := f.store.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = f.store.applyMigration(ctx, conn, 99, "DELETE FROM hosts\n;;\n")
	_ = conn.Close()
	if err == nil || !strings.Contains(err.Error(), "would refer to missing rows of hosts") {
		t.Fatalf("the migration was not refused: %v", err)
	}
	if n := count(t, f.store, `SELECT count(*) FROM hosts`); n == 0 {
		t.Error("the hosts were deleted")
	}
	if n := count(t, f.store, `SELECT count(*) FROM scans`); n != scans {
		t.Errorf("%d scans, want %d", n, scans)
	}
	if n := count(t, f.store, `SELECT count(*) FROM schema_migrations WHERE version = 99`); n != 0 {
		t.Error("the failed migration was recorded")
	}
	if on := count(t, f.store, `PRAGMA foreign_keys`); on != 1 {
		t.Error("foreign keys stayed off")
	}
}

// TestLoadHostRebuild times the rebuild of hosts on a database of the previous schema with the fleet of TestLoadReadAPI.
// It does not run unless asked: it is a measurement.
//
//	VMSCTL_LOAD_HOSTS=2000 go test ./internal/server -run TestLoadHostRebuild -v -timeout 30m
func TestLoadHostRebuild(t *testing.T) {
	if os.Getenv("VMSCTL_LOAD_HOSTS") == "" {
		t.Skip("set VMSCTL_LOAD_HOSTS to measure")
	}
	hosts, scans := loadSize(t)
	_, store := loadFleet(t, hosts, scans, lastVersionWithReusedHostIDs)
	ctx := context.Background()
	// One host in the middle and the one with the highest ID are deleted, so the sequence has to come from the audit.
	highest := int64(count(t, store, `SELECT max(id) FROM hosts`))
	if middle := int64(count(t, store, `SELECT min(id) FROM hosts`)) + 1; middle < highest {
		deleteHost(t, store, middle)
	}
	deleteHost(t, store, highest)
	size := count(t, store, `SELECT page_count * page_size FROM pragma_page_count, pragma_page_size`)
	rows := count(t, store, `SELECT (SELECT count(*) FROM scans) + (SELECT count(*) FROM scan_controls) + (SELECT count(*) FROM scan_checks)`)
	begin := time.Now()
	if err := store.migrateTo(ctx, 0); err != nil {
		t.Fatal(err)
	}
	t.Logf("rebuilt hosts of %d hosts, %d scans (%d rows with the derived ones, %d MiB) in %s", count(t, store, `SELECT count(*) FROM hosts`),
		count(t, store, `SELECT count(*) FROM scans`), rows, size>>20, time.Since(begin).Round(time.Millisecond))
	if seq := hostSequence(t, store); seq != highest {
		t.Errorf("the host sequence is %d, want %d", seq, highest)
	}
}

// A reference broken before the upgrade (a host deleted outside vmsctl with foreign keys off) does not keep the server from
// starting, and is left as it was.
func TestHostRebuildKeepsABrokenReferenceItDidNotMake(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	old, err := openStore(path, true, lastVersionWithReusedHostIDs)
	if err != nil {
		t.Fatal(err)
	}
	f := storeFixture(old)
	ingest := token(t, old, ScopeIngest, "")
	addHost(t, f, ingest, "kept")
	orphaned := addHost(t, f, ingest, "orphaned")
	conn, err := old.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{`PRAGMA foreign_keys = OFF`, fmt.Sprintf(`DELETE FROM hosts WHERE id = %d`, orphaned), `PRAGMA foreign_keys = ON`} {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	_ = conn.Close()
	broken := count(t, old, `SELECT count(*) FROM pragma_foreign_key_check`)
	if broken == 0 {
		t.Fatal("no broken reference to start from")
	}
	_ = old.Close()
	store, err := OpenStore(path)
	if err != nil {
		t.Fatalf("the upgrade failed on a reference it did not break: %v", err)
	}
	defer store.Close()
	if n := count(t, store, `SELECT count(*) FROM pragma_foreign_key_check`); n != broken {
		t.Errorf("%d broken references after the upgrade, %d before", n, broken)
	}
}

// A migration that another process applied while this one waited for the write lock is not applied again.
func TestMigrationAppliedMeanwhileIsSkipped(t *testing.T) {
	f := newAPIFixture(t)
	ctx := context.Background()
	hosts := count(t, f.store, `SELECT count(*) FROM hosts`)
	conn, err := f.store.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = f.store.applyMigration(ctx, conn, 1, "DELETE FROM hosts\n;;\n")
	_ = conn.Close() // the store has one connection
	if err != nil {
		t.Fatal(err)
	}
	if n := count(t, f.store, `SELECT count(*) FROM hosts`); n != hosts {
		t.Errorf("an applied migration ran again: %d hosts, want %d", n, hosts)
	}
}
