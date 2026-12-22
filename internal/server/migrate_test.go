package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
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

// dump is every row of every table (but the record of the migrations), the schema of everything but the tables a
// migration rebuilt, and the columns of those, as text.
func dump(t *testing.T, store *Store, rebuilt ...string) map[string]string {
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
		// The tables rebuilt are compared by their columns below; the other two change by design.
		if !slices.Contains(rebuilt, name) && name != "schema_migrations" && name != "sqlite_sequence" {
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
	for _, table := range rebuilt {
		cols, err := store.db.Query(`SELECT cid, name, type, "notnull", coalesce(dflt_value, 'NULL'), pk FROM pragma_table_info(?)`, table)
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
		if b.Len() == 0 {
			t.Fatalf("no table %s", table)
		}
		out["columns "+table] = b.String()
	}
	for _, table := range tables {
		rows, err := store.db.Query(`SELECT * FROM "` + table + `" ORDER BY 1`) // not rowid: scan_profiles has none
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

// sequence is the highest ID SQLite has given in an AUTOINCREMENT table.
func sequence(t *testing.T, store *Store, table string) int64 {
	t.Helper()
	var seq int64
	if err := store.db.QueryRow(`SELECT seq FROM sqlite_sequence WHERE name = ?`, table).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	return seq
}

// lastVersionWithoutScanFacts is the schema of the releases that did not keep the facts of a scan (v1.1.1).
const lastVersionWithoutScanFacts = 11

// markObjects is what migration 0011 adds, as dump names it.
var markObjects = []string{"schema table scan_id_mark", "schema trigger scan_id_mark_raise", "rows scan_id_mark"}

// compareDumps reports what changed from before to after, besides what migration 0011 adds when after has it and before
// does not.
func compareDumps(t *testing.T, before, after map[string]string) {
	t.Helper()
	for key, want := range before {
		if got := after[key]; got != want {
			t.Errorf("%s changed:\nbefore %s\nafter  %s", key, want, got)
		}
	}
	for key := range after {
		if _, ok := before[key]; !ok && !slices.Contains(markObjects, key) {
			t.Errorf("%s is new", key)
		}
	}
	for _, key := range markObjects {
		if _, ok := after[key]; !ok {
			t.Errorf("%s is missing", key)
		}
	}
}

// scanMark is the highest scan ID ever given, as migration 0011 keeps it.
func scanMark(t *testing.T, store *Store) int64 {
	t.Helper()
	return int64(count(t, store, `SELECT last FROM scan_id_mark`))
}

// fillOldStore stores what a server of an earlier release writes: three fixture results, a signed host, an image, an agent
// host with a requested, claimed and finished job, an operator session, ingest, API, operator and bound tokens, and
// notifier state. It returns a fixture over the store (with its API token) and the ingest token.
func fillOldStore(t *testing.T, old *Store) (*apiFixture, string) {
	t.Helper()
	ctx := context.Background()
	f := storeFixture(old)
	ingest := token(t, old, ScopeIngest, "")
	f.api = token(t, old, ScopeAPI, "")
	operatorToken := token(t, old, ScopeOperator, "")
	agentToken := token(t, old, ScopeIngest, "agent-host")
	for _, name := range []string{"web-01-old.json", "web-01.json", "db-01.json"} {
		if code, out := post(t, f.srv, ingest, fixture(t, name)); code != http.StatusCreated {
			t.Fatalf("%s: %d %v", name, code, out)
		}
		f.clock = f.clock.Add(time.Hour)
	}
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
	return f, ingest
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
	f, ingest := fillOldStore(t, old)
	// The host with the highest ID is deleted before the upgrade: with the old schema its ID would go to the next host.
	gone := addHost(t, f, ingest, "gone")
	deleteHost(t, old, gone)
	if remaining := int64(count(t, old, `SELECT max(id) FROM hosts`)); remaining >= gone {
		t.Fatalf("the deleted host %d is not the highest (%d remain)", gone, remaining)
	}
	before := dump(t, old, "hosts")
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	upgraded, err := openStore(path, true, lastVersionWithoutScanFacts)
	if err != nil {
		t.Fatal(err)
	}
	compareDumps(t, before, dump(t, upgraded, "hosts"))
	_ = upgraded.Close()

	// A newer release starts on the database.
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if sql := count(t, store, `SELECT count(*) FROM sqlite_master WHERE name = 'hosts' AND sql LIKE '%AUTOINCREMENT%'`); sql != 1 {
		t.Error("hosts is not AUTOINCREMENT")
	}
	if on := count(t, store, `PRAGMA foreign_keys`); on != 1 {
		t.Error("foreign keys are off after the migration")
	}
	if n := count(t, store, `SELECT count(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Errorf("%d rows refer to missing rows", n)
	}
	if seq := sequence(t, store, "hosts"); seq != gone {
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
// opening it (#481), right after the rebuild and with every migration, and a release that knows only the migrations
// before its schema refuses it as newer (#479), not as another application's file and not at all.
func TestHostRebuildKeepsTheDatabaseAVmsctlOne(t *testing.T) {
	ctx := context.Background()
	for _, last := range []int{lastVersionWithReusedScanIDs, 0} {
		t.Run(fmt.Sprintf("up to %d", last), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.db")
			old, err := openStore(path, true, lastVersionWithReusedHostIDs)
			if err != nil {
				t.Fatal(err)
			}
			addHost(t, storeFixture(old), token(t, old, ScopeIngest, ""), "a")
			_ = old.Close()
			upgraded, err := openStore(path, false, last)
			if err != nil {
				t.Fatalf("the upgrade: %v", err)
			}
			_ = upgraded.Close()
			ro, err := OpenStoreReadOnly(path)
			if err != nil {
				t.Fatalf("OpenStoreReadOnly refused the rebuilt database: %v", err)
			}
			have, _ := ro.SchemaVersion()
			if have <= lastVersionWithReusedHostIDs || last > 0 && have != last {
				t.Errorf("schema %d after migrating up to %d", have, last)
			}
			for earlier := lastVersionWithReusedHostIDs; earlier < have; earlier++ {
				if _, err := ro.schemaVersionKnowing(ctx, earlier); !errors.Is(err, ErrSchemaNewer) {
					t.Errorf("a release that knows up to %d decided %v, want ErrSchemaNewer", earlier, err)
				}
			}
			_ = ro.Close()
			for name, open := range map[string]func(string, ...OpenOption) (*Store, error){"OpenExistingStore": OpenExistingStore, "OpenStore": OpenStore} {
				s, err := open(path)
				if err != nil {
					t.Errorf("%s refused the rebuilt database: %v", name, err)
					continue
				}
				_ = s.Close()
			}
		})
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
	if err := store.migrateTo(ctx, lastVersionWithReusedScanIDs); err != nil {
		t.Fatal(err)
	}
	t.Logf("rebuilt hosts of %d hosts, %d scans (%d rows with the derived ones, %d MiB) in %s", count(t, store, `SELECT count(*) FROM hosts`),
		count(t, store, `SELECT count(*) FROM scans`), rows, size>>20, time.Since(begin).Round(time.Millisecond))
	if seq := sequence(t, store, "hosts"); seq != highest {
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

// lastVersionWithReusedScanIDs is the schema of the releases whose scans table gave the IDs of a deleted host's scans to
// the next scans.
const lastVersionWithReusedScanIDs = 10

// maxScan is the highest scan ID, of one host or (0) of every host.
func maxScan(t *testing.T, store *Store, host int64) int64 {
	t.Helper()
	return int64(count(t, store, fmt.Sprintf(`SELECT coalesce(max(id), 0) FROM scans WHERE %d IN (0, host_row)`, host)))
}

// A database of an earlier release, with what its server writes, keeps every row, ID and relation through migration 0011;
// from then on no scan gets the ID of one deleted before or after the upgrade, and a link to a deleted scan
// does not open another.
func TestScanIDMarkKeepsEveryRowAndNeverReusesAnID(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	old, err := openStore(path, true, lastVersionWithReusedScanIDs)
	if err != nil {
		t.Fatal(err)
	}
	f, ingest := fillOldStore(t, old)
	// The host with the newest scans is deleted before the upgrade: with the old schema their IDs would go to the next
	// scans.
	gone := addHost(t, f, ingest, "gone")
	if code, out := post(t, f.srv, ingest, hostDoc(t, "gone", "second-gone", 1)); code != http.StatusCreated {
		t.Fatalf("second result of gone: %d %v", code, out)
	}
	goneScan := maxScan(t, old, gone)
	deleteHost(t, old, gone)
	if remaining := maxScan(t, old, 0); remaining >= goneScan-1 {
		t.Fatalf("the deleted scans %d and %d are not the highest (%d remains)", goneScan-1, goneScan, remaining)
	}
	before := dump(t, old)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	upgraded, err := openStore(path, true, lastVersionWithoutScanFacts)
	if err != nil {
		t.Fatal(err)
	}
	compareDumps(t, before, dump(t, upgraded))
	_ = upgraded.Close()

	// A newer release starts on the database.
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if on := count(t, store, `PRAGMA foreign_keys`); on != 1 {
		t.Error("foreign keys are off after the migration")
	}
	if n := count(t, store, `SELECT count(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Errorf("%d rows refer to missing rows", n)
	}
	if fi, err := os.Stat(path + "-wal"); err != nil || fi.Size() != 0 {
		t.Errorf("the write-ahead log was not emptied after the migration: %v %v", fi.Size(), err)
	}
	if mark := scanMark(t, store); mark != goneScan {
		t.Errorf("the scan mark is %d, want the ID of the newest scan deleted before the upgrade (%d)", mark, goneScan)
	}
	if _, _, err := store.VerifyAudit(ctx); err != nil {
		t.Errorf("the audit chain: %v", err)
	}
	if rep, err := store.VerifySignatures(ctx); err != nil || !rep.OK() || rep.Signed != 1 {
		t.Errorf("stored scans against the audit chain: %+v %v", rep, err)
	}

	// The control and check rows still belong to their scans: deleting the host with the newest scan deletes them.
	f = storeFixture(store)
	f.api = token(t, store, ScopeAPI, "")
	newest := maxScan(t, store, 0)
	var newestHost int64
	if err := store.db.QueryRow(`SELECT host_row FROM scans WHERE id = ?`, newest).Scan(&newestHost); err != nil {
		t.Fatal(err)
	}
	derived := count(t, store, fmt.Sprintf(`SELECT (SELECT count(*) FROM scan_controls WHERE scan_row = %d) + (SELECT count(*) FROM scan_checks WHERE scan_row = %d)`, newest, newest))
	if derived == 0 {
		t.Fatal("the newest scan has no control or check rows")
	}
	deleteHost(t, store, newestHost)
	for _, table := range []string{"scan_controls", "scan_checks"} {
		if n := count(t, store, `SELECT count(*) FROM `+table+` WHERE scan_row NOT IN (SELECT id FROM scans)`); n != 0 {
			t.Errorf("%d %s rows of deleted scans remain", n, table)
		}
	}
	// The next scan gets an ID above the scans deleted after and before the upgrade, and their links stay dead.
	next := maxScan(t, store, addHost(t, f, ingest, "new"))
	if next != goneScan+1 {
		t.Errorf("the next scan got ID %d, want %d (above %d deleted after and %d before the upgrade)", next, goneScan+1, newest, goneScan)
	}
	for _, id := range []int64{newest, goneScan} {
		if code, _ := f.get(t, f.api, "/api/v1/scans/"+itoa(id)); code != http.StatusNotFound {
			t.Errorf("the deleted scan %d answers %d", id, code)
		}
	}
	if code, _ := f.get(t, f.api, "/api/v1/scans/"+itoa(next)); code != http.StatusOK {
		t.Errorf("the new scan %d answers %d", next, code)
	}

	// Retention and backups work with the mark and its trigger, and a restored backup does not reuse IDs either.
	f.clock = testNow.Add(48 * time.Hour)
	if code, out := post(t, f.srv, ingest, hostDoc(t, "new", "second-new", 1)); code != http.StatusCreated {
		t.Fatalf("second result of new: %d %v", code, out)
	}
	store.now = func() time.Time { return testNow.Add(72 * time.Hour) }
	pruned, err := store.Prune(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if pruned == 0 {
		t.Error("nothing was pruned")
	}
	if hosts, scans := count(t, store, `SELECT count(*) FROM hosts`), count(t, store, `SELECT count(*) FROM scans`); hosts != scans {
		t.Errorf("%d hosts, %d scans after pruning, want each host's latest", hosts, scans)
	}
	if n := count(t, store, `SELECT count(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Errorf("%d rows refer to missing rows after pruning", n)
	}
	last := maxScan(t, store, 0)
	deleteHost(t, store, hostRow(t, store, "new"))
	backup := filepath.Join(t.TempDir(), "backup.db")
	if err := store.Backup(ctx, backup); err != nil {
		t.Fatal(err)
	}
	restored, err := OpenStore(backup)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if id := maxScan(t, restored, addHost(t, storeFixture(restored), ingest, "after-restore")); id != last+1 {
		t.Errorf("the restored database gave scan ID %d, want %d", id, last+1)
	}
}

// Every way the newest scans can be deleted: on a new database and on one of the old schema, the next scan gets a new ID.
// The old schema is checked too, to show what the test would catch.
func TestScanIDsAreNeverReused(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int // 0: every migration
		reused  bool
	}{
		{"old schema", lastVersionWithReusedScanIDs, true},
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
			// A retry of a result already stored takes no ID: the next scan gets the one after it.
			first := maxScan(t, store, a)
			if code, out := post(t, f.srv, ingest, hostDoc(t, "a", "first-a", 0)); code != http.StatusOK {
				t.Fatalf("retry: %d %v", code, out)
			}
			b := addHost(t, f, ingest, "b")
			if code, out := post(t, f.srv, ingest, hostDoc(t, "b", "second-b", 1)); code != http.StatusCreated {
				t.Fatalf("second result of b: %d %v", code, out)
			}
			newest := maxScan(t, store, b)
			if newest != first+2 {
				t.Errorf("after scan %d and a retry of it the next two scans got up to %d", first, newest)
			}
			deleteHost(t, store, b)
			if code, out := post(t, f.srv, ingest, hostDoc(t, "a", "second-a", 2)); code != http.StatusCreated {
				t.Fatalf("second result of a: %d %v", code, out)
			}
			if got := maxScan(t, store, a); (got <= newest) != tc.reused {
				t.Errorf("after deleting the scans up to %d the next scan got %d", newest, got)
			}
			// With every scan deleted, the next one still gets a new ID.
			newest = maxScan(t, store, 0)
			deleteHost(t, store, a)
			if got := maxScan(t, store, addHost(t, f, ingest, "c")); (got <= newest) != tc.reused {
				t.Errorf("after deleting every scan up to %d the next scan got %d", newest, got)
			}
		})
	}
}

// What still holds a scan ID in a database of the old schema, and the number of results received, each set where the scan
// mark starts.
func TestScanIDMarkStartsAboveEveryHeldScanID(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		hold func(t *testing.T, old *Store, f *apiFixture, ingest string) int64 // the ID the sequence must reach
	}{
		{"scans deleted after their IDs were given again", func(t *testing.T, old *Store, f *apiFixture, ingest string) int64 {
			// Two hosts in turn get the IDs after a's scan and are deleted: only the count of ingests remembers the
			// second.
			var highest int64
			for _, name := range []string{"b", "c"} {
				row := addHost(t, f, ingest, name)
				if code, out := post(t, f.srv, ingest, hostDoc(t, name, "second-"+name, 1)); code != http.StatusCreated {
					t.Fatalf("second result of %s: %d %v", name, code, out)
				}
				highest = max(highest, maxScan(t, old, row))
				deleteHost(t, old, row)
			}
			if received := int64(count(t, old, `SELECT count(*) FROM audit WHERE action = 'ingest'`)); received <= highest {
				t.Fatalf("%d results received, the highest ID was %d: nothing was reused", received, highest)
			}
			return int64(count(t, old, `SELECT count(*) FROM audit WHERE action = 'ingest'`))
		}},
		{"the webhook's cursor", func(t *testing.T, old *Store, _ *apiFixture, _ string) int64 {
			if err := old.setState(ctx, "scan-cursor", cursor(testNow.Format(stampLayout), 40)); err != nil {
				t.Fatal(err)
			}
			return 40
		}},
		{"the latest scan of a silent host", func(t *testing.T, old *Store, _ *apiFixture, _ string) int64 {
			q := quiet{host: 1, scan: 50, received: testNow.Format(stampLayout)}
			if err := old.setState(ctx, q.stateName(), q.stateValue()); err != nil {
				t.Fatal(err)
			}
			return 50
		}},
		{"a damaged cursor", func(t *testing.T, old *Store, _ *apiFixture, _ string) int64 {
			if err := old.setState(ctx, "scan-cursor", cursor(testNow.Format(stampLayout), 9223372036854775807)); err != nil {
				t.Fatal(err)
			}
			return int64(count(t, old, `SELECT count(*) FROM audit WHERE action = 'ingest'`))
		}},
		{"an agent job's answer", func(t *testing.T, old *Store, _ *apiFixture, _ string) int64 {
			if _, err := old.db.Exec(`INSERT INTO agent_jobs (host_row, profile, requested_by, created_at, state, scan_row) VALUES (1, 'kisa-2026', 1, ?, 'done', 60)`, testNow.Format(stampLayout)); err != nil {
				t.Fatal(err)
			}
			return 60
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "old.db")
			old, err := openStore(path, true, lastVersionWithReusedScanIDs)
			if err != nil {
				t.Fatal(err)
			}
			f := storeFixture(old)
			ingest := token(t, old, ScopeIngest, "")
			a := addHost(t, f, ingest, "a")
			want := tc.hold(t, old, f, ingest)
			if err := old.setState(ctx, "unrelated", "x|99"); err != nil { // not a scan ID
				t.Fatal(err)
			}
			_ = old.Close()
			store, err := OpenStore(path)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if mark := scanMark(t, store); mark != want {
				t.Errorf("the scan mark is %d, want %d", mark, want)
			}
			if code, out := post(t, storeFixture(store).srv, ingest, hostDoc(t, "a", "after", 3)); code != http.StatusCreated {
				t.Fatalf("result after the upgrade: %d %v", code, out)
			}
			if got := maxScan(t, store, a); got != want+1 {
				t.Errorf("the next scan got %d, want %d", got, want+1)
			}
		})
	}
}

// An insert that does not take its ID from the mark is refused when SQLite would give it an ID given before, and accepted
// (raising the mark) when the ID is above every ID given: the trigger keeps the mark whatever inserts the scan.
func TestScanInsertBelowTheMarkIsRefused(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	f := storeFixture(store)
	ingest := token(t, store, ScopeIngest, "")
	a := addHost(t, f, ingest, "a")
	b := addHost(t, f, ingest, "b")
	given := maxScan(t, store, b)
	deleteHost(t, store, b)
	insert := func(id string) error {
		_, err := store.db.Exec(`INSERT INTO scans (id, host_row, received_at, scan_id, started_at, schema_version, tool_version, digest, doc)
			VALUES (`+id+`, ?, ?, ?, ?, 1, 'x', 'd', x'00')`, a, testNow.Format(stampLayout), "raw-"+id, testNow.Format(stampLayout))
		return err
	}
	// No ID: SQLite gives the highest remaining plus one, the ID of b's scan.
	for _, id := range []string{"NULL", itoa(given)} {
		if err := insert(id); err == nil || !strings.Contains(err.Error(), "scan ID already given") {
			t.Errorf("an insert with ID %s was not refused: %v", id, err)
		}
	}
	if mark := scanMark(t, store); mark != given {
		t.Errorf("a refused insert moved the mark to %d, want %d", mark, given)
	}
	if err := insert(itoa(given + 5)); err != nil {
		t.Fatalf("an ID above the mark was refused: %v", err)
	}
	if mark := scanMark(t, store); mark != given+5 {
		t.Errorf("the mark is %d after an insert of %d", mark, given+5)
	}
	// The highest scan is the latest: an insert that names no ID gets one above the mark, and is accepted.
	if err := insert("NULL"); err != nil {
		t.Fatalf("an insert above the mark was refused: %v", err)
	}
	if mark := scanMark(t, store); mark != given+6 {
		t.Errorf("the mark is %d, want %d", mark, given+6)
	}
	if got := maxScan(t, store, addHost(t, f, ingest, "c")); got != given+7 {
		t.Errorf("ingest gave %d after the raw inserts, want %d", got, given+7)
	}
}

// TestLoadScanIDMark times migration 0011 on a database of the previous schema with the fleet of TestLoadReadAPI, and
// the ingest of that fleet before and after it. It does not run unless asked: it is a measurement.
//
//	VMSCTL_LOAD_HOSTS=2000 go test ./internal/server -run TestLoadScanIDMark -v -timeout 30m
func TestLoadScanIDMark(t *testing.T) {
	if os.Getenv("VMSCTL_LOAD_HOSTS") == "" {
		t.Skip("set VMSCTL_LOAD_HOSTS to measure")
	}
	hosts, scans := loadSize(t)
	t.Log("schema 10:")
	_, store := loadFleet(t, hosts, scans, lastVersionWithReusedScanIDs)
	ctx := context.Background()
	// The host with the newest scan is deleted, so the mark has to come from the audit.
	newest := maxScan(t, store, 0)
	var host int64
	if err := store.db.QueryRow(`SELECT host_row FROM scans WHERE id = ?`, newest).Scan(&host); err != nil {
		t.Fatal(err)
	}
	deleteHost(t, store, host)
	size := count(t, store, `SELECT page_count * page_size FROM pragma_page_count, pragma_page_size`)
	// The runner checks the foreign keys before and after every migration: most of the time, as the statements copy nothing.
	begin := time.Now()
	_ = count(t, store, `SELECT count(*) FROM pragma_foreign_key_check`)
	check := time.Since(begin)
	begin = time.Now()
	if err := store.migrateTo(ctx, lastVersionWithoutScanFacts); err != nil {
		t.Fatal(err)
	}
	t.Logf("migration 0011 on %d scans (%d MiB) took %s; one foreign key check takes %s", count(t, store, `SELECT count(*) FROM scans`), size>>20,
		time.Since(begin).Round(time.Millisecond), check.Round(time.Millisecond))
	if mark := scanMark(t, store); mark != newest {
		t.Errorf("the scan mark is %d, want %d", mark, newest)
	}
	t.Log("schema 11:")
	loadFleet(t, hosts, scans, lastVersionWithoutScanFacts)
}

// The rebuild of credentials for the admin scope keeps every token, session and row of a v1.1.1 database: what a token may do does not
// change, and a revoked or expired one stays so.
func TestAdminScopeRebuildKeepsEveryToken(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "old.db")
	old, err := openStore(path, true, lastVersionWithoutScanFacts)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := fillOldStore(t, old)
	if _, err := old.db.Exec(`INSERT INTO credentials (kind, scope, name, prefix, hash, created_at) VALUES ('token', 'admin', 'x', 'x', 'x', 'x')`); err == nil {
		t.Fatal("the old schema takes an admin token: nothing to migrate")
	}
	type made struct {
		name, scope, token, session string
		id                          int64
		good                        bool
	}
	var all []made
	for _, scope := range []string{ScopeIngest, ScopeAPI, ScopeOperator} {
		for _, kind := range []string{"good", "revoked", "expired"} {
			life := time.Duration(0)
			if kind == "expired" {
				life = time.Hour
			}
			tok, id, err := old.CreateCredential(ctx, scope, kind+" "+scope, "", life)
			if err != nil {
				t.Fatal(err)
			}
			m := made{name: kind + " " + scope, scope: scope, token: tok, id: id, good: kind == "good"}
			if scope != ScopeIngest {
				if m.session, err = old.CreateSession(ctx, id); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "revoked" {
				if ok, err := old.RevokeCredential(ctx, id); !ok || err != nil {
					t.Fatal(ok, err)
				}
			}
			all = append(all, m)
		}
	}
	f.clock = f.clock.Add(2 * time.Hour) // the short ones are over, and a session is not idle yet
	before := dump(t, old, "credentials")
	_, hash, err := old.VerifyAudit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = old.Close()

	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	after := dump(t, store, "credentials")
	for _, key := range []string{"columns credentials", "rows credentials", "schema table sessions", "rows sessions", "schema index sessions_by_credential", "schema index sessions_by_seen", "rows audit", "rows agent_jobs"} {
		if before[key] == "" || after[key] != before[key] {
			t.Errorf("%s changed:\nbefore %s\nafter  %s", key, before[key], after[key])
		}
	}
	if _, now, err := store.VerifyAudit(ctx); err != nil || now != hash {
		t.Errorf("the audit chain ends in %s, was %s: %v", now, hash, err)
	}
	if n := count(t, store, `SELECT count(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Errorf("%d rows refer to missing rows", n)
	}
	store.now = func() time.Time { return f.clock }
	for _, m := range all {
		for _, want := range []string{ScopeIngest, ScopeAPI, ScopeOperator, ScopeAdmin} {
			may := m.good && (m.scope == want || m.scope == ScopeOperator && want == ScopeAPI)
			if c, err := store.Authenticate(ctx, m.token, want); (err == nil) != may || (may && c.ID != m.id) {
				t.Errorf("the %s token as %s: %+v %v", m.name, want, c, err)
			}
		}
		if m.session != "" {
			if c, err := store.AuthenticateSession(ctx, m.session); (err == nil) != m.good || (m.good && (c.ID != m.id || c.Scope != m.scope)) {
				t.Errorf("the session of the %s token: %+v %v", m.name, c, err)
			}
		}
	}
	// A session still ends with its token's row, and new tokens go on after the old ones.
	tok, id, err := store.CreateCredential(ctx, ScopeAdmin, "admin", "", 0)
	if err != nil || id != all[len(all)-1].id+1 {
		t.Fatalf("an admin token: %d %v", id, err)
	}
	if _, err := store.Authenticate(ctx, tok, ScopeAdmin); err != nil {
		t.Error(err)
	}
	if _, err := store.db.Exec(`DELETE FROM credentials WHERE id = ?`, all[3].id); err != nil {
		t.Fatal(err)
	}
	if n := count(t, store, fmt.Sprintf(`SELECT count(*) FROM sessions WHERE credential_id = %d`, all[3].id)); n != 0 {
		t.Errorf("%d sessions of a token that is gone", n)
	}
}
