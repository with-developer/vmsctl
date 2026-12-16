package cli

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// latestSchema is the highest migration version in internal/server/migrations.
func latestSchema(t *testing.T) int {
	t.Helper()
	latest := 0
	for _, name := range migrationFiles(t) {
		latest = max(latest, migrationNumber(t, name))
	}
	return latest
}

func migrationFiles(t *testing.T) []string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join("..", "server", "migrations", "*.sql"))
	if err != nil || len(names) == 0 {
		t.Fatalf("no migrations: %v", err)
	}
	sort.Strings(names)
	return names
}

func migrationNumber(t *testing.T, path string) int {
	t.Helper()
	digits, _, _ := strings.Cut(filepath.Base(path), "_")
	n, err := strconv.Atoi(digits)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return n
}

// schemaDB makes the database of a server whose release had the migrations up to version last, as that release left
// it (in WAL mode, private), holding a host, a scan, a token and an audit row.
func schemaDB(t *testing.T, path string, last int) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`)
	for _, name := range migrationFiles(t) {
		v := migrationNumber(t, name)
		if v > last {
			break
		}
		body, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, stmt := range strings.Split(string(body), "\n;;\n") {
			if strings.TrimSpace(stmt) != "" {
				exec(stmt)
			}
		}
		exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, '2026-11-01T00:00:00.000000000Z')`, v)
	}
	exec(`INSERT INTO hosts (id, name, host_id, created_at, last_scan_at) VALUES (1, 'web-01', 'aaaa', '2026-11-01T00:00:00Z', '2026-11-02T00:00:00Z')`)
	exec(`INSERT INTO scans (id, host_row, received_at, scan_id, started_at, schema_version, tool_version, digest, doc) VALUES (1, 1, '2026-11-02T00:00:00Z', 'scan-1', '2026-11-02T00:00:00Z', 1, '0.50.0', 'sha256:00', x'00')`)
	exec(`INSERT INTO credentials (id, kind, scope, name, prefix, hash, created_at) VALUES (1, 'token', 'ingest', 'web-01', 'hlt_ing_abcd', 'h1', '2026-11-01T00:00:00Z')`)
	exec(`INSERT INTO audit (seq, at, remote, action, detail, prev_hash, hash) VALUES (1, '2026-11-01T00:00:00Z', 'cli', 'token', 'created', '', '')`)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
}

// dbContents is the schema version, the schema and every row of a database, as text. It reads the file through a
// connection that cannot change it.
func dbContents(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=query_only(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var b strings.Builder
	var version int
	if err := db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	fmt.Fprintf(&b, "schema version %d\n", version)
	rs, err := db.Query(`SELECT type, name, coalesce(sql, '') FROM sqlite_master ORDER BY type, name`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rs.Next() {
		var typ, name, sqlText string
		if err := rs.Scan(&typ, &name, &sqlText); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s %s: %s\n", typ, name, sqlText)
		if typ == "table" {
			tables = append(tables, name)
		}
	}
	_ = rs.Close()
	for _, table := range tables {
		rows, err := db.Query(`SELECT * FROM "` + table + `" ORDER BY rowid`)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%s %v\n", table, vals)
		}
		_ = rows.Close()
	}
	return b.String()
}

// The commands that only read (#477) open an older database as it is: none migrates it or writes to it, a backup is a
// copy of the older schema (which the release being replaced can still open), and what can be read is shown. A
// server of this version still migrates both afterwards.
func TestServerReadCommandsLeaveAnOlderDatabase(t *testing.T) {
	latest := latestSchema(t)
	old := latest - 1
	dir := t.TempDir()
	db := filepath.Join(dir, "old.db")
	schemaDB(t, db, old)
	before := dbContents(t, db)
	if !strings.HasPrefix(before, fmt.Sprintf("schema version %d\n", old)) {
		t.Fatalf("fixture: %q", before[:40])
	}
	srv := func(args ...string) (int, string, string) {
		return run(t.Context(), t, append([]string{"server", "--db", db}, args...)...)
	}
	notice := fmt.Sprintf("has schema version %d, older than this vmsctl's %d: it is read as it is, not migrated", old, latest)

	code, out, stderr := srv("stats")
	if code != ExitOK || !strings.Contains(out, "hosts: 1\nscans: 1 (2026-11-02T00:00:00Z to 2026-11-02T00:00:00Z)\nactive tokens: 1") || !strings.Contains(stderr, notice) {
		t.Errorf("stats: %d %q %q", code, out, stderr)
	}
	copyPath := filepath.Join(dir, "copy.db")
	if code, out, stderr := srv("backup", copyPath); code != ExitOK || !strings.Contains(out, "backup written") || !strings.Contains(stderr, notice) {
		t.Fatalf("backup: %d %q %q", code, out, stderr)
	}
	if code, out, _ := srv("token", "list"); code != ExitOK || !strings.Contains(out, "web-01") {
		t.Errorf("token list: %d %q", code, out)
	}
	// The host list reads columns that a recent migration added: it either lists the host or says to upgrade first.
	code, out, stderr = srv("host", "list")
	listed := code == ExitOK && strings.Contains(out, "aaaa")
	upgrade := code == ExitError && strings.Contains(stderr, "upgrade the server first")
	if !listed && !upgrade {
		t.Errorf("host list: %d %q %q", code, out, stderr)
	}
	srv("verify") // its verdict on the made-up audit row does not matter here, only that it changes nothing

	if after := dbContents(t, db); after != before {
		t.Errorf("the database changed:\nbefore %s\nafter %s", before, after)
	}
	if got := dbContents(t, copyPath); got != before {
		t.Errorf("the backup is not a copy of the older database:\nwant %s\ngot %s", before, got)
	}
	if fi, err := os.Stat(copyPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("backup mode: %v %v", fi, err)
	}

	// A command that writes still migrates, as the server does.
	if code, _, stderr := srv("token", "revoke", "1"); code != ExitOK {
		t.Fatalf("revoke: %d %q", code, stderr)
	}
	if got := dbContents(t, db); !strings.HasPrefix(got, fmt.Sprintf("schema version %d\n", latest)) {
		t.Errorf("a command that writes did not migrate: %q", got[:40])
	}
}

// What an older database does not have yet is not shown as a bare SQL error: the command says to upgrade the server
// first, exits 2, and leaves the database as it was.
func TestServerReadCommandsSayToUpgradeFirst(t *testing.T) {
	db := filepath.Join(t.TempDir(), "old.db")
	schemaDB(t, db, 6) // before 0007_host_info: the host list reads columns it adds
	before := dbContents(t, db)
	code, out, stderr := run(t.Context(), t, "server", "host", "list", "--db", db)
	if code != ExitError || out != "" || !strings.Contains(stderr, "no such column") || !strings.Contains(stderr, "the database has schema version 6") || !strings.Contains(stderr, "upgrade the server first") {
		t.Errorf("%d %q %q", code, out, stderr)
	}
	if after := dbContents(t, db); after != before {
		t.Errorf("the database changed:\nbefore %s\nafter %s", before, after)
	}
}

// A database a newer vmsctl migrated is refused by the commands that only read, with exit 2, and left as it is; a
// file that is not a server's database is refused as such.
func TestServerReadCommandsRefuseANewerSchema(t *testing.T) {
	latest := latestSchema(t)
	commands := [][]string{{"stats"}, {"backup", "copy.db"}, {"token", "list"}, {"host", "list"}, {"verify"}}
	for _, args := range commands {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			dir := t.TempDir()
			db := filepath.Join(dir, "new.db")
			schemaDB(t, db, latest)
			raw, err := sql.Open("sqlite", "file:"+db)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := raw.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, '2027-01-01T00:00:00.000000000Z')`, latest+1); err != nil {
				t.Fatal(err)
			}
			_ = raw.Close()
			before := dbContents(t, db)
			t.Chdir(dir) // after schemaDB, which reads the migrations by a relative path
			code, out, stderr := run(t.Context(), t, append(append([]string{"server"}, args...), "--db", db)...)
			want := fmt.Sprintf("its schema version is %d, and this vmsctl knows up to %d: a newer vmsctl migrated it, so use that version", latest+1, latest)
			if code != ExitError || out != "" || !strings.Contains(stderr, want) {
				t.Errorf("%d %q %q", code, out, stderr)
			}
			if after := dbContents(t, db); after != before {
				t.Errorf("the database changed:\nbefore %s\nafter %s", before, after)
			}
			if _, err := os.Stat("copy.db"); !os.IsNotExist(err) {
				t.Errorf("a backup was written: %v", err)
			}
		})
	}

	other := filepath.Join(t.TempDir(), "other.db")
	raw, err := sql.Open("sqlite", "file:"+other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE notes (body TEXT)`); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()
	if err := os.Chmod(other, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := run(t.Context(), t, "server", "stats", "--db", other)
	if code != ExitError || !strings.Contains(stderr, "not a vmsctl server database") {
		t.Errorf("another database: %d %q", code, stderr)
	}
	var n int
	raw, _ = sql.Open("sqlite", "file:"+other+"?_pragma=query_only(1)")
	defer raw.Close()
	if err := raw.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = 'schema_migrations'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the other database was given a schema_migrations table: %d %v", n, err)
	}
}

// A database a newer vmsctl migrated is refused by "server run" and by the commands that change the database (#479),
// with exit 2 and the message the commands that only read give, before anything is written: going back to an earlier
// release must not have it write to tables it does not know.
func TestServerWriteCommandsRefuseANewerSchema(t *testing.T) {
	latest := latestSchema(t)
	commands := [][]string{
		{"run", "--listen", "127.0.0.1:0", "--plain-http"},
		{"token", "create", "--name", "web-02", "--host", "web-02"},
		{"token", "revoke", "1"},
		{"prune", "--older-than", "1h"},
		{"host", "delete", "1", "--yes"},
		{"host", "reset-key", "1"},
	}
	for _, args := range commands {
		t.Run(strings.Join(args[:2], " "), func(t *testing.T) {
			dir := t.TempDir()
			db := filepath.Join(dir, "new.db")
			schemaDB(t, db, latest)
			raw, err := sql.Open("sqlite", "file:"+db)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := raw.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, '2027-01-01T00:00:00.000000000Z')`, latest+1); err != nil {
				t.Fatal(err)
			}
			_ = raw.Close()
			before := dbContents(t, db)
			// A server that started anyway is stopped here, so that the test fails instead of hanging.
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			code, out, stderr := run(ctx, t, append(append([]string{"server"}, args...), "--db", db)...)
			want := fmt.Sprintf("its schema version is %d, and this vmsctl knows up to %d: a newer vmsctl migrated it, so use that version", latest+1, latest)
			if code != ExitError || out != "" || !strings.Contains(stderr, want) {
				t.Errorf("%d %q %q", code, out, stderr)
			}
			if after := dbContents(t, db); after != before {
				t.Errorf("the database changed:\nbefore %s\nafter %s", before, after)
			}
		})
	}
}
