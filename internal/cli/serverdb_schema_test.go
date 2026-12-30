package cli

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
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
		rows, err := db.Query(`SELECT * FROM "` + table + `" ORDER BY 1`) // not rowid: scan_profiles has none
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
	t.Parallel()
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
	// The host list counts nothing, so it does not need the tables a later migration added for that.
	if code, out, stderr := srv("host", "list"); code != ExitOK || !strings.Contains(out, "aaaa") {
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

	// A command that writes still migrates, as the server does, and says so when it has to read the stored results.
	if code, _, stderr := srv("token", "revoke", "1"); code != ExitOK || !strings.Contains(stderr, fmt.Sprintf("upgrading %s: reading its 1 stored results", db)) {
		t.Fatalf("revoke: %d %q", code, stderr)
	}
	if got := dbContents(t, db); !strings.HasPrefix(got, fmt.Sprintf("schema version %d\n", latest)) {
		t.Errorf("a command that writes did not migrate: %q", got[:40])
	}
	if code, _, stderr := srv("token", "revoke", "1"); code == ExitOK || strings.Contains(stderr, "upgrading") {
		t.Errorf("a second command that writes: %d %q", code, stderr)
	}
}

// What an older database does not have yet is not shown as a bare SQL error: the command says to upgrade the server
// first, exits 2, and leaves the database as it was.
func TestServerReadCommandsSayToUpgradeFirst(t *testing.T) {
	t.Parallel()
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
	// Not parallel: it changes the working directory.
	latest := latestSchema(t)
	commands := [][]string{{"stats"}, {"backup", "copy.db"}, {"token", "list"}, {"host", "list"}, {"waiver", "list"}, {"verify"}}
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
	t.Parallel()
	latest := latestSchema(t)
	commands := [][]string{
		{"run", "--listen", "127.0.0.1:0", "--plain-http"},
		{"token", "create", "--name", "web-02", "--host", "web-02"},
		{"token", "revoke", "1"},
		{"prune", "--older-than", "1h"},
		{"host", "delete", "1", "--yes"},
		{"host", "reset-key", "1"},
		{"waiver", "add", "--host", "1", "--profile", "kisa-2026", "--control", "U-01", "--reason", "x", "--expires", "2027-01-01"},
		{"waiver", "revoke", "1", "--reason", "x"},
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
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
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

// Every server command that opens the database, by what it finds at --db (#481): only "server run" and "server token
// create" make a database, in a file that is not there or holds nothing yet; a file another application keeps, or an
// empty one where a command expects the server's database, is refused with exit 2 and left as it is, byte for byte.
func TestServerCommandsRefuseAnotherDatabase(t *testing.T) {
	t.Parallel()
	const (
		makes   = iota // "server run" and "server token create"
		changes        // the commands that change the database
		reads          // the commands that only read it
	)
	commands := []struct {
		args []string
		kind int
	}{
		{[]string{"run", "--listen", "127.0.0.1:0", "--plain-http"}, makes},
		{[]string{"token", "create", "--name", "web-02", "--host", "web-02"}, makes},
		{[]string{"token", "revoke", "1"}, changes},
		{[]string{"prune", "--older-than", "1h"}, changes},
		{[]string{"host", "delete", "1", "--yes"}, changes},
		{[]string{"host", "reset-key", "1"}, changes},
		{[]string{"waiver", "add", "--host", "1", "--profile", "kisa-2026", "--control", "U-01", "--reason", "x", "--expires", "2027-01-01"}, changes},
		{[]string{"waiver", "revoke", "1", "--reason", "x"}, changes},
		{[]string{"stats"}, reads},
		{[]string{"backup", "copy.db"}, reads},
		{[]string{"token", "list"}, reads},
		{[]string{"host", "list"}, reads},
		{[]string{"waiver", "list"}, reads},
		{[]string{"verify"}, reads},
	}
	sqliteFile := func(t *testing.T, path string, stmts ...string) {
		t.Helper()
		raw, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		for _, q := range stmts {
			if _, err := raw.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	const notVmsctl = "not a vmsctl server database"
	files := []struct {
		name string
		make func(t *testing.T, path string) // nil: no file
		// refused is the message of the commands that refuse the file, by kind of command; "" means it is opened.
		refused [3]string
	}{
		{"missing", nil, [3]string{"", "no database at", "no database at"}},
		{"empty file", func(t *testing.T, path string) {
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, [3]string{"", notVmsctl, notVmsctl}},
		{"empty SQLite database", func(t *testing.T, path string) {
			sqliteFile(t, path, `PRAGMA user_version = 7`)
		}, [3]string{"", notVmsctl, notVmsctl}},
		{"first migration not done", func(t *testing.T, path string) {
			sqliteFile(t, path, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`)
		}, [3]string{"", notVmsctl, notVmsctl}},
		{"another application's database", func(t *testing.T, path string) {
			sqliteFile(t, path, `CREATE TABLE notes (body TEXT)`, `INSERT INTO notes VALUES ('keep me')`)
		}, [3]string{notVmsctl, notVmsctl, notVmsctl}},
		{"another application's database with an empty schema_migrations", func(t *testing.T, path string) {
			sqliteFile(t, path, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`, `CREATE TABLE notes (body TEXT)`)
		}, [3]string{notVmsctl, notVmsctl, notVmsctl}},
		{"another migration tool's schema_migrations", func(t *testing.T, path string) {
			sqliteFile(t, path, `CREATE TABLE schema_migrations (version TEXT PRIMARY KEY)`, `INSERT INTO schema_migrations VALUES ('20230101120000')`, `CREATE TABLE notes (body TEXT)`)
		}, [3]string{notVmsctl, notVmsctl, notVmsctl}},
		{"another application's schema_migrations like vmsctl's", func(t *testing.T, path string) {
			sqliteFile(t, path, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`, `INSERT INTO schema_migrations VALUES (3, 'x')`, `CREATE TABLE notes (body TEXT)`)
		}, [3]string{notVmsctl, notVmsctl, notVmsctl}},
		{"vmsctl database", func(t *testing.T, path string) { schemaDB(t, path, latestSchema(t)) }, [3]string{}},
	}
	for _, f := range files {
		for _, c := range commands {
			t.Run(f.name+"/"+strings.Join(c.args[:min(2, len(c.args))], " "), func(t *testing.T) {
				dir := t.TempDir()
				db := filepath.Join(dir, "server.db")
				if f.make != nil {
					f.make(t, db)
					if err := os.Chmod(db, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				before, _ := os.ReadFile(db)
				args := append([]string{"server"}, c.args...)
				if args[1] == "backup" {
					args[2] = filepath.Join(dir, "copy.db")
				}
				// "server run" serves until the context ends: it ends once the server says it listens.
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				var outBuf, errBuf bytes.Buffer
				code := Execute(ctx, append(args, "--db", db), &cancelOnWrite{w: &outBuf, mark: "listening on", cancel: cancel}, &errBuf)
				out, stderr := outBuf.String(), errBuf.String()

				if want := f.refused[c.kind]; want != "" {
					if code != ExitError || out != "" || !strings.Contains(stderr, want) {
						t.Errorf("not refused: %d %q %q", code, out, stderr)
					}
					after, err := os.ReadFile(db)
					switch {
					case f.make == nil && !os.IsNotExist(err):
						t.Errorf("a database was made: %v", err)
					case f.make != nil && !bytes.Equal(after, before):
						t.Errorf("the file changed: %d bytes before, %d after (%v)", len(before), len(after), err)
					}
					for _, suffix := range []string{"-wal", "-shm", "-journal"} {
						if _, err := os.Stat(db + suffix); !os.IsNotExist(err) {
							t.Errorf("%s left behind: %v", suffix, err)
						}
					}
					if _, err := os.Stat(filepath.Join(dir, "copy.db")); !os.IsNotExist(err) {
						t.Errorf("a backup was written: %v", err)
					}
					return
				}
				if strings.Contains(stderr, notVmsctl) || strings.Contains(stderr, "no database at") {
					t.Fatalf("refused: %d %q %q", code, out, stderr)
				}
				if made := strings.Contains(stderr, "made a new database"); made != (c.kind == makes && f.name != "vmsctl database") {
					t.Errorf("notice of a new database: %v, %q", made, stderr)
				}
				switch {
				case c.args[0] == "run":
					if (code != ExitOK && code != ExitInterrupted) || !strings.Contains(out, "listening on") {
						t.Errorf("the server did not start: %d %q %q", code, out, stderr)
					}
				case c.args[0] == "verify": // its verdict on the made-up audit row of schemaDB does not matter here
				case c.args[0] == "host" && c.args[1] == "reset-key" && strings.Contains(stderr, "host 1 has no registered key"): // the host of schemaDB has none
				case c.args[0] == "waiver" && (strings.Contains(stderr, "has no control \"U-01\"") || strings.Contains(stderr, "no waiver 1")): // nor a control or a waiver
				case code != ExitOK:
					t.Errorf("%d %q %q", code, out, stderr)
				}
			})
		}
	}
}

// cancelOnWrite is a writer that calls cancel once what was written holds mark.
type cancelOnWrite struct {
	mu     sync.Mutex
	w      *bytes.Buffer
	mark   string
	cancel func()
}

func (c *cancelOnWrite) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, err := c.w.Write(p)
	if strings.Contains(c.w.String(), c.mark) {
		c.cancel()
	}
	return n, err
}
