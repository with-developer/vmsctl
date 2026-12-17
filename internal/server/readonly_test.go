package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A store opened with OpenStoreReadOnly refuses every change, also after a backup (which lifts query_only for its one
// statement), and knows the schema version of the database.
func TestOpenStoreReadOnlyRefusesWrites(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "s.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	ro, err := OpenStoreReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	known, err := knownSchema()
	if err != nil {
		t.Fatal(err)
	}
	if have, k := ro.SchemaVersion(); have != known || k != known {
		t.Errorf("schema version %d of %d, want %d", have, k, known)
	}
	write := func() error {
		_, err := ro.db.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (1000, 'x')`)
		return err
	}
	if write() == nil {
		t.Fatal("a write went through")
	}
	if err := ro.Backup(ctx, filepath.Join(dir, "copy.db")); err != nil {
		t.Fatal(err)
	}
	if write() == nil {
		t.Error("a write went through after a backup")
	}
	if _, err := ro.Stats(ctx); err != nil {
		t.Errorf("stats: %v", err)
	}
}

// A database migrated past what this vmsctl knows is refused with ErrSchemaNewer, by OpenStoreReadOnly and OpenStore;
// an in-memory one has nothing to read.
func TestOpenStoreReadOnlyRefusesANewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	known, _ := knownSchema()
	if _, err := s.db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, 'x')`, known+1); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if _, err := OpenStoreReadOnly(path); !errors.Is(err, ErrSchemaNewer) {
		t.Errorf("err = %v", err)
	}
	// Opening it to migrate refuses it too (#479; the command tests check that nothing is written).
	if _, err := OpenStore(path); !errors.Is(err, ErrSchemaNewer) {
		t.Errorf("OpenStore: err = %v", err)
	}
	if _, err := OpenStoreReadOnly(":memory:"); err == nil {
		t.Error("an in-memory database was opened")
	}
}

// OpenStore leaves a newer database byte for byte as it was, also one in rollback-journal mode (a restored backup):
// the journal mode is set only after the check. A database it opens is put in WAL mode, also one in rollback mode.
func TestOpenStoreLeavesANewerDatabase(t *testing.T) {
	dir := t.TempDir()
	rollback := func(name string, version int) string {
		t.Helper()
		path := filepath.Join(dir, name)
		raw, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(DELETE)")
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
			t.Fatal(err)
		}
		if version > 0 {
			if _, err := raw.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, 'x')`, version); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	journal := func(path string) string {
		t.Helper()
		raw, err := sql.Open("sqlite", "file:"+path+"?_pragma=query_only(1)")
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		var mode string
		if err := raw.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
			t.Fatal(err)
		}
		return mode
	}

	known, _ := knownSchema()
	newer := rollback("newer.db", known+1)
	before, err := os.ReadFile(newer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(newer); !errors.Is(err, ErrSchemaNewer) {
		t.Fatalf("err = %v", err)
	}
	if after, _ := os.ReadFile(newer); !bytes.Equal(after, before) {
		t.Error("the newer database was written to")
	}
	if mode := journal(newer); mode != "delete" {
		t.Errorf("journal mode of the newer database: %s", mode)
	}

	for _, path := range []string{rollback("empty.db", 0), filepath.Join(dir, "new.db")} {
		s, err := OpenStore(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		_ = s.Close()
		if mode := journal(path); mode != "wal" {
			t.Errorf("%s: journal mode %s", path, mode)
		}
	}
}

// OpenExistingStore opens a vmsctl server database and migrates it, and makes nothing (#481): a file that is not there
// is not created, and one that is not a vmsctl server database, even an empty one, is refused and left as it is.
// OpenStore makes a database in an empty file, and refuses one that holds another application's tables.
func TestOpenExistingStore(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.db")
	if _, err := OpenExistingStore(missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: err = %v", err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("a file was made: %v", err)
	}
	if _, err := OpenExistingStore(":memory:"); err == nil {
		t.Error("an in-memory database was opened")
	}

	empty := filepath.Join(dir, "empty.db")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExistingStore(empty); err == nil || !strings.Contains(err.Error(), `not a vmsctl server database (it has no schema_migrations table: only "vmsctl server run" and "vmsctl server token create" make a database)`) {
		t.Errorf("empty: err = %v", err)
	}
	if fi, err := os.Stat(empty); err != nil || fi.Size() != 0 {
		t.Errorf("the empty file was written to: %v %v", fi, err)
	}
	s, err := OpenStore(empty)
	if err != nil || !s.Made() {
		t.Fatalf("OpenStore of an empty file: %v %v", s, err)
	}
	_ = s.Close()
	s, err = OpenExistingStore(empty)
	if err != nil || s.Made() {
		t.Fatalf("the database OpenStore made: %v %v", s, err)
	}
	_ = s.Close()

	other := filepath.Join(dir, "other.db")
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
	before, err := os.ReadFile(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(other); err == nil || !strings.Contains(err.Error(), "not a vmsctl server database (it has no schema_migrations table, and it is not empty") {
		t.Errorf("OpenStore of another database: err = %v", err)
	}
	if _, err := OpenExistingStore(other); err == nil || !strings.Contains(err.Error(), "not a vmsctl server database") {
		t.Errorf("OpenExistingStore of another database: err = %v", err)
	}
	if after, _ := os.ReadFile(other); !bytes.Equal(after, before) {
		t.Error("the other database was written to")
	}
}
