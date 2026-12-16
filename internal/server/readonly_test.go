package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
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
