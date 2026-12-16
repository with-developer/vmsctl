package server

import (
	"context"
	"errors"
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

// A database migrated past what this vmsctl knows is refused with ErrSchemaNewer; an in-memory one has nothing to read.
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
	if _, err := OpenStoreReadOnly(":memory:"); err == nil {
		t.Error("an in-memory database was opened")
	}
}
