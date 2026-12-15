package server

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// File names that mean something in a SQLite URI or in the driver's DSN: ? starts the query, # the fragment, % an
// escape, and a name that starts with file: is itself a URI. Each must open exactly the file named.
var awkwardNames = []string{
	"a?b.db",
	"a?mode=memory.db",
	"a#b.db",
	"a%3Fb.db",
	"a%zz.db",
	"100%.db",
	"with space.db",
	"서버.db",
	"file:x.db",
	"FILE:x?y#z.db",
	"a&b=c.db",
}

// onlyFile fails unless dir holds the file name and nothing else but its -wal and -shm files.
func onlyFile(t *testing.T, dir, name string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	found := false
	for _, e := range entries {
		names = append(names, e.Name())
		switch e.Name() {
		case name:
			found = true
		case name + "-wal", name + "-shm", name + "-journal":
		default:
			t.Errorf("%q: another file was made: %q", name, e.Name())
		}
	}
	sort.Strings(names)
	if !found {
		t.Errorf("%q was not made; the directory holds %q", name, names)
	}
}

// writeAndReopen writes to the database at path, closes it, opens it again and checks that the write is there.
func writeAndReopen(t *testing.T, path string) {
	t.Helper()
	ctx := context.Background()
	s, err := OpenStore(path)
	if err != nil {
		t.Fatalf("open %q: %v", path, err)
	}
	if err := s.Audit(ctx, 0, "test", "test", "written"); err != nil {
		t.Fatalf("write %q: %v", path, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenStore(path)
	if err != nil {
		t.Fatalf("reopen %q: %v", path, err)
	}
	defer s.Close()
	if n := count(t, s, `SELECT COUNT(*) FROM audit WHERE detail = 'written'`); n != 1 {
		t.Errorf("%q: %d audit rows after reopening, want 1: another database was opened", path, n)
	}
}

func TestOpenStoreOpensExactlyTheNamedFile(t *testing.T) {
	for _, name := range awkwardNames {
		t.Run("relative/"+name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			writeAndReopen(t, name)
			onlyFile(t, dir, name)
		})
		t.Run("absolute/"+name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(t.TempDir()) // a stray relative file would land elsewhere, not in dir
			writeAndReopen(t, filepath.Join(dir, name))
			onlyFile(t, dir, name)
		})
	}
	// A path that starts with // would be read as a URI authority.
	t.Run("double slash", func(t *testing.T) {
		dir := t.TempDir()
		writeAndReopen(t, "/"+filepath.Join(dir, "x?y.db"))
		onlyFile(t, dir, "x?y.db")
	})
}

func TestBackupWritesExactlyTheNamedFile(t *testing.T) {
	f := newAPIFixture(t)
	ctx := context.Background()
	want := count(t, f.store, `SELECT COUNT(*) FROM scans`)
	for _, name := range awkwardNames {
		for _, kind := range []string{"relative", "absolute"} {
			t.Run(kind+"/"+name, func(t *testing.T) {
				dir := t.TempDir()
				t.Chdir(dir)
				path := name
				if kind == "absolute" {
					t.Chdir(t.TempDir())
					path = filepath.Join(dir, name)
				}
				if err := f.store.Backup(ctx, path); err != nil {
					t.Fatalf("backup to %q: %v", path, err)
				}
				onlyFile(t, dir, name)
				fi, err := os.Stat(path)
				if err != nil || fi.Size() == 0 {
					t.Fatalf("%q: %v, %v: the copy went elsewhere", path, fi, err)
				}
				copyStore, err := OpenStore(path)
				if err != nil {
					t.Fatal(err)
				}
				defer copyStore.Close()
				if got := count(t, copyStore, `SELECT COUNT(*) FROM scans`); got != want || want == 0 {
					t.Errorf("%d scans in the copy, want %d", got, want)
				}
			})
		}
	}
}

// The in-memory database used by tests and "server demo" stays in memory.
func TestOpenStoreMemoryMakesNoFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	s, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Audit(context.Background(), 0, "test", "test", "written"); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".") {
			t.Errorf(":memory: made the file %q", e.Name())
		}
	}
}
