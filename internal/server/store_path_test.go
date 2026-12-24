package server

import (
	"context"
	"errors"
	"io/fs"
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

func TestOldTarget(t *testing.T) {
	for path, want := range map[string]string{
		"fleet.db":          "",
		"a?b.db":            "a",
		"/srv/a#b.db":       "/srv/a",
		"fleet%201.db":      "fleet 1.db",
		"a%3Fb.db":          "a?b.db",
		"100%.db":           "",
		"a%zz.db":           "",
		"a%00b.db":          "",
		"?x.db":             "",
		"//srv/a?b.db":      "",
		"file:x.db":         "",
		"data/x%41?mode=ro": "data/xA",
	} {
		if got := oldTarget(path); got != want {
			t.Errorf("oldTarget(%q) = %q, want %q", path, got, want)
		}
	}
}

// A server set up with an older vmsctl and --db 'fleet?.db' has its data in "fleet" and an empty "fleet?.db": opening
// the empty file would show an empty fleet, so it is refused with both names.
func TestOpenStoreRefusesWhenTheDataIsUnderTheOldName(t *testing.T) {
	dir := t.TempDir()
	path, old := filepath.Join(dir, "fleet?.db"), filepath.Join(dir, "fleet")
	writeAndReopen(t, old) // the data, where an older vmsctl wrote it
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := OpenStore(path)
	if err == nil || !strings.Contains(err.Error(), "rename "+old) || !strings.Contains(err.Error(), "to "+path) {
		t.Fatalf("opened the empty file: %v", err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() != 0 {
		t.Errorf("the empty file was written: %v %v", fi, err)
	}
	// After the rename the data is found under the name given.
	if err := os.Rename(old, path); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if n := count(t, s, `SELECT COUNT(*) FROM audit WHERE detail = 'written'`); n != 1 {
		t.Errorf("%d audit rows after the rename, want 1", n)
	}
	// A database already in use under the name given is opened even when the old name exists.
	if err := os.WriteFile(old, []byte("unrelated"), 0o600); err != nil {
		t.Fatal(err)
	}
	s2, err := OpenStore(path)
	if err != nil {
		t.Fatalf("a non-empty database next to an old name: %v", err)
	}
	_ = s2.Close()
}

// A database of another user, such as a backup that root restored, is refused with the reason, not with SQLite's
// "unable to open database file".
func TestOpenDatabaseOfAnotherUser(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can open every file")
	}
	path := filepath.Join(t.TempDir(), "server.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil { // as a file with mode 0600 of another user: this one may not read it
		t.Fatal(err)
	}
	for name, open := range map[string]func() (*Store, error){
		"OpenStore":         func() (*Store, error) { return OpenStore(path) },
		"OpenExistingStore": func() (*Store, error) { return OpenExistingStore(path) },
		"OpenStoreReadOnly": func() (*Store, error) { return OpenStoreReadOnly(path) },
	} {
		s, err := open()
		if err == nil {
			_ = s.Close()
			t.Errorf("%s opened a file this user may not read", name)
			continue
		}
		if !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "chown") {
			t.Errorf("%s: %v, want it to name the file, the denied permission and chown", name, err)
		}
	}
}
