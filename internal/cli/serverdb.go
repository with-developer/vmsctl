package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/with-developer/vmsctl/internal/panics"
	"github.com/with-developer/vmsctl/internal/server"
)

// The default database file, and the name it had before the project was renamed (ADR 0017), which is no longer
// opened by default.
const (
	defaultDBPath = "vmsctl-server.db"
	legacyDBPath  = "hostlint-server.db"
)

// checkDefaultDB guards the default database when --db was not given: if only the file under the old name exists,
// opening the default would start an empty fleet next to the real one, so it stops with the name to use. Both
// existing is an error too: serving the wrong one would show an empty fleet or old results.
func checkDefaultDB(current, legacy string) error {
	has := func(p string) (bool, error) {
		switch _, err := os.Lstat(p); { //nolint:forbidigo // the server's own database files, not the scanned host
		case err == nil:
			return true, nil
		case errors.Is(err, fs.ErrNotExist):
			return false, nil
		default:
			return false, err
		}
	}
	cur, err := has(current)
	if err != nil {
		return err
	}
	old, err := has(legacy)
	if err != nil {
		return err
	}
	switch {
	case cur && old:
		return fmt.Errorf("both %s and %s exist: choose one with --db", current, legacy)
	case old:
		return fmt.Errorf("%s is the database under the name it had before the project was renamed to vmsctl: rename it to %s, or pass --db %s", legacy, current, legacy)
	}
	return nil
}

// How a server command treats a database file that is not there yet.
type dbOpen int

const (
	// makeDB makes the file: "server run" and "server token create" set a server up. They make a database in a file
	// that is there only when it holds nothing yet (server.OpenStore).
	makeDB dbOpen = iota
	// existingDB refuses it: a command that only reads or changes what a server holds would otherwise make an empty
	// database at a mistyped --db (or none, in another directory) and answer as if the server had no tokens or hosts.
	// It refuses a file that is not a vmsctl server database too (server.OpenExistingStore), an empty one included:
	// migrating it would add the vmsctl tables to another application's file (#481).
	existingDB
	// readDB refuses it too, and opens the database as it is, without migrating it (#477): a command that only reads
	// must not upgrade the database under a server of the previous version, nor make "back up before the upgrade"
	// with the new binary copy an already migrated database. One whose schema is newer than this vmsctl is refused.
	readDB
)

// openStore opens the server's database. A file that is not there yet is made only with makeDB, and the command says
// so with its full path: a token made in a database the server does not read never works, and a relative --db (or
// none) lands in the current directory, so a new file is often a mistake that would otherwise go unnoticed. With
// existingDB and readDB it is refused before SQLite is reached, so nothing is left behind: no database, -wal or -shm
// file. makeDB and existingDB migrate the database (until ctx ends, and saying so on stderr when
// its results have to be read for that); readDB opens it as it is (server.OpenStoreReadOnly), refuses one
// whose schema is newer than this vmsctl and says so on stderr when it is older. A command that only reads uses readDB.
// Every mode refuses a file that is not a vmsctl server database, except makeDB one that holds nothing yet.
func openStore(ctx context.Context, stderr io.Writer, path string, mode dbOpen) (*server.Store, error) {
	if path == "" { // such as --db "$DB" with DB unset: the path would be the current directory in the messages below
		return nil, errors.New("--db is empty: pass the server's database file")
	}
	_, err := os.Stat(path) //nolint:forbidigo // the server's own database file, not the scanned host (a link counts as its target)
	fresh := errors.Is(err, fs.ErrNotExist)
	if fresh && mode != makeDB {
		return nil, fmt.Errorf("no database at %s: pass the --db the server runs with (only \"vmsctl server run\" and \"vmsctl server token create\" make a database)", absPath(path))
	}
	if fresh {
		dir := filepath.Dir(path)
		if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) { //nolint:forbidigo // the directory of the server's own database
			return nil, fmt.Errorf("--db %s: the directory %s does not exist: create it first", path, dir)
		}
	}
	if mode == readDB {
		store, err := server.OpenStoreReadOnly(path)
		if err != nil {
			return nil, err
		}
		if have, known := store.SchemaVersion(); have < known {
			fmt.Fprintf(stderr, "vmsctl: %s has schema version %d, older than this vmsctl's %d: it is read as it is, not migrated (\"vmsctl server run\" of this version migrates it)\n", printable(absPath(path)), have, known)
		}
		return store, nil
	}
	open := server.OpenExistingStore
	if mode == makeDB {
		open = server.OpenStore
	}
	store, err := open(path, server.WithContext(ctx), server.OnReadingResults(func(n int) {
		fmt.Fprintf(stderr, "vmsctl: upgrading %s: reading its %d stored results, which can take minutes when there are many (if it is stopped, the next start goes on from there)\n", printable(absPath(path)), n)
	}), server.OnPanickedResults(func(n int, at string) {
		fmt.Fprintf(stderr, "vmsctl: reading %d of them panicked: %s. They are kept as they were: waivers kept by the server do not apply to them until a start that can read them\n", n, panics.Bug(at))
	}))
	if err != nil {
		return nil, err
	}
	if fresh || store.Made() { // also in a file that was there but held nothing, such as one made with touch
		fmt.Fprintf(stderr, "vmsctl: made a new database %s: give every vmsctl server command of this server the same --db\n", printable(absPath(path)))
	}
	return store, nil
}

// readErr is the error of a command that reads a database opened with readDB: one that failed on a database older than
// this vmsctl, for a table or column it does not have yet, says to upgrade the server first.
func readErr(store *server.Store, err error) error {
	if err == nil {
		return nil
	}
	missing := strings.Contains(err.Error(), "no such table") || strings.Contains(err.Error(), "no such column")
	if have, known := store.SchemaVersion(); missing && have < known {
		return fmt.Errorf("the database has schema version %d and this vmsctl reads version %d (%w): upgrade the server first (\"vmsctl server run\" of this version migrates the database when it starts; back it up before)", have, known, err)
	}
	return err
}

// absPath is path made absolute for a message, or path itself if that fails.
func absPath(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}
