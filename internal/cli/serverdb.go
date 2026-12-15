package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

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
	// makeDB makes the file: "server run" and "server token create" set a server up.
	makeDB dbOpen = iota
	// existingDB refuses it: a command that only reads or changes what a server holds would otherwise make an empty
	// database at a mistyped --db (or none, in another directory) and answer as if the server had no tokens or hosts.
	existingDB
)

// openStore opens the server's database. A file that is not there yet is made only with makeDB, and the command says
// so with its full path: a token made in a database the server does not read never works, and a relative --db (or
// none) lands in the current directory, so a new file is often a mistake that would otherwise go unnoticed. With
// existingDB it is refused before SQLite is reached, so nothing is left behind: no database, -wal or -shm file.
func openStore(stderr io.Writer, path string, mode dbOpen) (*server.Store, error) {
	if path == "" { // such as --db "$DB" with DB unset: the path would be the current directory in the messages below
		return nil, errors.New("--db is empty: pass the server's database file")
	}
	_, err := os.Stat(path) //nolint:forbidigo // the server's own database file, not the scanned host (a link counts as its target)
	fresh := errors.Is(err, fs.ErrNotExist)
	if fresh && mode == existingDB {
		return nil, fmt.Errorf("no database at %s: pass the --db the server runs with (only \"vmsctl server run\" and \"vmsctl server token create\" make a database)", absPath(path))
	}
	if fresh {
		dir := filepath.Dir(path)
		if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) { //nolint:forbidigo // the directory of the server's own database
			return nil, fmt.Errorf("--db %s: the directory %s does not exist: create it first", path, dir)
		}
	}
	store, err := server.OpenStore(path)
	if err != nil {
		return nil, err
	}
	if fresh {
		fmt.Fprintf(stderr, "vmsctl: made a new database %s: give every vmsctl server command of this server the same --db\n", absPath(path))
	}
	return store, nil
}

// absPath is path made absolute for a message, or path itself if that fails.
func absPath(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}
