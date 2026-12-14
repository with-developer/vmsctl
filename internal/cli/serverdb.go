package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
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
