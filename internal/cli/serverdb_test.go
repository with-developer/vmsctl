package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckDefaultDB(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cur, old := filepath.Join(dir, "vmsctl-server.db"), filepath.Join(dir, "hostlint-server.db")
	touch := func(p string) {
		t.Helper()
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkDefaultDB(cur, old); err != nil {
		t.Errorf("neither exists: %v", err)
	}
	touch(old)
	if err := checkDefaultDB(cur, old); err == nil || !strings.Contains(err.Error(), "rename it to "+cur) {
		t.Errorf("only the old one: %v", err)
	}
	touch(cur)
	if err := checkDefaultDB(cur, old); err == nil || !strings.Contains(err.Error(), "choose one with --db") {
		t.Errorf("both exist: %v", err)
	}
	if err := os.Remove(old); err != nil {
		t.Fatal(err)
	}
	if err := checkDefaultDB(cur, old); err != nil {
		t.Errorf("only the new one: %v", err)
	}
}

// A server command that makes a new database says where, so that a token made in the wrong file is noticed; a missing
// directory is named.
func TestServerSaysWhenItMakesADatabase(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	db := filepath.Join(dir, "server.db")
	code, out, stderr := run(t.Context(), t, "server", "token", "create", "--db", db, "--scope", "api", "--name", "dashboard")
	if code != ExitOK || !strings.HasPrefix(out, "hlt_api_") || !strings.Contains(stderr, "made a new database "+db) {
		t.Fatalf("first token: %d %q %q", code, out, stderr)
	}
	code, _, stderr = run(t.Context(), t, "server", "token", "list", "--db", db)
	if code != ExitOK || strings.Contains(stderr, "new database") {
		t.Errorf("an existing database: %d %q", code, stderr)
	}
	missing := filepath.Join(dir, "nope", "server.db")
	code, _, stderr = run(t.Context(), t, "server", "token", "create", "--db", missing, "--scope", "api", "--name", "dashboard")
	if code != ExitError || !strings.Contains(stderr, "the directory "+filepath.Join(dir, "nope")+" does not exist") {
		t.Errorf("a missing directory: %d %q", code, stderr)
	}
	if _, err := os.Stat(filepath.Dir(missing)); !os.IsNotExist(err) {
		t.Errorf("the directory was made: %v", err)
	}
}

// The commands that only read or change what a server holds refuse a database that is not there, with its full path
// and the hint to pass the server's --db, and leave no file behind: neither the database nor SQLite's -wal and -shm.
// The default path (no --db, in the current directory) follows the same rule.
func TestServerCommandsRefuseAMissingDatabase(t *testing.T) {
	// Not parallel: it changes the working directory.
	commands := []struct {
		name string
		args []string
	}{
		{"token list", []string{"token", "list"}},
		{"token revoke", []string{"token", "revoke", "1"}},
		{"host list", []string{"host", "list"}},
		{"host delete", []string{"host", "delete", "1", "--yes"}},
		{"host reset-key", []string{"host", "reset-key", "1"}},
		{"waiver list", []string{"waiver", "list"}},
		{"waiver add", []string{"waiver", "add", "--host", "1", "--profile", "kisa-2026", "--control", "U-01", "--reason", "x", "--expires", "2027-01-01"}},
		{"waiver revoke", []string{"waiver", "revoke", "1", "--reason", "x"}},
		{"stats", []string{"stats"}},
		{"verify", []string{"verify"}},
		{"backup", []string{"backup", "copy.db"}},
		{"prune", []string{"prune"}},
	}
	for _, tc := range commands {
		t.Run(tc.name, func(t *testing.T) {
			for _, viaFlag := range []bool{true, false} {
				dir := t.TempDir()
				args := append([]string{"server"}, tc.args...)
				if viaFlag {
					args = append(args, "--db", filepath.Join(dir, "typo.db"))
				}
				// Relative paths (the default database, the backup's FILE) land in the current directory.
				t.Chdir(dir)
				want := filepath.Join(dir, "typo.db")
				if !viaFlag {
					want = filepath.Join(dir, defaultDBPath)
				}
				code, out, stderr := run(t.Context(), t, args...)
				if code != ExitError || out != "" || !strings.Contains(stderr, "no database at "+want+": pass the --db the server runs with") {
					t.Errorf("--db given %v: %d %q %q", viaFlag, code, out, stderr)
				}
				if strings.Contains(stderr, "made a new database") {
					t.Errorf("--db given %v: says it made a database: %q", viaFlag, stderr)
				}
				if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
					t.Errorf("--db given %v: files were made: %v %v", viaFlag, left, err)
				}
			}
		})
	}
}

// An empty --db (an unset shell variable) is named as such, not as a missing database in the current directory.
func TestServerRefusesAnEmptyDB(t *testing.T) {
	// Not parallel: it changes the working directory.
	t.Chdir(t.TempDir())
	for _, args := range [][]string{{"stats"}, {"token", "create", "--scope", "api", "--name", "dashboard"}} {
		code, _, stderr := run(t.Context(), t, append(append([]string{"server"}, args...), "--db", "")...)
		if code != ExitError || !strings.Contains(stderr, "--db is empty") {
			t.Errorf("%v: %d %q", args, code, stderr)
		}
	}
}

// Without --db, a directory that holds only the database under its old name still gets the rename hint, not the
// refusal of a missing database.
func TestServerReadCommandNamesTheLegacyDatabase(t *testing.T) {
	// Not parallel: it changes the working directory.
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile(legacyDBPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := run(t.Context(), t, "server", "host", "list")
	if code != ExitError || !strings.Contains(stderr, "rename it to "+defaultDBPath) || strings.Contains(stderr, "no database at") {
		t.Errorf("%d %q", code, stderr)
	}
	if _, err := os.Stat(defaultDBPath); !os.IsNotExist(err) {
		t.Errorf("the default database was made: %v", err)
	}
}

// "server run" still makes its database, and says so.
func TestServerRunMakesTheDatabase(t *testing.T) {
	t.Parallel()
	db := filepath.Join(t.TempDir(), "server.db")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, stderr := run(ctx, t, "server", "--db", db, "run", "--plain-http", "--listen", "127.0.0.1:0")
	if !strings.Contains(stderr, "made a new database "+db) {
		t.Errorf("no notice: %q", stderr)
	}
	if _, err := os.Stat(db); err != nil {
		t.Errorf("no database: %v", err)
	}
}

// A --db whose name means something in a SQLite URI (? # %) opens that very file in every command: the one that makes
// it, the ones that refuse a missing database (which look at the path before SQLite does) and a backup.
func TestServerCommandsOpenADatabaseWithAnAwkwardName(t *testing.T) {
	// Not parallel: it changes the working directory.
	for _, name := range []string{"a?b.db", "a#b.db", "a%3Fb.db"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			code, _, stderr := run(t.Context(), t, "server", "token", "create", "--db", name, "--scope", "api", "--name", "dashboard")
			if code != ExitOK || !strings.Contains(stderr, "made a new database "+filepath.Join(dir, name)) {
				t.Fatalf("token create: %d %q", code, stderr)
			}
			code, out, stderr := run(t.Context(), t, "server", "token", "list", "--db", name)
			if code != ExitOK || !strings.Contains(out, "dashboard") || strings.Contains(stderr, "new database") {
				t.Fatalf("token list: %d %q %q", code, out, stderr)
			}
			backup := "file:" + name
			if code, _, stderr := run(t.Context(), t, "server", "backup", backup, "--db", name); code != ExitOK {
				t.Fatalf("backup: %d %q", code, stderr)
			}
			code, out, stderr = run(t.Context(), t, "server", "token", "list", "--db", backup)
			if code != ExitOK || !strings.Contains(out, "dashboard") {
				t.Fatalf("token list of the backup: %d %q %q", code, out, stderr)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				base := strings.TrimSuffix(strings.TrimSuffix(e.Name(), "-wal"), "-shm")
				if base != name && base != backup {
					t.Errorf("another file was made: %q", e.Name())
				}
			}
		})
	}
}
