package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckDefaultDB(t *testing.T) {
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
	code, _, stderr = run(t.Context(), t, "server", "token", "list", "--db", missing)
	if code != ExitError || !strings.Contains(stderr, "the directory "+filepath.Join(dir, "nope")+" does not exist") {
		t.Errorf("a missing directory: %d %q", code, stderr)
	}
	if _, err := os.Stat(filepath.Dir(missing)); !os.IsNotExist(err) {
		t.Errorf("the directory was made: %v", err)
	}
}
