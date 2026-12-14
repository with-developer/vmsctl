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
