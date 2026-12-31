package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadSecretFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if got, err := readSecretFile(write("ok", "  s3cret\n", 0o600)); err != nil || string(got) != "s3cret" {
		t.Errorf("%q %v", got, err)
	}
	if _, err := readSecretFile(write("open", "s3cret", 0o644)); err == nil {
		t.Error("a secret readable by others was accepted")
	}
	if _, err := readSecretFile(write("empty", " \n", 0o600)); err == nil {
		t.Error("an empty secret was accepted")
	}
	if _, err := readSecretFile(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing file was accepted")
	}
}

// Options that cannot work together are refused before a database is made.
func TestServerRunRefusesBeforeItMakesADatabase(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"--listen", ":8443", "--plain-http"}, "plain HTTP is only allowed on a loopback address"},
		{[]string{"--tls-cert", "x.crt"}, "--tls-cert and --tls-key go together"},
		{[]string{"--tls-key", "x.key"}, "--tls-cert and --tls-key go together"},
		{[]string{"--tls-cert", "no.crt", "--tls-key", "no.key"}, "open no.crt: no such file"},
		{[]string{"--listen", "127.0.0.1:99999"}, "invalid port"},
		{[]string{"--listen", "8443"}, "missing port in address (such as 127.0.0.1:8443"},
		{[]string{"--webhook-secret-file", "x"}, "--webhook-secret-file needs --webhook-url"},
	} {
		dir := t.TempDir()
		code, _, stderr := run(t.Context(), t, append([]string{"server", "run", "--db", filepath.Join(dir, "s.db")}, tt.args...)...)
		if code != ExitError || !strings.Contains(stderr, tt.want) {
			t.Errorf("%q: exit code %d, stderr %q, want %d and %q", tt.args, code, stderr, ExitError, tt.want)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) > 0 {
			t.Errorf("%q: left %v behind (%v)", tt.args, entries, err)
		}
	}
}

func TestServerRunRejectsABadWebhook(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"server", "--db", filepath.Join(t.TempDir(), "s.db"), "run", "--plain-http", "--webhook-url", "http://hooks.example.com/x"},
		{"server", "--db", filepath.Join(t.TempDir(), "s.db"), "run", "--plain-http", "--webhook-secret-file", "x"},
		{"server", "--db", filepath.Join(t.TempDir(), "s.db"), "run", "--plain-http", "--public-url", "https://vmsctl.example.org"},
		{"server", "--db", filepath.Join(t.TempDir(), "s.db"), "run", "--plain-http", "--webhook-url", "https://hooks.example.com/x", "--public-url", "https://example.org/vmsctl"},
	} {
		cmd := newRootCommand(sharedBuiltin)
		cmd.SetArgs(args)
		cmd.SetOut(os.Stderr)
		cmd.SetErr(os.Stderr)
		if err := cmd.Execute(); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}
