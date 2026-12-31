package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
)

// loadedBuiltins reads the built-in content once for the tests that run a command with sharedBuiltin: reading it takes about
// half of the time of most commands. A test that calls Execute, as those of `server run` do, reads it as the program does.
var loadedBuiltins = sync.OnceValues(loadBuiltin)

// sharedBuiltin is the contentLoader of the tests. The maps are the caller's own, as a pack is added to them. The checks and
// profiles in them are those of all tests, and no command changes them (TestMain).
func sharedBuiltin() (*engine.Content, error) {
	c, err := loadedBuiltins()
	if err != nil {
		return nil, err
	}
	return &engine.Content{Checks: maps.Clone(c.Checks), Profiles: maps.Clone(c.Profiles)}, nil
}

// The old HOSTLINT_* variables of the machine running the tests would change what they see.
//
// After the tests, the content they shared is compared with what is read again: a command that changed it would have made
// the result of a test depend on the ones before it.
func TestMain(m *testing.M) {
	for _, name := range []string{"TOKEN", "PACK", "WEBHOOK_URL"} {
		_ = os.Unsetenv("HOSTLINT_" + name)
	}
	code := m.Run()
	shared, err := loadedBuiltins()
	if err == nil {
		var again *engine.Content
		if again, err = loadBuiltin(); err == nil && !reflect.DeepEqual(shared, again) {
			err = errors.New("a command changed the built-in checks or profiles that all tests share")
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = max(code, 1)
	}
	os.Exit(code)
}

// The old HOSTLINT_* variables are no longer read (ADR 0017), and not ignored either: set alone, one is an error that
// names the new variable and never shows the value.
func TestOldEnvStops(t *testing.T) {
	// Not parallel: it sets environment variables.
	t.Setenv("VMSCTL_TOKEN", "")
	t.Setenv("HOSTLINT_TOKEN", "")
	if v, err := env("TOKEN"); v != "" || err != nil {
		t.Errorf("neither set: %q, %v", v, err)
	}
	t.Setenv("HOSTLINT_TOKEN", "hlt_ing_SECRETVALUE")
	v, err := env("TOKEN")
	if v != "" || err == nil || !strings.Contains(err.Error(), "HOSTLINT_TOKEN is no longer read") ||
		!strings.Contains(err.Error(), "set VMSCTL_TOKEN instead") || strings.Contains(err.Error(), "SECRETVALUE") {
		t.Errorf("only the old one: %q, %v", v, err)
	}
	t.Setenv("VMSCTL_TOKEN", "new")
	if v, err := env("TOKEN"); v != "new" || err != nil {
		t.Errorf("both set: %q, %v", v, err)
	}
}

// HOSTLINT_PACK alone stops the commands that would load a pack, rather than running them without it.
func TestPackDirsOldVariable(t *testing.T) {
	// Not parallel: it sets environment variables.
	a, c := t.TempDir(), t.TempDir()
	t.Setenv("VMSCTL_PACK", "")
	t.Setenv("HOSTLINT_PACK", c)
	if got, err := packDirsFrom(nil); err == nil || len(got) != 0 {
		t.Errorf("only the old variable: %v, %v", got, err)
	}
	if code, _, stderr := run(context.Background(), t, "scan", "--root", t.TempDir(), "--fail-on", "none"); code != ExitError ||
		!strings.Contains(stderr, "set VMSCTL_PACK instead") {
		t.Errorf("scan: %d %q", code, stderr)
	}
	if code, _, stderr := run(context.Background(), t, "explain", "U-02"); code != ExitError || !strings.Contains(stderr, "set VMSCTL_PACK instead") {
		t.Errorf("explain: %d %q", code, stderr)
	}
	t.Setenv("VMSCTL_PACK", a)
	if got, err := packDirsFrom(nil); err != nil || len(got) != 1 || got[0] != a {
		t.Errorf("the new variable: %v, %v", got, err)
	}
}

// A token file needs no variable, so an old HOSTLINT_TOKEN next to it is not in the way; alone, it is an error.
func TestReadTokenOldVariable(t *testing.T) {
	// Not parallel: it sets environment variables.
	t.Setenv("VMSCTL_TOKEN", "")
	t.Setenv("HOSTLINT_TOKEN", "hlt_ing_old")
	f := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(f, []byte("hlt_ing_fromfile\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tok, err := readToken(f); err != nil || tok != "hlt_ing_fromfile" {
		t.Errorf("token file: %q, %v", tok, err)
	}
	if _, err := readToken(""); err == nil || !strings.Contains(err.Error(), "set VMSCTL_TOKEN instead") {
		t.Errorf("only the old variable: %v", err)
	}
}

// The server does not start without the webhook that HOSTLINT_WEBHOOK_URL used to set; --webhook-url needs no variable.
func TestServerRunOldWebhookVariable(t *testing.T) {
	// Not parallel: it sets environment variables.
	t.Setenv("VMSCTL_WEBHOOK_URL", "")
	t.Setenv("HOSTLINT_WEBHOOK_URL", "https://hooks.example.com/x")
	code, _, stderr := run(context.Background(), t, "server", "--db", filepath.Join(t.TempDir(), "s.db"), "run", "--plain-http")
	if code != ExitError || !strings.Contains(stderr, "set VMSCTL_WEBHOOK_URL instead") {
		t.Errorf("server run: %d %q", code, stderr)
	}
}
