package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
)

// copyExamplePack copies examples/policy-pack to a new directory with modes that do not depend on the
// umask of whoever ran the tests: a pack that others could write is not trusted.
func copyExamplePack(t *testing.T) string {
	t.Helper()
	src := filepath.Join("..", "..", "examples", "policy-pack")
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"", "rules", "rules/x-acme", "profiles"} {
		if err := os.Chmod(filepath.Join(dst, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func TestPackTestAndShow(t *testing.T) {
	t.Parallel()
	dir := copyExamplePack(t)
	code, out, stderr := run(context.Background(), t, "pack", "test", dir)
	if code != ExitOK || !strings.Contains(out, "1 checks, 1 profiles, 4 tests") || !strings.HasSuffix(strings.TrimSpace(out), "ok") {
		t.Fatalf("pack test: exit %d\n%s\n%s", code, out, stderr)
	}
	code, out, stderr = run(context.Background(), t, "pack", "show", dir)
	if code != ExitOK {
		t.Fatalf("pack show: exit %d\n%s", code, stderr)
	}
	for _, want := range []string{"pack acme 1.1.0", "digest sha256:", "x-acme.motd-owned-by-root  low  file",
		"lists the files /etc/motd: owner one of root, mode 0644 or stricter; a missing file: pass", "ACME-02  high",
		"parameters of accounts.password-max-age: max_days 60\n",
		"parameters of sysctl.parameter: name \"kernel.kexec_load_disabled\", value \"1\"\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("pack show lacks %q:\n%s", want, out)
		}
	}
	// What the check does not set is not shown as an empty list, and Go's way of printing a map is not shown at all.
	for _, unwanted := range []string{"group one of", "[]", "map["} {
		if strings.Contains(out, unwanted) {
			t.Errorf("pack show has %q:\n%s", unwanted, out)
		}
	}
}

// pack show writes the values a setting check accepts as a list, not in Go's syntax.
func TestCheckLogicOfASetting(t *testing.T) {
	t.Parallel()
	c := &engine.Check{Setting: &engine.SettingSpec{Fact: "sshd.permit_root_login", In: []string{"no", "prohibit-password"}, Absent: "fail"}}
	got := strings.Join(checkLogic(c), "|")
	if got != `passes when the value is one of "no", "prohibit-password"|when it is not set: fail` {
		t.Errorf("checkLogic = %s", got)
	}
}

// pack show says which matches a file check leaves out: a reviewer sees a check that skips every name.
func TestCheckLogicOfSkipNames(t *testing.T) {
	t.Parallel()
	c := &engine.Check{File: &engine.FileSpec{Paths: []string{"/etc/x.d/*"}, Owner: []string{"root"}, Missing: "pass", NoMatch: "pass",
		SkipNames: []string{"*.*", "*~"}}}
	got := strings.Join(checkLogic(c), "|")
	want := `lists the files /etc/x.d/*: owner one of root; a missing file: pass|` +
		`leaves out the matches of a pattern whose name matches "*.*", "*~"|a pattern that matches nothing: pass`
	if got != want {
		t.Errorf("checkLogic = %s", got)
	}
}

// pack show says where a check takes a link to a missing file for a missing file.
func TestCheckLogicOfDeadLinks(t *testing.T) {
	t.Parallel()
	c := &engine.Check{File: &engine.FileSpec{Paths: []string{"/etc/x"}, Owner: []string{"root"}, Missing: "pass", DeadLinksTo: []string{"/usr/lib/x", "/lib/x"}}}
	got := strings.Join(checkLogic(c), "|")
	want := `lists the files /etc/x: owner one of root; a missing file: pass|` +
		`a link to a missing file counts as a missing file in /usr/lib/x, /lib/x, while only root can write there`
	if got != want {
		t.Errorf("checkLogic = %s", got)
	}
}

// The errors of a pack that does not load are read by its author: one per line, an expression's error with the caret under
// its column, and a mistyped key named as a key, not as a field of a Go type.
func TestPackErrorsAreReadable(t *testing.T) {
	t.Parallel()
	dir := copyExamplePack(t)
	check := filepath.Join(dir, "rules", "x-acme", "motd-owned-by-root.yaml")
	data, _ := os.ReadFile(check)
	typo := strings.Replace(string(data), "  mode: \"0644\"", "  mod: \"0644\"", 1)
	if err := os.WriteFile(check, []byte(typo), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := run(context.Background(), t, "pack", "test", dir)
	if code != ExitError || !strings.Contains(stderr, `unknown key "mod"`) || strings.Contains(stderr, "engine.") {
		t.Errorf("a mistyped key: exit %d\n%s", code, stderr)
	}
	// The check that did not load leaves the profile that maps it with an unknown check: a second error, on a line of its own.
	if !strings.Contains(stderr, "\nx-acme-baseline.yaml: ACME-03: unknown check") || strings.Contains(stderr, "?") {
		t.Errorf("the errors of a pack are not one per line:\n%s", stderr)
	}

	dir = copyExamplePack(t)
	cel := `id: x-acme.root-login
version: 1
title: Root does not log in over SSH
severity: low
description: d
rationale: r
remediation: r
expect: sshd.permit_root_login ==
tests:
  - name: no
    facts: {sshd: {permit_root_login: "no"}}
    want: PASS
  - name: yes
    facts: {sshd: {permit_root_login: "yes"}}
    want: FAIL
  - name: absent
    input: absent
    want: ERROR
`
	if err := os.WriteFile(filepath.Join(dir, "rules", "x-acme", "root-login.yaml"), []byte(cel), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = run(context.Background(), t, "pack", "test", dir)
	if code != ExitError || !strings.Contains(stderr, "\n | sshd.permit_root_login ==\n") || strings.Contains(stderr, "?") {
		t.Errorf("an expression that does not compile: exit %d\n%s", code, stderr)
	}
}

func TestPackTestFindsProblems(t *testing.T) {
	t.Parallel()
	// A test that does not hold: the check says PASS for a file the test expects to FAIL.
	dir := copyExamplePack(t)
	check := filepath.Join(dir, "rules", "x-acme", "motd-owned-by-root.yaml")
	data, _ := os.ReadFile(check)
	broken := strings.Replace(string(data), "/etc/motd: {mode: \"0666\"}\n    want: FAIL", "/etc/motd: {mode: \"0644\"}\n    want: FAIL", 1)
	if err := os.WriteFile(check, []byte(broken), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(context.Background(), t, "pack", "test", dir)
	if code != ExitFail || !strings.Contains(out, "FAIL x-acme.motd-owned-by-root / writable by everyone") {
		t.Errorf("a failing test: exit %d\n%s", code, out)
	}

	// A test that wants PASS where the check fails says why it failed: the evidence, with nothing empty before it.
	dir = copyExamplePack(t)
	check = filepath.Join(dir, "rules", "x-acme", "motd-owned-by-root.yaml")
	data, _ = os.ReadFile(check)
	broken = strings.Replace(string(data), "/etc/motd: {mode: \"0666\"}\n    want: FAIL", "/etc/motd: {mode: \"0666\"}\n    want: PASS", 1)
	if err := os.WriteFile(check, []byte(broken), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ = run(context.Background(), t, "pack", "test", dir)
	if code != ExitFail || !strings.Contains(out, "writable by everyone: got FAIL, want PASS (/etc/motd: ") {
		t.Errorf("a test that wants PASS: exit %d\n%s", code, out)
	}

	// A pack whose checks no profile selects is of no use.
	dir = copyExamplePack(t)
	if err := os.Remove(filepath.Join(dir, "profiles", "x-acme-baseline.yaml")); err != nil {
		t.Fatal(err)
	}
	code, out, _ = run(context.Background(), t, "pack", "test", dir)
	if code != ExitFail || !strings.Contains(out, "the pack has no profile") || !strings.Contains(out, "is in no profile of the pack") {
		t.Errorf("no profile: exit %d\n%s", code, out)
	}
}

func TestPackRefusesWhatIsNotAPack(t *testing.T) {
	t.Parallel()
	dir := copyExamplePack(t)
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"pack", "test", dir}, {"pack", "show", dir}, {"pack", "test", filepath.Join(t.TempDir(), "missing")}, {"pack", "test"}} {
		if code, _, _ := run(context.Background(), t, args...); code != ExitError {
			t.Errorf("%v: exit %d, want %d", args, code, ExitError)
		}
	}
}

func TestPackOutputDoesNotCarryControlCharacters(t *testing.T) {
	t.Parallel()
	dir := copyExamplePack(t)
	// A name with an escape sequence in a place a reviewer's terminal would show it.
	if err := os.WriteFile(filepath.Join(dir, "x\x1b]0;pwned\x07"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, out, stderr := run(context.Background(), t, "pack", "show", dir)
	if strings.ContainsAny(out+stderr, "\x1b\x07") {
		t.Errorf("a stray file name reached the terminal: %q %q", out, stderr)
	}
	// Text inside the pack: the title of a profile, and a check's parameters.
	dir = copyExamplePack(t)
	prof := filepath.Join(dir, "profiles", "x-acme-baseline.yaml")
	data, _ := os.ReadFile(prof)
	evil := strings.Replace(string(data), "title: Acme baseline", "title: \"Acme \\e[2J baseline\"", 1)
	if err := os.WriteFile(prof, []byte(evil), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, stderr := run(context.Background(), t, "pack", "show", dir)
	if code != ExitError || strings.ContainsAny(out+stderr, "\x1b") || !strings.Contains(stderr, "has a control character") {
		t.Errorf("a profile title with an escape sequence: exit %d, %q %q", code, out, stderr)
	}
}

func TestPackFacts(t *testing.T) {
	t.Parallel()
	code, out, stderr := run(context.Background(), t, "pack", "facts", "sshd")
	if code != ExitOK || !strings.Contains(out, "sshd.config") || !strings.Contains(out, "map of setting") || strings.Contains(out, "login_defs") {
		t.Fatalf("exit %d\n%s\n%s", code, out, stderr)
	}
	code, out, _ = run(context.Background(), t, "pack", "facts")
	if code != ExitOK || !strings.Contains(out, "login_defs.settings") || !strings.Contains(out, "sshd.match[].criteria") {
		t.Errorf("all facts: exit %d\n%.300s", code, out)
	}
	if code, _, stderr = run(context.Background(), t, "pack", "facts", "nothing"); code != ExitError || !strings.Contains(stderr, "no collector") {
		t.Errorf("an unknown collector: exit %d %q", code, stderr)
	}
}
