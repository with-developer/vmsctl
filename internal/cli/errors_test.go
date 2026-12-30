package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/with-developer/vmsctl/internal/engine"
)

// planted is a directory name that would write a line of its own (a workflow command of GitHub Actions) and color the
// terminal. It has no slash: it is one element of a path.
const planted = "in\n::error::put here by a path\x1b[31m\r"

// The errors of a command repeat paths it was given. A line break in one does not begin a line of the output, and no control
// character reaches the terminal, whichever command prints it.
func TestPathsInErrorsStayOnTheirLine(t *testing.T) {
	// Not parallel: it sets environment variables.
	base := t.TempDir()
	dir := filepath.Join(base, planted)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string, mode os.FileMode) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { // not held back by the umask
			t.Fatal(err)
		}
		return p
	}
	missing := filepath.Join(dir, "missing")
	junk := write("junk", "not what any command reads", 0o644)
	unknownKeys := write("keys.yaml", "one: 1\ntwo: 2\n", 0o644)
	write("pack/pack.yaml", "format: 1\none: 1\ntwo: 2\n", 0o644)
	image := filepath.Join(dir, "app.tar")
	if err := os.Rename(imageArchive(t, "app:1", map[string]string{"hello": "x"}), image); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMSCTL_TOKEN", "hlt_ing_x")

	tests := []struct {
		name  string
		args  []string
		lines int // of stderr
	}{
		{"scan --config: missing", []string{"scan", "--config", missing}, 1},
		{"scan --config: a directory", []string{"scan", "--config", dir}, 1},
		{"scan --config: writable by others", []string{"scan", "--config", write("open.yaml", "{}\n", 0o666)}, 1},
		{"scan --config: a second document", []string{"scan", "--config", write("two.yaml", "{}\n---\n{}\n", 0o644)}, 1},
		{"scan --config: unknown keys", []string{"scan", "--config", unknownKeys}, 3},
		{"scan --config: invalid values", []string{"scan", "--config", write("bad.yaml", "waivers:\n  - check: no.such\n    reason: r\n    expires: x\n", 0o644)}, 3},
		{"scan --pack: missing", []string{"scan", "--pack", missing}, 1},
		{"scan --pack: unknown keys", []string{"scan", "--pack", filepath.Join(dir, "pack")}, 3},
		{"scan --image-tar: missing", []string{"scan", "--image-tar", missing}, 1},
		{"scan --image-tar: no operating system", []string{"scan", "--image-tar", image}, 1},
		{"scan --root", []string{"scan", "--root", missing}, 1},
		{"scan --token-file", []string{"scan", "--push", "https://127.0.0.1:1", "--token-file", missing}, 1},
		{"scan --sign-key", []string{"scan", "--push", "https://127.0.0.1:1", "--sign-key", missing}, 1},
		{"pack test", []string{"pack", "test", missing}, 1},
		{"pack show", []string{"pack", "show", filepath.Join(dir, "pack")}, 3},
		{"diff", []string{"diff", junk, junk}, 1},
		{"report", []string{"report", junk, "--output", filepath.Join(base, "r.html")}, 1},
		{"report --output", []string{"report", filepath.Join("..", "output", "testdata", "report", "web-01.json"), "--output", filepath.Join(missing, "r.html")}, 1},
		{"push", []string{"push", missing, "--server", "https://127.0.0.1:1"}, 2},
		{"push --server", []string{"push", filepath.Join("..", "output", "testdata", "report", "web-01.json"), "--server", planted}, 2},
		{"key generate", []string{"key", "generate", filepath.Join(missing, "key")}, 1},
		{"agent --token-file", []string{"agent", "--server", "https://127.0.0.1:1", "--allow-profile", "kisa-2026", "--token-file", missing}, 1},
		{"server host list --db", []string{"server", "host", "list", "--db", missing}, 1},
		{"server run --db", []string{"server", "run", "--db", filepath.Join(missing, "x.db")}, 1},
		{"server backup --db", []string{"server", "backup", "--db", junk, filepath.Join(base, "b.db")}, 1},
		{"an unknown flag", []string{"scan", "--" + planted}, 1},
		{"an unknown command", []string{planted}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if runtime.GOOS != "linux" && slices.Contains(tt.args, "--root") {
				t.Skip("a root is scanned on Linux only")
			}
			code, stdout, stderr := run(context.Background(), t, tt.args...)
			if code != ExitError || stdout != "" {
				t.Errorf("exit %d, stdout %q", code, stdout)
			}
			if strings.Contains(stderr, "\n::error::") || strings.ContainsAny(stderr, "\x1b\r") {
				t.Errorf("the path wrote a line of its own, or a control character:\n%q", stderr)
			}
			if !strings.Contains(stderr, "::error::put here by a path") {
				t.Errorf("the case does not print the path:\n%q", stderr)
			}
			if n := strings.Count(stderr, "\n"); n != tt.lines || !strings.HasSuffix(stderr, "\n") {
				t.Errorf("%d lines, want %d:\n%q", n, tt.lines, stderr)
			}
		})
	}
}

// What a command says when it works repeats paths too.
func TestPathsInNotesStayOnTheirLine(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), planted)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(dir, "vmsctl.db")
	for _, args := range [][]string{
		{"key", "generate", filepath.Join(dir, "key")},
		{"server", "token", "create", "--db", db, "--scope", "api", "--name", "x"},
		{"server", "backup", "--db", db, filepath.Join(dir, "copy.db")},
	} {
		code, stdout, stderr := run(context.Background(), t, args...)
		if out := stdout + stderr; code != ExitOK || strings.Contains(out, "\n::error::") || strings.ContainsAny(out, "\x1b\r") {
			t.Errorf("%s %s: exit %d\n%q", args[0], args[1], code, out)
		}
	}
}

// A list of names from a database keeps each on its line, with no control character of either range.
func TestOneLineCLI(t *testing.T) {
	t.Parallel()
	if got := oneLineCLI("웹 01\n\x1b[31m\u009b31m\x7f"); got != "웹 01  [31m 31m " {
		t.Errorf("%q", got)
	}
}

// An ordinary path is printed as it is, and an error that is a list keeps its lines.
func TestErrorsKeepOrdinaryText(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "설정 파일 (1)")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "내 vmsctl.yaml")
	for _, tt := range []struct{ name, text, want string }{
		{"unknown keys", "one: 1\ntwo: 2\n", "vmsctl: " + cfg + ": yaml: unmarshal errors:\n  line 1: unknown key \"one\"\n  line 2: unknown key \"two\"\n"},
		{"invalid values", "params:\n  no.such: {n: 1}\nwaivers:\n  - check: accounts.password-max-age\n    reason: r\n    expires: x\n",
			"vmsctl: " + cfg + ":\nparams: unknown check \"no.such\"\nwaivers[0]: expires must be a date such as 2027-06-30\n"},
		{"two documents", "{}\n---\n{}\n", "vmsctl: " + cfg + ": only one YAML document is read; remove the second one\n"},
	} {
		if err := os.WriteFile(cfg, []byte(tt.text), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := run(context.Background(), t, "scan", "--config", cfg); code != ExitError || stderr != tt.want {
			t.Errorf("%s: exit %d\n%s\nwant\n%s", tt.name, code, stderr, tt.want)
		}
	}
	// Cobra's suggestions are lines of their own, with a tab.
	want := "vmsctl: unknown command \"scna\" for \"vmsctl\"\n\nDid you mean this?\n\tscan\n\n"
	if code, _, stderr := run(context.Background(), t, "scna"); code != ExitError || stderr != want {
		t.Errorf("a mistyped command: exit %d\n%q\nwant\n%q", code, stderr, want)
	}
}

func TestErrorText(t *testing.T) {
	t.Parallel()
	list := errors.Join(errors.New("a"), errors.New("b\nc"), fmt.Errorf("d\n: %w", errors.Join(errors.New("e"), errors.New("f"))))
	for _, tt := range []struct {
		name string
		err  error
		want string
	}{
		{"one line", errors.New("no such file: 설정 파일"), "no such file: 설정 파일"},
		{"a path in an error of its own", errors.New("x\ny\t\x1b[1m"), "x?y??[1m"},
		{"a path in a system error", &fs.PathError{Op: "open", Path: "x\ny", Err: fs.ErrNotExist}, "open x?y: file does not exist"},
		{"a list", list, "a\nb?c\nd?: e\nf"},
		{"text around a list", fmt.Errorf("x\ny: %w (z\n)", list), "x?y: a\nb?c\nd?: e\nf (z?)"},
		{"a path that is the text of the list", fmt.Errorf("a\nb: %w", errors.Join(errors.New("a"), errors.New("b"))), "a?b: a\nb"},
		{"a list whose text was not kept", fmt.Errorf("%w; %w", errors.New("a\nb"), errors.New("c")), "a?b; c"},
		{"unknown keys", fmt.Errorf("x\ny: %w", engine.YAMLError(&yaml.TypeError{Errors: []string{"line 1: a\nb", "line 2: c"}})), "x?y: yaml: unmarshal errors:\n  line 1: a?b\n  line 2: c"},
	} {
		if got := errorText(tt.err); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}
