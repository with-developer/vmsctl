package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/with-developer/vmsctl/internal/version"
)

func run(ctx context.Context, t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = execute(ctx, args, &out, &errOut, sharedBuiltin)
	return code, out.String(), errOut.String()
}

func TestExecute(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string // substring; "" means stdout must be empty
		wantStderr string // substring; "" means stderr must be empty
	}{
		{name: "no args prints help", args: nil, wantCode: ExitOK, wantStdout: "Usage:"},
		{name: "version", args: []string{"version"}, wantCode: ExitOK, wantStdout: "vmsctl "},
		{name: "--version flag", args: []string{"--version"}, wantCode: ExitOK, wantStdout: "vmsctl "},
		{name: "help topic", args: []string{"help", "version"}, wantCode: ExitOK, wantStdout: "Print version information"},
		{name: "unknown help topic", args: []string{"help", "nope"}, wantCode: ExitError, wantStderr: `unknown help topic "nope"`},
		{name: "help topic with extra args", args: []string{"help", "version", "x"}, wantCode: ExitError, wantStderr: "unknown help topic"},
		{name: "version rejects args", args: []string{"version", "extra"}, wantCode: ExitError, wantStderr: "vmsctl: "},
		{name: "unknown command", args: []string{"nope"}, wantCode: ExitError, wantStderr: `unknown command "nope"`},
		{name: "unknown subcommand after a flag", args: []string{"server", "--db", "x.db", "bakcup", "y.db"}, wantCode: ExitError, wantStderr: "unknown command \"bakcup\" for \"vmsctl server\"\n\nDid you mean this?\n\tbackup\n"},
		{name: "empty subcommand", args: []string{"server", ""}, wantCode: ExitError, wantStderr: "unknown command \"\" for \"vmsctl server\"\n"},
		{name: "subcommand after --", args: []string{"server", "--", "backup"}, wantCode: ExitError, wantStderr: "unknown command \"--\" for \"vmsctl server\"\n"},
		{name: "help of a group", args: []string{"server", "--help"}, wantCode: ExitOK, wantStdout: "vmsctl server [command]"},
		{name: "help of a group, as a word", args: []string{"server", "token", "help"}, wantCode: ExitOK, wantStdout: "vmsctl server token [command]"},
		{name: "--help before the command", args: []string{"-h", "server", "backup"}, wantCode: ExitOK, wantStdout: "vmsctl server backup FILE"},
		{name: "--help before an unknown command", args: []string{"--help", "bakcup"}, wantCode: ExitError, wantStderr: `unknown command "bakcup"`},
		{name: "--help before an unknown subcommand", args: []string{"server", "-h", "bakcup"}, wantCode: ExitError, wantStderr: "unknown command \"bakcup\" for \"vmsctl server\"\n\nDid you mean this?\n\tbackup\n"},
		{name: "unknown flag of a group", args: []string{"server", "--nope"}, wantCode: ExitError, wantStderr: "unknown flag: --nope (see: vmsctl server --help)"},
		{name: "completion script", args: []string{"completion", "bash"}, wantCode: ExitOK, wantStdout: "bash completion"},
		{name: "unknown flag", args: []string{"--nope"}, wantCode: ExitError, wantStderr: "unknown flag"},
		{name: "unknown flag of a command", args: []string{"scan", "--profil", "kisa-2026"}, wantCode: ExitError, wantStderr: "unknown flag: --profil (see: vmsctl scan --help)"},
		{name: "bad flag value", args: []string{"server", "token", "create", "--expires-in", "90 days"}, wantCode: ExitError, wantStderr: "use a number of days or hours, such as 90d or 2160h (see: vmsctl server token create --help)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := run(context.Background(), t, tt.args...)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %q)", code, tt.wantCode, stderr)
			}
			checkStream(t, "stdout", stdout, tt.wantStdout)
			checkStream(t, "stderr", stderr, tt.wantStderr)
		})
	}
}

// Every command that only groups others, cobra's own "completion" too, refuses a subcommand it does not have: a typo in a
// script must not end with 0. Without a subcommand it prints its help.
func TestUnknownSubcommand(t *testing.T) {
	t.Parallel()
	groups := 0
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			walk(sub)
		}
		if !c.HasSubCommands() {
			return
		}
		groups++
		path := strings.Fields(c.CommandPath())[1:]
		name := c.CommandPath()
		if c.Runnable() {
			t.Errorf("%s runs and has subcommands: a mistyped one would be its argument", name)
		}

		code, stdout, stderr := run(context.Background(), t, path...)
		if code != ExitOK || stderr != "" || !strings.Contains(stdout, "Usage:\n  "+name+" [command]") {
			t.Errorf("%s: exit code %d, stdout %q, stderr %q, want its help", name, code, stdout, stderr)
		}

		// With a flag that only the command that was meant has.
		typo := c.Commands()[0].Name() + "x"
		for _, args := range [][]string{{typo}, {typo, "x.db"}, {typo, "--no-such-flag", "x"}, {typo, "--help"}} {
			code, stdout, stderr = run(context.Background(), t, append(slices.Clone(path), args...)...)
			want := fmt.Sprintf("vmsctl: unknown command %q for %q\n\nDid you mean this?\n\t%s\n", typo, name, c.Commands()[0].Name())
			if code != ExitError || stdout != "" || !strings.HasPrefix(stderr, want) {
				t.Errorf("%s %q: exit code %d, stdout %q, stderr %q, want %d and %q", name, args, code, stdout, stderr, ExitError, want)
			}
		}
		code, stdout, stderr = run(context.Background(), t, append(slices.Clone(path), "no-such-command")...)
		if want := fmt.Sprintf("vmsctl: unknown command \"no-such-command\" for %q\n", name); code != ExitError || stdout != "" || stderr != want {
			t.Errorf("%s no-such-command: exit code %d, stdout %q, stderr %q, want %d and %q", name, code, stdout, stderr, ExitError, want)
		}
	}
	root := newRootCommand(sharedBuiltin)
	root.InitDefaultCompletionCmd()
	walk(root)
	if groups < 7 { // the root, completion, key, pack, server, server host, server token, ...
		t.Errorf("%d groups found, want the ones vmsctl has", groups)
	}
}

// --help is the same wherever it is among the words of a command, for every command there is.
func TestHelpFlagAnywhere(t *testing.T) {
	t.Parallel()
	commands := 0
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			walk(sub)
		}
		commands++
		words := strings.Fields(c.CommandPath())[1:]
		_, want, _ := run(context.Background(), t, append(slices.Clone(words), "--help")...)
		if !strings.Contains(want, c.CommandPath()) {
			t.Errorf("%s --help: %q", c.CommandPath(), want)
		}
		for i := range len(words) + 1 {
			for _, flag := range []string{"-h", "--help"} {
				args := slices.Insert(slices.Clone(words), i, flag)
				if code, stdout, stderr := run(context.Background(), t, args...); code != ExitOK || stdout != want || stderr != "" {
					t.Errorf("vmsctl %q: exit code %d, stdout %q, stderr %q, want the help of %s", args, code, stdout, stderr, c.CommandPath())
				}
			}
		}
	}
	root := newRootCommand(sharedBuiltin)
	root.InitDefaultCompletionCmd()
	walk(root)
	if commands < 30 {
		t.Errorf("%d commands found, want the ones vmsctl has", commands)
	}
}

func checkStream(t *testing.T, name, got, want string) {
	t.Helper()
	if want == "" {
		if got != "" {
			t.Errorf("%s = %q, want empty", name, got)
		}
		return
	}
	if !strings.Contains(got, want) {
		t.Errorf("%s = %q, want it to contain %q", name, got, want)
	}
}

func TestExecuteInterrupted(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("scanning is Linux only")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code, _, stderr := run(ctx, t, "scan", "--format", "json", "--root", t.TempDir())
	if code != ExitInterrupted {
		t.Errorf("exit code = %d, want %d", code, ExitInterrupted)
	}
	if !strings.Contains(stderr, "interrupted") {
		t.Errorf("stderr = %q, want it to mention the interruption", stderr)
	}
}

// A signal that arrives after a command finished does not turn its success into an interruption.
func TestExecuteLateSignalKeepsFinishedResult(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code, _, stderr := run(ctx, t, "version"); code != ExitOK || stderr != "" {
		t.Errorf("exit code = %d, stderr %q", code, stderr)
	}
}

// Cobra's completion error path appends to $BASH_COMP_DEBUG_FILE; vmsctl
// must never create files on the host (ADR 0004).
func TestCompletionDoesNotWriteDebugFile(t *testing.T) {
	// Not parallel: it sets environment variables.
	debugFile := filepath.Join(t.TempDir(), "comp-debug.log")
	t.Setenv("BASH_COMP_DEBUG_FILE", debugFile)

	// An unknown flag makes cobra report a completion error.
	if code, _, _ := run(context.Background(), t, "__complete", "version", "--bogus", ""); code != ExitOK {
		t.Fatalf("exit code = %d", code)
	}
	if _, err := os.Stat(debugFile); !os.IsNotExist(err) {
		t.Errorf("completion created %s (stat err: %v)", debugFile, err)
	}

	code, stdout, _ := run(context.Background(), t, "__complete", "ver")
	if code != ExitOK || !strings.Contains(stdout, "version") {
		t.Errorf("completion of %q = %q (exit %d), want it to offer version", "ver", stdout, code)
	}
}

func TestVersionJSON(t *testing.T) {
	t.Parallel()
	code, stdout, stderr := run(context.Background(), t, "version", "--json")
	if code != ExitOK {
		t.Fatalf("exit code = %d, stderr: %q", code, stderr)
	}
	var got version.Info
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, stdout)
	}
	if got != version.Get() {
		t.Errorf("version --json = %+v, want %+v", got, version.Get())
	}
}
