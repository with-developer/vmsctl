// Package cli defines the vmsctl command-line interface.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/with-developer/vmsctl/internal/version"
)

// Process exit codes.
const (
	ExitOK          = 0   // success; nothing failed at or above the --fail-on threshold
	ExitFail        = 1   // the scan found failures (used by `vmsctl scan`)
	ExitError       = 2   // usage error, or the command could not run
	ExitInterrupted = 130 // interrupted by SIGINT or SIGTERM
)

// Execute runs the CLI with args (without the program name) and returns the
// process exit code. The command is interrupted when ctx is canceled.
func Execute(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	// Cobra's hidden __complete command appends debug output to the file named
	// by this variable; vmsctl never writes to the host it runs on (ADR 0004).
	_ = os.Unsetenv("BASH_COMP_DEBUG_FILE")
	if args == nil {
		args = []string{} // cobra falls back to os.Args when given nil
	}

	cmd := newRootCommand()
	cmd.SetArgs(args)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	err := cmd.ExecuteContext(ctx)
	var findings *findingsError
	var regressed *regressionError
	var packProblems *packTestError
	switch {
	case errors.As(err, &findings), errors.As(err, &regressed), errors.As(err, &packProblems):
		// The scan finished and its result was written; a signal that came
		// afterwards does not make it interrupted.
		_, _ = fmt.Fprintf(stderr, "vmsctl: %s\n", errorText(err))
		return ExitFail
	case err == nil:
		return ExitOK
	case ctx.Err() != nil && errors.Is(err, ctx.Err()):
		_, _ = fmt.Fprintln(stderr, "vmsctl: interrupted")
		return ExitInterrupted
	default:
		text := errorText(err)
		if _, _, unknown := cmd.Find(args); unknown != nil {
			text = err.Error() // cobra's: the command is quoted, and the ones it suggests are on lines of their own
		}
		_, _ = fmt.Fprintf(stderr, "vmsctl: %s\n", text)
		return ExitError
	}
}

func newRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "vmsctl",
		Short: "Check a Linux host's security configuration against hardening baselines",
		Long: `vmsctl checks a Linux host's security configuration against hardening
baselines and reports a result per control. It only observes: it never
changes the host it scans.`,
		Version:       version.Get().String(),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetVersionTemplate("{{.Version}}\n")
	// Usage is not printed on an error (SilenceUsage): a wrong flag says where to find the right ones.
	root.SetFlagErrorFunc(func(c *cobra.Command, err error) error {
		return fmt.Errorf("%w (see: %s --help)", err, c.CommandPath())
	})
	root.SetHelpCommand(newHelpCommand())
	root.AddCommand(newScanCommand(), newReportCommand(), newDiffCommand(), newPushCommand(), newAgentCommand(), newKeyCommand(), newServerCommand(), newPackCommand(), newExplainCommand(), newVersionCommand())
	return root
}

// newHelpCommand replaces cobra's default help command, which exits 0 for an
// unknown topic.
func newHelpCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "help [command]",
		Short: "Help about any command",
		RunE: func(cmd *cobra.Command, args []string) error {
			target, rest, err := cmd.Root().Find(args)
			if err != nil || len(rest) > 0 {
				return fmt.Errorf("unknown help topic %q", strings.Join(args, " "))
			}
			return target.Help()
		},
	}
}

// errorText is the text of an error as it is printed. An error repeats what it was given (a path, a flag, the answer of a
// server), so each of its lines goes through printable: a line break in a path does not begin a line of the output, which a
// CI log could take for a command. A line break stays only between the errors of an errors.Join, so an error that is a list
// (of problems, or the lines of an expression with a caret under the column) is made with it.
func errorText(err error) string {
	if list, ok := err.(interface{ Unwrap() []error }); ok { // this error, not one it wraps
		var raw, lines []string
		for _, e := range list.Unwrap() {
			raw, lines = append(raw, e.Error()), append(lines, errorText(e))
		}
		if strings.Join(raw, "\n") != err.Error() { // of an fmt.Errorf with more than one %w
			return printable(err.Error())
		}
		return strings.Join(lines, "\n")
	}
	text := err.Error()
	if inner := errors.Unwrap(err); inner != nil {
		// The last one: a path in front can have the same text.
		if i := strings.LastIndex(text, inner.Error()); i >= 0 {
			return printable(text[:i]) + errorText(inner) + printable(text[i+len(inner.Error()):])
		}
	}
	return printable(text)
}
