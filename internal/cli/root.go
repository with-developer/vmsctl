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
	return execute(ctx, args, stdout, stderr, loadBuiltin)
}

func execute(ctx context.Context, args []string, stdout, stderr io.Writer, load contentLoader) int {
	// Cobra's hidden __complete command appends debug output to the file named
	// by this variable; vmsctl never writes to the host it runs on (ADR 0004).
	_ = os.Unsetenv("BASH_COMP_DEBUG_FILE")
	if args == nil {
		args = []string{} // cobra falls back to os.Args when given nil
	}

	cmd := newRootCommand(load)
	cmd.SetArgs(args)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	// Cobra adds these when it runs the command; unknownSubcommand has to see them before.
	cmd.InitDefaultCompletionCmd(args...)
	initHelpFlags(cmd)
	if err := unknownSubcommand(cmd, args); err != nil {
		_, _ = fmt.Fprintf(stderr, "vmsctl: %s\n", err) // as cobra's below: the command is quoted
		return ExitError
	}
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

func newRootCommand(load contentLoader) *cobra.Command {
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
	root.AddCommand(newScanCommand(load), newReportCommand(load), newDiffCommand(load), newPushCommand(), newAgentCommand(load), newKeyCommand(), newServerCommand(load), newPackCommand(load), newExplainCommand(load), newVersionCommand())
	return root
}

// initHelpFlags gives a command and those under it their --help. Cobra adds it to the command it found, so while it looks for one it takes
// the word after -h for the value of a flag: "vmsctl -h server backup" would be the unknown command "backup".
func initHelpFlags(c *cobra.Command) {
	c.InitDefaultHelpFlag()
	for _, sub := range c.Commands() {
		initHelpFlags(sub)
	}
}

// unknownSubcommand is the error of a command that only groups others ("vmsctl server") and is given one it does not have.
// Cobra reports that for the root command only: for the others it prints the help of the group and succeeds.
func unknownSubcommand(root *cobra.Command, args []string) error {
	group, rest, err := root.Find(args)
	if err != nil || group.Runnable() {
		return nil
	}
	// Up to the first argument that is not a flag: what follows are the flags of the command that was meant.
	group.Flags().SetInterspersed(false)
	if err := group.ParseFlags(rest); err != nil || group.Flags().NArg() == 0 {
		return nil // a wrong flag of the group, --help, or no subcommand: cobra's
	}
	name := group.Flags().Arg(0)
	switch {
	case group.Flags().ArgsLenAtDash() == 0: // nothing after it is a subcommand, not even the name of one
		name = "--"
	case name == "help": // "vmsctl server help": cobra prints the help of the group
		return nil
	}
	group.SuggestionsMinimumDistance = 2 // cobra's default, which it sets only for its own error
	var suggestions strings.Builder
	if names := group.SuggestionsFor(name); len(names) > 0 && name != "" { // every name starts with ""
		suggestions.WriteString("\n\nDid you mean this?\n")
		for _, n := range names {
			fmt.Fprintf(&suggestions, "\t%s\n", n)
		}
	}
	return fmt.Errorf("unknown command %q for %q%s", name, group.CommandPath(), &suggestions)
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
