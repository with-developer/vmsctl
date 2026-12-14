package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/cli"
)

// help returns the output of vmsctl ARGS --help.
func help(t *testing.T, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := cli.Execute(context.Background(), append(args, "--help"), &out, &errOut); code != 0 {
		t.Fatalf("vmsctl %s --help: exit %d: %s", strings.Join(args, " "), code, errOut.String())
	}
	return out.String()
}

// subcommands returns the commands a help output lists, without help and completion.
func subcommands(help string) map[string]bool {
	commands := map[string]bool{}
	in := false
	for _, line := range strings.Split(help, "\n") {
		switch {
		case strings.HasPrefix(line, "Available Commands:"):
			in = true
		case in && strings.TrimSpace(line) == "":
			in = false
		case in:
			name := strings.Fields(line)[0]
			if name != "help" && name != "completion" {
				commands[name] = true
			}
		}
	}
	return commands
}

// flagsOf returns the long flags a help output defines, such as --fail-on, from its flag lists only (not its
// examples or the descriptions of other flags).
func flagsOf(help string) map[string]bool {
	flags := map[string]bool{}
	for _, line := range strings.Split(help, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.HasPrefix(fields[0], "-") || !strings.HasPrefix(line, "  ") {
			continue
		}
		name := fields[0]
		if !strings.HasPrefix(name, "--") && len(fields) > 1 {
			name = fields[1] // -p, --profile
		}
		if strings.HasPrefix(name, "--") {
			flags[name] = true
		}
	}
	return flags
}

func readDoc(t *testing.T) []string {
	t.Helper()
	doc, err := os.ReadFile("doc.go")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(string(doc), "\n")
}

// The command documentation (doc.go, shown on pkg.go.dev) lists every command, and only commands that exist.
func TestDocListsEveryCommand(t *testing.T) {
	commands := subcommands(help(t))
	if len(commands) == 0 {
		t.Fatal("no commands in the help of vmsctl")
	}

	listed := map[string]bool{}
	in := false
	for _, line := range readDoc(t) {
		switch {
		case line == "# Commands":
			in = true
		case in && strings.HasPrefix(line, "# "):
			in = false
		case in && strings.HasPrefix(line, "  - "):
			name, _, ok := strings.Cut(strings.TrimPrefix(line, "  - "), ":")
			if !ok {
				t.Errorf("doc.go: a command line without a colon: %q", line)
				continue
			}
			listed[name] = true
		}
	}
	for name := range commands {
		if !listed[name] {
			t.Errorf("doc.go does not list the command %q", name)
		}
	}
	for name := range listed {
		if !commands[name] {
			t.Errorf("doc.go lists %q, which is not a command", name)
		}
	}
}

// Every example in the command documentation runs a command that exists, with flags it has.
func TestDocExamplesUseRealCommandsAndFlags(t *testing.T) {
	top := subcommands(help(t))
	examples := 0
	for _, line := range readDoc(t) {
		if !strings.HasPrefix(line, "\t") {
			continue
		}
		for _, part := range strings.Split(line, "&&") {
			_, invocation, ok := strings.Cut(part, "vmsctl ")
			if !ok || strings.Contains(part, "/vmsctl") {
				continue // not a run of vmsctl, such as the go install line
			}
			fields := strings.Fields(invocation)
			if len(fields) == 0 || !top[fields[0]] {
				t.Errorf("doc.go: an example runs %q, which is not a command", strings.TrimSpace(part))
				continue
			}
			examples++
			path := fields[:1]
			if len(fields) > 1 && subcommands(help(t, fields[0]))[fields[1]] {
				path = fields[:2]
			}
			flags := flagsOf(help(t, path...))
			for _, f := range fields[len(path):] {
				if !strings.HasPrefix(f, "--") {
					continue
				}
				name, _, _ := strings.Cut(f, "=")
				if !flags[name] {
					t.Errorf("doc.go: vmsctl %s has no flag %s", strings.Join(path, " "), name)
				}
			}
		}
	}
	if examples == 0 {
		t.Fatal("no examples found in doc.go")
	}
}
