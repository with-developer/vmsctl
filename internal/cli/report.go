package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/output"
	"github.com/with-developer/vmsctl/internal/push"
	"github.com/with-developer/vmsctl/internal/version"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
)

func newReportCommand() *cobra.Command {
	var out, title string
	var srv reportServer
	cmd := &cobra.Command{
		Use:   "report FILE... | report --server URL",
		Short: "Merge JSON results from many hosts into one HTML report",
		Long: `Report merges result documents written by "vmsctl scan --format json"
into one self-contained HTML file. The file makes no network requests and needs
no server, so it can be mailed to an auditor or archived.

With --server, the results are the latest one of every host of a fleet server
that matches (--label, --kind, --profile), read with a read token (scope api).
They are checked here as result files are, with this vmsctl's rules.

When a host was scanned more than once, the report shows the newest result and
says which ones it left out. Results with an unknown schema version, or that are
not well formed, are rejected.`,
		Example: `  vmsctl report results/*.json --output report.html
  vmsctl report --title "Q4 audit" web-*.json db-*.json -o q4.html
  vmsctl report --server https://vmsctl.example.org:8443 --token-file ~/.vmsctl-read --profile kisa-2026 -o fleet.html`,
		Args: func(_ *cobra.Command, args []string) error {
			switch {
			case srv.url != "" && len(args) > 0:
				return errors.New("give result files or --server, not both")
			case srv.url == "" && len(args) == 0:
				return errors.New("name the result files, or a server with --server")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return runReport(cmd, args, srv, out, title)
		},
	}
	fl := cmd.Flags()
	fl.StringVarP(&out, "output", "o", "", "write the report to this file (default: standard output, if it is not a terminal)")
	fl.StringVar(&title, "title", "", `title of the report (default "vmsctl report")`)
	fl.StringVar(&srv.url, "server", "", "take the latest result of every matching host from this fleet server, such as https://vmsctl.example.org:8443")
	fl.StringVar(&srv.tokenFile, "token-file", "", "with --server: read the read token (scope api) from this file (default: the VMSCTL_TOKEN environment variable)")
	fl.StringVar(&srv.pin, "pin", "", `with --server: trust the server's public key ("sha256/<base64>") instead of the system roots`)
	fl.StringVar(&srv.label, "label", "", `with --server: only hosts with this label ("key=value")`)
	fl.StringVar(&srv.kind, "kind", "host", `with --server: "host" or "image"`)
	fl.StringVar(&srv.profile, "profile", "", "with --server: only hosts whose latest scan has this profile")
	fl.IntVar(&srv.staleDays, "stale-days", 7, "with --server: a host that has not reported for this many days is marked stale in the report")
	return cmd
}

// reportServer says where "vmsctl report --server" takes its results from.
type reportServer struct {
	url, tokenFile, pin, label, kind, profile string
	staleDays                                 int
}

// maxReportHosts bounds the hosts of one report from a server: a larger fleet is narrowed with --label.
const maxReportHosts = 2000

func runReport(cmd *cobra.Command, files []string, srv reportServer, out, title string) error {
	if out == "" && isTerminal(cmd.OutOrStdout()) {
		return errors.New("the report is an HTML file: name it with --output, or redirect standard output")
	}
	builtin, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		return err
	}
	var inputs []output.ReportInput
	if srv.url != "" {
		inputs, err = serverInputs(cmd, srv, builtin)
	} else {
		inputs, err = fileInputs(files, builtin)
	}
	if err != nil {
		return err
	}
	opts := output.ReportOptions{Title: title, Tool: version.Get().Version, Now: time.Now()}
	if out == "" {
		return output.WriteReport(cmd.OutOrStdout(), inputs, opts)
	}
	return output.WriteReportFile(out, inputs, opts)
}

// serverInputs are the latest results of the hosts of a fleet server that match. They come from hosts through a server: each is
// checked as a result file is, and its fix text, titles and severity are this vmsctl's rules' (ADR 0018, 0022).
func serverInputs(cmd *cobra.Command, srv reportServer, builtin *engine.Content) ([]output.ReportInput, error) {
	if srv.kind != "host" && srv.kind != "image" {
		return nil, errors.New(`--kind is "host" or "image"`)
	}
	if srv.staleDays < 1 || srv.staleDays > 365 {
		return nil, errors.New("--stale-days is a number of days from 1 to 365")
	}
	token, err := readToken(srv.tokenFile)
	if err != nil {
		return nil, err
	}
	opts := push.Options{URL: srv.url, Token: token, Pin: srv.pin}
	hosts, err := push.Hosts(cmd.Context(), opts, push.HostQuery{Label: srv.label, Kind: srv.kind, Profile: srv.profile, StaleDays: srv.staleDays}, maxReportHosts)
	if err != nil {
		return nil, err
	}
	var inputs []output.ReportInput
	other := 0
	for _, h := range hosts {
		if srv.profile != "" && h.OtherProfile {
			other++
			continue
		}
		doc, err := push.Result(cmd.Context(), opts, h.LatestScan, output.MaxResultSize)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", oneLineText(h.Name), err)
		}
		res, err := output.ReadResult(bytes.NewReader(doc))
		if err != nil {
			return nil, fmt.Errorf("%s (scan %d): %w", oneLineText(h.Name), h.LatestScan, err)
		}
		output.TrustTitles(res, builtin)
		output.TrustFixes(res, builtin)
		name := h.Name
		if h.Stale {
			name += fmt.Sprintf(" (no result for %d days or more)", srv.staleDays)
		}
		inputs = append(inputs, output.ReportInput{Name: name, Result: res})
	}
	if other > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "vmsctl: %d host(s) left out: their latest scan has no control of %s\n", other, srv.profile)
	}
	if len(inputs) == 0 {
		return nil, errors.New("no host of the server matches")
	}
	return inputs, nil
}

// fileInputs are the result files named on the command line.
func fileInputs(files []string, builtin *engine.Content) ([]output.ReportInput, error) {
	inputs := make([]output.ReportInput, 0, len(files))
	seen := map[string]bool{}
	var unique []string
	for _, name := range files {
		// The same file named twice (an overlapping glob) is one input.
		key := name
		if abs, err := filepath.Abs(name); err == nil {
			key = abs
		}
		if !seen[key] {
			seen[key] = true
			unique = append(unique, name)
		}
	}
	files = unique
	for _, name := range files {
		res, err := readResultFile(name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		// A result file may come from any host: a built-in control's titles and severity, and the fix of a built-in check, are
		// the rules' own (ADR 0018, 0022).
		output.TrustTitles(res, builtin)
		output.TrustFixes(res, builtin)
		inputs = append(inputs, output.ReportInput{Name: displayName(name, files), Result: res})
	}
	return inputs, nil
}

// displayName is how a result file is named in the report: its file name,
// or the path as given when another file has the same name.
func displayName(name string, all []string) string {
	same := 0
	for _, other := range all {
		if filepath.Base(other) == filepath.Base(name) {
			same++
		}
	}
	if same > 1 {
		return filepath.Clean(name)
	}
	return filepath.Base(name)
}

// readResultFile reads a result document the user named. It is vmsctl's
// own output, read on the machine making the report, not a file of a
// scanned host.
func readResultFile(name string) (*engine.Result, error) {
	f, err := os.Open(name) //nolint:forbidigo,gosec // a result file the user named, not the scanned host (G304)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return output.ReadResult(f)
}
