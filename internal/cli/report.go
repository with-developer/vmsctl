package cli

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
They are checked here as result files are, with this vmsctl's rules. A host that
sends its profiles in separate scans has its latest result of each in the report.

A control that a waiver kept by the server covers now, and that the host
reported as FAIL or MANUAL, is WAIVED in the report as it is in the dashboard,
and marked "waived on the server". --no-server-waivers leaves these waivers
out: the report then has only what the hosts reported.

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
	fl.StringVar(&srv.profile, "profile", "", "with --server: only this profile's controls, of the hosts that have a result of it")
	fl.BoolVar(&srv.noWaivers, "no-server-waivers", false, "with --server: leave out the waivers kept by the server, for what the hosts themselves reported")
	fl.IntVar(&srv.staleDays, "stale-days", 7, "with --server: the report notes a host that has not reported (the profile) for this many days")
	return cmd
}

// reportServer says where "vmsctl report --server" takes its results from.
type reportServer struct {
	url, tokenFile, pin, label, kind, profile string
	staleDays                                 int
	noWaivers                                 bool
}

// maxReportHosts bounds the hosts of one report from a server: a larger fleet is narrowed with --label.
const maxReportHosts = 2000

func runReport(cmd *cobra.Command, files []string, srv reportServer, out, title string) error {
	if out == "" && isTerminal(cmd.OutOrStdout()) {
		return errors.New("the report is an HTML file: name it with --output, or redirect standard output")
	}
	if srv.url == "" {
		for _, name := range []string{"token-file", "pin", "label", "kind", "profile", "stale-days", "no-server-waivers"} {
			if cmd.Flags().Changed(name) {
				return fmt.Errorf("--%s is for a report from a server (--server)", name)
			}
		}
	}
	builtin, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		return err
	}
	var inputs []output.ReportInput
	var notes []string
	if srv.url != "" {
		inputs, notes, err = serverInputs(cmd, srv, builtin)
	} else {
		inputs, err = fileInputs(files, builtin)
	}
	if err != nil {
		return err
	}
	opts := output.ReportOptions{Title: title, Tool: version.Get().Version, Now: time.Now(), Notes: notes}
	if out == "" {
		return output.WriteReport(cmd.OutOrStdout(), inputs, opts)
	}
	return output.WriteReportFile(out, inputs, opts)
}

// serverInputs are the latest results of the hosts of a fleet server that match, and the notes the report carries about them: the
// hosts it leaves out, and those that stopped reporting. The results come from hosts through a server: each is checked as a result
// file is, and its fix text, titles and severity are this vmsctl's rules' (ADR 0018, 0022).
func serverInputs(cmd *cobra.Command, srv reportServer, builtin *engine.Content) ([]output.ReportInput, []string, error) {
	if srv.kind != "host" && srv.kind != "image" {
		return nil, nil, errors.New(`--kind is "host" or "image"`)
	}
	if srv.staleDays < 1 || srv.staleDays > 365 {
		return nil, nil, errors.New("--stale-days is a number of days from 1 to 365")
	}
	token, err := readToken(srv.tokenFile)
	if err != nil {
		return nil, nil, err
	}
	warnTokenFile(cmd.ErrOrStderr(), srv.tokenFile)
	reader, err := push.NewReader(push.Options{URL: srv.url, Token: token, Pin: srv.pin})
	if err != nil {
		return nil, nil, err
	}
	hosts, err := reader.Hosts(cmd.Context(), push.HostQuery{Label: srv.label, Kind: srv.kind, StaleDays: srv.staleDays, Waivers: !srv.noWaivers, Profile: cmp.Or(srv.profile, "all")}, maxReportHosts)
	if err != nil {
		return nil, nil, err
	}
	var inputs []output.ReportInput
	var notes []string
	leaveOut := func(format string, args ...any) {
		note := fmt.Sprintf(format, args...)
		notes = append(notes, note)
		fmt.Fprintf(cmd.ErrOrStderr(), "vmsctl: %s\n", oneLineText(note))
	}
	// A server before 1.2 keeps no waivers and does not know the question: its report is what it always was.
	waivers := !srv.noWaivers
	if waivers && slices.ContainsFunc(hosts, func(h push.Host) bool { return h.ServerWaivers == nil }) {
		waivers = false
		fmt.Fprintln(cmd.ErrOrStderr(), "vmsctl: the server does not say which waivers it keeps (it is older than 1.2): the report has what the hosts reported")
	}
	other, twice := 0, 0
	for _, h := range hosts {
		scans := latestScans(h)
		apart := len(scans) > 1 // what is said of one of them names its profiles
		if srv.profile != "" {
			scans = slices.DeleteFunc(scans, func(l latestScan) bool { return l.profiles != nil && !slices.Contains(l.profiles, srv.profile) })
			for i := range scans {
				if scans[i].profiles != nil {
					scans[i].profiles = []string{srv.profile}
				}
			}
			if len(scans) == 0 {
				other++
			}
		}
		in := 0
		for i, l := range scans {
			result := "result"
			if apart {
				result += " of " + strings.Join(l.profiles, ", ")
			}
			res, err := storedResult(cmd.Context(), reader, l.scan, builtin)
			if err != nil {
				leaveOut("%s is left out: its latest %s (scan %d) could not be read: %v.", h.Name, result, l.scan, err)
				continue
			}
			switch of := l.profiles; {
			case of == nil && srv.profile == "": // whatever it has
			case of == nil && !onlyProfiles(res, []string{srv.profile}):
				other++
				continue
			case of != nil && !onlyProfiles(res, of):
				leaveOut("%s is left out: scan %d has no control of %s, and the server says it does.", h.Name, l.scan, strings.Join(of, ", "))
				continue
			}
			input := output.ReportInput{Name: h.Name, Result: res}
			if len(scans) > 1 {
				input.Name = strings.Join(l.profiles, ", ") // beside the host's name, which its other results have too
			}
			if waivers {
				list := slices.DeleteFunc(slices.Clone(h.ServerWaivers), func(w push.ServerWaiver) bool {
					if srv.profile != "" && w.Profile != srv.profile {
						return true // the report does not have its control
					}
					of := slices.IndexFunc(scans, func(l latestScan) bool { return slices.Contains(l.profiles, w.Profile) })
					return max(of, 0) != i // one of no result here is tried on the first, to say that it is not applied
				})
				if n, err := waiveOnServer(&input, list); n > 0 {
					leaveOut("%d waiver(s) the server gives for %s are not applied; the first: %v.", n, h.Name, err)
				}
			}
			inputs = append(inputs, input)
			in++
			if l.stale {
				notes = append(notes, fmt.Sprintf("%s has sent no %s for %d days or more: its latest came on %s.", h.Name, result, srv.staleDays, day(l.receivedAt)))
			}
		}
		if in > 1 {
			twice++
		}
	}
	if other > 0 {
		leaveOut("%d host(s) are left out: they have no result of %s.", other, srv.profile)
	}
	if twice > 0 {
		notes = append(notes, fmt.Sprintf("%d host(s) sent their profiles in separate scans: each is here once for every scan that has the latest result of a profile, and is counted as often.", twice))
	}
	if len(inputs) == 0 {
		return nil, nil, errors.New("no host of the server matches")
	}
	return inputs, notes, nil
}

// latestScan is a scan that has the latest result of some of a host's profiles: nil when the server does not say of which, so that it is
// of whatever the scan was made with.
type latestScan struct {
	scan       int64
	profiles   []string
	receivedAt string
	stale      bool
}

// latestScans are the scans that a host's latest results of its profiles are of: one, unless it sent the profiles in separate scans.
func latestScans(h push.Host) []latestScan {
	var out []latestScan
	for _, r := range h.Results {
		i := slices.IndexFunc(out, func(l latestScan) bool { return l.scan == r.Scan })
		if i < 0 {
			i, out = len(out), append(out, latestScan{scan: r.Scan, receivedAt: r.ReceivedAt, stale: r.Stale})
		}
		out[i].profiles = append(out[i].profiles, r.Profile)
	}
	if len(out) == 0 { // an older server, or a scan without controls
		return []latestScan{{scan: h.LatestScan, receivedAt: h.LastScanAt, stale: h.Stale}}
	}
	return out
}

// storedResult is the result of a scan of the server, checked, with this vmsctl's texts of the built-in rules.
func storedResult(ctx context.Context, reader *push.Reader, scan int64, builtin *engine.Content) (*engine.Result, error) {
	doc, err := reader.Result(ctx, scan, output.MaxResultSize)
	if err != nil {
		return nil, err
	}
	res, err := output.ReadResult(bytes.NewReader(doc))
	if err != nil {
		return nil, err
	}
	output.TrustTitles(res, builtin)
	output.TrustFixes(res, builtin)
	return res, nil
}

// waiveOnServer applies waivers that the server says cover a result, and returns how many could not be, with why for the first. The
// answer of the server is not trusted: see output.ReportInput.WaiveOnServer.
func waiveOnServer(in *output.ReportInput, list []push.ServerWaiver) (refused int, first error) {
	for _, w := range list {
		by := w.Waiver.CreatedBy
		who := "" // a kind this vmsctl does not know: the report says nobody rather than something wrong
		switch by.Kind {
		case "token":
			who = fmt.Sprintf("the token %q", by.Name)
		case "cli":
			who = "the server's command line"
		}
		var err error
		if w.Waiver.Source != "server" {
			err = fmt.Errorf("the waiver of %.64q is not one of the server", w.Control)
		} else {
			err = in.WaiveOnServer(output.ServerWaiver{Profile: w.Profile, Control: w.Control, ID: w.Waiver.ID, Reason: w.Waiver.Reason, Expires: w.Waiver.Expires, By: who})
		}
		if err != nil {
			if refused++; first == nil {
				first = err
			}
		}
	}
	return refused, first
}

// day is the date of a time the server gives (RFC 3339), or the text as it came when it is not one.
func day(t string) string {
	if parsed, err := time.Parse(time.RFC3339Nano, t); err == nil {
		return parsed.UTC().Format(time.DateOnly)
	}
	return t
}

// onlyProfiles keeps, of a result, the controls of the profiles, and says whether it has any.
func onlyProfiles(res *engine.Result, profiles []string) bool {
	res.Controls = slices.DeleteFunc(res.Controls, func(c engine.ControlResult) bool { return !slices.Contains(profiles, c.Profile) })
	res.Profiles = slices.DeleteFunc(res.Profiles, func(p engine.ProfileInfo) bool { return !slices.Contains(profiles, p.ID) })
	return len(res.Controls) > 0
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
