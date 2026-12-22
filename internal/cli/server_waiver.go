package cli

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/with-developer/vmsctl/internal/server"
)

func newServerWaiverCommand(dbPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "waiver",
		Short: "Accept a finding on a host, for a reason, until a day",
		Long: `A waiver kept by the server accepts one control of one host or image: the dashboard, the read API and
the webhook show the control as WAIVED instead of FAIL or MANUAL, until the last day of the waiver.
Nothing is sent to the host and no stored result changes: a scan on the host and the stored results
still say what the host reported.

Every waiver made and revoked is in the hash-chained audit table.`,
	}
	cmd.AddCommand(newWaiverAddCommand(dbPath), newWaiverListCommand(dbPath), newWaiverRevokeCommand(dbPath))
	return cmd
}

func newWaiverAddCommand(dbPath *string) *cobra.Command {
	var hosts, replace []int64
	var n server.NewWaiver
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Waive a control on one or more hosts",
		Long: `Add makes a waiver of a control for each host given (all of them or none), as one batch that can be
revoked together. The control must be FAIL or MANUAL in the latest result of the host (or WAIVED by its
own vmsctl.yaml), with no check that is ERROR, and the waiver is bound to the revision of the profile in
that result: when a later result has another revision, the control is no longer covered.

A waiver is never edited. To change its last day or its reason, replace it with --replace: the new
one takes the control and the host of the old one, which is revoked in the same transaction.`,
		Example: `  vmsctl server host list
  vmsctl server waiver add --host 4,7 --profile kisa-2026 --control U-01 \
    --reason "Accepted by the security team (SEC-142)" --expires 2027-03-31
  vmsctl server waiver add --replace 12 --expires 2027-06-30`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var list []server.NewWaiver
			if len(replace) > 0 {
				for _, name := range []string{"host", "profile", "control"} {
					if cmd.Flags().Changed(name) {
						return fmt.Errorf("--replace takes the control and the host of the waiver it replaces: leave --%s out", name)
					}
				}
				if n.Reason == "" && n.Expires == "" {
					return errors.New("--replace needs --expires, --reason or both: what the new waiver changes")
				}
				for _, id := range unique(replace) {
					if id < 1 {
						return fmt.Errorf("%d is not a waiver ID (see: vmsctl server waiver list)", id)
					}
					w := n
					w.Replaces = id
					list = append(list, w)
				}
			} else {
				if len(hosts) == 0 || n.Profile == "" || n.Control == "" {
					return errors.New("--host, --profile and --control say what is waived (or --replace a waiver)")
				}
				for _, id := range unique(hosts) {
					w := n
					w.Asset = id
					list = append(list, w)
				}
			}
			store, err := openStore(cmd.Context(), cmd.ErrOrStderr(), *dbPath, existingDB)
			if err != nil {
				return err
			}
			defer store.Close()
			made, err := store.AddWaivers(cmd.Context(), server.ActorCLI, "cli", list)
			if err != nil {
				return err
			}
			for _, w := range made {
				more := ""
				if w.Replaces != 0 {
					more = fmt.Sprintf(", in place of waiver %d", w.Replaces)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "waiver %d: %s (%s, revision %d) on %s until %s%s\n", w.ID, oneLineCLI(w.Control), oneLineCLI(w.Profile), w.Revision, oneLineCLI(w.Asset.Name), w.Expires, more)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "batch %s\n", made[0].Batch)
			return nil
		},
	}
	fl := cmd.Flags()
	fl.Int64SliceVar(&hosts, "host", nil, "the ID of a host or an image (vmsctl server host list); repeat it or separate IDs with commas")
	fl.StringVar(&n.Profile, "profile", "", "the profile of the control, such as kisa-2026")
	fl.StringVar(&n.Control, "control", "", "the control, such as U-01")
	fl.StringVar(&n.Reason, "reason", "", "why the finding is accepted: one line, at most 500 characters (required, except with --replace)")
	fl.StringVar(&n.Expires, "expires", "", "the last day the waiver applies (YYYY-MM-DD, UTC), at most 366 days from now (required, except with --replace)")
	fl.Int64Var(&n.Revision, "revision", 0, "refuse if the host's latest result has another revision of the profile than this")
	fl.StringVar(&n.Digest, "digest", "", "refuse if the host's latest result has another digest of the profile than this")
	fl.Int64SliceVar(&replace, "replace", nil, "the ID of a waiver to replace; repeat it or separate IDs with commas")
	return cmd
}

// unique is ids without the repeated ones, in the same order.
func unique(ids []int64) []int64 {
	out := make([]int64, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if !seen[id] {
			out = append(out, id)
		}
		seen[id] = true
	}
	return out
}

func newWaiverListCommand(dbPath *string) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the waivers in force",
		Long: `List shows the waivers in force, the one that ends first at the top. A stale one covers nothing: the
latest result of its host is not of the profile revision it was written for, so replace or revoke it.
--all adds those that expired or were revoked.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := openStore(cmd.Context(), cmd.ErrOrStderr(), *dbPath, readDB)
			if err != nil {
				return err
			}
			defer store.Close()
			list, err := store.Waivers(cmd.Context(), server.WaiverFilter{})
			if err != nil {
				return readErr(store, err)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tSTATE\tHOST\tPROFILE\tREVISION\tCONTROL\tREPORTED\tLAST DAY\tMADE BY\tBATCH\tREASON")
			for _, w := range list.Waivers {
				if !all && w.State != server.WaiverActive && w.State != server.WaiverStale {
					continue
				}
				by := w.CreatedBy.Kind
				if w.CreatedBy.Kind == "token" {
					by = fmt.Sprintf("token %d %s", w.CreatedBy.ID, w.CreatedBy.Name)
				}
				reason := w.Reason
				if w.State == server.WaiverRevoked {
					reason += " (revoked: " + w.RevokeReason + ")"
				}
				fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n", w.ID, w.State, oneLineCLI(w.Asset.Name), oneLineCLI(w.Profile), w.Revision, oneLineCLI(w.Control),
					orDash(oneLineCLI(w.HostStatus)), oneLineCLI(w.Expires), oneLineCLI(by), oneLineCLI(w.Batch), oneLineCLI(reason))
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "also the waivers that expired or were revoked")
	return cmd
}

func newWaiverRevokeCommand(dbPath *string) *cobra.Command {
	var batch, reason string
	cmd := &cobra.Command{
		Use:   "revoke [ID...]",
		Short: "Revoke waivers",
		Long: `Revoke ends waivers now, all of those given or none: the control reads again what the host reported.
What they covered before stays in the history.`,
		Example: `  vmsctl server waiver revoke 12 --reason "Fixed in the new image"
  vmsctl server waiver revoke --batch 3f9c2a7be1d04458 --reason "The exception was withdrawn"`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if (len(args) == 0) == (batch == "") {
				return errors.New("give the IDs of the waivers, or --batch (see: vmsctl server waiver list)")
			}
			ids := make([]int64, 0, len(args))
			for _, a := range args {
				id, err := strconv.ParseInt(a, 10, 64)
				if err != nil || id < 1 {
					return fmt.Errorf("%q is not a waiver ID (see: vmsctl server waiver list)", a)
				}
				ids = append(ids, id)
			}
			ids = unique(ids)
			if strings.TrimSpace(reason) == "" {
				return errors.New("--reason is required: why the waiver ends")
			}
			store, err := openStore(cmd.Context(), cmd.ErrOrStderr(), *dbPath, existingDB)
			if err != nil {
				return err
			}
			defer store.Close()
			revoked, err := store.RevokeWaivers(cmd.Context(), server.ActorCLI, "cli", ids, batch, reason)
			if err != nil {
				return err
			}
			for _, w := range revoked {
				fmt.Fprintf(cmd.OutOrStdout(), "waiver %d revoked: %s (%s) on %s\n", w.ID, oneLineCLI(w.Control), oneLineCLI(w.Profile), oneLineCLI(w.Asset.Name))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&batch, "batch", "", "revoke the waivers of this batch that are in force")
	cmd.Flags().StringVar(&reason, "reason", "", "why: one line, at most 500 characters (required)")
	return cmd
}
