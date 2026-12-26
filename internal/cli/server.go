package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/panics"
	"github.com/with-developer/vmsctl/internal/server"
	"github.com/with-developer/vmsctl/internal/signing"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
)

func newServerCommand() *cobra.Command {
	var dbPath string
	cmd := &cobra.Command{
		Use:   "server",
		Short: "Run the fleet server and dashboard that collect scan results (docs/fleet.md)",
		Long: `The server receives the scan results that hosts push with "vmsctl push",
keeps them in a SQLite database and checks every request: a valid token, a bounded and
well-formed result, a host identity that fits the token. It has no connection to the hosts:
they send, it never asks.

The database is one file (--db). Only "run" and "token create" make it: the other commands
refuse a --db that does not exist. Tokens are made with "vmsctl server token create" and
shown once; only their hash is stored.`,
		// Without --db the default file is used, unless only the old default name exists (ADR 0017).
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("db") || cmd.Name() == "demo" { // demo keeps its data in memory
				return nil
			}
			return checkDefaultDB(dbPath, legacyDBPath)
		},
	}
	cmd.PersistentFlags().StringVar(&dbPath, "db", defaultDBPath, "the server's SQLite database")
	cmd.AddCommand(newServerRunCommand(&dbPath), newServerTokenCommand(&dbPath), newServerVerifyCommand(&dbPath), newServerDemoCommand(), newServerPruneCommand(&dbPath), newServerBackupCommand(&dbPath), newServerStatsCommand(&dbPath), newServerHostCommand(&dbPath), newServerWaiverCommand(&dbPath))
	return cmd
}

func newServerRunCommand(dbPath *string) *cobra.Command {
	var lc server.ListenConfig
	var maxBody int64
	var rate int
	var retention, staleAfter time.Duration
	var webhookURL, webhookSecretFile, webhookLang, publicURL string
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Listen for results",
		Long: `Run listens over TLS. Without --tls-cert and --tls-key it makes a self-signed certificate next to
the database (tls.crt, tls.key) and prints its pin: give that to "vmsctl push --pin". Plain
HTTP is only allowed on a loopback address, or behind a TLS proxy with --behind-proxy.`,
		Example: `  vmsctl server token create --name web-01 --host web-01
  vmsctl server run --listen :8443`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := lc.Validate(); err != nil { // before a database is made
				return err
			}
			if webhookURL == "" {
				v, err := env("WEBHOOK_URL")
				if err != nil {
					return err
				}
				webhookURL = v
			}
			webhookURL = strings.TrimSpace(webhookURL)
			var hook *server.Webhook
			if webhookURL != "" {
				if err := server.ValidateWebhookURL(webhookURL); err != nil {
					return err
				}
				hook = &server.Webhook{URL: webhookURL}
				if webhookSecretFile != "" {
					secret, err := readSecretFile(webhookSecretFile)
					if err != nil {
						return err
					}
					hook.Secret = secret
				}
			} else if webhookSecretFile != "" {
				return errors.New("--webhook-secret-file needs --webhook-url")
			}
			if publicURL != "" {
				if hook == nil {
					return errors.New("--public-url needs --webhook-url: it is for the links of webhook events")
				}
				if err := server.ValidatePublicURL(publicURL); err != nil {
					return fmt.Errorf("--public-url: %w", err)
				}
			}
			lang, err := resolveLang(webhookLang)
			if err != nil {
				return fmt.Errorf("--webhook-lang: %w", err)
			}
			store, err := openStore(cmd.Context(), cmd.ErrOrStderr(), *dbPath, makeDB)
			if err != nil {
				return err
			}
			defer store.Close()
			content, err := engine.Load(rules.FS, profiles.FS)
			if err != nil {
				return err
			}
			lc.GeneratedDir = filepath.Dir(*dbPath)
			logger := slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil))
			srv := server.New(server.Config{Store: store, MaxBody: maxBody, Rate: rate, Logger: logger, BehindProxy: lc.BehindProxy, Content: content})
			out := cmd.OutOrStdout()
			// The prune loop and the notifier use the store: they end, and are waited for, before it is
			// closed and before the command returns, also when Serve fails before the context ends.
			ctx, stop := context.WithCancelCause(cmd.Context())
			var background sync.WaitGroup
			defer func() {
				stop(nil)
				background.Wait()
			}()
			bg := server.Background{Logger: logger, Lost: stop}
			if retention > 0 {
				background.Go(func() { pruneLoop(ctx, store, retention, logger, bg) })
			}
			background.Go(func() {
				bg.Run("trend", func() {
					if err := store.ReadTrendScans(ctx); err != nil && ctx.Err() == nil {
						logger.Warn("reading the scans of the trend: the first trend will take longer", "error", err)
					}
				})
			})
			if hook != nil {
				n := &server.Notifier{Store: store, Hook: hook, StaleAfter: staleAfter, Lang: lang, PublicURL: publicURL, Logger: logger, Lost: stop}
				background.Go(func() { n.Run(ctx, 30*time.Second) })
			}
			err = srv.Serve(ctx, lc, func(addr, pin string) {
				if pin != "" {
					fmt.Fprintf(out, "listening on https://%s\ncertificate pin: %s\n", addr, pin)
				} else {
					fmt.Fprintf(out, "listening on http://%s\n", addr)
				}
			})
			if cause := context.Cause(ctx); errors.Is(cause, server.ErrDatabaseLost) {
				return cause // an error, so that a service manager starts the server again
			}
			return err
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&lc.Addr, "listen", "127.0.0.1:8443", "address to listen on")
	fl.StringVar(&lc.CertFile, "tls-cert", "", "TLS certificate (PEM)")
	fl.StringVar(&lc.KeyFile, "tls-key", "", "TLS private key (PEM)")
	fl.BoolVar(&lc.PlainHTTP, "plain-http", false, "serve plain HTTP (loopback addresses only, unless --behind-proxy)")
	fl.BoolVar(&lc.BehindProxy, "behind-proxy", false, "allow --plain-http on a non-loopback address: a TLS proxy is in front")
	fl.Int64Var(&maxBody, "max-result-bytes", server.DefaultMaxBody, "the largest result accepted")
	fl.IntVar(&rate, "rate", 60, "results per minute one token may send")
	fl.StringVar(&webhookURL, "webhook-url", "", "post an event here when a host gets worse or stops reporting, and when a waiver kept by the server is made, revoked or expires (https; or set VMSCTL_WEBHOOK_URL: the URL can be a secret)")
	fl.StringVar(&webhookSecretFile, "webhook-secret-file", "", "a file with the secret the webhook body is signed with (HMAC-SHA256 in "+server.HeaderWebhookSignature+")")
	fl.StringVar(&publicURL, "public-url", "", "the dashboard's address as people open it, such as https://vmsctl.example.org:8443: webhook events link to the host's page")
	fl.StringVar(&webhookLang, "webhook-lang", "", "the language of the one-line text of a webhook event: en or ko (default: VMSCTL_LANG, else en)")
	fl.Var(newLongDuration(&staleAfter, 7*24*time.Hour), "stale-after", "report a host that has not reported for this long (with --webhook-url)")
	fl.Var(newLongDuration(&retention, 400*24*time.Hour), "retention", "delete scans older than this once a day, except the latest scan of each host with each of its profiles (0 keeps everything)")
	return cmd
}

func newServerTokenCommand(dbPath *string) *cobra.Command {
	cmd := &cobra.Command{Use: "token", Short: "Create, list and revoke tokens"}

	var name, host, scope, key string
	var expires time.Duration
	var anyHost bool
	create := &cobra.Command{
		Use:   "create",
		Short: "Create a token (shown once)",
		Long: `Create makes a token and prints it: it cannot be shown again. An ingest token is bound to one
host by --host: it can only send results of that host, and its host ID is pinned at its first use.
--any-host makes a token that may speak for every host; it is an explicit choice.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if scope == server.ScopeIngest && host == "" && !anyHost {
				return errors.New("an ingest token needs --host NAME, or --any-host to speak for every host")
			}
			if host != "" && anyHost {
				return errors.New("--host and --any-host exclude each other")
			}
			store, err := openStore(cmd.Context(), cmd.ErrOrStderr(), *dbPath, makeDB)
			if err != nil {
				return err
			}
			defer store.Close()
			var opts []server.CredentialOption
			if key != "" {
				if scope != server.ScopeIngest || signing.Fingerprint(key) == "" {
					return errors.New("--key is the public key (base64) of an ingest token's host, as \"vmsctl key generate\" prints it")
				}
				opts = append(opts, server.WithKey(key))
			}
			tok, id, err := store.CreateCredential(cmd.Context(), scope, name, host, expires, opts...)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s\n", tok)
			fmt.Fprintf(cmd.ErrOrStderr(), "token %d created; this is the only time it is shown\n", id)
			return nil
		},
	}
	fl := create.Flags()
	fl.StringVar(&name, "name", "", "a name to recognize the token by (required)")
	fl.StringVar(&host, "host", "", "the host name the token may speak for; an ingest token may be bound to a prefix of names, such as 'ghcr.io/acme/*' for the CI of an organization")
	fl.BoolVar(&anyHost, "any-host", false, "a token for every host")
	fl.StringVar(&scope, "scope", server.ScopeIngest, "ingest (send results), api (read), operator (read, and ask agents for scans) or admin (what an operator may, make and revoke the waivers kept by the server, and delete the results of a profile a host left)")
	fl.Var(newLongDuration(&expires, 0), "expires-in", "make the token expire after this long, such as 90d or 2160h (default: never)")
	fl.StringVar(&key, "key", "", "bind the token to this public key (base64): it only accepts results signed with it")
	_ = create.MarkFlagRequired("name")

	list := &cobra.Command{
		Use:   "list",
		Short: "List tokens",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := openStore(cmd.Context(), cmd.ErrOrStderr(), *dbPath, readDB)
			if err != nil {
				return err
			}
			defer store.Close()
			creds, err := store.ListCredentials(cmd.Context())
			if err != nil {
				return readErr(store, err)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tSCOPE\tNAME\tPREFIX\tHOST\tLAST USED\tSTATE")
			for _, c := range creds {
				state := "active"
				switch {
				case c.RevokedAt != "":
					state = "revoked"
				case c.ExpiresAt != "":
					state = "expires " + c.ExpiresAt
				}
				host := c.BoundName
				if host == "" {
					host = "(any)"
				}
				fmt.Fprintf(tw, "%d\t%s\t%s\t%s…\t%s\t%s\t%s\n", c.ID, c.Scope, oneLineCLI(c.Name), c.Prefix, oneLineCLI(host), orDash(c.LastUsedAt), state)
			}
			return tw.Flush()
		},
	}
	revoke := &cobra.Command{
		Use:   "revoke ID",
		Short: "Revoke a token",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil {
				return fmt.Errorf("%q is not a token ID", args[0])
			}
			store, err := openStore(cmd.Context(), cmd.ErrOrStderr(), *dbPath, existingDB)
			if err != nil {
				return err
			}
			defer store.Close()
			ok, err := store.RevokeCredential(cmd.Context(), id)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("no active token %d", id)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "token %d revoked\n", id)
			return nil
		},
	}
	cmd.AddCommand(create, list, revoke)
	return cmd
}

func newServerVerifyCommand(dbPath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "verify",
		Short: "Check the audit chain of the database",
		Long: `Verify recomputes the hash chain of the audit table. It prints the hash of the last row: keep
it elsewhere, and a later run shows whether history was changed or cut off. It then checks the stored
results, and the waivers the server keeps, against what the chain recorded.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := openStore(cmd.Context(), cmd.ErrOrStderr(), *dbPath, readDB)
			if err != nil {
				return err
			}
			defer store.Close()
			rows, last, err := store.VerifyAudit(context.WithoutCancel(cmd.Context()))
			if err != nil {
				return readErr(store, err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "audit chain OK: %d rows, last hash %s\n", rows, last)
			// An error in one check does not end the other one, nor hide what was found.
			rep, stopped := store.VerifySignatures(cmd.Context())
			waivers, hasWaivers, err := store.VerifyWaivers(cmd.Context())
			switch {
			case stopped == nil:
				stopped = err
			case err != nil && err.Error() != stopped.Error():
				stopped = fmt.Errorf("%w; %w", stopped, err)
			}
			stopped = readErr(store, stopped)
			if err := verifyError(rep, waivers, stopped); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "signatures OK: %d signed scans verify, %d are unsigned\n", rep.Signed, rep.Unsigned)
			if hasWaivers {
				fmt.Fprintf(cmd.OutOrStdout(), "waivers OK: %d are as they were recorded\n", waivers.Waivers)
			}
			return nil
		},
	}
}

// verifyError is the error of "vmsctl server verify" for what its checks found, and for the error that stopped one of them, if any; nil
// when all is well.
func verifyError(rep server.SignatureReport, waivers server.WaiverReport, stopped error) error {
	if rep.OK() && waivers.OK() {
		return stopped
	}
	var problems []string
	if len(rep.Mismatched) > 0 {
		problems = append(problems, fmt.Sprintf("%d stored scans differ from what was recorded when they were received (document, signature, key or time)%s: the database was changed afterwards", len(rep.Mismatched), idList(rep.Mismatched)))
	}
	if len(rep.Derived) > 0 {
		problems = append(problems, fmt.Sprintf("%d scans have other controls, checks, profile revisions, packs, marks of an ERROR check, scan ID, start time, versions or image, or another host, than their stored document says%s", len(rep.Derived), idList(rep.Derived)))
	}
	if len(rep.Gone) > 0 {
		problems = append(problems, fmt.Sprintf("%d scans do not exist but are still listed as results of a profile%s: the database was changed", len(rep.Gone), idList(rep.Gone)))
	}
	if len(rep.Unrecorded) > 0 {
		problems = append(problems, fmt.Sprintf("%d scans have no ingest record in the audit chain%s", len(rep.Unrecorded), idList(rep.Unrecorded)))
	}
	if len(rep.NoHost) > 0 {
		problems = append(problems, fmt.Sprintf("%d scans are of a host that does not exist%s", len(rep.NoHost), idList(rep.NoHost)))
	}
	if len(rep.Mistyped) > 0 {
		problems = append(problems, fmt.Sprintf("%d scans have a value of a type the server never writes (NULL or another one) in their row or their host's%s", len(rep.Mistyped), idList(rep.Mistyped)))
	}
	if len(rep.Hosts) > 0 {
		problems = append(problems, fmt.Sprintf("%d hosts have another time of the last scan, operating system, labels or kind than their last result says, or their last result is gone%s", len(rep.Hosts), idListOf("host", rep.Hosts)))
	}
	if len(waivers.Changed) > 0 {
		problems = append(problems, fmt.Sprintf("%d waivers differ from what was recorded when they were made or revoked%s: the database was changed afterwards", len(waivers.Changed), idListOf("waiver", waivers.Changed)))
	}
	if len(waivers.Missing) > 0 {
		problems = append(problems, fmt.Sprintf("%d recorded waivers are gone%s", len(waivers.Missing), idListOf("waiver", waivers.Missing)))
	}
	if len(waivers.Misplaced) > 0 {
		problems = append(problems, fmt.Sprintf("%d waivers in force are of a host that is gone or has another name or host ID%s", len(waivers.Misplaced), idListOf("waiver", waivers.Misplaced)))
	}
	if len(rep.Panicked) > 0 {
		problems = append(problems, fmt.Sprintf("the check of %d stored scans panicked%s, so they are not verified: %s", len(rep.Panicked), idList(rep.Panicked), panics.Bug(rep.PanickedAt)))
	}
	if len(rep.Undecided) > 0 {
		problems = append(problems, fmt.Sprintf("%d scans without a host ID could not be checked against such a scan of their host%s", len(rep.Undecided), idList(rep.Undecided)))
	}
	if stopped != nil {
		problems = append(problems, fmt.Sprintf("and the check did not finish: %v", stopped))
	}
	return errors.New(strings.Join(problems, "; "))
}

// idList shows up to twenty scan IDs.
func idList(ids []int64) string { return idListOf("scan", ids) }

// idListOf shows up to twenty IDs of what.
func idListOf(what string, ids []int64) string {
	shown := ids[:min(len(ids), 20)]
	parts := make([]string, len(shown))
	for i, id := range shown {
		parts[i] = strconv.FormatInt(id, 10)
	}
	more := ""
	if len(ids) > len(shown) {
		more = ", …"
	}
	return " (" + what + " IDs " + strings.Join(parts, ", ") + more + ")"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// oneLineCLI keeps a name from a database on one line of the terminal.
func oneLineCLI(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return ' '
		}
		return r
	}, s)
}

func newServerDemoCommand() *cobra.Command {
	var listen, profile string
	cmd := &cobra.Command{
		Use:   "demo",
		Short: "Try the dashboard with a made-up fleet (nothing is scanned or written)",
		Long: `Demo starts a server on a loopback address with generated results: twelve invented hosts with
two weeks of scans each, built from the real controls of the profile (and, on some hosts, of the
other built-in profiles), so the dashboard has something to show. The data lives in memory and is gone when the command ends. It prints a read token to sign in with.`,
		Example: `  vmsctl server demo
  vmsctl server demo --listen 127.0.0.1:9000`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			content, err := engine.Load(rules.FS, profiles.FS)
			if err != nil {
				return err
			}
			store, err := server.OpenStore(":memory:")
			if err != nil {
				return err
			}
			defer store.Close()
			n, err := server.SeedDemo(cmd.Context(), store, content, profile, time.Now())
			if err != nil {
				return err
			}
			token, _, err := store.CreateCredential(cmd.Context(), server.ScopeAPI, "demo", "", 0)
			if err != nil {
				return err
			}
			srv := server.New(server.Config{Store: store, Rate: 600, Content: content,
				Logger: slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), &slog.HandlerOptions{Level: slog.LevelError}))})
			out := cmd.OutOrStdout()
			return srv.Serve(cmd.Context(), server.ListenConfig{Addr: listen, PlainHTTP: true}, func(addr, _ string) {
				fmt.Fprintf(out, "demo fleet: 12 made-up hosts, %d results\nopen http://%s and sign in with this read token:\n\n  %s\n\n(Ctrl-C ends the demo; the data is gone with it)\n", n, addr, token)
			})
		},
	}
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:8443", "loopback address to listen on")
	cmd.Flags().StringVar(&profile, "profile", "kisa-2026", "the profile whose controls the demo uses")
	return cmd
}

// pruneLoop applies the retention once a day while the server runs.
func pruneLoop(ctx context.Context, store *server.Store, retention time.Duration, logger *slog.Logger, bg server.Background) {
	for {
		bg.Run("prune", func() {
			n, err := store.Prune(ctx, retention)
			if n > 0 { // also when the prune stopped half way: what it deleted is gone
				logger.Info("pruned old scans", "scans", n)
			}
			if err != nil && ctx.Err() == nil { // not the shutdown cutting a prune short
				logger.Error("prune", "error", err)
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-time.After(24 * time.Hour):
		}
	}
}

func newServerPruneCommand(dbPath *string) *cobra.Command {
	var olderThan time.Duration
	cmd := &cobra.Command{
		Use:   "prune",
		Short: "Delete old scans (the latest scan of every host with each profile is kept)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := openStore(cmd.Context(), cmd.ErrOrStderr(), *dbPath, existingDB)
			if err != nil {
				return err
			}
			defer store.Close()
			n, err := store.Prune(cmd.Context(), olderThan)
			if err != nil {
				if olderThan > 0 { // interrupted or failed, not refused: what it deleted until then is gone
					fmt.Fprintf(cmd.OutOrStdout(), "%d scans deleted before it stopped\n", n)
				}
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%d scans deleted\n", n)
			return nil
		},
	}
	cmd.Flags().Var(newLongDuration(&olderThan, 400*24*time.Hour), "older-than", "delete scans received longer ago than this, such as 400d or 9600h")
	return cmd
}

func newServerBackupCommand(dbPath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "backup FILE",
		Short: "Write a consistent copy of the database (safe while the server runs)",
		Long: `Backup writes a copy of the database to FILE, which must not exist yet, readable by you only.
It uses SQLite's online copy, so the server can keep running. To restore, stop the server, put the
copy where --db points (without the -wal and -shm files of the old one) and give it to the server's
user (docs/fleet.md has the commands). The database is copied as it is, never migrated: a backup taken with a newer
vmsctl before an upgrade keeps the schema of the version it replaces, which can still open it.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := openStore(cmd.Context(), cmd.ErrOrStderr(), *dbPath, readDB)
			if err != nil {
				return err
			}
			defer store.Close()
			if err := store.Backup(cmd.Context(), args[0]); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "backup written to %s\n", printable(args[0]))
			return nil
		},
	}
}

func newServerStatsCommand(dbPath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "stats",
		Short: "Show what the database holds",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := openStore(cmd.Context(), cmd.ErrOrStderr(), *dbPath, readDB)
			if err != nil {
				return err
			}
			defer store.Close()
			st, err := store.Stats(cmd.Context())
			if err != nil {
				return readErr(store, err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "hosts: %d\nscans: %d (%s to %s)\nactive tokens: %d\n", st.Hosts, st.Scans, orDash(st.Oldest), orDash(st.Newest), st.Credentials)
			return nil
		},
	}
}

func newServerHostCommand(dbPath *string) *cobra.Command {
	cmd := &cobra.Command{Use: "host", Short: "List and delete hosts"}
	list := &cobra.Command{
		Use:   "list",
		Short: "List the hosts the server knows",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := openStore(cmd.Context(), cmd.ErrOrStderr(), *dbPath, readDB)
			if err != nil {
				return err
			}
			defer store.Close()
			hosts, err := store.HostList(cmd.Context())
			if err != nil {
				return readErr(store, err)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tNAME\tHOST ID\tLAST SCAN\tKEY")
			for _, h := range hosts {
				fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", h.ID, oneLineCLI(h.Name), orDash(oneLineCLI(h.HostID)), orDash(h.LastScanAt), orDash(h.KeyFingerprint))
			}
			return tw.Flush()
		},
	}
	var newKey string
	reset := &cobra.Command{
		Use:   "reset-key ID",
		Short: "Replace the signing key registered for a host",
		Long: `A host that signs its results keeps signing with the same key. If its key was replaced on purpose
(a re-installed machine), give the new public key with --key (the one "vmsctl key generate" printed):
it replaces the registered one at once. Without --key the registered key is forgotten and the next signed
result registers a key, which leaves a window in which unsigned results are accepted.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil || id < 1 {
				return fmt.Errorf("%q is not a host ID (see: vmsctl server host list)", args[0])
			}
			store, err := openStore(cmd.Context(), cmd.ErrOrStderr(), *dbPath, existingDB)
			if err != nil {
				return err
			}
			defer store.Close()
			ok, err := store.ResetHostKey(cmd.Context(), id, newKey)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("host %d has no registered key", id)
			}
			if newKey == "" {
				fmt.Fprintf(cmd.OutOrStdout(), "the key of host %d was forgotten: until its next signed result registers a key, unsigned results are accepted (prefer --key)\n", id)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "the key of host %d was replaced\n", id)
			}
			return nil
		},
	}
	var yes bool
	var profile string
	del := &cobra.Command{
		Use:   "delete ID",
		Short: "Delete a host and all the results received from it, or those of one profile",
		Long: `Delete removes a host and every scan of it. It is for a machine that was re-installed (its host ID
changed, so the server refuses its results under the old name), or one that was retired. It cannot
be undone: make a backup first, and pass --yes to confirm.

With --profile it removes only what the host reported of that profile. It is for a profile the host is not
scanned with any more, so it is refused while the host's latest scan has it. A profile with a schedule of its own
can be in use all the same: stop that schedule first, or the next scan brings it back. A scan that has results of other
profiles too is kept as it was sent, and does not count for this one any more.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil || id < 1 {
				return fmt.Errorf("%q is not a host ID (see: vmsctl server host list)", args[0])
			}
			one := cmd.Flags().Changed("profile")
			switch {
			case one && profile == "": // an empty variable of a script must not delete the host
				return errors.New("--profile is empty: name the profile whose results to delete")
			case !yes && one:
				return fmt.Errorf("this deletes the results of profile %q of the host for good: add --yes to confirm", profile)
			case !yes:
				return errors.New("this deletes the host and all its results for good: add --yes to confirm")
			}
			store, err := openStore(cmd.Context(), cmd.ErrOrStderr(), *dbPath, existingDB)
			if err != nil {
				return err
			}
			defer store.Close()
			if one {
				return deleteProfileResults(cmd, store, id, profile)
			}
			ok, err := store.DeleteHost(cmd.Context(), id)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("no host %d", id)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "host %d deleted\n", id)
			return nil
		},
	}
	del.Flags().BoolVar(&yes, "yes", false, "confirm the deletion")
	del.Flags().StringVar(&profile, "profile", "", "delete only the results of this profile, which the host is not scanned with any more")
	reset.Flags().StringVar(&newKey, "key", "", "the host's new public key (base64)")
	cmd.AddCommand(list, del, reset)
	return cmd
}

func deleteProfileResults(cmd *cobra.Command, store *server.Store, id int64, profile string) error {
	d, err := store.DeleteProfileResults(cmd.Context(), server.ActorCLI, "cli", id, profile)
	switch {
	case errors.Is(err, server.ErrNotFound):
		return fmt.Errorf("no host %d", id)
	case err != nil:
		return fmt.Errorf("host %d, profile %q: %w", id, profile, err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "the results of profile %q of host %d were deleted: %d scans, and %d more are kept for their other profiles\n", profile, id, d.Scans, d.Kept)
	if d.Waivers > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "%d waivers of the profile on this host were revoked\n", d.Waivers)
	}
	return nil
}

// readSecretFile reads a secret from a file only its owner can read.
func readSecretFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:forbidigo,gosec // a file the user named, not the scanned host (G304)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by other users: chmod 600 it", path)
	}
	if fi.Size() > 4096 {
		return nil, fmt.Errorf("%s is larger than 4096 bytes: a secret of that size is a mistake", path)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	secret := bytes.TrimSpace(data)
	if len(secret) == 0 {
		return nil, fmt.Errorf("%s is empty", path)
	}
	return secret, nil
}
