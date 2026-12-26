package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// HeaderWebhookSignature carries "sha256=" and the hex HMAC-SHA256 of the request body, when a secret is set.
const HeaderWebhookSignature = "X-Hostlint-Signature-256"

// Webhook is where the server reports events: a host got worse, a host went silent, a waiver was made or ended. It is a URL the
// operator chose; the server posts JSON to it and reads nothing back.
type Webhook struct {
	URL    string
	Secret []byte
	// Client is the HTTP client; nil makes one that follows no redirects and gives up after 10 seconds.
	Client *http.Client
}

// ValidatePublicURL accepts the dashboard's address as people open it: http or https and a host, at the root of the site (the
// dashboard is served there), with no credentials, query, fragment or space.
func ValidatePublicURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || strings.ContainsAny(raw, "?# ") ||
		(u.Path != "" && u.Path != "/") {
		return errors.New("the public URL is the dashboard's address, such as https://vmsctl.example.org:8443")
	}
	return nil
}

// ValidateWebhookURL accepts https, or http to a loopback host (for a local relay and tests).
func ValidateWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("the webhook URL is not a valid URL without credentials")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopback(u.Host) || isLoopback(u.Host+":0") {
			return nil
		}
	}
	return errors.New("the webhook URL must be https (http only to a loopback address)")
}

// Event is what is posted. Text is a one-line summary that chat services with incoming webhooks
// (Slack, Mattermost, Discord's Slack-compatible endpoint) show as it is. An event carries control IDs and
// statuses only, never evidence, and for a waiver what it says.
type Event struct {
	ID        string           `json:"id"`    // the same for every delivery of one event: receivers can drop repeats
	Event     string           `json:"event"` // "regression", "stale" or "waiver"
	Text      string           `json:"text"`
	At        string           `json:"at"`
	Host      string           `json:"host"`
	HostID    string           `json:"hostId"`
	Scan      string           `json:"scan,omitempty"`
	LastScan  string           `json:"lastScan,omitempty"` // stale: when the host last reported
	URL       string           `json:"url,omitempty"`      // the host in the dashboard, when the server knows its address
	Regressed []RegressedEntry `json:"regressed,omitempty"`
	More      int              `json:"more,omitempty"`
	// Of a waiver event (ADR 0023): what happened ("created", "revoked" or "expired") to how many waivers (Total). Waivers are at most
	// maxWaiversInEvent of them, each with its ID, its host or image and what differs between them; Waiver is what all of them have
	// in common, so a waiver is Waiver with the fields of its entry added. Reopened is on how many the control reads FAIL or MANUAL
	// again after the last day: their entries, which come first, have that as their status.
	Action   string         `json:"action,omitempty"`
	Waiver   WaiverFields   `json:"waiver,omitempty"`
	Waivers  []WaiverFields `json:"waivers,omitempty"`
	Total    int            `json:"total,omitempty"`
	Reopened int            `json:"reopened,omitempty"`
}

// WaiverFields are fields of a Waiver in JSON, by the names the read API gives them.
type WaiverFields map[string]json.RawMessage

// RegressedEntry is a control that is FAIL or ERROR now and was not in the host's previous scan with the profile.
type RegressedEntry struct {
	Profile  string `json:"profile"`
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Old      string `json:"old"`
	New      string `json:"new"`
}

const maxRegressedInEvent = 20

// Send posts one event. Anything but a 2xx answer is an error.
func (w *Webhook) Send(ctx context.Context, ev Event) error {
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("the webhook request could not be made") // not the error: it names the URL, which can be a secret
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "vmsctl-server")
	req.Header.Set("X-Hostlint-Delivery", ev.ID)
	if len(w.Secret) > 0 {
		mac := hmac.New(sha256.New, w.Secret)
		mac.Write(body)
		req.Header.Set(HeaderWebhookSignature, "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	client := w.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) { // the URL is in a *url.Error; leave it out of the log
			err = ue.Err
		}
		return fmt.Errorf("posting the webhook: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode <= 299:
	case resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests:
		return fmt.Errorf("%w: it answered %d", ErrRejected, resp.StatusCode)
	default:
		return fmt.Errorf("the webhook answered %d", resp.StatusCode)
	}
	return nil
}

// Notifier finds the events and has the webhook post them, at least once: a cursor moves on only after
// an event was delivered, so a webhook that is down gets everything when it is back.
type Notifier struct {
	Store      *Store
	Hook       *Webhook
	StaleAfter time.Duration // a host that has not reported for this long is reported (7 days by default)
	Lang       string        // the language of the Text line: "ko" for Korean, anything else is English
	// PublicURL is the dashboard's address as people open it ("" for none): an event then links to the host, in its URL and at the
	// end of its Text, which chat services make a link.
	PublicURL string
	Logger    *slog.Logger
	// Lost is that of Background.
	Lost func(error)
}

func (n *Notifier) background() Background { return Background{Logger: n.Logger, Lost: n.Lost} }

// setText sets an event's Text and, with a PublicURL, its link to a page of the dashboard, such as hostPage.
func (n *Notifier) setText(ev *Event, page, text string) {
	ev.Text = text
	if n.PublicURL == "" {
		return
	}
	ev.URL = strings.TrimRight(n.PublicURL, "/") + "/#/" + page
	ev.Text += " " + ev.URL
}

// hostPage is the host list (or the image list) searched for the host's name. Not the host's page by its row ID: a link stays in a
// chat for good, and the ID of a deleted host is of no use.
func hostPage(kind, name string) string {
	list := "hosts"
	if kind == kindImage {
		list = "images"
	}
	return list + "?q=" + url.QueryEscape(name)
}

// Run checks every interval until ctx ends.
func (n *Notifier) Run(ctx context.Context, interval time.Duration) {
	for {
		n.background().Run("webhook", func() {
			if err := n.Tick(ctx); err != nil && ctx.Err() == nil && n.Logger != nil {
				n.Logger.Error("webhook", "error", err)
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

func (s *Store) state(ctx context.Context, name string) (string, bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM notify_state WHERE name = ?`, name).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

func (s *Store) setState(ctx context.Context, name, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO notify_state (name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value`, name, value)
	return err
}

// ErrRejected means the webhook refused an event for good (a 4xx answer other than "too many requests"
// and "timeout"): sending it again would not help, and it must not hold back what follows.
var ErrRejected = errors.New("the webhook rejected the event")

// scanBatch is how many scans one pass looks at; a full batch is followed by another pass at once.
const scanBatch = 200

// cursor is a position among the scans: when one was received, and its row. Row IDs alone were not
// enough before migration 0011 (SQLite reused them after a delete, and a cursor stored then may hold
// one), but a scan received later is always after the cursor.
func cursor(at string, id int64) string { return at + "|" + strconv.FormatInt(id, 10) }

func parseCursor(v string) (at string, id int64, err error) {
	at, rest, ok := strings.Cut(v, "|")
	if !ok {
		return "", 0, errors.New("the notification cursor is damaged")
	}
	id, err = strconv.ParseInt(rest, 10, 64)
	return at, id, err
}

// Tick reports what is new since the last tick. Enabling the webhook does not report history: the
// cursor starts at the newest scan, and the hosts that are silent already are taken as reported.
func (n *Notifier) Tick(ctx context.Context) error {
	st := n.Store
	cur, ok, err := st.state(ctx, "scan-cursor")
	if err != nil {
		return err
	}
	if !ok {
		var at string
		var id int64
		err := st.db.QueryRowContext(ctx, `SELECT received_at, id FROM scans ORDER BY received_at DESC, id DESC LIMIT 1`).Scan(&at, &id)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		cur = cursor(at, id)
		if err := st.setState(ctx, "scan-cursor", cur); err != nil {
			return err
		}
		qs, err := n.quietHosts(ctx)
		if err != nil {
			return err
		}
		for _, q := range qs {
			if err := st.setState(ctx, q.stateName(), q.stateValue()); err != nil {
				return err
			}
		}
	}
	waiverCursors, err := n.waiverCursors(ctx)
	if err != nil {
		return err
	}
	for {
		full, err := n.scanPass(ctx, cur)
		if err != nil {
			return err
		}
		if !full {
			break
		}
		if cur, _, err = st.state(ctx, "scan-cursor"); err != nil {
			return err
		}
	}
	// A webhook that does not take one kind of event still gets the other: a host that went silent is reported. So it is after a panic.
	n.background().Run("webhook", func() { err = n.tickWaivers(ctx, waiverCursors) })
	return errors.Join(err, n.tickStale(ctx))
}

// scanPass reports the regressions of the next batch of scans after the cursor, and says whether the batch was full.
func (n *Notifier) scanPass(ctx context.Context, cur string) (bool, error) {
	st := n.Store
	curAt, curID, err := parseCursor(cur)
	if err != nil {
		return false, err
	}
	type newScan struct {
		id, host     int64
		scan, name   string
		hostID, recv string
		kind         string
		hasPredecess bool
	}
	rs, err := st.db.QueryContext(ctx, `
		SELECT s.id, s.host_row, s.scan_id, h.name, h.host_id, s.received_at, h.kind,
		       EXISTS (SELECT 1 FROM scans p WHERE p.host_row = s.host_row AND (p.received_at, p.id) < (s.received_at, s.id))
		FROM scans s JOIN hosts h ON h.id = s.host_row WHERE (s.received_at, s.id) > (?, ?) ORDER BY s.received_at, s.id LIMIT ?`, curAt, curID, scanBatch)
	if err != nil {
		return false, err
	}
	defer rs.Close() // also after a panic, which Run goes on from: the database has only this connection
	var scans []newScan
	for rs.Next() {
		var x newScan
		if err := rs.Scan(&x.id, &x.host, &x.scan, &x.name, &x.hostID, &x.recv, &x.kind, &x.hasPredecess); err != nil {
			_ = rs.Close()
			return false, err
		}
		scans = append(scans, x)
	}
	if err := rs.Err(); err != nil {
		return false, err
	}
	_ = rs.Close()
	var done *newScan // the last scan that is dealt with; the cursor is written after each event, and at the end, also when a send fails
	save := func() error {
		if done == nil {
			return nil
		}
		return st.setState(ctx, "scan-cursor", cursor(done.recv, done.id))
	}
	for i, x := range scans {
		sent := false
		if x.hasPredecess {
			reg, err := st.regressedIn(ctx, x.id, x.host)
			if err != nil {
				return false, err
			}
			if len(reg) > 0 {
				ev := Event{ID: fmt.Sprintf("regression-%s-%d", x.recv, x.id), Event: "regression", At: st.stamp(), Host: x.name, HostID: x.hostID, Scan: x.scan, Regressed: reg}
				if len(reg) > maxRegressedInEvent {
					ev.More, ev.Regressed = len(reg)-maxRegressedInEvent, reg[:maxRegressedInEvent]
				}
				n.setText(&ev, hostPage(x.kind, x.name), n.regressionText(x.name, len(reg), joinIDs(reg)))
				if err := n.Hook.Send(ctx, ev); err != nil {
					if !errors.Is(err, ErrRejected) {
						if serr := save(); serr != nil {
							return false, serr
						}
						return false, err
					}
					if n.Logger != nil {
						n.Logger.Error("webhook dropped an event", "event", ev.ID, "error", err)
					}
				}
				sent = true
			}
		}
		done = &scans[i]
		if sent { // at once: a panic at a later scan does not send this one again
			if err := save(); err != nil {
				return false, err
			}
		}
	}
	if err := save(); err != nil {
		return false, err
	}
	return len(scans) == scanBatch, nil
}

// regressionText and staleText are the one-line summaries that chat services show. The JSON fields
// of the event do not depend on the language.
func (n *Notifier) regressionText(host string, count int, ids string) string {
	if n.Lang == "ko" {
		return fmt.Sprintf("vmsctl: 호스트 %s에서 점검 항목 %d개가 새로 실패했습니다 (%s)", host, count, ids)
	}
	return fmt.Sprintf("vmsctl: %s got worse: %d control(s) now fail (%s)", host, count, ids)
}

func (n *Notifier) staleText(host, since string) string {
	if n.Lang == "ko" {
		return fmt.Sprintf("vmsctl: 호스트 %s의 결과가 %s 이후 오지 않습니다", host, since)
	}
	return fmt.Sprintf("vmsctl: %s has not reported since %s", host, since)
}

func joinIDs(reg []RegressedEntry) string {
	ids := make([]string, len(reg))
	for i, r := range reg {
		ids[i] = r.ID
	}
	return firstThree(ids)
}

// firstThree is a list for a line of text: its first three names, and that there are more.
func firstThree(names []string) string {
	if len(names) > 3 {
		names = append(slices.Clone(names[:3]), "...")
	}
	return strings.Join(names, ", ")
}

// regressedIn lists the controls that are FAIL or ERROR in a scan and were not in the host's scan with their profile before it.
// A control the previous scan did not have (a new rule) is not a regression of the host, nor is one of a profile it had no scan with. Both scans are judged as
// of their receive times (ADR 0023): a control a server waiver covered when the new scan arrived did not get worse, and one that was
// covered in the previous scan and is not any more did.
func (s *Store) regressedIn(ctx context.Context, scanRow, hostRow int64) ([]RegressedEntry, error) {
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rs, err := s.db.QueryContext(ctx, `
		SELECT * FROM (
		SELECT c.profile AS profile, c.control_id AS control_id, c.title, c.severity,
		  `+verdictSQL("p", "prev.host_row", "prev.received_at")+` AS old, `+verdictSQL("c", "cur.host_row", "cur.received_at")+` AS new
		FROM scans cur
		CROSS JOIN profile_scans of ON of.scan_row = cur.id
		CROSS JOIN scans prev ON prev.id = `+resultBefore("cur.host_row", "of.profile", "cur.received_at", "cur.id")+`
		JOIN scan_controls c ON c.scan_row = cur.id AND c.profile = of.profile AND c.status IN ('FAIL', 'ERROR')
		JOIN scan_controls p ON p.scan_row = prev.id AND p.profile = c.profile AND p.control_id = c.control_id
		WHERE cur.id = ? AND cur.host_row = ?
		) WHERE new IN ('FAIL', 'ERROR') AND old NOT IN ('FAIL', 'ERROR') ORDER BY profile, control_id`, scanRow, hostRow)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []RegressedEntry
	for rs.Next() {
		var e RegressedEntry
		if err := rs.Scan(&e.Profile, &e.ID, &e.Title, &e.Severity, &e.Old, &e.New); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rs.Err()
}

type quiet struct {
	host, scan             int64
	name, hostID, received string
}

func (q quiet) stateName() string  { return "silent-" + strconv.FormatInt(q.host, 10) }
func (q quiet) stateValue() string { return q.received + "|" + strconv.FormatInt(q.scan, 10) }

// quietHosts lists the hosts whose latest scan, with whatever profile, is older than StaleAfter: a host that scans is not silent.
func (n *Notifier) quietHosts(ctx context.Context) ([]quiet, error) {
	st := n.Store
	after := n.StaleAfter
	if after <= 0 {
		after = defaultStaleAfter
	}
	cutoff := st.now().UTC().Add(-after).Format(stampLayout)
	rs, err := st.db.QueryContext(ctx, `SELECT h.id, h.name, h.host_id, l.id, l.received_at FROM hosts h JOIN (`+latestAnyScans+`) l ON l.host_row = h.id WHERE h.kind = '`+kindHost+`' AND l.received_at < ? ORDER BY h.id`, cutoff)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var qs []quiet
	for rs.Next() {
		var q quiet
		if err := rs.Scan(&q.host, &q.name, &q.hostID, &q.scan, &q.received); err != nil {
			return nil, err
		}
		qs = append(qs, q)
	}
	return qs, rs.Err()
}

// tickStale reports the hosts that went silent, once for each of their latest scans (the time it was
// received is kept with its row, which SQLite could reuse before migration 0011).
func (n *Notifier) tickStale(ctx context.Context) error {
	st := n.Store
	qs, err := n.quietHosts(ctx)
	if err != nil {
		return err
	}
	for _, q := range qs {
		last, _, err := st.state(ctx, q.stateName())
		if err != nil {
			return err
		}
		if last == q.stateValue() {
			continue
		}
		ev := Event{ID: "stale-" + q.stateName() + "-" + q.stateValue(), Event: "stale", At: st.stamp(), Host: q.name, HostID: q.hostID, LastScan: q.received}
		n.setText(&ev, hostPage(kindHost, q.name), n.staleText(q.name, q.received)) // only hosts go stale
		if err := n.Hook.Send(ctx, ev); err != nil && !errors.Is(err, ErrRejected) {
			return err
		} else if err != nil && n.Logger != nil {
			n.Logger.Error("webhook dropped an event", "event", ev.ID, "error", err)
		}
		if err := st.setState(ctx, q.stateName(), q.stateValue()); err != nil {
			return err
		}
	}
	return nil
}
