package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/signing"
)

// ErrNotFound means there is no such host or scan.
var ErrNotFound = errors.New("not found")

// Statuses in the order the dashboard shows them.
var statusOrder = []string{"FAIL", "ERROR", "MANUAL", "WAIVED", "PASS", "NOT_APPLICABLE"}

// Counts is how many controls have each status.
type Counts map[string]int

// Score is PASS ÷ (PASS + FAIL + ERROR + MANUAL) (ADR 0010): results that are not decided count
// against it, and NOT_APPLICABLE and WAIVED are left out of the ratio and shown beside it.
// It is nil when nothing was decided.
func (c Counts) Score() *float64 {
	den := c["PASS"] + c["FAIL"] + c["ERROR"] + c["MANUAL"]
	if den == 0 {
		return nil
	}
	v := float64(c["PASS"]) / float64(den)
	return &v
}

// HostSummary is one host as the list shows it: its latest scan, counted.
type HostSummary struct {
	ID         int64    `json:"id"`
	Name       string   `json:"name"`
	HostID     string   `json:"hostId"`
	LastScanAt string   `json:"lastScanAt"`
	LatestScan int64    `json:"latestScan"`
	Counts     Counts   `json:"counts"`
	Score      *float64 `json:"score"`
	Stale      bool     `json:"stale"`
	// Profile is the profile the counts are of ("" counts every profile of the scan); OtherProfile is true for a
	// host whose latest scan has no control of it, so it has no counts here.
	Profile      string `json:"profile"`
	OtherProfile bool   `json:"otherProfile"`
	// Signed is true when the host signs its results; KeyFingerprint names the key it registered.
	Signed         bool   `json:"signed"`
	KeyFingerprint string `json:"keyFingerprint,omitempty"`
	// OS and Labels are what the host's latest result says of itself (bounded text, ADR 0010 limits).
	OS     string            `json:"os,omitempty"`
	Labels map[string]string `json:"labels,omitempty"`
	// Kind is "host", or "image" for a container image (ADR 0016).
	Kind string `json:"kind"`
	// ImageRef and ImageDigest are what the latest scan of an image was of (empty for a host).
	ImageRef    string `json:"imageRef,omitempty"`
	ImageDigest string `json:"imageDigest,omitempty"`
	// AgentOnline is true when the host's agent polled lately (ADR 0014).
	AgentOnline bool `json:"agentOnline"`
	// Trend is the pass rate of the host's latest scans, oldest first (at most trendScans); scans with nothing
	// decided are left out. It is set for the hosts of a list page, not for the export.
	Trend []float64 `json:"trend,omitempty"`
	// WaivedOnServer is how many of the counted controls read WAIVED because of a waiver of the server, for the export.
	WaivedOnServer int `json:"-"`
	// ServerWaivers are the waivers of the server that cover a control of the latest scan now, of every profile, when
	// HostFilter.Waivers asks for them: then never nil (the JSON is [], not null).
	ServerWaivers []HostWaiver `json:"serverWaivers,omitzero"`
}

// HostWaiver is a control of a host's latest scan that a waiver of the server covers now.
type HostWaiver struct {
	Profile string        `json:"profile"`
	Control string        `json:"control"`
	Waiver  ControlWaiver `json:"waiver"`
}

// trendScans is how many scans a host's trend has.
const trendScans = 14

// HostFilter selects and pages the host list.
type HostFilter struct {
	Kind       string        // "image" lists the images; "host" or "" the hosts
	Label      string        // "key=value": only the hosts with that label
	Query      string        // part of the host name
	Status     string        // "failing" (a FAIL control), "stale", or "" for all
	StaleAfter time.Duration // a host that has not reported for this long is stale (7 days when 0)
	Limit      int           // 100 when 0, at most 500 (2,000 with Waivers)
	Offset     int
	Profile    string // count the controls of this profile only ("" counts all of them)
	All        bool   // every match: no paging (the export)
	Sort       string // "name" (default), "score" (worst first, undecided last), "last" (longest silent first) or "recent" (newest scan first)
	// Waivers adds each host's ServerWaivers, read in one transaction with its latest scan. A page may then have every host of a
	// report (ADR 0023 §5), so that all of it is of one time, and has no trends.
	Waivers bool
}

// The most hosts of one page: maxReportPage with their waivers, for "vmsctl report --server".
const (
	maxHostsPage  = 500
	maxReportPage = 2000
)

// Kinds of asset a host row can be (ADR 0016): a host that reports for itself, or a container image whose scans CI pushes.
const (
	kindHost  = "host"
	kindImage = "image"
	kindAny   = "" // for a lookup by ID, and for the commands that list everything
)

// latestScans is the latest scan of every host: the fleet. Images are not in it: nothing reports for an image on a
// schedule, so it is never stale, and its numbers are not the fleet's. The newest scan is looked up once per host (by the index
// scans_by_host), not once per scan.
const latestScans = `SELECT s.id AS id, s.host_row AS host_row FROM hosts k JOIN scans s ON s.id = (SELECT id FROM scans WHERE host_row = k.id ORDER BY received_at DESC, id DESC LIMIT 1) WHERE k.kind = 'host'`

// latestAnyScans is the latest scan of every host row of either kind, looked up as latestScans: for a lookup by ID and for the
// counts of a page.
const latestAnyScans = `SELECT s.id AS id, s.host_row AS host_row FROM hosts k JOIN scans s ON s.id = (SELECT id FROM scans WHERE host_row = k.id ORDER BY received_at DESC, id DESC LIMIT 1)`

// allHosts returns every host whose name contains query (and the host with id, when id is not
// 0) with the counts of its latest scan, by the server's verdict as of at, sorted by name.
func (s *Store) allHosts(ctx context.Context, q queryer, at, query string, id int64, kind string, staleAfter time.Duration, profile string) ([]HostSummary, error) {
	if staleAfter == 0 {
		staleAfter = 7 * 24 * time.Hour
	}
	all, err := s.hostRows(ctx, q, query, id, kind)
	if err != nil {
		return nil, err
	}
	counts, onServer, err := s.countsOfLatestScans(ctx, q, at, id, profile)
	if err != nil {
		return nil, err
	}
	var scored map[int64]bool // of any profile: told apart a scan of another profile from a scan with no controls
	if profile != "" {
		if scored, err = s.latestScansWithControls(ctx, q, id); err != nil {
			return nil, err
		}
	}
	cutoff := s.now().UTC().Add(-staleAfter).Format(stampLayout)
	for i := range all {
		h := &all[i]
		h.Counts, h.WaivedOnServer = counts[h.LatestScan], onServer[h.LatestScan]
		h.Profile = profile
		h.OtherProfile = profile != "" && h.Counts == nil && scored[h.LatestScan]
		if h.Counts == nil {
			h.Counts = Counts{}
		}
		h.Score = h.Counts.Score()
		h.Stale = h.Kind != kindImage && (h.LastScanAt == "" || h.LastScanAt < cutoff) // nothing reports for an image on a schedule
	}
	return all, nil
}

// hostRows returns the hosts allHosts does, with what their rows and latest scans say but nothing counted.
func (s *Store) hostRows(ctx context.Context, q queryer, query string, id int64, kind string) ([]HostSummary, error) {
	rs, err := q.QueryContext(ctx, `
		SELECT h.id, h.name, h.host_id, COALESCE(h.last_scan_at, ''), COALESCE(l.id, 0), h.pubkey, h.os, h.labels, COALESCE(h.agent_seen_at, ''), h.kind,
		       COALESCE(ls.image_ref, ''), COALESCE(ls.image_digest, '')
		FROM hosts h LEFT JOIN (`+latestAnyScans+`) l ON l.host_row = h.id LEFT JOIN scans ls ON ls.id = l.id
		WHERE h.name LIKE ? ESCAPE '\' AND (? = 0 OR h.id = ?) AND (? = '' OR h.kind = ?)
		ORDER BY h.name, h.id`, "%"+likeEscape(query)+"%", id, id, kind, kind)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var all []HostSummary
	for rs.Next() {
		var h HostSummary
		var key, labels, seen string
		if err := rs.Scan(&h.ID, &h.Name, &h.HostID, &h.LastScanAt, &h.LatestScan, &key, &h.OS, &labels, &seen, &h.Kind, &h.ImageRef, &h.ImageDigest); err != nil {
			return nil, err
		}
		h.Signed, h.KeyFingerprint = key != "", signing.Fingerprint(key)
		if labels != "" {
			_ = json.Unmarshal([]byte(labels), &h.Labels) // written by hostInfo: bounded
		}
		h.AgentOnline = agentOnline(seen, s.now().UTC())
		all = append(all, h)
	}
	return all, rs.Err()
}

// Hosts lists the hosts with the counts of their latest scan, sorted by name, and how many match.
func (s *Store) Hosts(ctx context.Context, f HostFilter) ([]HostSummary, int, error) {
	if f.Limit <= 0 {
		f.Limit = 100
	}
	most := maxHostsPage
	if f.Waivers {
		most = maxReportPage
	}
	f.Limit = min(f.Limit, most)
	kind := f.Kind
	if kind == "" {
		kind = kindHost
	}
	var all []HostSummary
	var waivers map[int64][]HostWaiver
	var err error
	if f.Waivers {
		all, waivers, err = s.hostsWithWaivers(ctx, f, kind)
	} else {
		all, err = s.allHosts(ctx, s.db, s.stamp(), f.Query, 0, kind, f.StaleAfter, f.Profile)
	}
	if err != nil {
		return nil, 0, err
	}
	labelKey, labelValue, byLabel := strings.Cut(f.Label, "=")
	out := make([]HostSummary, 0, len(all)) // never nil: the JSON is [], not null
	for _, h := range all {
		if byLabel {
			if v, ok := h.Labels[labelKey]; !ok || v != labelValue {
				continue
			}
		}
		switch {
		case f.Status == "failing" && h.Counts["FAIL"] == 0, f.Status == "stale" && !h.Stale:
			continue
		}
		out = append(out, h)
	}
	switch f.Sort {
	case "score":
		sort.SliceStable(out, func(i, j int) bool {
			a, b := 2.0, 2.0 // undecided hosts last
			if out[i].Score != nil {
				a = *out[i].Score
			}
			if out[j].Score != nil {
				b = *out[j].Score
			}
			return a < b
		})
	case "last":
		sort.SliceStable(out, func(i, j int) bool { return out[i].LastScanAt < out[j].LastScanAt })
	case "recent":
		sort.SliceStable(out, func(i, j int) bool { return out[i].LastScanAt > out[j].LastScanAt })
	}
	total := len(out)
	if f.All {
		return out, total, nil
	}
	if f.Offset >= len(out) {
		return []HostSummary{}, total, nil
	}
	page := out[f.Offset:min(len(out), f.Offset+f.Limit)]
	if f.Waivers {
		for i := range page {
			if page[i].ServerWaivers = waivers[page[i].ID]; page[i].ServerWaivers == nil {
				page[i].ServerWaivers = []HostWaiver{}
			}
		}
		return page, total, nil
	}
	if err := s.addTrends(ctx, page, f.Profile); err != nil {
		return nil, 0, err
	}
	return page, total, nil
}

// hostsWithWaivers is allHosts and, by host, the waivers of the server that cover a control of its latest scan now: one
// snapshot, so that the waivers are those of the scans the hosts are listed with.
func (s *Store) hostsWithWaivers(ctx context.Context, f HostFilter, kind string) ([]HostSummary, map[int64][]HostWaiver, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()
	at := s.stamp()
	all, err := s.allHosts(ctx, tx, at, f.Query, 0, kind, f.StaleAfter, f.Profile)
	if err != nil {
		return nil, nil, err
	}
	// From the waivers to the controls, since few controls have one, with the latest scan (as latestAnyScans) looked up for each: a
	// join of latestAnyScans goes through every host for every waiver. waiverSQL alone says which of them applies.
	//nolint:gosec // waiverSQL of constants: nothing a request says is in the text
	rs, err := tx.QueryContext(ctx, `
		SELECT w.asset, c.profile, c.control_id, `+waiverColumns+`
		FROM waivers w CROSS JOIN scan_controls c ON c.scan_row = (SELECT id FROM scans WHERE host_row = w.asset ORDER BY received_at DESC, id DESC LIMIT 1)
		  AND c.profile = w.profile AND c.control_id = w.control_id
		WHERE w.id = `+waiverSQL("c", "w.asset", "?1")+` ORDER BY w.asset, c.profile, c.control_id`, at)
	if err != nil {
		return nil, nil, err
	}
	defer rs.Close()
	waivers := map[int64][]HostWaiver{}
	for rs.Next() {
		var host int64
		var h HostWaiver
		var w waiverScan
		if err := rs.Scan(append([]any{&host, &h.Profile, &h.Control}, w.dest()...)...); err != nil {
			return nil, nil, err
		}
		h.Waiver = w.waiver()
		waivers[host] = append(waivers[host], h)
	}
	return all, waivers, rs.Err()
}

// addTrends sets the trend of the hosts of one page: the pass rate of each of their latest scans.
func (s *Store) addTrends(ctx context.Context, page []HostSummary, profile string) error {
	if len(page) == 0 {
		return nil
	}
	ids := make([]any, 0, len(page)+1)
	ids = append(ids, profile)
	marks := make([]string, 0, len(page))
	byHost := map[int64]*HostSummary{}
	for i := range page {
		ids = append(ids, page[i].ID)
		marks = append(marks, "?")
		byHost[page[i].ID] = &page[i]
	}
	// The IN list is only "?" marks and the limit is a constant: nothing a request says is in the text of the query. Each host's
	// last scans are taken from the newest back (the index scans_by_host) until there are trendScans of the profile: a short walk,
	// unless few of the host's scans are of that profile. Each scan is judged as of its receive time: it is the host's history.
	//nolint:gosec // only "?" marks and a constant are joined in
	query := `
		WITH ranked AS MATERIALIZED (
		  SELECT s.id AS id, s.host_row AS host_row, s.received_at AS received_at, ROW_NUMBER() OVER (PARTITION BY s.host_row ORDER BY s.received_at DESC, s.id DESC) AS rn
		  FROM hosts k JOIN scans s ON s.id IN (
		    SELECT t.id FROM scans t WHERE t.host_row = k.id
		      AND (?1 = '' OR EXISTS (SELECT 1 FROM scan_controls x WHERE x.scan_row = t.id AND x.profile = ?1))
		    ORDER BY t.received_at DESC, t.id DESC LIMIT ` + strconv.Itoa(trendScans) + `)
		  WHERE k.id IN (` + strings.Join(marks, ",") + `)
		)
		SELECT r.host_row, r.rn, ` + verdictSQL("c", "r.host_row", "r.received_at") + ` AS verdict, COUNT(*) FROM ranked r JOIN scan_controls c ON c.scan_row = r.id
		WHERE ?1 = '' OR c.profile = ?1
		GROUP BY r.host_row, r.rn, verdict`
	rs, err := s.db.QueryContext(ctx, query, ids...)
	if err != nil {
		return err
	}
	defer rs.Close()
	type key struct {
		host int64
		rn   int
	}
	perScan := map[key]Counts{}
	for rs.Next() {
		var k key
		var status string
		var n int
		if err := rs.Scan(&k.host, &k.rn, &status, &n); err != nil {
			return err
		}
		if perScan[k] == nil {
			perScan[k] = Counts{}
		}
		perScan[k][status] = n
	}
	if err := rs.Err(); err != nil {
		return err
	}
	for id, h := range byHost {
		for rn := trendScans; rn >= 1; rn-- { // oldest first
			if sc := perScan[key{id, rn}].Score(); sc != nil {
				h.Trend = append(h.Trend, *sc)
			}
		}
	}
	return nil
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// countsOfLatestScans counts the controls of every host's latest scan by the server's verdict as of at, by scan row, and those of
// them that a waiver of the server covers.
func (s *Store) countsOfLatestScans(ctx context.Context, q queryer, at string, hostRow int64, profile string) (map[int64]Counts, map[int64]int, error) {
	rs, err := q.QueryContext(ctx, `
		SELECT c.scan_row, `+verdictSQL("c", "l.host_row", "?3")+` AS verdict, COUNT(*), SUM(c.status != 'WAIVED') FROM scan_controls c JOIN (`+latestAnyScans+`) l ON l.id = c.scan_row
		WHERE (?1 = 0 OR l.host_row = ?1) AND (?2 = '' OR c.profile = ?2)
		GROUP BY c.scan_row, verdict`, hostRow, profile, at)
	if err != nil {
		return nil, nil, err
	}
	defer rs.Close()
	out, onServer := map[int64]Counts{}, map[int64]int{}
	for rs.Next() {
		var row int64
		var status string
		var n, reported int // reported: how many of them the host itself gave another status than WAIVED
		if err := rs.Scan(&row, &status, &n, &reported); err != nil {
			return nil, nil, err
		}
		if out[row] == nil {
			out[row] = Counts{}
		}
		out[row][status] = n
		if status == "WAIVED" {
			onServer[row] = reported
		}
	}
	return out, onServer, rs.Err()
}

// latestScansWithControls are the latest scans of the hosts that have a control, of whatever profile.
func (s *Store) latestScansWithControls(ctx context.Context, q queryer, hostRow int64) (map[int64]bool, error) {
	rs, err := q.QueryContext(ctx, `
		SELECT l.id FROM (`+latestAnyScans+`) l
		WHERE (?1 = 0 OR l.host_row = ?1) AND EXISTS (SELECT 1 FROM scan_controls c WHERE c.scan_row = l.id)`, hostRow)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[int64]bool{}
	for rs.Next() {
		var row int64
		if err := rs.Scan(&row); err != nil {
			return nil, err
		}
		out[row] = true
	}
	return out, rs.Err()
}

// ControlRow is one control of a scan.
type ControlRow struct {
	Profile  string `json:"profile"`
	ID       string `json:"id"`
	Title    string `json:"title"`
	TitleKo  string `json:"titleKo,omitempty"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	// Area is the control's group in the built-in profile (accounts, files, services, patches, logs); empty for a pack's profile.
	Area string `json:"area,omitempty"`
	WaivedBy
}

// ScanRow is one scan of a host in its history.
type ScanRow struct {
	ID          int64    `json:"id"`
	ReceivedAt  string   `json:"receivedAt"`
	StartedAt   string   `json:"startedAt"`
	ToolVersion string   `json:"toolVersion"`
	Counts      Counts   `json:"counts"`
	Score       *float64 `json:"score"`
	Signed      bool     `json:"signed"`
	// ImageRef and ImageDigest say which image a scan of an image was of: the tag it had and its image ID (ADR 0016).
	ImageRef    string `json:"imageRef,omitempty"`
	ImageDigest string `json:"imageDigest,omitempty"`
}

// HostDetail is a host with the controls of its latest scan and its history, newest first.
type HostDetail struct {
	HostSummary
	// Profiles are the profiles of the latest scan; Controls are those of the selected one (all of them without a choice).
	Profiles []string     `json:"profiles"`
	Controls []ControlRow `json:"controls"`
	Scans    []ScanRow    `json:"scans"`
	// Packs are the policy packs the latest scan was made with (ADR 0012, 0016), "" of none.
	Packs []engine.PackInfo `json:"packs"`
}

// Host returns one host.
func (s *Store) Host(ctx context.Context, id int64, staleAfter time.Duration, profile string) (*HostDetail, error) {
	list, err := s.allHosts(ctx, s.db, s.stamp(), "", id, kindAny, staleAfter, profile)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, ErrNotFound
	}
	d := &HostDetail{HostSummary: list[0]}
	d.Controls = []ControlRow{}
	d.Profiles = []string{}
	d.Packs = []engine.PackInfo{}
	if d.LatestScan != 0 {
		// The packs belong to the views of a pack's profile (IDs start with x-) and to the view of every profile: on a
		// built-in profile's page a pack would look like it governs controls it does not.
		if profile == "" || strings.HasPrefix(profile, "x-") {
			var raw string
			if err := s.db.QueryRowContext(ctx, `SELECT packs FROM scans WHERE id = ?`, d.LatestScan).Scan(&raw); err != nil {
				return nil, err
			}
			if raw != "" {
				_ = json.Unmarshal([]byte(raw), &d.Packs) // written by packsJSON
			}
			if d.Packs == nil {
				d.Packs = []engine.PackInfo{}
			}
		}
		ps, err := s.db.QueryContext(ctx, `SELECT DISTINCT profile FROM scan_controls WHERE scan_row = ? ORDER BY profile`, d.LatestScan)
		if err != nil {
			return nil, err
		}
		for ps.Next() {
			var p string
			if err := ps.Scan(&p); err != nil {
				_ = ps.Close()
				return nil, err
			}
			d.Profiles = append(d.Profiles, p)
		}
		if err := ps.Err(); err != nil {
			return nil, err
		}
		_ = ps.Close()
		//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
		rs, err := s.db.QueryContext(ctx, `
			SELECT c.profile, c.control_id, c.title, c.severity, c.status, `+findingColumns+`, `+waiverColumns+`
			FROM scan_controls c `+findingProfile+` LEFT JOIN waivers w ON w.id = `+waiverSQL("c", "?3", "?4")+`
			WHERE c.scan_row = ?1 AND (?2 = '' OR c.profile = ?2) ORDER BY c.profile, c.control_id`, d.LatestScan, profile, id, s.stamp())
		if err != nil {
			return nil, err
		}
		for rs.Next() {
			var c ControlRow
			var is finding
			var w waiverScan
			if err := rs.Scan(slices.Concat([]any{&c.Profile, &c.ID, &c.Title, &c.Severity, &is.status}, is.dest(), w.dest())...); err != nil {
				_ = rs.Close()
				return nil, err
			}
			c.Status, c.WaivedBy = w.verdict(is, c.Profile)
			d.Controls = append(d.Controls, c)
		}
		if err := rs.Err(); err != nil {
			return nil, err
		}
		_ = rs.Close()
	}
	d.Scans = []ScanRow{}
	// Each scan of the history as of its receive time: a waiver made since does not change it.
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rs, err := s.db.QueryContext(ctx, `
		SELECT s.id, s.received_at, s.started_at, s.tool_version, s.signature != '', s.image_ref, s.image_digest,
		  `+verdictSQL("c", "s.host_row", "s.received_at")+` AS verdict, COUNT(c.status)
		FROM (SELECT * FROM scans WHERE host_row = ?1 ORDER BY received_at DESC, id DESC LIMIT 200) s
		LEFT JOIN scan_controls c ON c.scan_row = s.id AND (?2 = '' OR c.profile = ?2)
		GROUP BY s.id, verdict ORDER BY s.received_at DESC, s.id DESC`, id, profile)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	byID := map[int64]*ScanRow{}
	for rs.Next() {
		var r ScanRow
		var status sql.NullString
		var n int
		if err := rs.Scan(&r.ID, &r.ReceivedAt, &r.StartedAt, &r.ToolVersion, &r.Signed, &r.ImageRef, &r.ImageDigest, &status, &n); err != nil {
			return nil, err
		}
		row := byID[r.ID]
		if row == nil {
			r.Counts = Counts{}
			d.Scans = append(d.Scans, r)
			row = &d.Scans[len(d.Scans)-1]
			byID[r.ID] = row
		}
		if status.Valid {
			row.Counts[status.String] = n
		}
	}
	if err := rs.Err(); err != nil {
		return nil, err
	}
	for i := range d.Scans {
		d.Scans[i].Score = d.Scans[i].Counts.Score()
	}
	return d, nil
}

// maxStoredDoc bounds what a stored document is expanded to.
const maxStoredDoc = 64 << 20

// ScanDoc returns the document of a scan exactly as it was received.
func (s *Store) ScanDoc(ctx context.Context, id int64) ([]byte, error) {
	gz, err := storedDoc(ctx, s.db, id)
	if err != nil {
		return nil, err
	}
	doc, err := expandDoc(gz)
	if err != nil {
		return nil, fmt.Errorf("scan %d: %w", id, err)
	}
	return doc, nil
}

// storedDoc is the scans table's doc column of a scan, for expandDoc. An error is the database's, whatever the column holds.
func storedDoc(ctx context.Context, q queryer, id int64) ([]byte, error) {
	var gz []byte
	err := q.QueryRowContext(ctx, `SELECT doc FROM scans WHERE id = ?`, id).Scan(&gz)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return gz, err
}

// expandDoc is the document of a scan as it was received, from the scans table's doc column. An error is about what the column holds.
func expandDoc(gz []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(io.LimitReader(zr, maxStoredDoc))
}

// RegressedControl is a control that got worse in a host's latest scan.
type RegressedControl struct {
	HostID     int64  `json:"hostId"`
	Host       string `json:"host"`
	Profile    string `json:"profile"`
	ControlID  string `json:"id"`
	Title      string `json:"title"`
	TitleKo    string `json:"titleKo,omitempty"`
	Severity   string `json:"severity"`
	Status     string `json:"status"`
	ReceivedAt string `json:"receivedAt"`
}

// FailingControl is a control that fails on many hosts.
type FailingControl struct {
	Profile  string `json:"profile"`
	ID       string `json:"id"`
	Title    string `json:"title"`
	TitleKo  string `json:"titleKo,omitempty"`
	Severity string `json:"severity"`
	Hosts    int    `json:"hosts"`
	// Gain is what fixing the control on every host that fails it would add to the pass rate, in percentage points: each host
	// moves one result from FAIL to PASS, over the same total.
	Gain float64 `json:"gain"`
}

// Overview is the numbers of the dashboard's first page.
type Overview struct {
	Hosts        int `json:"hosts"`
	HostsFailing int `json:"hostsFailing"`
	HostsStale   int `json:"hostsStale"`
	// Profile is the profile the numbers are of; HostsOther counts the hosts whose latest scan has none of its controls.
	Profile          string             `json:"profile"`
	HostsOther       int                `json:"hostsOther"`
	Counts           Counts             `json:"counts"`
	Score            *float64           `json:"score"`
	TopFailing       []FailingControl   `json:"topFailing"`
	RecentRegression []RegressedControl `json:"recentRegressions"`
	// RecentFixes are controls that were FAIL in a host's previous scan and pass now (or are not applicable),
	// in the same time as the regressions.
	RecentFixes    []RegressedControl `json:"recentFixes"`
	StaleAfterDays int                `json:"staleAfterDays"`
}

// Overview computes the first page of the dashboard. A host is stale when it has not reported
// for staleAfter; regressions are looked for in scans received within the same time.
func (s *Store) Overview(ctx context.Context, staleAfter time.Duration, profile string) (*Overview, error) {
	if staleAfter == 0 {
		staleAfter = 7 * 24 * time.Hour
	}
	hosts, err := s.allHosts(ctx, s.db, s.stamp(), "", 0, kindHost, staleAfter, profile)
	if err != nil {
		return nil, err
	}
	o := &Overview{Counts: Counts{}, TopFailing: []FailingControl{}, RecentRegression: []RegressedControl{}, RecentFixes: []RegressedControl{}, StaleAfterDays: int(staleAfter.Hours() / 24), Profile: profile}
	for _, h := range hosts {
		if h.Stale {
			o.HostsStale++ // that a host is silent does not depend on the profile it scanned with
		}
		if h.OtherProfile {
			o.HostsOther++ // scanned with another profile: not counted in the rest
			continue
		}
		o.Hosts++
		if h.Counts["FAIL"] > 0 {
			o.HostsFailing++
		}
		for st, n := range h.Counts {
			o.Counts[st] += n
		}
	}
	o.Score = o.Counts.Score()

	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rs, err := s.db.QueryContext(ctx, `
		SELECT profile, control_id, title, CASE w WHEN 3 THEN 'high' WHEN 2 THEN 'medium' ELSE sev END, n FROM (
		  SELECT c.profile AS profile, c.control_id AS control_id, MAX(c.title) AS title, MAX(c.severity) AS sev, COUNT(*) AS n,
		    MAX(CASE c.severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) AS w
		  FROM scan_controls c JOIN (`+latestScans+`) l ON l.id = c.scan_row
		  WHERE `+verdictSQL("c", "l.host_row", "?2")+` = 'FAIL' AND (?1 = '' OR c.profile = ?1) GROUP BY c.profile, c.control_id
		)
		ORDER BY n * w DESC, n DESC, control_id LIMIT 10`, profile, s.stamp())
	if err != nil {
		return nil, err
	}
	for rs.Next() {
		var f FailingControl
		if err := rs.Scan(&f.Profile, &f.ID, &f.Title, &f.Severity, &f.Hosts); err != nil {
			_ = rs.Close()
			return nil, err
		}
		if decided := o.Counts["PASS"] + o.Counts["FAIL"] + o.Counts["ERROR"] + o.Counts["MANUAL"]; decided > 0 {
			f.Gain = math.Round(1e5*float64(f.Hosts)/float64(decided)) / 1e3 // three decimals: the dashboard rounds for display
		}
		o.TopFailing = append(o.TopFailing, f)
	}
	if err := rs.Err(); err != nil {
		return nil, err
	}
	_ = rs.Close()

	cutoff := s.now().UTC().Add(-staleAfter).Format(stampLayout)
	if o.RecentRegression, o.RecentFixes, err = s.recentChanges(ctx, cutoff, profile); err != nil {
		return nil, err
	}
	return o, nil
}

// recentChanges compares each host's latest scan, received since cutoff, with its previous one. A regression is a control that is
// FAIL or ERROR now and was not before; a fix is a control that was FAIL and is PASS or NOT_APPLICABLE now (ERROR to PASS is a
// check that ran again, not a fix, and a waived control is not a fix). Each scan is judged as of its receive time, as the webhook
// does (regressedIn). At most 20 of each, newest first.
func (s *Store) recentChanges(ctx context.Context, cutoff, profile string) (regressions, fixes []RegressedControl, err error) {
	// Each host's latest scan (of those received since the cutoff) and the one before it are looked up once per host, materialized
	// so that SQLite does not run the lookups again for every control; nothing ranks every stored scan.
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rows, err := s.db.QueryContext(ctx, `
		WITH pairs AS MATERIALIZED (
		  SELECT l.host_row AS host_row, l.id AS latest, ls.received_at AS received_at,
		    (SELECT pv.id FROM scans pv WHERE pv.host_row = l.host_row AND (pv.received_at, pv.id) < (ls.received_at, ls.id)
		     ORDER BY pv.received_at DESC, pv.id DESC LIMIT 1) AS previous
		  FROM (`+latestScans+`) l JOIN scans ls ON ls.id = l.id
		  WHERE ls.received_at >= ?1
		), compared AS (
		  SELECT h.id AS host_id, h.name AS host, c.profile AS profile, c.control_id AS control_id, c.title AS title, c.severity AS severity,
		    x.received_at AS received_at,
		    `+verdictSQL("c", "x.host_row", "x.received_at")+` AS status, `+verdictSQL("p", "x.host_row", "pv.received_at")+` AS old
		  FROM pairs x
		  JOIN hosts h ON h.id = x.host_row
		  JOIN scans pv ON pv.id = x.previous
		  JOIN scan_controls c ON c.scan_row = x.latest
		  LEFT JOIN scan_controls p ON p.scan_row = x.previous AND p.profile = c.profile AND p.control_id = c.control_id
		  WHERE (?2 = '' OR c.profile = ?2) AND `+mayDifferSQL("c", "p", "x.host_row")+`
		), changed AS (
		  SELECT *, status IN ('FAIL', 'ERROR') AS regressed FROM compared
		  WHERE (status IN ('FAIL', 'ERROR') AND (old IS NULL OR old NOT IN ('FAIL', 'ERROR')))
		    OR (status IN ('PASS', 'NOT_APPLICABLE') AND old = 'FAIL')
		), numbered AS (
		  SELECT *, ROW_NUMBER() OVER (PARTITION BY regressed ORDER BY received_at DESC, host, control_id) AS k FROM changed
		)
		SELECT host_id, host, profile, control_id, title, severity, status, received_at, regressed
		FROM numbered WHERE k <= 20 ORDER BY received_at DESC, host, control_id`, cutoff, profile)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	regressions, fixes = []RegressedControl{}, []RegressedControl{}
	for rows.Next() {
		var r RegressedControl
		var regressed bool
		if err := rows.Scan(&r.HostID, &r.Host, &r.Profile, &r.ControlID, &r.Title, &r.Severity, &r.Status, &r.ReceivedAt, &regressed); err != nil {
			return nil, nil, err
		}
		if regressed {
			regressions = append(regressions, r)
		} else {
			fixes = append(fixes, r)
		}
	}
	return regressions, fixes, rows.Err()
}

// MatrixControl is a column of the matrix.
type MatrixControl struct {
	Profile  string `json:"profile"`
	ID       string `json:"id"`
	Title    string `json:"title"`
	TitleKo  string `json:"titleKo,omitempty"`
	Severity string `json:"severity"`
	Area     string `json:"area,omitempty"` // from the built-in profile (engine areas); empty for a pack's
}

// keepColumns keeps the controls for which keep is true, and their status in every host's row; the hosts that fail most of the
// columns kept come first, as the dashboard shows them.
func (m *Matrix) keepColumns(keep func(MatrixControl) bool) {
	var kept []int
	controls := []MatrixControl{}
	for i, c := range m.Controls {
		if keep(c) {
			kept = append(kept, i)
			controls = append(controls, c)
		}
	}
	if len(kept) == len(m.Controls) {
		return
	}
	m.Controls = controls
	for h := range m.Hosts {
		row := make([]byte, 0, len(kept))
		var onServer []int
		for to, i := range kept {
			row = append(row, m.Hosts[h].Statuses[i])
			if slices.Contains(m.Hosts[h].WaivedOnServer, i) {
				onServer = append(onServer, to)
			}
		}
		m.Hosts[h].Statuses, m.Hosts[h].WaivedOnServer = string(row), onServer
	}
	sort.SliceStable(m.Hosts, func(i, j int) bool {
		return strings.Count(m.Hosts[i].Statuses, "F") > strings.Count(m.Hosts[j].Statuses, "F")
	})
}

// MatrixHost is a row: the status of every column in the latest scan of the host, as one
// letter each (F fail, E error, M manual, W waived, P pass, N not applicable, - not in the scan).
type MatrixHost struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Stale    bool   `json:"stale"`
	Statuses string `json:"statuses"`
	// WaivedOnServer are the columns (from 0) that read W because of a waiver of the server; the host waived the other ones itself.
	WaivedOnServer []int `json:"waivedOnServer,omitempty"`
}

// Matrix is the hosts × controls view of the latest scans.
type Matrix struct {
	Controls []MatrixControl `json:"controls"`
	Hosts    []MatrixHost    `json:"hosts"`
	Profile  string          `json:"profile"`
	// Other counts the hosts left out because their latest scan has none of the profile's controls.
	Other int `json:"other"`
}

var statusLetter = map[string]byte{"FAIL": 'F', "ERROR": 'E', "MANUAL": 'M', "WAIVED": 'W', "PASS": 'P', "NOT_APPLICABLE": 'N'}

// Matrix returns the latest status of every control on every host, hosts that fail most first.
func (s *Store) Matrix(ctx context.Context, staleAfter time.Duration, profile string) (*Matrix, error) {
	hosts, err := s.allHosts(ctx, s.db, s.stamp(), "", 0, kindHost, staleAfter, profile)
	if err != nil {
		return nil, err
	}
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rs, err := s.db.QueryContext(ctx, `
		SELECT c.scan_row, c.profile, c.control_id, c.title, c.severity, c.status, `+waiverSQL("c", "l.host_row", "?2")+` IS NOT NULL
		FROM scan_controls c JOIN (`+latestScans+`) l ON l.id = c.scan_row
		WHERE ?1 = '' OR c.profile = ?1`, profile, s.stamp())
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	type key struct{ profile, id string }
	var order []key
	cols := map[key]MatrixControl{}
	byScan := map[int64]map[key]byte{}
	const onServer = 'w' // WAIVED by a waiver of the server, until the rows are made
	for rs.Next() {
		var scan int64
		var c MatrixControl
		var status string
		var covered bool
		if err := rs.Scan(&scan, &c.Profile, &c.ID, &c.Title, &c.Severity, &status, &covered); err != nil {
			return nil, err
		}
		k := key{c.Profile, c.ID}
		if _, ok := cols[k]; !ok {
			cols[k] = c
			order = append(order, k)
		}
		if byScan[scan] == nil {
			byScan[scan] = map[key]byte{}
		}
		byScan[scan][k] = statusLetter[status]
		if covered {
			byScan[scan][k] = onServer
		}
	}
	if err := rs.Err(); err != nil {
		return nil, err
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if a.profile != b.profile {
			return a.profile < b.profile
		}
		return naturalLess(a.id, b.id)
	})
	m := &Matrix{Controls: make([]MatrixControl, 0, len(order)), Hosts: make([]MatrixHost, 0, len(hosts)), Profile: profile}
	for _, k := range order {
		m.Controls = append(m.Controls, cols[k])
	}
	for _, h := range hosts {
		if h.OtherProfile {
			m.Other++ // scanned with another profile: not a row of this one
			continue
		}
		row := make([]byte, len(order))
		var waived []int
		for i, k := range order {
			switch st := byScan[h.LatestScan][k]; st {
			case 0:
				row[i] = '-'
			case onServer:
				row[i], waived = statusLetter["WAIVED"], append(waived, i)
			default:
				row[i] = st
			}
		}
		m.Hosts = append(m.Hosts, MatrixHost{ID: h.ID, Name: h.Name, Stale: h.Stale, Statuses: string(row), WaivedOnServer: waived})
	}
	// Hosts with the most failing controls first, then by name.
	sort.SliceStable(m.Hosts, func(i, j int) bool {
		fi, fj := strings.Count(m.Hosts[i].Statuses, "F"), strings.Count(m.Hosts[j].Statuses, "F")
		return fi > fj
	})
	return m, nil
}

// naturalLess orders "U-2" before "U-10".
func naturalLess(a, b string) bool {
	ia, ib := 0, 0
	for ia < len(a) && ib < len(b) {
		if isDigit(a[ia]) && isDigit(b[ib]) {
			ja, jb := ia, ib
			for ja < len(a) && isDigit(a[ja]) {
				ja++
			}
			for jb < len(b) && isDigit(b[jb]) {
				jb++
			}
			na, nb := strings.TrimLeft(a[ia:ja], "0"), strings.TrimLeft(b[ib:jb], "0")
			if len(na) != len(nb) {
				return len(na) < len(nb)
			}
			if na != nb {
				return na < nb
			}
			ia, ib = ja, jb
			continue
		}
		if a[ia] != b[ib] {
			return a[ia] < b[ib]
		}
		ia++
		ib++
	}
	return len(a)-ia < len(b)-ib
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// ControlSummary is one control across the fleet: how many hosts have each status in their latest scan.
type ControlSummary struct {
	Profile  string `json:"profile"`
	ID       string `json:"id"`
	Title    string `json:"title"`
	TitleKo  string `json:"titleKo,omitempty"`
	Severity string `json:"severity"`
	Counts   Counts `json:"counts"`
	Area     string `json:"area,omitempty"` // from the built-in profile (engine areas); empty for a pack's
}

// Controls lists every control with the status counts of the latest scans.
func (s *Store) Controls(ctx context.Context, profile string) ([]ControlSummary, error) {
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rs, err := s.db.QueryContext(ctx, `
		SELECT c.profile, c.control_id, MAX(c.title),
		  CASE MAX(CASE c.severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END)
		    WHEN 3 THEN 'high' WHEN 2 THEN 'medium' WHEN 1 THEN 'low' ELSE MAX(c.severity) END,
		  `+verdictSQL("c", "l.host_row", "?2")+` AS verdict, COUNT(*)
		FROM scan_controls c JOIN (`+latestScans+`) l ON l.id = c.scan_row
		WHERE ?1 = '' OR c.profile = ?1
		GROUP BY c.profile, c.control_id, verdict`, profile, s.stamp())
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	type key struct{ profile, id string }
	byKey := map[key]*ControlSummary{}
	var order []key
	for rs.Next() {
		var c ControlSummary
		var status string
		var n int
		if err := rs.Scan(&c.Profile, &c.ID, &c.Title, &c.Severity, &status, &n); err != nil {
			return nil, err
		}
		k := key{c.Profile, c.ID}
		cur := byKey[k]
		if cur == nil {
			c.Counts = Counts{}
			cur = &c
			byKey[k] = cur
			order = append(order, k)
		}
		cur.Counts[status] = n
		if severityWeight(c.Severity) > severityWeight(cur.Severity) { // hosts that report it differently: the highest counts
			cur.Severity = c.Severity
		}
	}
	if err := rs.Err(); err != nil {
		return nil, err
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if a.profile != b.profile {
			return a.profile < b.profile
		}
		return naturalLess(a.id, b.id)
	})
	out := make([]ControlSummary, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	return out, nil
}

// ControlHost is a host's status for one control.
type ControlHost struct {
	HostID int64  `json:"hostId"`
	Host   string `json:"host"`
	Status string `json:"status"`
	Stale  bool   `json:"stale"`
	ScanID int64  `json:"scanId"` // the host's latest scan, whose evidence says why
	// FailingSince is, for a host that fails the control, when the run of scans that fail it began: the first of them, as far back
	// as the stored scans go.
	FailingSince string `json:"failingSince,omitempty"`
	// FailingChecks are, for a host that fails a built-in control, those of its checks that fail there (sorted).
	FailingChecks []string `json:"failingChecks,omitempty"`
	WaivedBy
}

// ControlDetail is one control: the hosts, worst status first.
type ControlDetail struct {
	ControlSummary
	Hosts []ControlHost `json:"hosts"`
	// CheckFails is, for each of the control's checks that fails on a host that fails the control, on how many of those hosts:
	// what to fix first. It counts the results with the control's own parameters (for a policy pack's control, any check that
	// fails); a check that is not in it may still be MANUAL, ERROR, or run with other parameters by a host's vmsctl.yaml.
	CheckFails map[string]int `json:"checkFails"`
}

// Control returns the status of one control on every host that has a scan. refs are the references of the control's checks as a
// scan with no configuration writes them, for CheckFails and FailingChecks; nil when they are not known (a policy pack's control),
// which counts every check that fails on those hosts and lists none per host.
func (s *Store) Control(ctx context.Context, profile, id string, staleAfter time.Duration, refs []string) (*ControlDetail, error) {
	hosts, err := s.allHosts(ctx, s.db, s.stamp(), "", 0, kindHost, staleAfter, "")
	if err != nil {
		return nil, err
	}
	stale := map[int64]bool{}
	for _, h := range hosts {
		stale[h.ID] = h.Stale
	}
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rs, err := s.db.QueryContext(ctx, `
		SELECT h.id, h.name, l.id, c.title, c.severity, c.status, `+findingColumns+`, `+waiverColumns+`
		FROM scan_controls c JOIN (`+latestScans+`) l ON l.id = c.scan_row JOIN hosts h ON h.id = l.host_row
		`+findingProfile+`
		LEFT JOIN waivers w ON w.id = `+waiverSQL("c", "l.host_row", "?3")+`
		WHERE c.profile = ?1 AND c.control_id = ?2 ORDER BY h.name`, profile, id, s.stamp())
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	d := &ControlDetail{ControlSummary: ControlSummary{Profile: profile, ID: id, Counts: Counts{}}, Hosts: []ControlHost{}}
	for rs.Next() {
		var h ControlHost
		var title, sev string
		var is finding
		var w waiverScan
		if err := rs.Scan(slices.Concat([]any{&h.HostID, &h.Host, &h.ScanID, &title, &sev, &is.status}, is.dest(), w.dest())...); err != nil {
			return nil, err
		}
		h.Status, h.WaivedBy = w.verdict(is, profile)
		h.Stale = stale[h.HostID]
		d.Title, d.Severity = title, sev
		d.Counts[h.Status]++
		d.Hosts = append(d.Hosts, h)
	}
	if err := rs.Err(); err != nil {
		return nil, err
	}
	if len(d.Hosts) == 0 {
		return nil, ErrNotFound
	}
	_ = rs.Close()
	var failingHosts, failing []int64 // the hosts that fail the control, and their latest scans
	for _, h := range d.Hosts {
		if h.Status == "FAIL" {
			failingHosts, failing = append(failingHosts, h.HostID), append(failing, h.ScanID)
		}
	}
	since, err := s.failingSince(ctx, profile, id, failingHosts)
	if err != nil {
		return nil, err
	}
	for i := range d.Hosts {
		if d.Hosts[i].Status == "FAIL" {
			d.Hosts[i].FailingSince = since[d.Hosts[i].HostID]
		}
	}
	byScan, err := s.failingChecks(ctx, failing, refs)
	if err != nil {
		return nil, err
	}
	d.CheckFails = map[string]int{}
	for _, list := range byScan {
		for _, check := range list {
			d.CheckFails[check]++
		}
	}
	// not for a pack's control, whose checks are not known: a host's every failing check would be listed
	if refs != nil {
		for i := range d.Hosts {
			d.Hosts[i].FailingChecks = byScan[d.Hosts[i].ScanID]
		}
	}
	rank := map[string]int{}
	for i, st := range statusOrder {
		rank[st] = i
	}
	sort.SliceStable(d.Hosts, func(i, j int) bool { return rank[d.Hosts[i].Status] < rank[d.Hosts[j].Status] })
	return d, nil
}

// failingChecks gives, for each of the scans, the IDs of the checks that fail in it, sorted. With refs (a control's, as a scan with
// no configuration writes them), only the results with exactly those references: a check run with other parameters may be another
// control's, so it is not counted (a host whose vmsctl.yaml changes a check's parameters is undercounted, never miscounted). Without
// refs, every check that fails, once per scan.
func (s *Store) failingChecks(ctx context.Context, scans []int64, refs []string) (map[int64][]string, error) {
	out := map[int64][]string{}
	if refs != nil && len(refs) == 0 {
		return out, nil
	}
	for start := 0; start < len(scans); start += maxInList {
		part := scans[start:min(len(scans), start+maxInList)]
		args := make([]any, 0, len(part)+len(refs))
		for _, id := range part {
			args = append(args, id)
		}
		// The lists are only "?" marks and their lengths are bounded: nothing a request says is in the text of the query.
		query := `SELECT scan_row, ref FROM scan_checks WHERE status = 'FAIL' AND scan_row IN (?` + strings.Repeat(", ?", len(part)-1) + `)` //nolint:gosec // only "?" marks are joined in
		if refs != nil {
			query += ` AND ref IN (?` + strings.Repeat(", ?", len(refs)-1) + `)`
			for _, ref := range refs {
				args = append(args, ref)
			}
		}
		rs, err := s.db.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, err
		}
		for rs.Next() {
			var scan int64
			var ref string
			if err := rs.Scan(&scan, &ref); err != nil {
				_ = rs.Close()
				return nil, err
			}
			if id := engine.CheckIDOf(ref); !slices.Contains(out[scan], id) {
				out[scan] = append(out[scan], id)
			}
		}
		err = rs.Err()
		_ = rs.Close()
		if err != nil {
			return nil, err
		}
	}
	for _, list := range out {
		slices.Sort(list)
	}
	return out, nil
}

// maxInList bounds the "?" marks of one IN list.
const maxInList = 500

// severityWeight orders severities: high 3, medium 2, low 1, anything else 0.
func severityWeight(s string) int {
	switch s {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// failingSince is, for each of the hosts (those that fail the control now), the first scan of the run that fails the control up to
// now: the first FAIL after the last scan in which the control was anything else (scans in the order of received_at, then id, as
// everywhere). A scan without the control does not end the run. It reads the statuses the hosts reported, not the server's verdict:
// a control whose server waiver ended shows how long it has really failed (ADR 0023 §2).
func (s *Store) failingSince(ctx context.Context, profile, id string, hosts []int64) (map[int64]string, error) {
	out := map[int64]string{}
	if len(hosts) == 0 {
		return out, nil
	}
	// One snapshot for every host: the runs are read as of one moment, whatever is ingested or pruned meanwhile.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	// The run ends at the host's last scan in which the control was not FAIL, looked up from the newest scan back; the first FAIL
	// after it is found by a range of the index. Both cost the length of the run, not the host's history.
	stmt, err := tx.PrepareContext(ctx, `
		SELECT MIN(s.received_at) FROM scans s JOIN scan_controls c ON c.scan_row = s.id AND c.profile = ?1 AND c.control_id = ?2
		WHERE s.host_row = ?3 AND c.status = 'FAIL' AND (s.received_at, s.id) > (
		  SELECT COALESCE(MAX(at), ''), COALESCE(MAX(rid), 0) FROM (
		    SELECT e.received_at AS at, e.id AS rid FROM scans e
		    JOIN scan_controls ec ON ec.scan_row = e.id AND ec.profile = ?1 AND ec.control_id = ?2
		    WHERE e.host_row = ?3 AND ec.status != 'FAIL' ORDER BY e.received_at DESC, e.id DESC LIMIT 1))`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	for _, host := range hosts {
		var since sql.NullString
		if err := stmt.QueryRowContext(ctx, profile, id, host).Scan(&since); err != nil {
			return nil, err
		}
		if since.Valid {
			out[host] = since.String
		}
	}
	return out, nil
}

// ProfileUse is a profile that the latest scans have controls of, and how many hosts that is.
type ProfileUse struct {
	ID    string `json:"id"`
	Hosts int    `json:"hosts"` // hosts and images (Fleet.Hosts is the hosts alone)
	// Fleet is the profile on the hosts (not the images) whose latest scan has its controls; nil when only images use it.
	Fleet *ProfileFleet `json:"fleet,omitempty"`
	// From the built-in profile (empty for a pack's): its titles, how many controls it maps, and how many the standard has.
	Title            string `json:"title,omitempty"`
	TitleKo          string `json:"titleKo,omitempty"`
	Controls         int    `json:"controls,omitempty"`
	StandardControls int    `json:"standardControls,omitempty"`
}

// ProfileFleet is one profile across the latest scans of the hosts.
type ProfileFleet struct {
	Hosts   int      `json:"hosts"`
	Failing int      `json:"failing"` // hosts with a FAIL control of the profile
	Counts  Counts   `json:"counts"`
	Score   *float64 `json:"score"`
}

// Profiles lists the profiles of the latest scans, the one most hosts use first: the first is the default. Images count only
// after the hosts (ADR 0016: their numbers are not the fleet's), so that a profile no host has is the default only when no host
// has a result; then the number of hosts and images, then the name.
func (s *Store) Profiles(ctx context.Context) ([]ProfileUse, error) {
	rs, err := s.db.QueryContext(ctx, `
		SELECT c.profile, COUNT(DISTINCT l.host_row)
		FROM scan_controls c JOIN (`+latestAnyScans+`) l ON l.id = c.scan_row JOIN hosts k ON k.id = l.host_row
		GROUP BY c.profile
		ORDER BY COUNT(DISTINCT CASE WHEN k.kind = '`+kindHost+`' THEN l.host_row END) DESC, COUNT(DISTINCT l.host_row) DESC, c.profile`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := []ProfileUse{}
	for rs.Next() {
		var u ProfileUse
		if err := rs.Scan(&u.ID, &u.Hosts); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rs.Err()
}

// ProfileFleets counts each profile over the latest scans of the hosts (for the profile list; the default choice does not need it).
func (s *Store) ProfileFleets(ctx context.Context) (map[string]*ProfileFleet, error) {
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rs, err := s.db.QueryContext(ctx, `
		SELECT c.profile, `+verdictSQL("c", "l.host_row", "?1")+` AS verdict, COUNT(*), COUNT(DISTINCT l.host_row)
		FROM scan_controls c JOIN (`+latestScans+`) l ON l.id = c.scan_row
		GROUP BY c.profile, verdict`, s.stamp())
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[string]*ProfileFleet{}
	for rs.Next() {
		var profile, status string
		var n, hosts int
		if err := rs.Scan(&profile, &status, &n, &hosts); err != nil {
			return nil, err
		}
		f := out[profile]
		if f == nil {
			f = &ProfileFleet{Counts: Counts{}}
			out[profile] = f
		}
		f.Counts[status] += n
		if status == "FAIL" {
			f.Failing = hosts
		}
	}
	if err := rs.Err(); err != nil {
		return nil, err
	}
	_ = rs.Close()
	hosts, err := s.db.QueryContext(ctx, `
		SELECT c.profile, COUNT(DISTINCT l.host_row)
		FROM scan_controls c JOIN (`+latestScans+`) l ON l.id = c.scan_row GROUP BY c.profile`)
	if err != nil {
		return nil, err
	}
	defer hosts.Close()
	for hosts.Next() {
		var profile string
		var n int
		if err := hosts.Scan(&profile, &n); err != nil {
			return nil, err
		}
		if f := out[profile]; f != nil {
			f.Hosts = n
		}
	}
	for _, f := range out {
		f.Score = f.Counts.Score()
	}
	return out, hosts.Err()
}

// TrendPoint is the fleet at one moment: each host's latest scan until then, counted.
type TrendPoint struct {
	At      string   `json:"at"`
	Hosts   int      `json:"hosts"`
	Failing int      `json:"failing"` // hosts with a FAIL control
	Score   *float64 `json:"score"`
	Counts  Counts   `json:"counts"`
	// Worse and Fixed count the controls that got worse (FAIL or ERROR now, neither in the previous scan) or were fixed (FAIL before,
	// PASS or NOT_APPLICABLE now) in the scans received since the point before, each against the previous scan of its host. A control
	// the previous scan did not have (a new rule, another profile) is neither, as for the webhook. Every change counts, so a control
	// that flips back and forth in a day counts both ways.
	Worse int `json:"worse"`
	Fixed int `json:"fixed"`
}

// maxTrendDays is the longest trend the API gives.
const maxTrendDays = 90

// Trend is the fleet over the last days, one point a day, the last one now (oldest first). A host counts from its
// first scan on; what a host did not report yet is not counted (a day before the first scan has no hosts). It is
// computed from the scans that are stored: scans that retention has pruned no longer count for the days they were
// the latest of their host. Each point is judged as of its own moment, so a waiver made or ended since does not change it.
func (s *Store) Trend(ctx context.Context, days int, profile string) ([]TrendPoint, error) {
	days = max(1, min(days, maxTrendDays))
	now := s.now().UTC()
	points := make([]TrendPoint, 0, days)
	ends := make([]time.Time, 0, days)
	for i := days - 1; i >= 0; i-- {
		at := now.Add(-time.Duration(i) * 24 * time.Hour)
		ends = append(ends, at)
		p := TrendPoint{At: at.Format(time.RFC3339), Counts: Counts{}}
		//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
		rs, err := s.db.QueryContext(ctx, `
			SELECT s.id, `+verdictSQL("c", "h.id", "?1")+` AS verdict, COUNT(*)
			FROM hosts h
			JOIN scans s ON s.id = (SELECT id FROM scans WHERE host_row = h.id AND received_at <= ?1 ORDER BY received_at DESC, id DESC LIMIT 1)
			JOIN scan_controls c ON c.scan_row = s.id
			WHERE h.kind = 'host' AND (?2 = '' OR c.profile = ?2)
			GROUP BY s.id, verdict`, at.Format(stampLayout), profile)
		if err != nil {
			return nil, err
		}
		scans, failing := map[int64]bool{}, map[int64]bool{} // a host's latest scan: one per host
		for rs.Next() {
			var scan int64
			var status string
			var n int
			if err := rs.Scan(&scan, &status, &n); err != nil {
				_ = rs.Close()
				return nil, err
			}
			p.Counts[status] += n
			scans[scan] = true
			if status == "FAIL" {
				failing[scan] = true
			}
		}
		if err := rs.Err(); err != nil {
			_ = rs.Close()
			return nil, err
		}
		_ = rs.Close()
		p.Hosts, p.Failing = len(scans), len(failing)
		p.Score = p.Counts.Score()
		points = append(points, p)
	}
	if err := s.trendChanges(ctx, points, ends, now.Add(-time.Duration(days)*24*time.Hour), profile); err != nil {
		return nil, err
	}
	return points, nil
}

// trendChanges adds to each point (ending at ends[i]) the controls that got worse or were fixed in the scans received after the point
// before it (after from, for the first point), each scan compared with the previous scan of its host, both judged as of their receive
// times.
func (s *Store) trendChanges(ctx context.Context, points []TrendPoint, ends []time.Time, from time.Time, profile string) error {
	// The previous scan of each host's scan, numbered over the hosts' scans once; only the window's scans are compared.
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rows, err := s.db.QueryContext(ctx, `
		WITH paired AS (
		  SELECT s.id AS id, s.host_row AS host_row, s.received_at AS received_at,
		    LAG(s.id) OVER (PARTITION BY s.host_row ORDER BY s.received_at, s.id) AS prev,
		    LAG(s.received_at) OVER (PARTITION BY s.host_row ORDER BY s.received_at, s.id) AS prev_at
		  FROM scans s JOIN hosts k ON k.id = s.host_row AND k.kind = 'host'
		), compared AS (
		  SELECT l.id AS id, l.received_at AS received_at,
		    `+verdictSQL("c", "l.host_row", "l.received_at")+` AS status, `+verdictSQL("p", "l.host_row", "l.prev_at")+` AS old
		  FROM paired l
		  JOIN scan_controls c ON c.scan_row = l.id
		  JOIN scan_controls p ON p.scan_row = l.prev AND p.profile = c.profile AND p.control_id = c.control_id
		  WHERE l.prev IS NOT NULL AND l.received_at > ?1 AND (?2 = '' OR c.profile = ?2) AND `+mayDifferSQL("c", "p", "l.host_row")+`
		)
		SELECT received_at,
		  SUM(CASE WHEN status IN ('FAIL', 'ERROR') AND old NOT IN ('FAIL', 'ERROR') THEN 1 ELSE 0 END),
		  SUM(CASE WHEN status IN ('PASS', 'NOT_APPLICABLE') AND old = 'FAIL' THEN 1 ELSE 0 END)
		FROM compared GROUP BY id`, from.UTC().Format(stampLayout), profile)
	if err != nil {
		return err
	}
	defer rows.Close()
	stamps := make([]string, len(ends)) // a point counts what was received up to its moment, as its score does
	for i, at := range ends {
		stamps[i] = at.UTC().Format(stampLayout)
	}
	for rows.Next() {
		var received string
		var worse, fixed int
		if err := rows.Scan(&received, &worse, &fixed); err != nil {
			return err
		}
		if i := sort.SearchStrings(stamps, received); i < len(points) {
			points[i].Worse += worse
			points[i].Fixed += fixed
		}
	}
	return rows.Err()
}

// FailingPair is a control that fails in a host's latest scan.
type FailingPair struct {
	Profile, ControlID, Title, Severity string
	HostID                              int64
	Host                                string
	ScanID                              int64
}

// FailingPairs lists the controls that fail in the latest scan of every host (not the images), of one profile or of all ("").
func (s *Store) FailingPairs(ctx context.Context, profile string) ([]FailingPair, error) {
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rs, err := s.db.QueryContext(ctx, `
		SELECT c.profile, c.control_id, c.title, c.severity, h.id, h.name, l.id
		FROM scan_controls c JOIN (`+latestScans+`) l ON l.id = c.scan_row JOIN hosts h ON h.id = l.host_row
		WHERE `+verdictSQL("c", "l.host_row", "?2")+` = 'FAIL' AND (?1 = '' OR c.profile = ?1) ORDER BY c.profile, c.control_id, h.name, h.id`, profile, s.stamp())
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []FailingPair
	for rs.Next() {
		var p FailingPair
		if err := rs.Scan(&p.Profile, &p.ControlID, &p.Title, &p.Severity, &p.HostID, &p.Host, &p.ScanID); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rs.Err()
}
