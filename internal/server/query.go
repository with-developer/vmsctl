package server

import (
	"bytes"
	"cmp"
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

// HostSummary is one host as the list shows it: its latest result of a profile, or of each profile, counted.
type HostSummary struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	HostID string `json:"hostId"`
	// LatestScan is the host's latest scan with the profile, LastScanAt when it was received, and Stale that this was too long ago. For
	// every profile, and for a host that has no result of the profile, they are of its latest scan with any.
	LastScanAt string   `json:"lastScanAt"`
	LatestScan int64    `json:"latestScan"`
	Counts     Counts   `json:"counts"`
	Score      *float64 `json:"score"`
	Stale      bool     `json:"stale"`
	// Profile is the profile the counts are of ("" counts the latest result of every profile); OtherProfile is true for a
	// host that has results of other profiles only, so it has no counts here.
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
	// Results are the host's latest result of each profile, whichever the counts are of.
	Results []ProfileResult `json:"results"`
	// ImageRef and ImageDigest are what LatestScan of an image was of (empty for a host).
	ImageRef    string `json:"imageRef,omitempty"`
	ImageDigest string `json:"imageDigest,omitempty"`
	// AgentOnline is true when the host's agent polled lately (ADR 0014).
	AgentOnline bool `json:"agentOnline"`
	// Trend is the pass rate of the host's latest scans with the profile, oldest first (at most trendScans); scans with nothing
	// decided are left out. It is set for the hosts of a list page, not for the export.
	Trend []float64 `json:"trend,omitempty"`
	// newest is the host's latest scan, whatever it was made with.
	newest newestScan
	// WaivedOnServer is how many of the counted controls read WAIVED because of a waiver of the server, for the export.
	WaivedOnServer int `json:"-"`
	// ServerWaivers are the waivers of the server that cover a control of the Results now, of every profile, when
	// HostFilter.Waivers asks for them: then never nil (the JSON is [], not null).
	ServerWaivers []HostWaiver `json:"serverWaivers,omitzero"`
}

// newestScan is what HostSummary says of the latest scan of a host.
type newestScan struct {
	scan                              int64
	receivedAt, imageRef, imageDigest string
	stale                             bool
}

// ProfileResult is the latest result that a host has of a profile: the scan it is of, when that was received, and whether that is so
// long ago that the result is stale.
type ProfileResult struct {
	Profile    string `json:"profile"`
	Scan       int64  `json:"scan"`
	ReceivedAt string `json:"receivedAt"`
	Stale      bool   `json:"stale"`

	imageRef, imageDigest string
}

// HostWaiver is a control of a host's latest results that a waiver of the server covers now.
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
	StaleAfter time.Duration // a result that is older than this is stale (7 days when 0)
	Limit      int           // 100 when 0, at most 500 (2,000 with Waivers)
	Offset     int
	Profile    string // count the controls of this profile only ("" counts all of them)
	All        bool   // every match: no paging (the export)
	Sort       string // "name" (default), "score" (worst first, undecided last), "last" (longest silent first) or "recent" (newest scan first)
	// NewestScan makes the whole entry that of the host's latest scan, whatever it was made with: LatestScan, LastScanAt, Stale, the image,
	// the ServerWaivers, and the counts, of which there are none (OtherProfile) when that scan has no result of Profile. It is what a request
	// that names no profile gets, such as that of "vmsctl report --server" until 1.6, which takes that scan for the host's results.
	NewestScan bool
	// Waivers adds each host's ServerWaivers, read in one transaction with its latest results. A page may then have every host of a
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

// defaultStaleAfter is how old a result may be before it is stale, when a request does not say.
const defaultStaleAfter = 7 * 24 * time.Hour

// latestAnyScans is the latest scan of every host row of either kind, whatever it was made with: when the host was last heard of. The
// newest scan is looked up once per host (by the index scans_by_host), not once per scan.
const latestAnyScans = `SELECT s.id AS id, s.host_row AS host_row, s.received_at AS received_at FROM hosts k JOIN scans s ON s.id = (SELECT id FROM scans WHERE host_row = k.id ORDER BY received_at DESC, id DESC LIMIT 1)`

// latestResults is the latest result of every host row of either kind in each profile that it has one of: the scan, the host, its kind,
// the profile and when the scan was received. This, and not the latest scan of a host, is what the pages are about (ADR 0028): a scan
// with one profile says nothing of the others. The controls of a result are those of the scan and the profile. Images are not of the
// fleet: nothing reports for an image on a schedule, so it is never stale, and its numbers are not the fleet's.
//
// The profiles of a host are looked up one after the other, and the latest scan of each, so that the cost does not grow with the scans.
var latestResults = `WITH RECURSIVE used (host_row, kind, profile) AS (
	  SELECT k.id, k.kind, (SELECT MIN(profile) FROM profile_scans WHERE host_row = k.id) FROM hosts k
	  UNION ALL
	  SELECT u.host_row, u.kind, (SELECT MIN(p.profile) FROM profile_scans p WHERE p.host_row = u.host_row AND p.profile > u.profile) FROM used u WHERE u.profile IS NOT NULL
	)
	SELECT s.id AS id, u.host_row AS host_row, u.kind AS kind, u.profile AS profile, s.received_at AS received_at
	FROM used u CROSS JOIN scans s ON s.id = ` + latestResultOf("u.host_row", "u.profile")

// latestResultOf is an SQL expression: the latest scan of a host with a profile (SQL expressions both, which may not come from a request),
// NULL when it has none.
func latestResultOf(host, profile string) string {
	return `(SELECT scan_row FROM profile_scans WHERE host_row = ` + host + ` AND profile = ` + profile + ` ORDER BY received_at DESC, scan_row DESC LIMIT 1)`
}

// resultBefore is an SQL expression: the scan with the profile that the host sent before one received at a time (all SQL expressions, as
// for latestResultOf), NULL when there is none. What a result is compared with is the one of its profile before it, whatever scans with
// other profiles came between.
func resultBefore(host, profile, at, scan string) string {
	return `(SELECT scan_row FROM profile_scans WHERE host_row = ` + host + ` AND profile = ` + profile + ` AND (received_at, scan_row) < (` + at + `, ` + scan + `) ORDER BY received_at DESC, scan_row DESC LIMIT 1)`
}

// allHosts returns every host whose name contains query (and the host with id, when id is not
// 0) with the counts of its latest results, by the server's verdict as of at, sorted by name.
func (s *Store) allHosts(ctx context.Context, q queryer, at, query string, id int64, kind string, staleAfter time.Duration, profile string) ([]HostSummary, error) {
	if staleAfter == 0 {
		staleAfter = defaultStaleAfter
	}
	all, err := s.hostRows(ctx, q, query, id, kind)
	if err != nil {
		return nil, err
	}
	results, err := s.resultsOfHosts(ctx, q, id, kind)
	if err != nil {
		return nil, err
	}
	counts, onServer, err := s.countsOfLatestResults(ctx, q, at, id, kind, profile)
	if err != nil {
		return nil, err
	}
	cutoff := s.now().UTC().Add(-staleAfter).Format(stampLayout)
	stale := func(h *HostSummary, received string) bool { return h.Kind != kindImage && received < cutoff } // nothing reports for an image on a schedule
	for i := range all {
		h := &all[i]
		h.Results = results[h.ID]
		if h.Results == nil {
			h.Results = []ProfileResult{}
		}
		h.newest = newestScan{h.LatestScan, h.LastScanAt, h.ImageRef, h.ImageDigest, stale(h, h.LastScanAt)}
		h.Profile = profile
		h.OtherProfile = profile != "" && len(h.Results) > 0
		for j := range h.Results {
			r := &h.Results[j]
			r.Stale = stale(h, r.ReceivedAt)
			if r.Profile == profile {
				h.OtherProfile = false
				h.LatestScan, h.LastScanAt, h.ImageRef, h.ImageDigest = r.Scan, r.ReceivedAt, r.imageRef, r.imageDigest
			}
		}
		if h.Counts, h.WaivedOnServer = counts[h.ID], onServer[h.ID]; h.Counts == nil {
			h.Counts = Counts{}
		}
		h.Score = h.Counts.Score()
		h.Stale = stale(h, h.LastScanAt)
	}
	return all, nil
}

// resultsOfHosts are the latest results of each host of the kind ("" for either), by its row, in the order of the profiles.
func (s *Store) resultsOfHosts(ctx context.Context, q queryer, hostRow int64, kind string) (map[int64][]ProfileResult, error) {
	// What an image was of is after the document in the row of its scan: it is read for images only.
	rs, err := q.QueryContext(ctx, `
		SELECT l.host_row, l.profile, l.id, l.received_at,
		  CASE WHEN l.kind = '`+kindImage+`' THEN (SELECT image_ref FROM scans WHERE id = l.id) ELSE '' END,
		  CASE WHEN l.kind = '`+kindImage+`' THEN (SELECT image_digest FROM scans WHERE id = l.id) ELSE '' END
		FROM (`+latestResults+`) l WHERE (?1 = 0 OR l.host_row = ?1) AND (?2 = '' OR l.kind = ?2) ORDER BY l.host_row, l.profile`, hostRow, kind)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[int64][]ProfileResult{}
	for rs.Next() {
		var host int64
		var r ProfileResult
		if err := rs.Scan(&host, &r.Profile, &r.Scan, &r.ReceivedAt, &r.imageRef, &r.imageDigest); err != nil {
			return nil, err
		}
		out[host] = append(out[host], r)
	}
	return out, rs.Err()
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

// Hosts lists the hosts with the counts of their latest results, sorted by name, and how many match.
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
	if f.NewestScan {
		for i := range all {
			h := &all[i]
			h.LatestScan, h.LastScanAt, h.ImageRef, h.ImageDigest, h.Stale = h.newest.scan, h.newest.receivedAt, h.newest.imageRef, h.newest.imageDigest, h.newest.stale
			if f.Profile != "" && !slices.ContainsFunc(h.Results, func(r ProfileResult) bool { return r.Profile == f.Profile && r.Scan == h.LatestScan }) {
				h.Counts, h.Score, h.WaivedOnServer = Counts{}, nil, 0 // those of an earlier scan
				h.OtherProfile = slices.ContainsFunc(h.Results, func(r ProfileResult) bool { return r.Scan == h.LatestScan })
			}
			if waivers == nil {
				continue
			}
			waivers[h.ID] = slices.DeleteFunc(waivers[h.ID], func(w HostWaiver) bool {
				return !slices.ContainsFunc(h.Results, func(r ProfileResult) bool { return r.Profile == w.Profile && r.Scan == h.LatestScan })
			})
		}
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
		lowestFirst(out)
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

// hostsWithWaivers is allHosts and, by host, the waivers of the server that cover a control of its latest results now: one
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
	// From the waivers to the controls, since few controls have one, with the latest result looked up for each: a join of latestResults
	// goes through every host for every waiver. waiverSQL alone says which of them applies.
	//nolint:gosec // waiverSQL of constants: nothing a request says is in the text
	rs, err := tx.QueryContext(ctx, `
		SELECT w.asset, c.profile, c.control_id, `+waiverColumns+`
		FROM waivers w CROSS JOIN scan_controls c ON c.scan_row = `+latestResultOf("w.asset", "w.profile")+`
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
	// last scans are taken from the newest back, of the profile (by the key of profile_scans) or of any (by the index scans_by_host). Each
	// scan is judged as of its receive time: it is the host's history.
	last := `SELECT t.scan_row FROM profile_scans t WHERE t.host_row = k.id AND t.profile = ?1 ORDER BY t.received_at DESC, t.scan_row DESC`
	if profile == "" {
		last = `SELECT t.id FROM scans t WHERE t.host_row = k.id ORDER BY t.received_at DESC, t.id DESC`
	}
	//nolint:gosec // only "?" marks and constants are joined in
	query := `
		WITH ranked AS MATERIALIZED (
		  SELECT s.id AS id, s.host_row AS host_row, s.received_at AS received_at, ROW_NUMBER() OVER (PARTITION BY s.host_row ORDER BY s.received_at DESC, s.id DESC) AS rn
		  FROM hosts k JOIN scans s ON s.id IN (
		    ` + last + ` LIMIT ` + strconv.Itoa(trendScans) + `)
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

// countsOfLatestResults counts the controls of the latest results of every host of the kind ("" for either) by the server's verdict as of
// at, by host row, and those of them that a waiver of the server covers. A host without a result of the profile has no counts.
func (s *Store) countsOfLatestResults(ctx context.Context, q queryer, at string, hostRow int64, kind, profile string) (map[int64]Counts, map[int64]int, error) {
	rs, err := q.QueryContext(ctx, `
		SELECT l.host_row, COALESCE(`+verdictLettersSQL("l.id", "l.host_row", "?3", "l.profile")+`, '')
		FROM (`+latestResults+`) l WHERE (?1 = 0 OR l.host_row = ?1) AND (?2 = '' OR l.profile = ?2) AND (?4 = '' OR l.kind = ?4)`, hostRow, profile, at, kind)
	if err != nil {
		return nil, nil, err
	}
	defer rs.Close()
	out, onServer := map[int64]Counts{}, map[int64]int{}
	for rs.Next() {
		var host int64
		var letters string
		if err := rs.Scan(&host, &letters); err != nil {
			return nil, nil, err
		}
		counts, waived := countLetters(letters)
		if out[host] == nil {
			out[host] = Counts{}
		}
		for status, n := range counts {
			out[host][status] += n
		}
		onServer[host] += waived
	}
	return out, onServer, rs.Err()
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

// HostDetail is a host with the controls of its latest results and its history, newest first.
type HostDetail struct {
	HostSummary
	// Profiles are those that the host has a result of; Controls are those of the selected one (all of them without a choice), and Scans
	// the scans with it (every scan without a choice, and when the host has none with it).
	Profiles []string     `json:"profiles"`
	Controls []ControlRow `json:"controls"`
	Scans    []ScanRow    `json:"scans"`
	// NewestScan is the host's latest scan, whichever profiles it was made with: the results of those cannot be deleted (ErrProfileInUse).
	NewestScan int64 `json:"newestScan"`
	// Packs are the policy packs the latest scan was made with (ADR 0012, 0016), "" of none; without a choice, those of the latest results.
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
	for _, r := range d.Results {
		d.Profiles = append(d.Profiles, r.Profile)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE((SELECT id FROM scans WHERE host_row = ? ORDER BY received_at DESC, id DESC LIMIT 1), 0)`, id).Scan(&d.NewestScan); err != nil {
		return nil, err
	}
	// The packs belong to the views of a pack's profile (IDs start with x-) and to the view of every profile: on a
	// built-in profile's page a pack would look like it governs controls it does not.
	if profile == "" || isPack(profile) {
		if err := s.addPacks(ctx, d); err != nil {
			return nil, err
		}
	}
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rs, err := s.db.QueryContext(ctx, `
		SELECT c.profile, c.control_id, c.title, c.severity, c.status, `+findingColumns+`, `+waiverColumns+`
		FROM (`+latestResults+`) l CROSS JOIN scan_controls c ON c.scan_row = l.id AND c.profile = l.profile `+findingProfile+`
		LEFT JOIN waivers w ON w.id = `+waiverSQL("c", "?1", "?3")+`
		WHERE l.host_row = ?1 AND (?2 = '' OR l.profile = ?2) ORDER BY c.profile, c.control_id`, id, profile, s.stamp())
	if err != nil {
		return nil, err
	}
	defer rs.Close() // also after a panic, which the server goes on from: the database has only this connection
	for rs.Next() {
		var c ControlRow
		var is finding
		var w waiverScan
		if err := rs.Scan(slices.Concat([]any{&c.Profile, &c.ID, &c.Title, &c.Severity, &is.status}, is.dest(), w.dest())...); err != nil {
			return nil, err
		}
		c.Status, c.WaivedBy = w.verdict(is, c.Profile)
		d.Controls = append(d.Controls, c)
	}
	if err := rs.Err(); err != nil {
		return nil, err
	}
	_ = rs.Close() // the next query needs the connection
	if d.Scans, err = s.history(ctx, d); err != nil {
		return nil, err
	}
	return d, nil
}

// addPacks sets the packs of a host: those its latest scan with the profile was made with, or, for every profile, its latest results.
func (s *Store) addPacks(ctx context.Context, d *HostDetail) error {
	var scans []int64
	for _, r := range d.Results {
		if (d.Profile == "" || r.Profile == d.Profile) && !slices.Contains(scans, r.Scan) {
			scans = append(scans, r.Scan)
		}
	}
	if len(scans) == 0 && d.LatestScan != 0 {
		scans = []int64{d.LatestScan}
	}
	for _, scan := range scans {
		var raw string
		if err := s.db.QueryRowContext(ctx, `SELECT packs FROM scans WHERE id = ?`, scan).Scan(&raw); err != nil {
			return err
		}
		var packs []engine.PackInfo
		if raw != "" {
			_ = json.Unmarshal([]byte(raw), &packs) // written by packsJSON
		}
		for _, p := range packs {
			if !slices.Contains(d.Packs, p) {
				d.Packs = append(d.Packs, p)
			}
		}
	}
	return nil
}

// history is the scans of a host with its profile, newest first, counted for it: all of them without a profile, or when none is of it.
func (s *Store) history(ctx context.Context, d *HostDetail) ([]ScanRow, error) {
	scans := `SELECT * FROM scans WHERE host_row = ?1 ORDER BY received_at DESC, id DESC LIMIT 200`
	if slices.ContainsFunc(d.Results, func(r ProfileResult) bool { return r.Profile == d.Profile }) {
		scans = `SELECT s.* FROM (SELECT scan_row FROM profile_scans WHERE host_row = ?1 AND profile = ?2 ORDER BY received_at DESC, scan_row DESC LIMIT 200) p JOIN scans s ON s.id = p.scan_row`
	}
	out := []ScanRow{}
	// Each scan of the history as of its receive time: a waiver made since does not change it.
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rs, err := s.db.QueryContext(ctx, `
		SELECT s.id, s.received_at, s.started_at, s.tool_version, s.signature != '', s.image_ref, s.image_digest,
		  `+verdictSQL("c", "s.host_row", "s.received_at")+` AS verdict, COUNT(c.status)
		FROM (`+scans+`) s
		LEFT JOIN scan_controls c ON c.scan_row = s.id AND (?2 = '' OR c.profile = ?2)
		GROUP BY s.id, verdict ORDER BY s.received_at DESC, s.id DESC`, d.ID, d.Profile)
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
			out = append(out, r)
			row = &out[len(out)-1]
			byID[r.ID] = row
		}
		if status.Valid {
			row.Counts[status.String] = n
		}
	}
	if err := rs.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Score = out[i].Counts.Score()
	}
	return out, nil
}

// maxStoredDoc bounds what a stored document is expanded to. No result that was accepted is larger (output.MaxResultSize).
const maxStoredDoc = 64 << 20

// ScanDoc returns the document of a scan exactly as it was received.
func (s *Store) ScanDoc(ctx context.Context, id int64) ([]byte, error) {
	gz, err := storedDoc(ctx, s.db, id)
	if err != nil {
		return nil, err
	}
	doc, err := expandDoc(gz, s.maxDoc)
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

// expandDoc is the document of a scan as it was received, from the scans table's doc column. An error is about what the column
// holds, a document of more than limit bytes included: it is never cut off.
func expandDoc(gz []byte, limit int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	doc, err := io.ReadAll(io.LimitReader(zr, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(doc)) > limit {
		return nil, fmt.Errorf("the stored document is larger than %d bytes", limit)
	}
	return doc, nil
}

// RegressedControl is a control that got worse in a host's latest result.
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
	// FailingHosts are the first few of the hosts that fail it, the lowest pass rate first (Hosts counts all of them).
	FailingHosts []HostRef `json:"failingHosts"`
}

// HostRef names a host.
type HostRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// OverviewHost is a host of the overview's table.
type OverviewHost struct {
	HostRef
	OS         string   `json:"os,omitempty"`
	LastScanAt string   `json:"lastScanAt"`
	Stale      bool     `json:"stale"`
	Counts     Counts   `json:"counts"`
	Score      *float64 `json:"score"`
	// Areas has the counts of each area of the built-in profile, and under "other" those of the controls the server's rules do not
	// know (a host with a newer vmsctl); none for a pack's profile, whose controls have no area.
	Areas map[string]Counts `json:"areas,omitempty"`
}

// SilentHost is a host that stopped reporting.
type SilentHost struct {
	HostRef
	LastScanAt string `json:"lastScanAt"`
}

// How much of the fleet the overview names: the hosts of its table, the failing hosts of a control, the silent hosts.
const (
	overviewHosts   = 12
	overviewFailing = 3
	overviewSilent  = 2
)

// Overview is the numbers of the dashboard's first page.
type Overview struct {
	Hosts        int `json:"hosts"`
	HostsFailing int `json:"hostsFailing"`
	HostsStale   int `json:"hostsStale"`
	// Profile is the profile the numbers are of; HostsOther counts the hosts that have results of other profiles only.
	Profile          string             `json:"profile"`
	HostsOther       int                `json:"hostsOther"`
	Counts           Counts             `json:"counts"`
	Score            *float64           `json:"score"`
	TopFailing       []FailingControl   `json:"topFailing"`
	RecentRegression []RegressedControl `json:"recentRegressions"`
	// RecentFixes are controls that were FAIL in a host's previous scan with the profile and pass now (or are not applicable),
	// in the same time as the regressions.
	RecentFixes    []RegressedControl `json:"recentFixes"`
	StaleAfterDays int                `json:"staleAfterDays"`
	// LowestHosts are the hosts with the lowest pass rate, lowest first, those with nothing decided last (at most overviewHosts).
	LowestHosts []OverviewHost `json:"lowestHosts"`
	// SilentHosts are the stale hosts that reported last, latest first (at most overviewSilent).
	SilentHosts []SilentHost `json:"silentHosts"`
}

// Overview computes the first page of the dashboard, all of it from one snapshot. A host is stale when it has not reported a result of
// the profile (or, when it never did, any) for staleAfter; regressions are looked for in scans received within the same time. areaOf is
// the area of a control, "" when it has none.
func (s *Store) Overview(ctx context.Context, staleAfter time.Duration, profile string, areaOf func(profile, control string) string) (*Overview, error) {
	if staleAfter == 0 {
		staleAfter = defaultStaleAfter
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	at := s.stamp()
	hosts, err := s.allHosts(ctx, tx, at, "", 0, kindHost, staleAfter, profile)
	if err != nil {
		return nil, err
	}
	o := &Overview{Counts: Counts{}, TopFailing: []FailingControl{}, StaleAfterDays: int(staleAfter.Hours() / 24), Profile: profile, SilentHosts: silentHosts(hosts)}
	counted := make([]HostSummary, 0, len(hosts))
	for _, h := range hosts {
		if h.Stale {
			o.HostsStale++ // also one of the hosts that are not counted in the rest
		}
		if h.OtherProfile {
			o.HostsOther++ // scanned with other profiles only: not counted in the rest
			continue
		}
		counted = append(counted, h)
		if h.Counts["FAIL"] > 0 {
			o.HostsFailing++
		}
		for st, n := range h.Counts {
			o.Counts[st] += n
		}
	}
	o.Hosts, o.Score = len(counted), o.Counts.Score()
	lowestFirst(counted)

	if o.TopFailing, err = s.topFailing(ctx, tx, at, profile); err != nil {
		return nil, err
	}
	if decided := o.Counts["PASS"] + o.Counts["FAIL"] + o.Counts["ERROR"] + o.Counts["MANUAL"]; decided > 0 {
		for i := range o.TopFailing {
			f := &o.TopFailing[i]
			f.Gain = math.Round(1e5*float64(f.Hosts)/float64(decided)) / 1e3 // three decimals: the dashboard rounds for display
		}
	}
	if err := s.nameFailingHosts(ctx, tx, at, o.TopFailing, counted); err != nil {
		return nil, err
	}
	if o.LowestHosts, err = s.withAreas(ctx, tx, at, counted[:min(len(counted), overviewHosts)], profile, areaOf); err != nil {
		return nil, err
	}
	cutoff := s.now().UTC().Add(-staleAfter).Format(stampLayout)
	if o.RecentRegression, o.RecentFixes, err = s.recentChanges(ctx, tx, cutoff, profile); err != nil {
		return nil, err
	}
	return o, nil
}

// lowestFirst sorts hosts by their pass rate, the lowest first and those with nothing decided last; equal ones keep their order.
func lowestFirst(hosts []HostSummary) {
	rate := func(h HostSummary) float64 {
		if h.Score == nil {
			return 2
		}
		return *h.Score
	}
	slices.SortStableFunc(hosts, func(a, b HostSummary) int { return cmp.Compare(rate(a), rate(b)) })
}

// silentHosts are the first of the stale hosts, the one that reported last first.
func silentHosts(hosts []HostSummary) []SilentHost {
	out := []SilentHost{}
	for _, h := range hosts {
		if h.Stale && h.LastScanAt != "" { // one that never reported did not stop
			out = append(out, SilentHost{HostRef{h.ID, h.Name}, h.LastScanAt})
		}
	}
	slices.SortStableFunc(out, func(a, b SilentHost) int { return strings.Compare(b.LastScanAt, a.LastScanAt) })
	return out[:min(len(out), overviewSilent)]
}

// topFailing are the controls that fail in the hosts' latest results, in the order to fix them: severity times the hosts that fail.
func (s *Store) topFailing(ctx context.Context, q queryer, at, profile string) ([]FailingControl, error) {
	rs, err := q.QueryContext(ctx, `
		SELECT profile, control_id, title, CASE w WHEN 3 THEN 'high' WHEN 2 THEN 'medium' ELSE sev END, n FROM (
		  SELECT c.profile AS profile, c.control_id AS control_id, MAX(c.title) AS title, MAX(c.severity) AS sev, COUNT(*) AS n,
		    MAX(CASE c.severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) AS w
		  FROM (`+latestResults+`) l CROSS JOIN scan_controls c ON c.scan_row = l.id AND c.profile = l.profile
		  WHERE l.kind = '`+kindHost+`' AND (?1 = '' OR l.profile = ?1) AND `+verdictSQL("c", "l.host_row", "?2")+` = 'FAIL' GROUP BY c.profile, c.control_id
		)
		ORDER BY n * w DESC, n DESC, control_id LIMIT 10`, profile, at)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := []FailingControl{}
	for rs.Next() {
		f := FailingControl{FailingHosts: []HostRef{}}
		if err := rs.Scan(&f.Profile, &f.ID, &f.Title, &f.Severity, &f.Hosts); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rs.Err()
}

// nameFailingHosts sets the FailingHosts of the controls: the first of hosts, in their order, that fail each. What fails on many hosts
// is found among the first of them, so they are asked for in parts until every control has its names.
func (s *Store) nameFailingHosts(ctx context.Context, q queryer, at string, controls []FailingControl, hosts []HostSummary) error {
	for part := range slices.Chunk(hosts, 100) {
		var left []*FailingControl
		for i := range controls {
			if c := &controls[i]; len(c.FailingHosts) < min(c.Hosts, overviewFailing) {
				left = append(left, c)
			}
		}
		if len(left) == 0 {
			return nil
		}
		fails, err := s.failsIn(ctx, q, at, left, part)
		if err != nil {
			return err
		}
		for _, h := range part {
			for _, c := range left {
				if len(c.FailingHosts) < overviewFailing && fails[controlOfHost{h.ID, c.Profile, c.ID}] {
					c.FailingHosts = append(c.FailingHosts, HostRef{h.ID, h.Name})
				}
			}
		}
	}
	return nil
}

// controlOfHost names a control of a host.
type controlOfHost struct {
	host        int64
	profile, id string
}

// failsIn is which of the controls fail in the latest results of the hosts.
func (s *Store) failsIn(ctx context.Context, q queryer, at string, controls []*FailingControl, hosts []HostSummary) (map[controlOfHost]bool, error) {
	args := []any{at}
	mark := func(v any) string {
		args = append(args, v)
		return "?" + strconv.Itoa(len(args))
	}
	wanted, rows := make([]string, len(controls)), make([]string, len(hosts))
	for i, c := range controls {
		wanted[i] = "(" + mark(c.Profile) + ", " + mark(c.ID) + ")"
	}
	for i, h := range hosts {
		rows[i] = mark(h.ID)
	}
	rs, err := q.QueryContext(ctx, `
		WITH wanted (profile, control_id) AS (VALUES `+strings.Join(wanted, ", ")+`)
		SELECT h.id, c.profile, c.control_id FROM hosts h CROSS JOIN wanted w
		CROSS JOIN scan_controls c ON c.scan_row = `+latestResultOf("h.id", "w.profile")+` AND c.profile = w.profile AND c.control_id = w.control_id
		WHERE h.id IN (`+strings.Join(rows, ", ")+`) AND `+verdictSQL("c", "h.id", "?1")+` = 'FAIL'`, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[controlOfHost]bool{}
	for rs.Next() {
		var c controlOfHost
		if err := rs.Scan(&c.host, &c.profile, &c.id); err != nil {
			return nil, err
		}
		out[c] = true
	}
	return out, rs.Err()
}

// withAreas are the hosts for the overview's table, with the counts of each area.
func (s *Store) withAreas(ctx context.Context, q queryer, at string, hosts []HostSummary, profile string, areaOf func(profile, control string) string) ([]OverviewHost, error) {
	out := make([]OverviewHost, 0, len(hosts))
	known := false // whether any control has an area
	for _, h := range hosts {
		row := OverviewHost{Areas: map[string]Counts{}, HostRef: HostRef{h.ID, h.Name}, OS: h.OS, LastScanAt: h.LastScanAt, Stale: h.Stale, Counts: h.Counts, Score: h.Score}
		for _, r := range h.Results {
			if profile != "" && r.Profile != profile {
				continue
			}
			if err := s.addAreas(ctx, q, at, h.ID, r, row.Areas, func(id string) string {
				area := areaOf(r.Profile, id)
				known = known || area != ""
				return cmp.Or(area, "other")
			}); err != nil {
				return nil, err
			}
		}
		out = append(out, row)
	}
	if !known {
		for i := range out {
			out[i].Areas = nil
		}
	}
	return out, nil
}

// addAreas adds the counts of a host's result to those of the areas of its controls.
func (s *Store) addAreas(ctx context.Context, q queryer, at string, host int64, r ProfileResult, areas map[string]Counts, areaOf func(control string) string) error {
	rs, err := q.QueryContext(ctx, `SELECT c.control_id, `+verdictSQL("c", "?2", "?3")+` FROM scan_controls c WHERE c.scan_row = ?1 AND c.profile = ?4`, r.Scan, host, at, r.Profile)
	if err != nil {
		return err
	}
	defer rs.Close()
	for rs.Next() {
		var id, status string
		if err := rs.Scan(&id, &status); err != nil {
			return err
		}
		area := areaOf(id)
		if areas[area] == nil {
			areas[area] = Counts{}
		}
		areas[area][status]++
	}
	return rs.Err()
}

// recentChanges compares each host's latest result of each profile, received since cutoff, with the one before it. A regression is a
// control that is FAIL or ERROR now and was not before; a fix is a control that was FAIL and is PASS or NOT_APPLICABLE now (ERROR to
// PASS is a check that ran again, not a fix, and a waived control is not a fix). A control that the previous result did not have is
// neither, and each scan is judged as of its receive time, both as for the webhook (regressedIn). At most 20 of each, newest first.
func (s *Store) recentChanges(ctx context.Context, q queryer, cutoff, profile string) (regressions, fixes []RegressedControl, err error) {
	// Each host's latest results (of those received since the cutoff) and those before them are looked up once, materialized
	// so that SQLite does not run the lookups again for every control; nothing ranks every stored scan. (CROSS JOIN: SQLite would read
	// the controls of every stored scan to find those of the latest ones.)
	rows, err := q.QueryContext(ctx, `
		WITH pairs AS MATERIALIZED (
		  SELECT l.host_row AS host_row, l.profile AS profile, l.id AS latest, l.received_at AS received_at,
		    `+resultBefore("l.host_row", "l.profile", "l.received_at", "l.id")+` AS previous
		  FROM (`+latestResults+`) l
		  WHERE l.kind = '`+kindHost+`' AND (?2 = '' OR l.profile = ?2) AND l.received_at >= ?1
		), compared AS (
		  SELECT h.id AS host_id, h.name AS host, c.profile AS profile, c.control_id AS control_id, c.title AS title, c.severity AS severity,
		    x.received_at AS received_at,
		    `+verdictSQL("c", "x.host_row", "x.received_at")+` AS status, `+verdictSQL("p", "x.host_row", "pv.received_at")+` AS old
		  FROM pairs x
		  JOIN hosts h ON h.id = x.host_row
		  JOIN scans pv ON pv.id = x.previous
		  CROSS JOIN scan_controls c ON c.scan_row = x.latest AND c.profile = x.profile
		  CROSS JOIN scan_controls p ON p.scan_row = x.previous AND p.profile = c.profile AND p.control_id = c.control_id
		  WHERE `+mayDifferSQL("c", "p", "x.host_row")+`
		), changed AS (
		  SELECT *, status IN ('FAIL', 'ERROR') AS regressed FROM compared
		  WHERE (status IN ('FAIL', 'ERROR') AND old NOT IN ('FAIL', 'ERROR'))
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

// MatrixHost is a row: the status of every column in the latest results of the host, as one
// letter each (F fail, E error, M manual, W waived, P pass, N not applicable, - not in them).
type MatrixHost struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Stale    bool   `json:"stale"`
	Statuses string `json:"statuses"`
	// WaivedOnServer are the columns (from 0) that read W because of a waiver of the server; the host waived the other ones itself.
	WaivedOnServer []int `json:"waivedOnServer,omitempty"`
}

// Matrix is the hosts × controls view of the latest results.
type Matrix struct {
	Controls []MatrixControl `json:"controls"`
	Hosts    []MatrixHost    `json:"hosts"`
	Profile  string          `json:"profile"`
	// Other counts the hosts left out because they have results of other profiles only.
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
		SELECT l.host_row, c.profile, c.control_id, c.title, c.severity, c.status, `+waiverSQL("c", "l.host_row", "?2")+` IS NOT NULL
		FROM (`+latestResults+`) l CROSS JOIN scan_controls c ON c.scan_row = l.id AND c.profile = l.profile
		WHERE l.kind = '`+kindHost+`' AND (?1 = '' OR l.profile = ?1)`, profile, s.stamp())
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	type key struct{ profile, id string }
	var order []key
	cols := map[key]MatrixControl{}
	byHost := map[int64]map[key]byte{}
	for rs.Next() {
		var host int64
		var c MatrixControl
		var status string
		var covered bool
		if err := rs.Scan(&host, &c.Profile, &c.ID, &c.Title, &c.Severity, &status, &covered); err != nil {
			return nil, err
		}
		k := key{c.Profile, c.ID}
		if _, ok := cols[k]; !ok {
			cols[k] = c
			order = append(order, k)
		}
		if byHost[host] == nil {
			byHost[host] = map[key]byte{}
		}
		byHost[host][k] = statusLetter[status]
		if covered {
			byHost[host][k] = waivedOnServer // until the rows are made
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
			m.Other++ // scanned with other profiles only: not a row of this one
			continue
		}
		row := make([]byte, len(order))
		var waived []int
		for i, k := range order {
			switch st := byHost[h.ID][k]; st {
			case 0:
				row[i] = '-'
			case waivedOnServer:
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

// ControlSummary is one control across the fleet: how many hosts have each status in their latest result.
type ControlSummary struct {
	Profile  string `json:"profile"`
	ID       string `json:"id"`
	Title    string `json:"title"`
	TitleKo  string `json:"titleKo,omitempty"`
	Severity string `json:"severity"`
	Counts   Counts `json:"counts"`
	Area     string `json:"area,omitempty"` // from the built-in profile (engine areas); empty for a pack's
}

// Controls lists every control with the status counts of the latest results.
func (s *Store) Controls(ctx context.Context, profile string) ([]ControlSummary, error) {
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rs, err := s.db.QueryContext(ctx, `
		SELECT c.profile, c.control_id, MAX(c.title),
		  CASE MAX(CASE c.severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END)
		    WHEN 3 THEN 'high' WHEN 2 THEN 'medium' WHEN 1 THEN 'low' ELSE MAX(c.severity) END,
		  `+verdictSQL("c", "l.host_row", "?2")+` AS verdict, COUNT(*)
		FROM (`+latestResults+`) l CROSS JOIN scan_controls c ON c.scan_row = l.id AND c.profile = l.profile
		WHERE l.kind = '`+kindHost+`' AND (?1 = '' OR l.profile = ?1)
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
	ScanID int64  `json:"scanId"` // the host's latest scan with the profile, whose evidence says why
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

// Control returns the status of one control on every host that has a result of the profile. refs are the references of the control's checks as a
// scan with no configuration writes them, for CheckFails and FailingChecks; nil when they are not known (a policy pack's control),
// which counts every check that fails on those hosts and lists none per host.
func (s *Store) Control(ctx context.Context, profile, id string, staleAfter time.Duration, refs []string) (*ControlDetail, error) {
	hosts, err := s.allHosts(ctx, s.db, s.stamp(), "", 0, kindHost, staleAfter, profile)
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
		FROM (`+latestResults+`) l CROSS JOIN scan_controls c ON c.scan_row = l.id AND c.profile = l.profile JOIN hosts h ON h.id = l.host_row
		`+findingProfile+`
		LEFT JOIN waivers w ON w.id = `+waiverSQL("c", "l.host_row", "?3")+`
		WHERE l.kind = '`+kindHost+`' AND l.profile = ?1 AND c.control_id = ?2 ORDER BY h.name`, profile, id, s.stamp())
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
	var failingHosts, failing []int64 // the hosts that fail the control, and their scans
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
		query := `SELECT scan_row, ref FROM scan_checks WHERE status = 'FAIL' AND scan_row IN (?` + strings.Repeat(", ?", len(part)-1) + `)`
		if refs != nil {
			query += ` AND ref IN (?` + strings.Repeat(", ?", len(refs)-1) + `)`
			for _, ref := range refs {
				args = append(args, ref)
			}
		}
		if err := s.addCheckIDs(ctx, out, query, args); err != nil {
			return nil, err
		}
	}
	for _, list := range out {
		slices.Sort(list)
	}
	return out, nil
}

// addCheckIDs adds the checks that a query gives (rows of a scan and the reference of a check) to those of their scans, each once.
func (s *Store) addCheckIDs(ctx context.Context, checks map[int64][]string, query string, args []any) error {
	rs, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rs.Close()
	for rs.Next() {
		var scan int64
		var ref string
		if err := rs.Scan(&scan, &ref); err != nil {
			return err
		}
		if id := engine.CheckIDOf(ref); !slices.Contains(checks[scan], id) {
			checks[scan] = append(checks[scan], id)
		}
	}
	return rs.Err()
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

// ProfileUse is a profile that hosts have results of, and how many hosts that is.
type ProfileUse struct {
	ID    string `json:"id"`
	Hosts int    `json:"hosts"` // hosts and images (Fleet.Hosts is the hosts alone)
	// Fleet is the profile on the hosts (not the images) that have a result of it; nil when only images do.
	Fleet *ProfileFleet `json:"fleet,omitempty"`
	// From the built-in profile (empty for a pack's): its titles, how many controls it maps, and how many the standard has.
	Title            string `json:"title,omitempty"`
	TitleKo          string `json:"titleKo,omitempty"`
	Controls         int    `json:"controls,omitempty"`
	StandardControls int    `json:"standardControls,omitempty"`
}

// ProfileFleet is one profile across the latest results of the hosts.
type ProfileFleet struct {
	Hosts   int      `json:"hosts"`
	Failing int      `json:"failing"` // hosts with a FAIL control of the profile
	Counts  Counts   `json:"counts"`
	Score   *float64 `json:"score"`
	// LastScanAt is when the latest of the results was received: a profile that the hosts are not scanned with any more keeps them.
	LastScanAt string `json:"lastScanAt"`
}

// Profiles lists the profiles that the hosts have results of, the one most hosts use first: the first is the default. A host that is
// scanned with other profiles now keeps its last result of this one, and does not count as a user of it when that is much older
// (defaultStaleAfter) than its latest scan: otherwise a profile that the fleet left for its successor would stay the default. Images count only
// after the hosts (ADR 0016: their numbers are not the fleet's), so that a profile no host has is the default only when no host
// has a result; then the number of hosts and images, then the name.
func (s *Store) Profiles(ctx context.Context) ([]ProfileUse, error) {
	//nolint:gosec // latestResults and constants: nothing a request says is in the text
	rs, err := s.db.QueryContext(ctx, `
		SELECT l.profile, COUNT(*) FROM (`+latestResults+`) l GROUP BY l.profile
		ORDER BY SUM(l.kind = '`+kindHost+`' AND julianday((SELECT MAX(received_at) FROM scans WHERE host_row = l.host_row)) - julianday(l.received_at) <= ?1) DESC, SUM(l.kind = '`+kindHost+`') DESC, COUNT(*) DESC, l.profile`,
		defaultStaleAfter.Hours()/24)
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

// ProfileFleets counts each profile over the latest results of the hosts (for the profile list; the default choice does not need it).
func (s *Store) ProfileFleets(ctx context.Context) (map[string]*ProfileFleet, error) {
	//nolint:gosec // verdictLettersSQL of constants: nothing a request says is in the text
	rs, err := s.db.QueryContext(ctx, `
		SELECT l.profile, l.received_at, COALESCE(`+verdictLettersSQL("l.id", "l.host_row", "?1", "l.profile")+`, '') FROM (`+latestResults+`) l
		WHERE l.kind = '`+kindHost+`'`, s.stamp())
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[string]*ProfileFleet{}
	for rs.Next() {
		var profile, received, letters string
		if err := rs.Scan(&profile, &received, &letters); err != nil {
			return nil, err
		}
		f := out[profile]
		if f == nil {
			f = &ProfileFleet{Counts: Counts{}}
			out[profile] = f
		}
		counts, _ := countLetters(letters)
		f.Hosts++
		f.LastScanAt = max(f.LastScanAt, received)
		if counts["FAIL"] > 0 {
			f.Failing++
		}
		for status, n := range counts {
			f.Counts[status] += n
		}
	}
	for _, f := range out {
		f.Score = f.Counts.Score()
	}
	return out, rs.Err()
}

// Assets counts the hosts and the images the server knows, whatever profile they scanned with: what their lists have.
func (s *Store) Assets(ctx context.Context) (hosts, images int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(kind = 'host'), 0), COALESCE(SUM(kind = 'image'), 0) FROM hosts`).Scan(&hosts, &images)
	return hosts, images, err
}

// maxLabelChoices bounds the labels Labels lists: a label that names one host each (an instance ID) must not fill the answer.
const maxLabelChoices = 200

// LabelUse is a label of the latest results, "key=value" as HostFilter.Label has it, and how many hosts have it.
type LabelUse struct {
	Label string `json:"label"`
	Hosts int    `json:"hosts"`
}

// Labels lists the labels of the hosts (or, for kindImage, the images), those that the most have first: what their list can be
// filtered by.
func (s *Store) Labels(ctx context.Context, kind string) ([]LabelUse, error) {
	rs, err := s.db.QueryContext(ctx, `
		SELECT l.key || '=' || l.value AS label, COUNT(*) AS n FROM hosts h JOIN json_each(CASE WHEN json_valid(h.labels) THEN h.labels ELSE '{}' END) l
		WHERE h.kind = ? GROUP BY label ORDER BY n DESC, label LIMIT ?`, kind, maxLabelChoices)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := []LabelUse{} // never nil: the JSON is [], not null
	for rs.Next() {
		var u LabelUse
		if err := rs.Scan(&u.Label, &u.Hosts); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rs.Err()
}

// FailingPair is a control that fails in a host's latest result.
type FailingPair struct {
	Profile, ControlID, Title, Severity string
	HostID                              int64
	Host                                string
	ScanID                              int64
}

// FailingPairs lists the controls that fail in the latest results of every host (not the images), of one profile or of all ("").
func (s *Store) FailingPairs(ctx context.Context, profile string) ([]FailingPair, error) {
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rs, err := s.db.QueryContext(ctx, `
		SELECT c.profile, c.control_id, c.title, c.severity, h.id, h.name, l.id
		FROM (`+latestResults+`) l CROSS JOIN scan_controls c ON c.scan_row = l.id AND c.profile = l.profile JOIN hosts h ON h.id = l.host_row
		WHERE l.kind = '`+kindHost+`' AND (?1 = '' OR l.profile = ?1) AND `+verdictSQL("c", "l.host_row", "?2")+` = 'FAIL' ORDER BY c.profile, c.control_id, h.name, h.id`, profile, s.stamp())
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
