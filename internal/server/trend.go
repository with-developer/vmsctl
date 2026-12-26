package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// TrendPoint is the fleet at one moment: each host's latest result of the profile (or of each profile) until then, counted.
type TrendPoint struct {
	At      string   `json:"at"`
	Hosts   int      `json:"hosts"`
	Failing int      `json:"failing"` // hosts with a FAIL control
	Score   *float64 `json:"score"`
	Counts  Counts   `json:"counts"`
	// Worse and Fixed count the controls that got worse (FAIL or ERROR now, neither in the previous scan) or were fixed (FAIL before,
	// PASS or NOT_APPLICABLE now) in the scans received since the point before, each against the previous scan of its host with the
	// profile. A control the previous scan did not have (a new rule) is neither, as for the webhook. Every change counts, so a control
	// that flips back and forth in a day counts both ways.
	Worse int `json:"worse"`
	Fixed int `json:"fixed"`
}

const (
	// maxTrendDays is the longest trend the API gives.
	maxTrendDays = 90
	// overviewTrendDays is the trend the overview asks for, which ReadTrendScans prepares.
	overviewTrendDays = 30
)

// Trend is the fleet over the last days, one point a day, the last one now (oldest first). A host counts from its
// first scan on; what a host did not report yet is not counted (a day before the first scan has no hosts). It is
// computed from the scans that are stored: scans that retention has pruned no longer count for the days they were
// the latest of their host and profile. Each point is judged as of its own moment, so a waiver made or ended since does not change it.
//
// What each host reported in each scan is kept in memory (reportedScans, ADR 0025). Everything else is read each time, in one
// snapshot of the database: which scans there are, of which hosts, and what the waivers of the server cover.
func (s *Store) Trend(ctx context.Context, days int, profile string) ([]TrendPoint, error) {
	days = max(1, min(days, maxTrendDays))
	now := s.now().UTC()
	from := now.Add(-time.Duration(days) * 24 * time.Hour).Format(stampLayout)
	sum := &trendSum{from: from, profile: profile}
	points := make([]TrendPoint, 0, days)
	for i := days - 1; i >= 0; i-- {
		at := now.Add(-time.Duration(i) * 24 * time.Hour)
		sum.points = append(sum.points, trendCount{at: at.Format(stampLayout)})
		points = append(points, TrendPoint{At: at.Format(time.RFC3339), Counts: Counts{}})
	}
	// The scans that are not in memory yet are read before the transaction, which would keep the only connection for all of them.
	if err := s.readReported(ctx, from, now, profile); err != nil {
		return nil, err
	}
	if err := s.sumTrend(ctx, sum, now.Format(stampLayout)); err != nil {
		return nil, err
	}
	for i, c := range sum.points {
		p := &points[i]
		p.Hosts, p.Failing, p.Worse, p.Fixed = c.hosts, c.failing, c.worse, c.fixed
		for _, status := range statusOrder {
			if n := c.controls[statusLetter[status]]; n > 0 {
				p.Counts[status] = n
			}
		}
		p.Score = p.Counts.Score()
	}
	return points, nil
}

// ReadTrendScans reads into memory what the trend of the overview needs, so that the first one after a start is as fast as the others.
// It is for the background: other requests are served in between.
func (s *Store) ReadTrendScans(ctx context.Context) error {
	now := s.now().UTC()
	return s.readReported(ctx, now.Add(-overviewTrendDays*24*time.Hour).Format(stampLayout), now, "")
}

// trendScansSQL reads the results of the hosts (not the images) that a trend from ?1 to ?2 of the profile ?3 (or of every one, when it is
// empty) is about: for each host and profile the latest until ?1, which is the latest at the first points and what the next one is
// compared with, and those after it, in the order they were received. A scan with several profiles is there once for each.
var trendScansSQL = `
	SELECT p.scan_row, p.host_row, p.profile, p.received_at FROM (` + latestResults + `) l
	CROSS JOIN profile_scans p ON p.host_row = l.host_row AND p.profile = l.profile AND p.received_at <= ?2
	  AND p.received_at >= COALESCE((SELECT received_at FROM profile_scans WHERE host_row = l.host_row AND profile = l.profile AND received_at <= ?1 ORDER BY received_at DESC LIMIT 1), '')
	WHERE l.kind = '` + kindHost + `' AND (?3 = '' OR l.profile = ?3) ORDER BY p.host_row, p.profile, p.received_at, p.scan_row`

// trendChunk is how many scans are read, or results counted, at a time: tens of milliseconds, and little memory.
const trendChunk = 500

// readReported reads the scans of a trend that are not in memory yet, as far as they fit, a few at a time and in no transaction:
// other requests have the connection in between.
func (s *Store) readReported(ctx context.Context, from string, now time.Time, profile string) error {
	rs, err := s.db.QueryContext(ctx, trendScansSQL, from, now.Format(stampLayout), profile)
	if err != nil {
		return err
	}
	defer rs.Close()
	var ids []int64
	for rs.Next() {
		var id, host int64
		var of, received string
		if err := rs.Scan(&id, &host, &of, &received); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	if err := rs.Err(); err != nil {
		return err
	}
	_ = rs.Close()
	s.reported.makeRoom(ids, now)
	missing := s.reported.missing(ids)
	slices.Sort(missing)                                                   // as they were stored: scans that are beside each other in the file are read together
	for chunk := range slices.Chunk(slices.Compact(missing), trendChunk) { // a scan with several profiles is listed for each
		if err := s.readReportedChunk(ctx, chunk); err != nil {
			return err
		}
	}
	return nil
}

// readReportedChunk reads those of the scans that are still not in memory: when several requests come right after a start, beside the
// reading in the background, each scan is read once.
func (s *Store) readReportedChunk(ctx context.Context, ids []int64) error {
	s.reported.reading.Lock()
	defer s.reported.reading.Unlock()
	ids = s.reported.missing(ids)
	if len(ids) == 0 || s.reported.full() {
		return nil
	}
	_, err := s.loadReported(ctx, s.db, ids)
	return err
}

// trendScan is a host's result of a profile, a scan with it, in the order of the trend.
type trendScan struct {
	id, host int64
	profile  string
	received string
	until    string // when the host's next scan with the profile was received; empty for its last one
	*reportedScan
	at string // the letters as of the receive time and, in points, as of each point the scan is the host's latest with the profile at
	// points are the points [first, first+len(points)) at which the scan is the host's latest with the profile.
	first  int
	points []string
}

// sameAs reports whether another scan is of the same host and profile.
func (sc *trendScan) sameAs(other *trendScan) bool {
	return sc.host == other.host && sc.profile == other.profile
}

// sumTrend adds up the points from the scans until a time, in one snapshot of the database.
func (s *Store) sumTrend(ctx context.Context, sum *trendSum, until string) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	waivers, waived, err := trendWaivers(ctx, tx, sum)
	if err != nil {
		return err
	}
	add := func(chunk []*trendScan) error {
		ids := make([]int64, len(chunk))
		for i, sc := range chunk {
			ids[i] = sc.id
		}
		reported := s.reported.get(ids)
		if missing := slices.DeleteFunc(ids, func(id int64) bool { return reported[id] != nil }); len(missing) > 0 {
			slices.Sort(missing)
			more, err := s.loadReported(ctx, tx, slices.Compact(missing))
			if err != nil {
				return err
			}
			for id, r := range more {
				reported[id] = r
			}
		}
		for _, sc := range chunk {
			if sc.reportedScan = reported[sc.id]; sc.reportedScan == nil {
				return fmt.Errorf("scan %d was listed and is not there", sc.id)
			}
			sum.place(sc)
		}
		if err := waiveTrendScans(ctx, tx, chunk, waivers, waived); err != nil {
			return err
		}
		for _, sc := range chunk {
			sum.add(sc)
		}
		return nil
	}
	rs, err := tx.QueryContext(ctx, trendScansSQL, sum.from, until, sum.profile)
	if err != nil {
		return err
	}
	defer rs.Close()
	var chunk []*trendScan
	var last *trendScan // not in the chunk yet: the row after it says until when it is the latest
	for rs.Next() {
		sc := &trendScan{}
		if err := rs.Scan(&sc.id, &sc.host, &sc.profile, &sc.received); err != nil {
			return err
		}
		if last != nil {
			if last.sameAs(sc) {
				last.until = sc.received
			}
			if chunk = append(chunk, last); len(chunk) == trendChunk {
				if err := add(chunk); err != nil {
					return err
				}
				chunk = chunk[:0]
			}
		}
		last = sc
	}
	if err := rs.Err(); err != nil {
		return err
	}
	if last != nil {
		if err := add(append(chunk, last)); err != nil {
			return err
		}
	}
	return nil
}

// trendWaiver is a waiver of the server, with the points of the trend that it is in force at.
type trendWaiver struct {
	control controlKey
	points  []bool
}

// trendWaivers are the waivers of the server, by their IDs, and the hosts that have one.
func trendWaivers(ctx context.Context, q queryer, sum *trendSum) (map[int64]*trendWaiver, map[int64]bool, error) {
	times := make([]string, len(sum.points))
	for i, p := range sum.points {
		times[i] = p.at
	}
	list, err := json.Marshal(times)
	if err != nil {
		return nil, nil, err
	}
	rs, err := q.QueryContext(ctx, waiversAtSQL, string(list), sum.profile)
	if err != nil {
		return nil, nil, err
	}
	defer rs.Close()
	waivers, hosts := map[int64]*trendWaiver{}, map[int64]bool{}
	for rs.Next() {
		var id, host int64
		var in string
		var places []int
		w := &trendWaiver{points: make([]bool, len(sum.points))}
		if err := rs.Scan(&id, &host, &w.control.profile, &w.control.id, &in); err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal([]byte(in), &places); err != nil {
			return nil, nil, err
		}
		for _, i := range places {
			w.points[i] = true
		}
		waivers[id], hosts[host] = w, true
	}
	return waivers, hosts, rs.Err()
}

// waiveTrendScans puts the waivers of the server into the letters of the scans, for each time the trend judges them as of. The scans
// are in the order of trendScansSQL.
func waiveTrendScans(ctx context.Context, q queryer, chunk []*trendScan, waivers map[int64]*trendWaiver, hosts map[int64]bool) error {
	type result struct {
		scan    int64
		profile string
	}
	scans := map[result]*trendScan{} // those that can have a waived control
	first, last := chunk[0].received, chunk[0].received
	for _, sc := range chunk {
		if hosts[sc.host] && strings.ContainsAny(sc.letters, waivableLetters) {
			scans[result{sc.id, sc.profile}] = sc
		}
		first, last = min(first, sc.received), max(last, sc.received)
	}
	if len(scans) == 0 {
		return nil
	}
	rs, err := q.QueryContext(ctx, waivedScansSQL, chunk[0].host, chunk[len(chunk)-1].host, first, last)
	if err != nil {
		return err
	}
	defer rs.Close()
	for rs.Next() {
		var waiver, scan int64
		var received bool
		if err := rs.Scan(&waiver, &scan, &received); err != nil {
			return err
		}
		w := waivers[waiver]
		if w == nil {
			continue // of another profile
		}
		sc := scans[result{scan, w.control.profile}]
		if sc == nil {
			continue // of the chunk before or after
		}
		i, ok := sc.names.place[w.control]
		if !ok || !strings.Contains(waivableLetters, sc.letters[i:i+1]) {
			continue
		}
		if received {
			sc.at = waiveLetter(sc.at, i)
		}
		for k := range sc.points {
			if w.points[sc.first+k] {
				sc.points[k] = waiveLetter(sc.points[k], i)
			}
		}
	}
	return rs.Err()
}

func waiveLetter(letters string, i int) string {
	return letters[:i] + string(waivedOnServer) + letters[i+1:]
}

// trendSum adds up a trend from the scans of one host and profile after the other, each one's in the order they were received.
type trendSum struct {
	from    string // the changes in the scans received after it count
	profile string // "" for every one
	points  []trendCount
	prev    *trendScan // the scan before the next one
	// What the host of prev has at each point in the profiles before: a host is counted once, however many profiles it has.
	reported, failed []bool
}

type trendCount struct {
	at                           string
	hosts, failing, worse, fixed int
	controls                     [256]int // by the letter of the status
}

// pointAt is the first point that is not before a time.
func (t *trendSum) pointAt(at string) int {
	return sort.Search(len(t.points), func(i int) bool { return t.points[i].at >= at })
}

// place says at which points the scan is its host's latest with the profile, with what the host reported as its letters.
func (t *trendSum) place(sc *trendScan) {
	sc.at, sc.first = sc.letters, t.pointAt(sc.received)
	end := len(t.points)
	if sc.until != "" {
		end = t.pointAt(sc.until)
	}
	sc.points = make([]string, end-sc.first)
	for i := range sc.points {
		sc.points[i] = sc.letters
	}
}

// upper is the letter of a status without what the letters say besides it: see reportedScan and waivedOnServer.
func upper(letter byte) byte { return letter &^ 0x20 }

// add counts a scan that place was called for.
func (t *trendSum) add(sc *trendScan) {
	prev := t.prev
	t.prev = sc
	if prev == nil || prev.host != sc.host {
		t.reported, t.failed = make([]bool, len(t.points)), make([]bool, len(t.points))
	}
	if prev != nil && prev.sameAs(sc) && sc.received > t.from {
		if i := t.pointAt(sc.received); i < len(t.points) { // a point counts what was received up to its moment, as its score does
			worse, fixed := changes(prev, sc)
			t.points[i].worse += worse
			t.points[i].fixed += fixed
		}
	}
	places := sc.names.profiles[sc.profile]
	for i, letters := range sc.points {
		i += sc.first
		p := &t.points[i]
		failing := p.controls['F']
		for _, k := range places {
			p.controls[upper(letters[k])]++
		}
		if !t.reported[i] {
			t.reported[i] = true
			p.hosts++
		}
		if p.controls['F'] > failing && !t.failed[i] {
			t.failed[i] = true
			p.failing++
		}
	}
}

// changes counts the controls of a scan's profile that are worse than in the previous one of its host, and those that were fixed.
func changes(prev, sc *trendScan) (worse, fixed int) {
	same := prev.names == sc.names
	if same && prev.at == sc.at {
		return 0, 0 // nearly every scan
	}
	for _, k := range sc.names.profiles[sc.profile] {
		was := k
		if !same {
			var ok bool
			if was, ok = prev.names.place[sc.names.controls[k]]; !ok {
				continue
			}
		}
		is, old := upper(sc.at[k]), upper(prev.at[was])
		switch {
		case (is == 'F' || is == 'E') && old != 'F' && old != 'E':
			worse++
		case (is == 'P' || is == 'N') && old == 'F':
			fixed++
		}
	}
	return worse, fixed
}

// reportedScan is what a host reported in a stored scan: a letter for each control, in the order of names. A letter is that of the status
// (statusLetter, and '?' for one that no result can have), in lower case where a waiver of the server could cover the control (waivableSQL).
type reportedScan struct {
	names    *controlNames
	letters  string
	received int64 // when the server received it, in seconds since 1970
}

// waivableLetters are the letters of the controls that a waiver of the server could cover.
const waivableLetters = "fm"

// controlNames are the controls of a scan, which are the same in nearly every scan of a profile.
type controlNames struct {
	text     string // as reportedSQL reads them
	controls []controlKey
	place    map[controlKey]int
	profiles map[string][]int // the places of each profile's controls
}

// Between the parts of what reportedSQL reads: neither can be in a profile or a control ID, which are printable (checkLimits).
const (
	sepControls = "\x1e"
	sepNames    = "\x1f"
)

// reportedSQL reads what the hosts reported in the scans of the JSON list ?1: the letters of a scan's controls and then their names,
// in the same order, or an empty text for a scan without controls. (Both in one expression: SQLite reads the controls once.) The third
// column is whether the scan's facts were read from its document (scan_facts_todo).
const reportedSQL = `
	SELECT s.id, s.received_at, NOT EXISTS (SELECT 1 FROM scan_facts_todo t WHERE t.scan_row = s.id), COALESCE((
	  SELECT group_concat(%s, '') || char(30) || group_concat(c.profile || char(31) || c.control_id, char(30)) FROM scan_controls c WHERE c.scan_row = s.id), '')
	FROM json_each(?1) l CROSS JOIN scans s ON s.id = l.value`

// loadReported reads scans of the database, and keeps them in memory as far as they fit. A scan that is gone is left out.
func (s *Store) loadReported(ctx context.Context, q queryer, ids []int64) (map[int64]*reportedScan, error) {
	list, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	letter := `CASE c.status`
	for _, status := range statusOrder {
		letter += fmt.Sprintf(" WHEN '%s' THEN '%c'", status, statusLetter[status])
	}
	letter += ` ELSE '?' END`
	rs, err := q.QueryContext(ctx, fmt.Sprintf(reportedSQL, `CASE WHEN `+waivableSQL("c")+` THEN lower(`+letter+`) ELSE `+letter+` END`), string(list))
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := make(map[int64]*reportedScan, len(ids))
	names := map[string]*controlNames{}
	for rs.Next() {
		var id int64
		var final bool
		var received, text string
		if err := rs.Scan(&id, &received, &final, &text); err != nil {
			return nil, err
		}
		letters, of, _ := strings.Cut(text, sepControls)
		n := names[of]
		if n == nil {
			if n, err = s.reported.namesOf(of); err != nil {
				return nil, fmt.Errorf("the controls of scan %d: %w", id, err)
			}
			names[n.text] = n
		}
		if len(letters) != len(n.controls) {
			return nil, fmt.Errorf("scan %d has %d controls and %d statuses", id, len(n.controls), len(letters))
		}
		r := &reportedScan{names: n, letters: strings.Clone(letters)}
		if at, err := time.Parse(stampLayout, received); err == nil {
			r.received = at.Unix()
		}
		if final {
			s.reported.keep(id, r)
		}
		out[id] = r
	}
	return out, rs.Err()
}

// reportedScans keeps what the hosts reported in the scans that the trends are about. Nothing has to be taken out when something
// changes: what a host reported in a stored scan never does, and the number of a deleted scan is never given to another one (ADR 0024). A
// scan whose facts were not read yet is not kept. Which scans count is not known from here, but read from the database.
type reportedScans struct {
	mu sync.Mutex // never held while the database is read
	// reading is held by who reads a chunk outside a transaction (readReportedChunk). Who has a transaction, and so the only connection,
	// never waits for it.
	reading sync.Mutex
	scans   map[int64]*reportedScan
	names   map[string]*controlNames
	size    int   // about, in bytes
	limit   int   // maxReportedBytes when 0
	swept   int64 // the day of the last makeRoom, in days since 1970
}

const (
	// maxReportedBytes bounds the memory: about 700,000 scans of 67 controls. What does not fit is read for each trend, in its transaction.
	maxReportedBytes = 128 << 20
	// reportedOverhead is about what a scan takes besides its letters.
	reportedOverhead = 112
)

func (r *reportedScans) isFull() bool {
	limit := r.limit
	if limit == 0 {
		limit = maxReportedBytes
	}
	return r.size >= limit
}

func (r *reportedScans) full() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.isFull()
}

// missing are the scans that are not in memory.
func (r *reportedScans) missing(ids []int64) []int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.DeleteFunc(ids, func(id int64) bool { return r.scans[id] != nil })
}

// get returns those of the scans that are in memory.
func (r *reportedScans) get(ids []int64) map[int64]*reportedScan {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[int64]*reportedScan, len(ids))
	for _, id := range ids {
		if sc := r.scans[id]; sc != nil {
			out[id] = sc
		}
	}
	return out
}

// namesOf returns the controls that reportedSQL read as text.
func (r *reportedScans) namesOf(text string) (*controlNames, error) {
	r.mu.Lock()
	n := r.names[text]
	r.mu.Unlock()
	if n != nil {
		return n, nil
	}
	n = &controlNames{text: strings.Clone(text), place: map[controlKey]int{}, profiles: map[string][]int{}}
	if text == "" {
		return n, nil
	}
	for part := range strings.SplitSeq(n.text, sepControls) {
		profile, id, ok := strings.Cut(part, sepNames)
		if !ok {
			return nil, fmt.Errorf("%q is not a profile and a control", part)
		}
		c := controlKey{profile, id}
		n.place[c] = len(n.controls)
		n.profiles[profile] = append(n.profiles[profile], len(n.controls))
		n.controls = append(n.controls, c)
	}
	return n, nil
}

// keep puts a scan into memory, unless it is full.
func (r *reportedScans) keep(id int64, sc *reportedScan) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.isFull() || r.scans[id] != nil {
		return
	}
	if r.scans == nil {
		r.scans = map[int64]*reportedScan{}
	}
	if r.names == nil {
		r.names = map[string]*controlNames{}
	}
	if have := r.names[sc.names.text]; have != nil {
		sc.names = have // another request read the same controls meanwhile
	}
	r.scans[id] = sc
	r.size += r.sizeOf(sc)
}

// sizeOf is about what a scan adds to the memory, and puts its controls among the names when they are new there.
func (r *reportedScans) sizeOf(sc *reportedScan) int {
	size := reportedOverhead + len(sc.letters)
	if r.names[sc.names.text] == nil {
		r.names[sc.names.text] = sc.names
		size += len(sc.names.text) + 128*len(sc.names.controls)
	}
	return size
}

// makeRoom takes out what no trend needs, before the scans ids are read for one: once a day the scans that are too old for any, and when
// the memory is full everything else but ids.
func (r *reportedScans) makeRoom(ids []int64, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	full, day := r.isFull(), now.Unix()/(24*60*60)
	if !full && day == r.swept {
		return
	}
	r.swept = day
	used := make(map[int64]bool, len(ids))
	for _, id := range ids {
		used[id] = true
	}
	oldest := now.Add(-(maxTrendDays + 1) * 24 * time.Hour).Unix()
	r.size, r.names = 0, map[string]*controlNames{}
	for id, sc := range r.scans {
		if !used[id] && (full || sc.received < oldest) { // the latest scan of a silent host is used, and can be older
			delete(r.scans, id)
			continue
		}
		r.size += r.sizeOf(sc)
	}
}
