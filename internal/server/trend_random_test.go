package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
)

// trendSQL computes the trend as it was computed until 1.2, by SQL alone from the rows of every scan: what Trend has to give too. Both
// queries judge each control with waiverSQL. They are prepared once: that takes far longer than running them on the few scans of a test.
type trendSQL struct {
	store             *Store
	verdicts, changes *sql.Stmt
}

func newTrendSQL(t *testing.T, s *Store) *trendSQL {
	t.Helper()
	prepare := func(q string) *sql.Stmt {
		t.Helper()
		st, err := s.db.PrepareContext(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st
	}
	return &trendSQL{
		store: s,
		verdicts: prepare(`
			SELECT h.id, COALESCE(` + verdictLettersSQL("s.id", "h.id", "?1", "o.profile") + `, '')
			FROM hosts h
			JOIN (SELECT DISTINCT s.host_row, c.profile FROM scans s JOIN scan_controls c ON c.scan_row = s.id) o ON o.host_row = h.id
			JOIN scans s ON s.id = (SELECT id FROM scans w WHERE host_row = h.id AND received_at <= ?1
			  AND EXISTS (SELECT 1 FROM scan_controls WHERE scan_row = w.id AND profile = o.profile) ORDER BY received_at DESC, id DESC LIMIT 1)
			WHERE h.kind = 'host' AND (?2 = '' OR o.profile = ?2) ORDER BY h.id`),
		// The previous scan with the profile of each host's scan, numbered over the hosts' scans once; only the window's scans are compared.
		changes: prepare(`
			WITH paired AS (
			  SELECT s.id AS id, s.host_row AS host_row, s.received_at AS received_at, s.profile AS profile,
			    LAG(s.id) OVER (PARTITION BY s.host_row, s.profile ORDER BY s.received_at, s.id) AS prev,
			    LAG(s.received_at) OVER (PARTITION BY s.host_row, s.profile ORDER BY s.received_at, s.id) AS prev_at
			  FROM (SELECT DISTINCT s.id, s.host_row, s.received_at, c.profile FROM scans s JOIN scan_controls c ON c.scan_row = s.id) s
			  JOIN hosts k ON k.id = s.host_row AND k.kind = 'host'
			), compared AS (
			  SELECT l.id AS id, l.received_at AS received_at,
			    ` + verdictSQL("c", "l.host_row", "l.received_at") + ` AS status, ` + verdictSQL("p", "l.host_row", "l.prev_at") + ` AS old
			  FROM paired l
			  CROSS JOIN scan_controls c ON c.scan_row = l.id AND c.profile = l.profile
			  JOIN scan_controls p ON p.scan_row = l.prev AND p.profile = c.profile AND p.control_id = c.control_id
			  WHERE l.prev IS NOT NULL AND l.received_at > ?1 AND (?2 = '' OR c.profile = ?2) AND ` + mayDifferSQL("c", "p", "l.host_row") + `
			)
			SELECT received_at,
			  SUM(CASE WHEN status IN ('FAIL', 'ERROR') AND old NOT IN ('FAIL', 'ERROR') THEN 1 ELSE 0 END),
			  SUM(CASE WHEN status IN ('PASS', 'NOT_APPLICABLE') AND old = 'FAIL' THEN 1 ELSE 0 END)
			FROM compared GROUP BY id`),
	}
}

// points is the trend.
func (q *trendSQL) points(ctx context.Context, days int, profile string) ([]TrendPoint, error) {
	days = max(1, min(days, maxTrendDays))
	now := q.store.now().UTC()
	points := make([]TrendPoint, 0, days)
	ends := make([]time.Time, 0, days)
	for i := days - 1; i >= 0; i-- {
		at := now.Add(-time.Duration(i) * 24 * time.Hour)
		ends = append(ends, at)
		p := TrendPoint{At: at.Format(time.RFC3339), Counts: Counts{}}
		rs, err := q.verdicts.QueryContext(ctx, at.Format(stampLayout), profile)
		if err != nil {
			return nil, err
		}
		var host, last, failed int64
		for rs.Next() { // a host's latest result of a profile: one per host and profile
			var letters string
			if err := rs.Scan(&host, &letters); err != nil {
				_ = rs.Close()
				return nil, err
			}
			counts, _ := countLetters(letters)
			if host != last {
				p.Hosts++
			}
			if last = host; counts["FAIL"] > 0 && failed != host {
				p.Failing++
				failed = host
			}
			for status, n := range counts {
				p.Counts[status] += n
			}
		}
		if err := rs.Err(); err != nil {
			_ = rs.Close()
			return nil, err
		}
		_ = rs.Close()
		p.Score = p.Counts.Score()
		points = append(points, p)
	}
	if err := q.addChanges(ctx, points, ends, now.Add(-time.Duration(days)*24*time.Hour), profile); err != nil {
		return nil, err
	}
	return points, nil
}

// addChanges adds to each point (ending at ends[i]) the controls that got worse or were fixed in the scans received after the point
// before it (after from, for the first point), each scan compared with the previous scan of its host with the profile, both judged as of their receive
// times.
func (q *trendSQL) addChanges(ctx context.Context, points []TrendPoint, ends []time.Time, from time.Time, profile string) error {
	rows, err := q.changes.QueryContext(ctx, from.UTC().Format(stampLayout), profile)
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

// trendWorld is a fleet that random things happen to, through two processes on the same database: the server, whose trend is checked,
// and the command line.
type trendWorld struct {
	t      *testing.T
	rng    *rand.Rand
	server *Store
	cli    *Store
	bySQL  *trendSQL
	path   string
	clock  time.Time
	cred   *Credential
	last   map[string]*engine.Result // what each host reported last
	scans  int
	// what happened, so that a run that tests nothing is noticed
	seen map[string]int
}

func newTrendWorld(t *testing.T, seed uint64) *trendWorld {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	w := &trendWorld{t: t, rng: rand.New(rand.NewPCG(seed, 540)), path: filepath.Join(dir, "trend.db"), clock: testNow, last: map[string]*engine.Result{}, seen: map[string]int{}}
	var err error
	if w.server, err = OpenStore(w.path); err != nil {
		t.Fatal(err)
	}
	w.server.now = func() time.Time { return w.clock }
	t.Cleanup(func() { _ = w.server.Close() })
	w.bySQL = newTrendSQL(t, w.server)
	w.openCLI()
	t.Cleanup(func() { _ = w.cli.Close() })
	_, id, err := w.server.CreateCredential(t.Context(), ScopeIngest, "world", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	w.cred = &Credential{ID: id, Scope: ScopeIngest, Name: "world"}
	return w
}

// openCLI is another process that opens the database: it reads the facts of the scans that an earlier release left without.
func (w *trendWorld) openCLI() {
	w.t.Helper()
	if w.cli != nil {
		_ = w.cli.Close()
	}
	var err error
	if w.cli, err = OpenExistingStore(w.path); err != nil {
		w.t.Fatal(err)
	}
	w.cli.now = func() time.Time { return w.clock }
}

func (w *trendWorld) chance(percent int) bool { return w.rng.IntN(100) < percent }

func pick[T any](w *trendWorld, from []T) T { return from[w.rng.IntN(len(from))] }

var (
	trendProfiles = []string{kisa, "essentials", "x-acme"}
	trendDigests  = []string{"sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("b", 64)}
	trendStatuses = []engine.Status{"PASS", "PASS", "PASS", "FAIL", "FAIL", "MANUAL", "ERROR", "NOT_APPLICABLE", "WAIVED"}
)

// scan is a result of a host or an image: mostly what it reported last with a few controls changed.
func (w *trendWorld) scan(name string) *engine.Result {
	res := &engine.Result{SchemaVersion: 1}
	res.Host.Hostname, res.Host.OS.ID = name, "ubuntu"
	if strings.HasPrefix(name, "image") {
		res.Scan.Target.Image = &engine.ImageInfo{Digest: trendDigests[0], Ref: name + ":1"}
	} else if !strings.HasPrefix(name, "late") || w.scans > 60 { // a host that sends no ID at first, and later does
		res.Host.HostID = "id-of-" + name
	}
	w.scans++
	res.Scan.ID, res.Scan.StartedAt = fmt.Sprintf("scan-%d", w.scans), w.clock.UTC().Format(time.RFC3339)
	old := w.last[name]
	status := map[controlKey]engine.Status{}
	if old != nil {
		for _, c := range old.Controls {
			status[controlKey{c.Profile, c.ID}] = c.Status
		}
	}
	same := old != nil && w.chance(50) // the same controls and statuses
	for i, profile := range trendProfiles {
		if !same && i > 0 && w.chance(40) || same && !slices.ContainsFunc(old.Profiles, func(p engine.ProfileInfo) bool { return p.ID == profile }) {
			continue
		}
		p := engine.ProfileInfo{ID: profile, Revision: 1, Digest: trendDigests[0]}
		if w.chance(10) {
			p.Revision = 2
		}
		if w.chance(10) {
			p.Digest = trendDigests[1]
		}
		res.Profiles = append(res.Profiles, p)
		for n := range 5 {
			key := controlKey{profile, fmt.Sprintf("C-%d", n)}
			was, had := status[key]
			if same && !had || !same && w.chance(10) {
				continue
			}
			if !had || !same && w.chance(30) {
				was = pick(w, trendStatuses)
			}
			c := engine.ControlResult{Profile: profile, ID: key.id, Title: "a control", Severity: "high", Status: was, Checks: []string{}}
			switch {
			case w.chance(3):
				c.Checks = nil // the result does not say which checks the control has
			case w.chance(5):
				ref := fmt.Sprintf("%s/%s@1", profile, key.id)
				c.Checks = []string{ref}
				res.Checks = append(res.Checks, engine.CheckResult{Ref: ref, ID: key.id, Version: 1, Severity: "high", Status: "ERROR"})
			}
			res.Controls = append(res.Controls, c)
		}
	}
	return res
}

// report has a host send a result.
func (w *trendWorld) report(name string) {
	w.t.Helper()
	res := w.scan(name)
	var opts []IngestOption
	replay := false
	if strings.HasPrefix(name, "signed") {
		opts = append(opts, WithSignature("key-of-"+name, "signature"))
		if replay = w.last[name] != nil && w.chance(20); replay {
			res.Scan.StartedAt = w.clock.AddDate(-1, 0, 0).UTC().Format(time.RFC3339)
		}
	}
	raw, err := json.Marshal(res)
	if err != nil {
		w.t.Fatal(err)
	}
	got, err := w.server.IngestScan(w.t.Context(), w.cred, res, raw, "world", opts...)
	if errors.Is(err, ErrIdentity) && strings.HasPrefix(name, "signed") {
		w.seen["refused"]++ // the ID that the scan had in the transaction goes to the next one
		return
	}
	if err != nil {
		w.t.Fatal(err)
	}
	w.last[name] = res
	if w.chance(5) { // as a server of a release before migration 0012 stores it
		for _, stmt := range []string{`INSERT INTO scan_facts_todo (scan_row) VALUES (?)`, `DELETE FROM scan_profiles WHERE scan_row = ?`, `UPDATE scan_controls SET error_check = 0 WHERE scan_row = ?`} {
			if _, err := w.server.db.Exec(stmt, got.ScanRow); err != nil {
				w.t.Fatal(err)
			}
		}
		w.seen["without facts"]++
	}
}

// waive makes a waiver, which can replace one; that the control cannot be waived is fine.
func (w *trendWorld) waive() {
	w.t.Helper()
	assets, err := w.cli.HostList(w.t.Context())
	if err != nil {
		w.t.Fatal(err)
	}
	if len(assets) == 0 {
		return
	}
	by := pick(w, []*Store{w.server, w.cli})
	n := NewWaiver{Asset: pick(w, assets).ID, Profile: pick(w, trendProfiles), Control: fmt.Sprintf("C-%d", w.rng.IntN(5)), Reason: "accepted",
		Expires: w.clock.UTC().AddDate(0, 0, w.rng.IntN(30)).Format(time.DateOnly)}
	if !w.chance(20) { // one that a waiver can cover, or that has one
		if err := w.server.db.QueryRow(`SELECT l.host_row, c.profile, c.control_id FROM scan_controls c JOIN (`+latestResults+`) l ON l.id = c.scan_row AND l.profile = c.profile
			WHERE `+waivableSQL("c")+` ORDER BY (l.host_row * 31 + c.rowid * 17 + ?) % 101 LIMIT 1`, w.rng.IntN(101)).Scan(&n.Asset, &n.Profile, &n.Control); err != nil && !errors.Is(err, sql.ErrNoRows) {
			w.t.Fatal(err)
		}
	}
	if err := w.server.db.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM waivers WHERE asset = ? AND profile = ? AND control_id = ? AND revoked_at IS NULL`, n.Asset, n.Profile, n.Control).Scan(&n.Replaces); err != nil {
		w.t.Fatal(err)
	}
	var refused *WaiverError
	switch _, err := by.AddWaivers(w.t.Context(), ActorCLI, "world", []NewWaiver{n}); {
	case errors.As(err, &refused):
	case err != nil:
		w.t.Fatal(err)
	case n.Replaces != 0:
		w.seen["replaced"]++
	default:
		w.seen["waived"]++
	}
}

func (w *trendWorld) revoke() {
	w.t.Helper()
	var id int64
	switch err := w.server.db.QueryRow(`SELECT id FROM waivers WHERE revoked_at IS NULL AND expires >= ? ORDER BY (id * 17 + ?) % 101 LIMIT 1`, w.clock.UTC().Format(time.DateOnly), w.rng.IntN(101)).Scan(&id); {
	case errors.Is(err, sql.ErrNoRows):
		return
	case err != nil:
		w.t.Fatal(err)
	}
	if _, err := w.cli.RevokeWaivers(w.t.Context(), ActorCLI, "world", []int64{id}, "", "not needed"); err != nil {
		w.t.Fatal(err)
	}
	w.seen["revoked"]++
}

// step lets some time pass, in which one thing happens.
func (w *trendWorld) step() {
	w.t.Helper()
	switch n := w.rng.IntN(100); {
	case n < 5: // the clock went back
		w.clock = w.clock.Add(-time.Duration(w.rng.IntN(40*60)) * time.Minute)
	case n < 15: // no time at all: the same receive time
	default:
		w.clock = w.clock.Add(time.Duration(w.rng.IntN(16*60)) * time.Minute)
	}
	names := []string{"host-1", "host-2", "host-3", "late", "signed", "image-1", "image-2"}
	switch n := w.rng.IntN(100); {
	case n < 70:
		w.report(pick(w, names))
	case n < 85:
		w.waive()
	case n < 90:
		w.revoke()
	case n < 92:
		assets, err := w.cli.HostList(w.t.Context())
		if err != nil {
			w.t.Fatal(err)
		}
		if len(assets) > 3 {
			gone := pick(w, assets)
			if _, err := w.cli.DeleteHost(w.t.Context(), gone.ID); err != nil {
				w.t.Fatal(err)
			}
			delete(w.last, gone.Name)
			w.seen["deleted"]++
		}
	case n < 94: // the results of a profile that the host's latest scan does not have
		var host int64
		var profile string
		switch err := w.server.db.QueryRow(`SELECT p.host_row, p.profile FROM profile_scans p JOIN hosts h ON h.id = p.host_row AND h.kind = 'host' WHERE NOT EXISTS (SELECT 1 FROM profile_scans l WHERE l.profile = p.profile
			AND l.scan_row = (SELECT id FROM scans WHERE host_row = p.host_row ORDER BY received_at DESC, id DESC LIMIT 1)) ORDER BY (p.host_row * 31 + p.scan_row * 17 + ?) % 101 LIMIT 1`, w.rng.IntN(101)).Scan(&host, &profile); {
		case errors.Is(err, sql.ErrNoRows):
			return
		case err != nil:
			w.t.Fatal(err)
		}
		if _, err := pick(w, []*Store{w.server, w.cli}).DeleteProfileResults(w.t.Context(), ActorCLI, "world", host, profile); err != nil {
			w.t.Fatal(err)
		}
		w.seen["profile deleted"]++
	case n < 97:
		pruned, err := w.cli.Prune(w.t.Context(), time.Duration(5+w.rng.IntN(40))*24*time.Hour)
		if err != nil {
			w.t.Fatal(err)
		}
		if pruned > 0 {
			w.seen["pruned"]++
		}
	case n < 99:
		w.openCLI()
	}
}

// check compares the trend with trendSQL, for some days and every profile.
func (w *trendWorld) check(step int) {
	w.t.Helper()
	days := pick(w, []int{1, 2, 7, 30, 90})
	for _, profile := range append([]string{"", "nobody-has-it"}, trendProfiles...) {
		want, err := w.bySQL.points(w.t.Context(), days, profile)
		if err != nil {
			w.t.Fatal(err)
		}
		got, err := w.server.Trend(w.t.Context(), days, profile)
		if err != nil {
			w.t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			for i := range want {
				if !reflect.DeepEqual(got[i], want[i]) {
					w.t.Errorf("step %d, %d days of %q, point %d:\n got %+v\nwant %+v", step, days, profile, i, got[i], want[i])
				}
			}
			w.t.FailNow()
		}
		for _, p := range want {
			w.seen["worse"] += p.Worse
			w.seen["fixed"] += p.Fixed
		}
	}
	var covered int
	if err := w.server.db.QueryRow(`SELECT COUNT(*) FROM scans s JOIN hosts k ON k.id = s.host_row AND k.kind = 'host' JOIN scan_controls c ON c.scan_row = s.id WHERE ` + waiverSQL("c", "s.host_row", "s.received_at") + ` IS NOT NULL`).Scan(&covered); err != nil {
		w.t.Fatal(err)
	}
	w.seen["covered"] += covered
}

// The trend is the same as the one computed by SQL alone, whatever happened to the fleet, and also when what the hosts reported does not
// fit into memory.
func TestTrendIsWhatTheRowsSay(t *testing.T) {
	t.Parallel()
	const steps = 180
	for limit, seeds := range map[int]uint64{0: 2, 1: 1, 6000: 1} { // 30 seeds of each were run when this was written
		for seed := range seeds {
			t.Run(fmt.Sprintf("limit %d, seed %d", limit, seed), func(t *testing.T) {
				t.Parallel()
				w := newTrendWorld(t, seed)
				w.server.reported.limit = limit
				for step := range steps {
					w.step()
					if step%5 == 4 {
						w.check(step)
					}
				}
				for _, what := range []string{"refused", "without facts", "waived", "replaced", "revoked", "deleted", "profile deleted", "pruned", "worse", "fixed", "covered"} {
					if w.seen[what] == 0 {
						t.Errorf("nothing was %s in this run: it does not test that", what)
					}
				}
				kept := len(w.server.reported.scans)
				if limit == 0 && kept < 20 || limit == 1 && kept > 1 {
					t.Errorf("%d scans in memory", kept)
				}
			})
		}
	}
}

// A scan that an earlier release stored has no facts until the database is opened by this one: what the trend read of it before does not
// count after that.
func TestTrendReadsTheFactsOfAScanThatComeLater(t *testing.T) {
	w := newTrendWorld(t, 1)
	report := func(id, status string) int64 {
		t.Helper()
		res := &engine.Result{SchemaVersion: 1, Profiles: []engine.ProfileInfo{{ID: kisa, Revision: 1}},
			Controls: []engine.ControlResult{{Profile: kisa, ID: "C-1", Severity: "high", Status: "FAIL", Checks: []string{"a@1"}}},
			Checks:   []engine.CheckResult{{Ref: "a@1", ID: "a", Version: 1, Severity: "high", Status: engine.Status(status)}}}
		res.Host.Hostname, res.Scan.ID, res.Scan.StartedAt = "host-1", id, w.clock.UTC().Format(time.RFC3339)
		got, err := w.server.IngestScan(t.Context(), w.cred, res, []byte(`{}`), "test")
		if err != nil {
			t.Fatal(err)
		}
		return got.ScanRow
	}
	host := func() map[string]int {
		t.Helper()
		points, err := w.server.Trend(t.Context(), 1, "")
		if err != nil {
			t.Fatal(err)
		}
		return points[0].Counts
	}
	report("first", "FAIL")
	if _, err := w.server.AddWaivers(t.Context(), ActorCLI, "cli", []NewWaiver{{Asset: 1, Profile: kisa, Control: "C-1", Reason: "accepted", Expires: w.clock.UTC().AddDate(0, 1, 0).Format(time.DateOnly)}}); err != nil {
		t.Fatal(err)
	}
	if c := host(); c["WAIVED"] != 1 {
		t.Fatalf("with a waiver: %v", c)
	}
	w.clock = w.clock.Add(time.Hour)
	id := report("second", "ERROR")
	for _, stmt := range []string{`INSERT INTO scan_facts_todo (scan_row) VALUES (?)`, `DELETE FROM scan_profiles WHERE scan_row = ?`, `UPDATE scan_controls SET error_check = 0 WHERE scan_row = ?`} {
		if _, err := w.server.db.Exec(stmt, id); err != nil {
			t.Fatal(err)
		}
	}
	if c := host(); c["FAIL"] != 1 {
		t.Errorf("without the facts of the scan: %v", c)
	}
	// What another process reads from the document: a check is ERROR, so no waiver covers the control.
	for _, stmt := range []string{`DELETE FROM scan_facts_todo WHERE scan_row = ?`, `INSERT INTO scan_profiles (scan_row, profile, revision) VALUES (?, 'kisa-2026', 1)`, `UPDATE scan_controls SET error_check = 1 WHERE scan_row = ?`} {
		if _, err := w.cli.db.Exec(stmt, id); err != nil {
			t.Fatal(err)
		}
	}
	if c := host(); c["FAIL"] != 1 {
		t.Errorf("a control with an ERROR check reads as waived: %v", c)
	}
}

// ReadTrendScans leaves nothing to read for the first trend of the overview, and works beside trends and results that come in.
func TestReadTrendScans(t *testing.T) {
	w := newTrendWorld(t, 2)
	for range 60 {
		w.report(pick(w, []string{"host-1", "host-2", "host-3", "image-1"}))
		w.clock = w.clock.Add(7 * time.Hour)
	}
	if _, err := w.server.db.Exec(`DELETE FROM scan_facts_todo`); err != nil {
		t.Fatal(err)
	}
	now := w.clock
	w.server.now = func() time.Time { return now }
	if err := w.server.ReadTrendScans(t.Context()); err != nil {
		t.Fatal(err)
	}
	read := len(w.server.reported.scans)
	want, err := w.bySQL.points(t.Context(), overviewTrendDays, "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := w.server.Trend(t.Context(), overviewTrendDays, "")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) || read < 40 || len(w.server.reported.scans) != read {
		t.Errorf("%d scans were read before the trend, and %d after it: %+v, want %+v", read, len(w.server.reported.scans), got, want)
	}

	// All at once, from nothing: every answer is the whole one.
	w.server.reported = reportedScans{}
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			if i%3 == 0 {
				if err := w.server.ReadTrendScans(t.Context()); err != nil {
					t.Error(err)
				}
				return
			}
			got, err := w.server.Trend(t.Context(), overviewTrendDays, "")
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("beside others: %+v %v, want %+v", got, err, want)
			}
		})
	}
	wg.Wait()

	// It ends with its context.
	w.server.reported = reportedScans{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := w.server.ReadTrendScans(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("with a context that ended: %v", err)
	}
}

// The scans that no trend uses any more leave the memory: at once when it is full, and otherwise when they are too old for any.
func TestReportedScansLeaveTheMemory(t *testing.T) {
	t.Parallel()
	names := []string{"host-1", "host-2", "host-3"}
	oldest := func(w *trendWorld) int64 {
		t.Helper()
		if _, err := w.server.Trend(t.Context(), 2, ""); err != nil {
			t.Fatal(err)
		}
		first := int64(1 << 60)
		for id := range w.server.reported.scans {
			first = min(first, id)
		}
		return first
	}
	report := func(w *trendWorld, n int, every time.Duration) {
		t.Helper()
		for i := range n {
			w.report(names[i%len(names)])
			w.clock = w.clock.Add(every)
			if i%10 == 9 {
				oldest(w)
			}
		}
	}

	w := newTrendWorld(t, 3)
	report(w, 60, 3*time.Hour)
	w.server.reported.limit = 3 * w.server.reported.size
	first := oldest(w)
	report(w, 400, 3*time.Hour)
	if got, size := oldest(w), w.server.reported.size; got < first+200 || size > w.server.reported.limit+2000 {
		t.Errorf("full: the scan %d is still in memory (%d was at first, and %d scans came), %d bytes with a limit of %d", got, first, w.scans, size, w.server.reported.limit)
	}

	w = newTrendWorld(t, 3)
	w.report("silent")
	report(w, 400, 12*time.Hour) // 200 days, of which the trends read about half the scans
	cutoff := w.clock.AddDate(0, 0, -maxTrendDays-3).Unix()
	oldest(w)
	silent := 0
	for id, sc := range w.server.reported.scans {
		if sc.received >= cutoff {
			continue
		}
		if silent++; id != 1 {
			t.Errorf("the scan %d is too old for any trend and still in memory", id)
		}
	}
	if kept := len(w.server.reported.scans); silent != 1 || kept < 80 {
		t.Errorf("%d scans in memory, and %d of the silent host", kept, silent)
	}
}

// A status that no result can have, in a damaged row, is counted as none and does not stop the trend.
func TestTrendWithADamagedStatus(t *testing.T) {
	w := newTrendWorld(t, 4)
	w.report("host-1")
	before, err := w.server.Trend(t.Context(), 1, kisa)
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"", "\u2026", "FAILED"} {
		w.server.reported = reportedScans{}
		if _, err := w.server.db.Exec(`UPDATE scan_controls SET status = ? WHERE rowid = (SELECT MIN(rowid) FROM scan_controls WHERE profile = ?)`, status, kisa); err != nil {
			t.Fatal(err)
		}
		points, err := w.server.Trend(t.Context(), 1, kisa)
		if err != nil {
			t.Fatalf("status %q: %v", status, err)
		}
		sum := func(c Counts) (n int) {
			for _, k := range c {
				n += k
			}
			return n
		}
		if got, want := sum(points[0].Counts), sum(before[0].Counts)-1; got != want || points[0].Hosts != 1 {
			t.Errorf("status %q: %d controls are counted, want %d", status, got, want)
		}
	}
}
