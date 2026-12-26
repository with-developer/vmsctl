package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/output"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
)

// TestLoadReadAPI times the read API on a fleet of VMSCTL_LOAD_HOSTS made-up hosts (the demo's, repeated) with
// VMSCTL_LOAD_SCANS scans each (7 by default), in a database file: without waivers and, with VMSCTL_LOAD_WAIVERS, with that many
// kept by the server. It does not run unless asked: it is a measurement.
//
//	VMSCTL_LOAD_HOSTS=1000 VMSCTL_LOAD_WAIVERS=5000 go test ./internal/server -run TestLoadReadAPI -v -timeout 30m
func TestLoadReadAPI(t *testing.T) {
	if os.Getenv("VMSCTL_LOAD_HOSTS") == "" {
		t.Skip("set VMSCTL_LOAD_HOSTS to measure")
	}
	hosts, scans := loadSize(t)
	content, store := loadFleet(t, hosts, scans, 0)
	ctx := context.Background()
	api, _, err := store.CreateCredential(ctx, ScopeAPI, "reader", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Config{Store: store, Rate: 1 << 30, Content: content})
	handler := srv.Handler()
	var host HostSummary
	{
		list, _, err := store.Hosts(ctx, HostFilter{Limit: 1})
		if err != nil || len(list) == 0 {
			t.Fatalf("no host: %v", err)
		}
		host = list[0]
	}
	paths := []string{
		"/api/v1/profiles",
		"/api/v1/overview?staleDays=7",
		"/api/v1/trend?days=30",
		"/api/v1/hosts?staleDays=7&limit=50",
		"/api/v1/hosts?staleDays=7&format=csv",
		"/api/v1/hosts?staleDays=7&limit=2000&waivers=true",
		"/api/v1/labels",
		"/api/v1/controls",
		"/api/v1/controls/kisa-2026/U-02?staleDays=7",
		"/api/v1/matrix?staleDays=7",
		"/api/v1/remediation?format=csv",
		"/api/v1/waivers?limit=500",
		"/api/v1/hosts/" + strconv.FormatInt(host.ID, 10) + "?staleDays=7",
		"/api/v1/scans/" + strconv.FormatInt(host.LatestScan, 10),
	}
	waivers := 0
	if v := os.Getenv("VMSCTL_LOAD_WAIVERS"); v != "" {
		if waivers, err = strconv.Atoi(v); err != nil || waivers < 1 {
			t.Fatalf("VMSCTL_LOAD_WAIVERS is a number of waivers, not %q", v)
		}
	}
	measure := func(path string) (time.Duration, int) {
		best := time.Duration(1 << 62)
		var size int
		for range 3 {
			srv.trends = trendCache{} // the time to compute it, not to give it again
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Authorization", "Bearer "+api)
			rec := httptest.NewRecorder()
			begin := time.Now()
			handler.ServeHTTP(rec, req)
			if took := time.Since(begin); took < best {
				best = took
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
			}
			size = rec.Body.Len()
		}
		return best, size
	}
	begin := time.Now()
	if err := store.ReadTrendScans(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("read %d scans for the trend after the start, in the background, in %s (about %d KiB of memory)", len(store.reported.scans), time.Since(begin).Round(time.Millisecond), store.reported.size>>10)
	without := map[string]time.Duration{}
	for _, path := range paths {
		best, size := measure(path)
		without[path] = best
		t.Logf("%-50s %8s %7d KiB", path, best.Round(time.Millisecond), size>>10)
	}
	if waivers == 0 {
		return
	}
	loadWaivers(t, store, waivers)
	for _, path := range paths {
		best, size := measure(path)
		t.Logf("%-50s %8s %7d KiB (without waivers %s)", path, best.Round(time.Millisecond), size>>10, without[path].Round(time.Millisecond))
	}
	if rep, _, err := store.VerifyWaivers(ctx); err != nil || !rep.OK() || rep.Waivers != waivers {
		t.Errorf("verify: %+v %v", rep, err)
	}
}

// loadWaivers makes n waivers, spread over the hosts and the controls that fail or are MANUAL on them, in batches of 500. They are
// made as of the first scans, so that they cover the history too.
func loadWaivers(t *testing.T, store *Store, n int) {
	t.Helper()
	rs, err := store.db.Query(`SELECT l.host_row, c.profile, c.control_id FROM scan_controls c JOIN (`+latestResults+`) l ON l.id = c.scan_row AND l.profile = c.profile
		WHERE l.kind = 'host' AND c.status IN ('FAIL', 'MANUAL') AND c.error_check = 0
		ORDER BY ROW_NUMBER() OVER (PARTITION BY l.host_row ORDER BY c.status, c.control_id), l.host_row LIMIT ?`, n)
	if err != nil {
		t.Fatal(err)
	}
	var list []NewWaiver
	for rs.Next() {
		w := NewWaiver{Reason: "accepted for the measurement", Expires: time.Now().UTC().AddDate(0, 6, 0).Format(time.DateOnly)}
		if err := rs.Scan(&w.Asset, &w.Profile, &w.Control); err != nil {
			t.Fatal(err)
		}
		list = append(list, w)
	}
	if err := rs.Err(); err != nil || len(list) != n {
		t.Fatalf("%d controls to waive, not %d: %v", len(list), n, err)
	}
	store.now = func() time.Time { return time.Now().AddDate(0, 0, -30) }
	defer func() { store.now = time.Now }()
	began := time.Now()
	for part := range slices.Chunk(list, 500) {
		if _, err := store.AddWaivers(context.Background(), ActorCLI, "load", part); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("made %d waivers in %s", n, time.Since(began).Round(time.Millisecond))
}

// loadSize is the fleet the load measurements make: VMSCTL_LOAD_HOSTS hosts with VMSCTL_LOAD_SCANS scans each (7 by
// default).
func loadSize(t *testing.T) (hosts, scans int) {
	t.Helper()
	hosts, err := strconv.Atoi(os.Getenv("VMSCTL_LOAD_HOSTS"))
	if err != nil || hosts < 1 {
		t.Fatalf("VMSCTL_LOAD_HOSTS is a number of hosts, not %q", os.Getenv("VMSCTL_LOAD_HOSTS"))
	}
	scans = 7
	if v := os.Getenv("VMSCTL_LOAD_SCANS"); v != "" {
		if scans, err = strconv.Atoi(v); err != nil || scans < 1 {
			t.Fatalf("VMSCTL_LOAD_SCANS is a number of scans, not %q", v)
		}
	}
	return hosts, scans
}

// loadFleet makes a database file of hosts made-up hosts (the demo's, repeated) with scans scans each, migrated up to
// version (0: every migration).
func loadFleet(t *testing.T, hosts, scans, version int) (*engine.Content, *Store) {
	t.Helper()
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := openStore(filepath.Join(dir, "load.db"), true, version)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	_, credID, err := store.CreateCredential(ctx, ScopeIngest, "load", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	cred := &Credential{ID: credID, Scope: ScopeIngest, Name: "load"}
	profile := content.Profiles["kisa-2026"]
	now := time.Now()
	started := time.Now()
	var bytesIn int
	var ingesting time.Duration // in IngestScan only
	for i := range hosts {
		h := demoFleet[i%len(demoFleet)]
		h.name = fmt.Sprintf("%s-%04d", h.name, i)
		h.silent = 0
		for d := scans - 1; d >= 0; d-- {
			at := now.Add(-time.Duration(d) * 24 * time.Hour)
			store.now = func() time.Time { return at }
			res := demoResult(content, []*engine.Profile{profile}, h, d, scans, at)
			raw, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			bytesIn += len(raw)
			parsed, err := output.ReadResult(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			began := time.Now()
			if _, err := store.IngestScan(ctx, cred, parsed, raw, "load"); err != nil {
				t.Fatal(err)
			}
			ingesting += time.Since(began)
		}
	}
	store.now = time.Now
	t.Logf("made and ingested %d hosts × %d scans (%d MiB of results) in %s, %s of it in IngestScan (%s a scan)", hosts, scans, bytesIn>>20,
		time.Since(started).Round(time.Second), ingesting.Round(time.Millisecond), (ingesting / time.Duration(hosts*scans)).Round(time.Microsecond))

	return content, store
}
