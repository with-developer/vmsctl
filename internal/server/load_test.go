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
	"strconv"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/output"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
)

// TestLoadReadAPI times the read API on a fleet of VMSCTL_LOAD_HOSTS made-up hosts (the demo's, repeated) with
// VMSCTL_LOAD_SCANS scans each (7 by default), in a database file. It does not run unless asked: it is a measurement.
//
//	VMSCTL_LOAD_HOSTS=1000 go test ./internal/server -run TestLoadReadAPI -v -timeout 30m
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
	handler := New(Config{Store: store, Rate: 1 << 30, Content: content}).Handler()
	var host HostSummary
	{
		list, _, err := store.Hosts(ctx, HostFilter{Limit: 1})
		if err != nil || len(list) == 0 {
			t.Fatalf("no host: %v", err)
		}
		host = list[0]
	}
	for _, path := range []string{
		"/api/v1/profiles",
		"/api/v1/overview?staleDays=7",
		"/api/v1/trend?days=30",
		"/api/v1/hosts?staleDays=7&limit=50",
		"/api/v1/hosts?staleDays=7&format=csv",
		"/api/v1/controls",
		"/api/v1/controls/kisa-2026/U-02?staleDays=7",
		"/api/v1/matrix?staleDays=7",
		"/api/v1/hosts/" + strconv.FormatInt(host.ID, 10) + "?staleDays=7",
		"/api/v1/scans/" + strconv.FormatInt(host.LatestScan, 10),
	} {
		best := time.Duration(1 << 62)
		var size int
		for range 3 {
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
		t.Logf("%-50s %8s %7d KiB", path, best.Round(time.Millisecond), size>>10)
	}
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
