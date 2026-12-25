package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/server"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
)

var demoNow = time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)

// demoFleet is a database with the demo's results, and a read token of it.
type demoFleet struct {
	db      []byte
	tok     string
	content *engine.Content
}

func seedDemo() (*demoFleet, error) {
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		return nil, err
	}
	store, err := server.OpenStore(":memory:")
	if err != nil {
		return nil, err
	}
	defer store.Close()
	n, err := server.SeedDemo(context.Background(), store, content, "kisa-2026", demoNow)
	if err != nil {
		return nil, err
	}
	if n < 100 {
		return nil, fmt.Errorf("only %d demo results", n)
	}
	tok, _, err := store.CreateCredential(context.Background(), server.ScopeAPI, "t", "", 0)
	if err != nil {
		return nil, err
	}
	db, err := server.SerializeStore(store)
	if err != nil {
		return nil, err
	}
	return &demoFleet{db, tok, content}, nil
}

// serve is a server with a copy of the fleet, and its read token.
func (d *demoFleet) serve(t *testing.T) (*server.Server, string) {
	t.Helper()
	return server.New(server.Config{Store: server.StoreFrom(t, d.db), Rate: 100000, Now: func() time.Time { return demoNow }, Content: d.content}), d.tok
}

// seededOnce is the fleet of seeded: seeding takes seconds with the race detector.
var seededOnce = sync.OnceValues(seedDemo)

// seeded is a server with the demo's results. Each test has a copy of its own.
func seeded(t *testing.T) (*server.Server, string) {
	t.Helper()
	d, err := seededOnce()
	if err != nil {
		t.Fatal(err)
	}
	return d.serve(t)
}

func TestDemoFleetShowsWhatTheDashboardIsFor(t *testing.T) {
	t.Parallel()
	srv, tok := seeded(t)
	get := func(path string) string {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body)
		}
		return rec.Body.String()
	}
	overview := get("/api/v1/overview")
	for _, want := range []string{`"hosts":12`, `"hostsStale":1`, `"recentRegressions":[{`, `"topFailing":[{`, `"failingHosts":[{`, `"lowestHosts":[{`, `"areas":{`,
		`"silentHosts":[{`} {
		if !strings.Contains(overview, want) {
			t.Errorf("overview lacks %s:\n%.600s", want, overview)
		}
	}
	// Every kind of status is there, so every color of the dashboard is used.
	hosts := get("/api/v1/hosts?limit=500")
	for _, want := range []string{`"FAIL"`, `"PASS"`, `"MANUAL"`, `"NOT_APPLICABLE"`, `"ERROR"`, `"name":"batch-01"`, `"stale":true`, `"signed":true`, `"keyFingerprint":"SHA256:`} {
		if !strings.Contains(hosts, want) {
			t.Errorf("hosts lack %s", want)
		}
	}
	// Several standards: KISA on every host and image (the default), essentials on the web and API servers, the STIGs on the hosts of
	// their systems (Ubuntu 22.04; Rocky Linux 9 and AlmaLinux 9); each with the profile's counts on the hosts and what the standard has.
	var pl struct {
		Default  string              `json:"default"`
		Profiles []server.ProfileUse `json:"profiles"`
	}
	if err := json.Unmarshal([]byte(get("/api/v1/profiles")), &pl); err != nil {
		t.Fatal(err)
	}
	fleet := map[string]int{}
	for _, p := range pl.Profiles {
		if p.Fleet == nil || p.Fleet.Score == nil || p.Controls == 0 || p.Title == "" {
			t.Errorf("%s: %+v", p.ID, p)
			continue
		}
		fleet[p.ID] = p.Fleet.Hosts
		if want := map[string]int{"stig-ubuntu2204": 188, "stig-rhel9": 445}[p.ID]; want != 0 && p.StandardControls != want {
			t.Errorf("stig: %d of %d", p.Controls, p.StandardControls)
		}
	}
	if pl.Default != "kisa-2026" || fleet["kisa-2026"] != 12 || fleet["essentials"] != 7 || fleet["stig-ubuntu2204"] != 2 || fleet["stig-rhel9"] != 3 {
		t.Errorf("default %s, hosts per profile %v", pl.Default, fleet)
	}
	// A host with a history has scans to compare.
	if !strings.Contains(get("/api/v1/hosts/1"), `"scans":[{`) {
		t.Error("no history for the first host")
	}
}

// The demo has a waiver of every state, and a batch, for the Waivers page to show.
func TestDemoHasWaivers(t *testing.T) {
	t.Parallel()
	srv, tok := seeded(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/waivers?limit=500", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	var list server.WaiverList
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("%d %v", rec.Code, err)
	}
	batch := 0
	for _, w := range list.Waivers {
		batch = max(batch, w.BatchSize)
		if w.Title == "" || w.Severity == "" {
			t.Errorf("waiver %d has no title or severity", w.ID)
		}
	}
	for _, state := range []string{"active", "ending", "stale", "expired", "revoked"} {
		if list.Counts[state] == 0 {
			t.Errorf("no waiver is %s: %v", state, list.Counts)
		}
	}
	if batch < 2 {
		t.Errorf("the largest batch has %d waivers", batch)
	}
}

// The same inputs give the same fleet: a demo is reproducible.
func TestDemoIsDeterministic(t *testing.T) {
	t.Parallel()
	a, ta := seeded(t)
	again, err := seedDemo()
	if err != nil {
		t.Fatal(err)
	}
	b, tb := again.serve(t)
	fetch := func(srv *server.Server, tok string) string {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/matrix", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return rec.Body.String()
	}
	if fetch(a, ta) != fetch(b, tb) {
		t.Error("two demo fleets differ")
	}
}

func TestDemoUnknownProfile(t *testing.T) {
	content, _ := engine.Load(rules.FS, profiles.FS)
	store, _ := server.OpenStore(":memory:")
	t.Cleanup(func() { _ = store.Close() })
	if _, err := server.SeedDemo(context.Background(), store, content, "nope", time.Now()); err == nil {
		t.Error("an unknown profile was accepted")
	}
}

// The demo fleet has images too, as assets of their own, each tag a scan, with the IDs a real result would have.
func TestDemoHasImages(t *testing.T) {
	t.Parallel()
	srv, tok := seeded(t)
	get := func(path string, into any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body)
		}
		if err := json.Unmarshal(rec.Body.Bytes(), into); err != nil {
			t.Fatal(err)
		}
	}
	var images, hosts struct {
		Hosts []server.HostSummary `json:"hosts"`
		Total int                  `json:"total"`
	}
	get("/api/v1/hosts?kind=image", &images)
	get("/api/v1/hosts", &hosts)
	if images.Total != 3 || hosts.Total != 12 {
		t.Fatalf("%d images and %d hosts, want 3 and 12 (an image is not a host)", images.Total, hosts.Total)
	}
	for _, h := range images.Hosts {
		if h.Kind != "image" || h.HostID != "" || len(h.ImageDigest) != len("sha256:")+64 || !strings.HasPrefix(h.ImageRef, h.Name+":") {
			t.Errorf("image: %+v", h)
		}
		if len(h.Trend) < 3 {
			t.Errorf("%s has a history of %d scans", h.Name, len(h.Trend))
		}
	}
}
