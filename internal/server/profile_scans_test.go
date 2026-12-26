package server

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const essentials = "essentials"

// profileStatuses are the statuses of the controls of the profiles that a scan is made with.
type profileStatuses map[string]map[string]string

// scanDoc is the result of a host's scan with the profiles.
func scanDoc(t *testing.T, host, id string, of profileStatuses) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(fixture(t, "web-01.json"), &doc); err != nil {
		t.Fatal(err)
	}
	doc["scan"].(map[string]any)["id"] = id
	doc["host"].(map[string]any)["hostname"] = host
	var infos, controls []any
	for _, profile := range slices.Sorted(maps.Keys(of)) {
		infos = append(infos, map[string]any{"id": profile, "revision": 1, "digest": "sha256:" + strings.Repeat("a", 64)})
		for _, control := range slices.Sorted(maps.Keys(of[profile])) {
			controls = append(controls, map[string]any{"profile": profile, "id": control, "title": "Title of " + control, "severity": "high", "status": of[profile][control], "checks": []any{}})
		}
	}
	doc["profiles"], doc["controls"], doc["checks"] = infos, controls, []any{}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// scanned stores the result of a host's scan with the profiles, an hour after what came before.
func (f *apiFixture) scanned(t *testing.T, host, id string, of profileStatuses) int64 {
	t.Helper()
	f.clock = f.clock.Add(time.Hour)
	code, out := post(t, f.srv, token(t, f.store, ScopeIngest, ""), scanDoc(t, host, id, of))
	if code != http.StatusCreated {
		t.Fatalf("%s: %d %v", id, code, out)
	}
	return int64(out["scan"].(float64))
}

// emptyFixture is an API with no host yet.
func emptyFixture(t *testing.T) *apiFixture {
	t.Helper()
	f := &apiFixture{clock: testNow, store: memoryStore(t)}
	f.store.now = func() time.Time { return f.clock }
	f.srv = New(Config{Store: f.store, Rate: 100000, Now: func() time.Time { return f.clock }})
	f.api = token(t, f.store, ScopeAPI, "")
	return f
}

// #751: a scan with one profile leaves the results of the others where they are, on every page.
func TestAScanWithOneProfileKeepsTheOthers(t *testing.T) {
	f := emptyFixture(t)
	both := profileStatuses{kisa: {"U-01": "FAIL", "U-02": "PASS"}, essentials: {"ES-01": "FAIL", "ES-22": "FAIL"}}
	first := map[string]int64{}
	for _, host := range []string{"web-01", "web-02"} {
		first[host] = f.scanned(t, host, "both-"+host, both)
	}
	f.waiveOf(t, "web-01", essentials, "ES-22")
	for _, host := range []string{"web-01", "web-02"} {
		f.scanned(t, host, "one-"+host, profileStatuses{kisa: {"U-01": "PASS", "U-02": "PASS"}})
	}

	var o Overview
	f.json(t, "/api/v1/overview?profile=essentials", &o)
	if o.Hosts != 2 || o.HostsOther != 0 || o.HostsFailing != 2 || o.Counts["FAIL"] != 3 || o.Counts["WAIVED"] != 1 || len(o.TopFailing) != 2 || len(o.LowestHosts) != 2 {
		t.Errorf("the overview of the profile that was not scanned again: %+v", o)
	}
	if len(o.TopFailing) == 2 && names(o.TopFailing[0].FailingHosts) != "web-01 web-02" {
		t.Errorf("the hosts that fail %s: %v", o.TopFailing[0].ID, o.TopFailing[0].FailingHosts)
	}
	o = Overview{}
	f.json(t, "/api/v1/overview?profile="+kisa, &o)
	if o.Hosts != 2 || o.HostsFailing != 0 || o.Counts["PASS"] != 4 || len(o.RecentFixes) != 2 {
		t.Errorf("the overview of the profile that was: %+v", o)
	}
	var uses struct {
		Profiles []ProfileUse
		Default  string
	}
	f.json(t, "/api/v1/profiles", &uses)
	if len(uses.Profiles) != 2 || uses.Profiles[0].Hosts != 2 || uses.Profiles[1].Hosts != 2 || uses.Profiles[0].Fleet == nil || uses.Profiles[0].Fleet.Hosts != 2 {
		t.Errorf("the profiles: %+v", uses)
	}

	// each result has its own scan, time and history
	var h HostDetail
	f.json(t, fmt.Sprintf("/api/v1/hosts/%d?profile=essentials", hostRow(t, f.store, "web-01")), &h)
	if h.OtherProfile || h.LatestScan != first["web-01"] || !strings.HasPrefix(h.LastScanAt, "2026-11-03T01:") || len(h.Controls) != 2 || len(h.Scans) != 1 || !slices.Equal(h.Profiles, []string{essentials, kisa}) {
		t.Errorf("the host: %+v", h)
	}
	h = HostDetail{}
	f.json(t, fmt.Sprintf("/api/v1/hosts/%d?profile=%s", hostRow(t, f.store, "web-01"), kisa), &h)
	if h.LatestScan == first["web-01"] || len(h.Scans) != 2 || h.Counts["PASS"] != 2 {
		t.Errorf("the host in the other profile: %+v", h)
	}
	var m Matrix
	f.json(t, "/api/v1/matrix?profile=essentials", &m)
	if len(m.Hosts) != 2 || m.Other != 0 || m.Hosts[0].Statuses != "FF" || m.Hosts[1].Statuses != "FW" {
		t.Errorf("the matrix: %+v", m)
	}
	var controls struct{ Controls []ControlSummary }
	f.json(t, "/api/v1/controls?profile=essentials", &controls)
	if len(controls.Controls) != 2 || controls.Controls[0].Counts["FAIL"] != 2 {
		t.Errorf("the controls: %+v", controls)
	}
	var control struct{ Control ControlDetail }
	f.json(t, "/api/v1/controls/essentials/ES-01", &control)
	if len(control.Control.Hosts) != 2 || control.Control.Hosts[0].FailingSince == "" {
		t.Errorf("a control: %+v", control)
	}
	if code, sheet := f.get(t, f.api, "/api/v1/remediation?profile=essentials&format=csv"); code != http.StatusOK || strings.Count(string(sheet), "\n") != 4 {
		t.Errorf("the sheet of what to fix: %d %s", code, sheet)
	}
	var trend struct{ Points []TrendPoint }
	f.json(t, "/api/v1/trend?days=1&profile=essentials", &trend)
	if p := trend.Points[0]; p.Hosts != 2 || p.Counts["FAIL"] != 3 || p.Counts["WAIVED"] != 1 {
		t.Errorf("the trend: %+v", p)
	}

	// the waiver still covers the control, and another control can be waived
	list, err := f.store.Waivers(t.Context(), WaiverFilter{})
	if err != nil || len(list.Waivers) != 1 || list.Waivers[0].State != WaiverActive || !list.Waivers[0].Applies || list.Waivers[0].HostStatus != "FAIL" {
		t.Errorf("the waivers: %+v %v", list, err)
	}
	f.waiveOf(t, "web-02", essentials, "ES-22")
	hosts, _, err := f.store.Hosts(t.Context(), HostFilter{Waivers: true})
	if err != nil || len(hosts) != 2 || len(hosts[0].ServerWaivers) != 1 || len(hosts[1].ServerWaivers) != 1 {
		t.Errorf("the hosts with their waivers: %+v %v", hosts, err)
	}
}

// waiveOf makes a waiver of a control of any profile.
func (f *apiFixture) waiveOf(t *testing.T, host, profile, control string) {
	t.Helper()
	if _, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", []NewWaiver{{Asset: hostRow(t, f.store, host), Profile: profile, Control: control, Reason: "accepted", Expires: f.until(30)}}); err != nil {
		t.Errorf("waive %s of %s on %s: %v", control, profile, host, err)
	}
}

// #751: the webhook compares each profile with the host's last scan with it, however many scans with others came between.
func TestARegressionBehindAScanWithAnotherProfile(t *testing.T) {
	sink := &hookSink{}
	ts := httptest.NewServer(sink)
	defer ts.Close()
	f := emptyFixture(t)
	n := &Notifier{Store: f.store, Hook: &Webhook{URL: ts.URL}}
	tick := func() (got []string) {
		t.Helper()
		if err := n.Tick(context.Background()); err != nil {
			t.Fatal(err)
		}
		for _, ev := range sink.take() {
			for _, r := range ev.Regressed {
				got = append(got, fmt.Sprintf("%s %s %s: %s to %s", ev.Host, r.Profile, r.ID, r.Old, r.New))
			}
		}
		return got
	}
	tick()
	f.scanned(t, "web-01", "1", profileStatuses{kisa: {"U-01": "FAIL"}, essentials: {"ES-01": "PASS", "ES-02": "FAIL"}})
	f.scanned(t, "web-01", "2", profileStatuses{kisa: {"U-01": "FAIL"}})
	f.scanned(t, "web-01", "3", profileStatuses{kisa: {"U-01": "FAIL"}, essentials: {"ES-01": "FAIL", "ES-02": "FAIL", "ES-03": "FAIL"}})
	if got, want := tick(), []string{"web-01 essentials ES-01: PASS to FAIL"}; !slices.Equal(got, want) {
		t.Errorf("the webhook says %q, want %q", got, want)
	}
	// The overview says the same: a control that failed all the time did not get worse, nor did one that is new in the profile.
	var o Overview
	f.json(t, "/api/v1/overview?profile=all", &o)
	if len(o.RecentRegression) != 1 || o.RecentRegression[0].ControlID != "ES-01" {
		t.Errorf("what got worse: %+v", o.RecentRegression)
	}
	var trend struct{ Points []TrendPoint }
	f.json(t, "/api/v1/trend?days=1&profile=all", &trend)
	if trend.Points[0].Worse != 1 || trend.Points[0].Fixed != 0 {
		t.Errorf("the trend: %+v", trend.Points[0])
	}
}

// Results of several profiles say the same in one push as in a push each.
func TestOnePushOrOneOfEachProfile(t *testing.T) {
	scans := []profileStatuses{
		{kisa: {"U-01": "FAIL", "U-02": "PASS"}, essentials: {"ES-01": "PASS", "ES-02": "MANUAL"}},
		{kisa: {"U-01": "PASS", "U-02": "PASS"}, essentials: {"ES-01": "FAIL", "ES-02": "MANUAL"}},
		{kisa: {"U-01": "PASS", "U-02": "ERROR"}, essentials: {"ES-01": "FAIL", "ES-02": "PASS"}},
	}
	answers := func(split bool) map[string]any {
		f := emptyFixture(t)
		for i, of := range scans {
			if !split {
				f.scanned(t, "web-01", fmt.Sprint(i), of)
				continue
			}
			at := f.clock
			for _, profile := range []string{essentials, kisa} {
				f.clock = at // received at the same time as in one push
				f.scanned(t, "web-01", fmt.Sprint(i, profile), profileStatuses{profile: of[profile]})
			}
		}
		out := map[string]any{}
		for _, path := range []string{"/api/v1/profiles?", "/api/v1/overview?", "/api/v1/hosts?", "/api/v1/matrix?", "/api/v1/controls?", "/api/v1/trend?days=2", "/api/v1/hosts/1?"} {
			for _, profile := range []string{kisa, essentials, "all"} {
				var answer any
				f.json(t, path+"&profile="+profile, &answer)
				drop(answer, "id", "latestScan", "newestScan", "scan", "scans", "trend") // the numbers of the scans, and what is said of each scan
				if points, ok := answer.(map[string]any)["points"]; ok {
					answer = points
				}
				out[path+profile] = answer
			}
		}
		return out
	}
	one, each := answers(false), answers(true)
	for path, want := range one {
		if !reflect.DeepEqual(each[path], want) {
			got, _ := json.Marshal(each[path])
			wanted, _ := json.Marshal(want)
			t.Errorf("%s:\n%s\nin one push:\n%s", path, got, wanted)
		}
	}
}

// drop takes the fields that are numbers or lists out of a JSON value, wherever they are.
func drop(v any, fields ...string) {
	switch v := v.(type) {
	case map[string]any:
		for _, f := range fields {
			if _, text := v[f].(string); !text {
				delete(v, f)
			}
		}
		for _, x := range v {
			drop(x, fields...)
		}
	case []any:
		for _, x := range v {
			drop(x, fields...)
		}
	}
}

// A profile that the hosts are not scanned with any more keeps its results: they are old, and say so. It is not the default for that,
// however many hosts have results of it.
func TestAProfileThatIsNotScannedAnyMore(t *testing.T) {
	f := emptyFixture(t)
	for i := range 3 {
		f.scanned(t, fmt.Sprintf("web-%d", i), fmt.Sprintf("kisa-%d", i), profileStatuses{kisa: {"U-01": "FAIL"}})
	}
	left := f.clock.UTC().Format(time.RFC3339)
	profile := func() (uses struct {
		Profiles []ProfileUse
		Default  string
	},
	) {
		t.Helper()
		f.json(t, "/api/v1/profiles", &uses)
		return uses
	}
	f.scanned(t, "web-0", "ess-0", profileStatuses{essentials: {"ES-01": "PASS"}})
	if got := profile(); got.Default != kisa {
		t.Errorf("after one scan with another profile: %+v", got)
	}
	f.clock = f.clock.Add(8 * 24 * time.Hour)
	for i := range 2 {
		f.scanned(t, fmt.Sprintf("web-%d", i), fmt.Sprintf("later-%d", i), profileStatuses{essentials: {"ES-01": "PASS"}})
	}
	got := profile()
	if got.Default != essentials || len(got.Profiles) != 2 || got.Profiles[1].Hosts != 3 || !strings.HasPrefix(got.Profiles[1].Fleet.LastScanAt, left[:16]) {
		t.Errorf("after the hosts went to another profile: %+v, want the last scan at %s", got, left)
	}
	var o Overview
	f.json(t, "/api/v1/overview?profile="+kisa, &o)
	if o.Hosts != 3 || o.HostsStale != 3 || o.HostsFailing != 3 || o.HostsOther != 0 || len(o.SilentHosts) != 2 {
		t.Errorf("the overview of the profile they left: %+v", o)
	}
	o = Overview{}
	f.json(t, "/api/v1/overview?profile=essentials", &o)
	if o.Hosts != 2 || o.HostsStale != 1 || o.HostsOther != 1 { // web-2 is silent
		t.Errorf("the overview of the profile they went to: %+v", o)
	}
	var h HostDetail
	f.json(t, "/api/v1/hosts/1?profile=all", &h)
	if h.Stale || len(h.Results) != 2 || h.Results[0].Profile != essentials || h.Results[0].Stale || h.Results[1].Profile != kisa || !h.Results[1].Stale || h.LatestScan != h.Results[0].Scan || len(h.Controls) != 2 || len(h.Scans) != 3 {
		t.Errorf("a host with every profile: %+v", h)
	}
	f.json(t, "/api/v1/hosts/1?profile="+kisa, &h)
	if !h.Stale || h.LatestScan != h.Results[1].Scan {
		t.Errorf("a host in the profile it left: %+v", h)
	}
	var control struct{ Control ControlDetail }
	f.json(t, "/api/v1/controls/"+kisa+"/U-01", &control)
	for _, h := range control.Control.Hosts {
		if !h.Stale {
			t.Errorf("a control of the profile they left: %+v", h)
		}
	}

	// The host is not silent, so the webhook is.
	quiet, err := (&Notifier{Store: f.store}).quietHosts(t.Context())
	if err != nil || len(quiet) != 1 || quiet[0].name != "web-2" {
		t.Errorf("silent hosts: %+v %v", quiet, err)
	}

	// Retention keeps the last evidence of every profile.
	f.clock = f.clock.Add(60 * 24 * time.Hour)
	n, err := f.store.Prune(t.Context(), 24*time.Hour)
	if err != nil || n != 1 { // ess-0
		t.Errorf("pruned %d scans: %v", n, err)
	}
	h = HostDetail{}
	f.json(t, "/api/v1/hosts/1?profile=all", &h)
	if len(h.Results) != 2 || len(h.Scans) != 2 {
		t.Errorf("a host after the prune: %+v", h)
	}
	if rep, err := f.store.VerifySignatures(t.Context()); err != nil || !rep.OK() {
		t.Errorf("verify: %+v %v", rep, err)
	}
	if _, err := f.store.DeleteHost(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if n := count(t, f.store, `SELECT count(*) FROM profile_scans WHERE scan_row NOT IN (SELECT id FROM scans)`); n != 0 {
		t.Errorf("%d rows of the deleted host are left", n)
	}
}

// An image is of the scan its result is from: the digest of one profile is not that of a later scan with another.
func TestImagesOfEachProfile(t *testing.T) {
	f := emptyFixture(t)
	ingest := token(t, f.store, ScopeIngest, "")
	for i, digest := range []string{imageDigest1, imageDigest2} {
		doc := imageDoc(t, "ghcr.io/acme/app", fmt.Sprintf("ghcr.io/acme/app:%d", i), digest, fmt.Sprintf("image-%d", i), i)
		if i == 1 {
			doc = []byte(strings.ReplaceAll(string(doc), `"`+kisa+`"`, `"essentials"`))
		}
		f.clock = f.clock.Add(time.Hour)
		if code, out := post(t, f.srv, ingest, doc); code != http.StatusCreated {
			t.Fatal(code, out)
		}
	}
	f.clock = f.clock.Add(30 * 24 * time.Hour)
	for profile, want := range map[string]string{kisa: imageDigest1, essentials: imageDigest2, "": imageDigest2} {
		images, _, err := f.store.Hosts(t.Context(), HostFilter{Kind: kindImage, Profile: profile})
		if err != nil || len(images) != 1 || images[0].ImageDigest != want || images[0].Stale || len(images[0].Results) != 2 || images[0].Results[0].Stale {
			t.Errorf("%q: %+v %v, want %s", profile, images, err, want)
		}
	}
	// The tag of the latest scan never has the counts of another one's.
	for profile, other := range map[string]bool{kisa: true, essentials: false} {
		images, _, err := f.store.Hosts(t.Context(), HostFilter{Kind: kindImage, Profile: profile, NewestScan: true})
		if err != nil || len(images) != 1 || images[0].ImageDigest != imageDigest2 || images[0].OtherProfile != other || (len(images[0].Counts) == 0) != other || (images[0].Score == nil) != other {
			t.Errorf("the latest scan, %q: %+v %v", profile, images, err)
		}
	}
}

// An expired waiver covered the latest result with its profile, not the host's last scan: the webhook says that the control fails again.
func TestAWaiverThatEndsBehindAScanWithAnotherProfile(t *testing.T) {
	f := emptyFixture(t)
	f.scanned(t, "web-01", "1", profileStatuses{kisa: {"U-01": "FAIL"}, essentials: {"ES-22": "FAIL"}})
	made, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", []NewWaiver{{Asset: 1, Profile: essentials, Control: "ES-22", Reason: "accepted", Expires: f.until(0)}})
	if err != nil {
		t.Fatal(err)
	}
	f.scanned(t, "web-01", "2", profileStatuses{kisa: {"U-01": "FAIL"}})
	f.clock = f.clock.Add(48 * time.Hour)
	again, err := (&Notifier{Store: f.store}).reopened(t.Context(), made[0])
	if err != nil || again[made[0].ID] != "FAIL" {
		t.Errorf("what fails again: %v %v", again, err)
	}
}

// The migration finds the profiles of every stored scan, and a server of the release before, still running on the database, keeps them.
func TestProfileScansOfStoredResults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	old, err := openStore(path, true, profileScansVersion-1)
	if err != nil {
		t.Fatal(err)
	}
	f := storeFixture(old)
	f.scanned(t, "web-01", "1", profileStatuses{kisa: {"U-01": "FAIL", "U-02": "PASS"}, essentials: {"ES-01": "PASS"}})
	f.scanned(t, "web-01", "2", profileStatuses{kisa: {"U-01": "PASS"}})
	f.scanned(t, "web-02", "3", profileStatuses{essentials: {"ES-01": "PASS"}})
	_ = old.Close()
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows := func() (out []string) {
		t.Helper()
		rs, err := store.db.Query(`SELECT host_row || ' ' || profile || ' ' || scan_row || ' ' || (received_at = (SELECT received_at FROM scans WHERE id = scan_row)) FROM profile_scans ORDER BY scan_row, profile`)
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		for rs.Next() {
			var row string
			if err := rs.Scan(&row); err != nil {
				t.Fatal(err)
			}
			out = append(out, row)
		}
		return out
	}
	want := []string{"1 essentials 1 1", "1 kisa-2026 1 1", "1 kisa-2026 2 1", "2 essentials 3 1"}
	if got := rows(); !slices.Equal(got, want) {
		t.Errorf("after the migration: %q, want %q", got, want)
	}
	// Nothing in the server writes the table: what the release before does is what this one does.
	g := storeFixture(store)
	g.clock = f.clock
	g.scanned(t, "web-02", "4", profileStatuses{kisa: {"U-01": "FAIL", "U-02": "FAIL"}, essentials: {"ES-01": "PASS"}})
	if got := rows(); !slices.Equal(got, append(want, "2 essentials 4 1", "2 kisa-2026 4 1")) {
		t.Errorf("after another scan: %q", got)
	}

	// "server verify" says when it is not what the documents say.
	if rep, err := store.VerifySignatures(t.Context()); err != nil || !rep.OK() {
		t.Errorf("verify: %+v %v", rep, err)
	}
	for _, change := range []string{
		`DELETE FROM profile_scans WHERE scan_row = 2`,
		`UPDATE profile_scans SET host_row = 2 WHERE scan_row = 2`,
		`UPDATE profile_scans SET received_at = '2020-01-01T00:00:00Z' WHERE scan_row = 2`,
		`UPDATE profile_scans SET profile = CAST(profile AS BLOB) WHERE scan_row = 2`,
		`INSERT INTO profile_scans (host_row, profile, received_at, scan_row) SELECT host_row, 'x-other', received_at, id FROM scans WHERE id = 2`,
	} {
		changed := filepath.Join(t.TempDir(), "changed.db")
		if err := store.Backup(t.Context(), changed); err != nil {
			t.Fatal(err)
		}
		other, err := OpenStore(changed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := other.db.Exec(change); err != nil {
			t.Fatal(err)
		}
		if rep, err := other.VerifySignatures(t.Context()); err != nil || !slices.Equal(rep.Derived, []int64{2}) {
			t.Errorf("%s: %+v %v", change, rep, err)
		}
		_ = other.Close()
	}
	// A row of a scan that is gone, which hides the latest result there is, belongs to no scan that is checked.
	conn, err := store.db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{`PRAGMA foreign_keys = OFF`, `INSERT INTO profile_scans (host_row, profile, received_at, scan_row) VALUES (1, 'kisa-2026', '2099-01-01T00:00:00Z', 99)`, `PRAGMA foreign_keys = ON`} {
		if _, err := conn.ExecContext(t.Context(), change); err != nil {
			t.Fatal(err)
		}
	}
	if err := conn.Close(); err != nil { // the store has one connection
		t.Fatal(err)
	}
	if rep, err := store.VerifySignatures(t.Context()); err != nil || rep.OK() || !slices.Equal(rep.Gone, []int64{99}) || len(rep.Derived) != 0 {
		t.Errorf("a row of no scan: %+v %v", rep, err)
	}
}

// A request that names no profile, as "vmsctl report --server" sent it until 1.6, gets the latest scan of the host with its waivers, and
// the counts of the default profile when that scan has it: never those of an earlier scan beside the date and the image of this one.
func TestHostsWithoutAProfileHaveTheirLatestScan(t *testing.T) {
	f := emptyFixture(t)
	f.scanned(t, "web-02", "0", profileStatuses{kisa: {"U-01": "PASS"}})
	first := f.scanned(t, "web-01", "1", profileStatuses{kisa: {"U-01": "FAIL", "U-02": "FAIL"}})
	last := f.scanned(t, "web-01", "2", profileStatuses{essentials: {"ES-22": "FAIL"}})
	f.waiveOf(t, "web-01", kisa, "U-01")
	f.waiveOf(t, "web-01", essentials, "ES-22")
	host := func(query string) HostSummary {
		t.Helper()
		var list struct{ Hosts []HostSummary }
		f.json(t, "/api/v1/hosts?q=web-01&waivers=true"+query, &list)
		if len(list.Hosts) != 1 {
			t.Fatalf("%s: %+v", query, list)
		}
		return list.Hosts[0]
	}
	f.clock = f.clock.Add(7*24*time.Hour - 30*time.Minute) // only the first scan is stale
	h := host("")
	if h.Profile != kisa || !h.OtherProfile || len(h.Counts) != 0 || h.Score != nil || h.LatestScan != last || h.LastScanAt != h.Results[0].ReceivedAt || h.Stale || len(h.ServerWaivers) != 1 || h.ServerWaivers[0].Profile != essentials {
		t.Errorf("without a profile: %+v", h)
	}
	if h = host("&profile=" + kisa); h.OtherProfile || h.Counts["FAIL"] != 1 || h.LatestScan != first || !h.Stale || len(h.ServerWaivers) != 2 {
		t.Errorf("of a profile: %+v", h)
	}
	if h = host("&profile=all"); h.LatestScan != last || h.Stale || h.Counts["WAIVED"] != 2 || len(h.ServerWaivers) != 2 {
		t.Errorf("of every profile: %+v", h)
	}
	// The list of stale hosts has as many as the overview of the same profile says.
	var o Overview
	f.json(t, "/api/v1/overview?profile="+kisa, &o)
	var stale struct{ Total int }
	f.json(t, "/api/v1/hosts?status=stale&profile="+kisa, &stale)
	if o.HostsStale != 2 || stale.Total != 2 {
		t.Errorf("stale: %d in the overview, %d in the list", o.HostsStale, stale.Total)
	}
	// The sheet has no counts of the earlier scan, nor of the waivers there, and the default profile's again after a scan with it.
	sheet := func() string {
		t.Helper()
		_, body := f.get(t, f.api, "/api/v1/hosts?q=web-01&format=csv")
		return string(body)
	}
	if s := sheet(); !strings.Contains(s, h.LastScanAt+",false,,0,0,0,0,0,0,"+kisa+",true,0") {
		t.Errorf("the sheet: %s", s)
	}
	f.scanned(t, "web-01", "3", profileStatuses{kisa: {"U-01": "PASS", "U-02": "FAIL"}})
	if h = host(""); h.OtherProfile || h.Counts["PASS"] != 1 || h.Counts["FAIL"] != 1 || h.Score == nil {
		t.Errorf("after a scan with the default profile: %+v", h)
	}
}

// Scans without any control are no result of a profile, and are in the history of their host.
func TestTheHistoryOfAHostWithoutControls(t *testing.T) {
	f := emptyFixture(t)
	f.scanned(t, "web-01", "1", profileStatuses{kisa: {"U-01": "FAIL"}})
	f.scanned(t, "web-02", "2", profileStatuses{kisa: {}})
	last := f.scanned(t, "web-02", "3", profileStatuses{kisa: {}})
	var h HostDetail
	f.json(t, fmt.Sprintf("/api/v1/hosts/%d", hostRow(t, f.store, "web-02")), &h)
	if h.LatestScan != last || h.OtherProfile || len(h.Results) != 0 || len(h.Scans) != 2 {
		t.Errorf("%+v", h)
	}
}
