package server

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const kisa = "kisa-2026"

// waiverFixture is a server with web-01 (U-01 PASS, then FAIL an hour later; U-02 PASS, U-04 ERROR, U-06 NOT_APPLICABLE, U-07 MANUAL)
// and db-01 (U-01 PASS, U-04 waived by the host, U-07 MANUAL, U-08 FAIL).
func waiverFixture(t *testing.T) *apiFixture {
	t.Helper()
	f := newAPIFixture(t)
	f.clock = f.clock.Add(time.Hour)
	return f
}

// until is the day n days after the fixture's now.
func (f *apiFixture) until(n int) string { return f.clock.UTC().AddDate(0, 0, n).Format(time.DateOnly) }

func (f *apiFixture) waive(t *testing.T, host, control, expires string) *Waiver {
	t.Helper()
	list, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", []NewWaiver{{Asset: hostRow(t, f.store, host), Profile: kisa, Control: control, Reason: "accepted", Expires: expires}})
	if err != nil {
		t.Fatalf("waive %s on %s: %v", control, host, err)
	}
	return list[0]
}

func (f *apiFixture) revoke(t *testing.T, id int64) {
	t.Helper()
	if _, err := f.store.RevokeWaivers(t.Context(), ActorCLI, "cli", []int64{id}, "", "not needed"); err != nil {
		t.Fatal(err)
	}
}

func verifyWaivers(t *testing.T, store *Store) WaiverReport {
	t.Helper()
	if _, _, err := store.VerifyAudit(t.Context()); err != nil {
		t.Errorf("audit chain: %v", err)
	}
	rep, ok, err := store.VerifyWaivers(t.Context())
	if err != nil || !ok {
		t.Fatalf("verify: %v %v", ok, err)
	}
	return rep
}

// currentVerdicts reads every answer about the current state of a profile and returns the status of each control of each host
// ("web-01 U-01" → "FAIL"), after checking that all the answers agree on it.
func (f *apiFixture) currentVerdicts(t *testing.T, profile string) map[string]string {
	t.Helper()
	letters := map[byte]string{'F': "FAIL", 'E': "ERROR", 'M': "MANUAL", 'W': "WAIVED", 'P': "PASS", 'N': "NOT_APPLICABLE"}
	q := "profile=" + profile
	var m Matrix
	f.json(t, "/api/v1/matrix?"+q, &m)
	out := map[string]string{}
	fleet, perControl, perHost, failing := Counts{}, map[string]Counts{}, map[string]Counts{}, 0
	fails, onServer := map[string]bool{}, map[string]bool{}
	for _, h := range m.Hosts {
		perHost[h.Name] = Counts{}
		for _, i := range h.WaivedOnServer {
			onServer[h.Name+" "+m.Controls[i].ID] = true
		}
		for i, c := range m.Controls {
			st := letters[h.Statuses[i]]
			if st == "" {
				continue
			}
			out[h.Name+" "+c.ID] = st
			fleet[st]++
			perHost[h.Name][st]++
			if perControl[c.ID] == nil {
				perControl[c.ID] = Counts{}
			}
			perControl[c.ID][st]++
			if st == "FAIL" {
				fails[h.Name+" "+c.ID] = true
			}
		}
		if perHost[h.Name]["FAIL"] > 0 {
			failing++
		}
	}
	same := func(what string, got, want Counts) {
		t.Helper()
		if !maps.Equal(got, want) {
			t.Errorf("%s: %v, and the matrix has %v", what, got, want)
		}
	}
	var o Overview
	f.json(t, "/api/v1/overview?"+q, &o)
	same("overview", o.Counts, fleet)
	if o.HostsFailing != failing {
		t.Errorf("overview: %d hosts failing, and the matrix has %d", o.HostsFailing, failing)
	}
	if len(o.LowestHosts) != min(len(m.Hosts), overviewHosts) {
		t.Errorf("overview: %d hosts in the table, and the matrix has %d", len(o.LowestHosts), len(m.Hosts))
	}
	for _, h := range o.LowestHosts {
		same("overview, "+h.Name, h.Counts, perHost[h.Name])
	}
	for _, c := range o.TopFailing {
		if c.Hosts != perControl[c.ID]["FAIL"] || len(c.FailingHosts) != min(c.Hosts, overviewFailing) {
			t.Errorf("overview: %s fails on %d hosts, of which it names %v, and the matrix has %d", c.ID, c.Hosts, c.FailingHosts, perControl[c.ID]["FAIL"])
		}
		for _, h := range c.FailingHosts {
			if !fails[h.Name+" "+c.ID] {
				t.Errorf("overview: %s does not fail on %s", c.ID, h.Name)
			}
		}
	}
	for _, c := range o.TopFailing {
		if c.Hosts != perControl[c.ID]["FAIL"] {
			t.Errorf("overview: %s fails on %d hosts, and in the matrix on %d", c.ID, c.Hosts, perControl[c.ID]["FAIL"])
		}
	}
	for id, counts := range perControl {
		if counts["FAIL"] > 0 && len(o.TopFailing) < 10 && !slices.ContainsFunc(o.TopFailing, func(c FailingControl) bool { return c.ID == id }) {
			t.Errorf("overview: %s is not among the failing controls", id)
		}
	}
	var trend struct{ Points []TrendPoint }
	f.srv.trends = trendCache{}
	f.json(t, "/api/v1/trend?days=2&"+q, &trend)
	same("the trend's last point", trend.Points[1].Counts, fleet)
	if trend.Points[1].Failing != failing {
		t.Errorf("trend: %d hosts failing, want %d", trend.Points[1].Failing, failing)
	}
	var use struct{ Profiles []ProfileUse }
	f.json(t, "/api/v1/profiles", &use)
	for _, p := range use.Profiles {
		if p.ID == profile {
			same("profiles", p.Fleet.Counts, fleet)
			if p.Fleet.Failing != failing {
				t.Errorf("profiles: %d hosts failing, want %d", p.Fleet.Failing, failing)
			}
		}
	}
	var hosts struct{ Hosts []HostSummary }
	f.json(t, "/api/v1/hosts?"+q, &hosts)
	for _, h := range hosts.Hosts {
		same("the host list's "+h.Name, h.Counts, perHost[h.Name])
		var d HostDetail
		f.json(t, fmt.Sprintf("/api/v1/hosts/%d?%s", h.ID, q), &d)
		same("the page of "+h.Name, d.Counts, perHost[h.Name])
		for _, c := range d.Controls {
			if c.Status != out[h.Name+" "+c.ID] {
				t.Errorf("the page of %s: %s is %s, and in the matrix %s", h.Name, c.ID, c.Status, out[h.Name+" "+c.ID])
			}
			checkWaivedBy(t, h.Name+" "+c.ID, c.Status, c.WaivedBy)
			if h.Kind != kindImage {
				if got, want := onServer[h.Name+" "+c.ID], c.Waiver != nil && c.Waiver.Source == "server"; got != want {
					t.Errorf("the matrix says of %s %s that the server waives it: %v, want %v", h.Name, c.ID, got, want)
				}
			}
		}
	}
	// What `vmsctl report --server` is told: the same list with the server's waivers, which are the controls that read WAIVED because
	// of the server, each with what the host's page says of it.
	var withWaivers struct{ Hosts []HostSummary }
	f.json(t, "/api/v1/hosts?waivers=true&"+q, &withWaivers)
	told := map[string]bool{}
	for i, h := range withWaivers.Hosts {
		same("the host list with the waivers, "+h.Name, h.Counts, hosts.Hosts[i].Counts)
		if h.ServerWaivers == nil {
			t.Errorf("%s has no list of waivers", h.Name)
		}
		for _, w := range h.ServerWaivers {
			if w.Waiver.Source != "server" || w.Waiver.ID == 0 || w.Waiver.Reason == "" || w.Waiver.Expires == "" || w.Waiver.CreatedBy == nil {
				t.Errorf("the waiver of %s on %s: %+v", w.Control, h.Name, w.Waiver)
			}
			if w.Profile == profile {
				told[h.Name+" "+w.Control] = true
			}
		}
	}
	if !maps.Equal(told, onServer) || len(withWaivers.Hosts) != len(hosts.Hosts) {
		t.Errorf("the host list has the waivers of %v, and the matrix of %v", told, onServer)
	}
	var failingHosts struct{ Hosts []HostSummary }
	f.json(t, "/api/v1/hosts?status=failing&"+q, &failingHosts)
	if len(failingHosts.Hosts) != failing {
		t.Errorf("%d hosts are listed as failing, want %d", len(failingHosts.Hosts), failing)
	}
	var controls struct{ Controls []ControlSummary }
	f.json(t, "/api/v1/controls?"+q, &controls)
	for _, c := range controls.Controls {
		same("the control list's "+c.ID, c.Counts, perControl[c.ID])
		var d struct{ Control ControlDetail }
		f.json(t, "/api/v1/controls/"+profile+"/"+c.ID, &d)
		same("the page of "+c.ID, d.Control.Counts, perControl[c.ID])
		for _, h := range d.Control.Hosts {
			if h.Status != out[h.Host+" "+c.ID] {
				t.Errorf("the page of %s: %s on %s, and in the matrix %s", c.ID, h.Status, h.Host, out[h.Host+" "+c.ID])
			}
			if (h.FailingSince != "") != (h.Status == "FAIL") {
				t.Errorf("the page of %s: %s on %s, failing since %q", c.ID, h.Status, h.Host, h.FailingSince)
			}
			checkWaivedBy(t, h.Host+" "+c.ID, h.Status, h.WaivedBy)
		}
	}
	sheet := func(path string) [][]string {
		code, body := f.get(t, f.api, path)
		rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(body), "\ufeff"))).ReadAll()
		if code != http.StatusOK || err != nil {
			t.Fatalf("%s: %d %v", path, code, err)
		}
		return rows[1:]
	}
	todo := map[string]bool{}
	for _, row := range sheet("/api/v1/remediation?format=csv&" + q) {
		todo[row[4]+" "+row[1]] = true
	}
	if !maps.Equal(todo, fails) {
		t.Errorf("the remediation sheet has %v, and the matrix fails %v", todo, fails)
	}
	for _, row := range sheet("/api/v1/hosts?format=csv&" + q) {
		for i, st := range statusOrder {
			if row[5+i] != fmt.Sprint(perHost[row[0]][st]) {
				t.Errorf("the sheet of hosts: %s has %s %s, want %d", row[0], row[5+i], st, perHost[row[0]][st])
			}
		}
		n := 0
		for key := range onServer {
			if strings.HasPrefix(key, row[0]+" ") {
				n++
			}
		}
		if got := row[len(row)-1]; got != fmt.Sprint(n) {
			t.Errorf("the sheet of hosts: %s has %s waived on the server, want %d", row[0], got, n)
		}
	}
	for _, row := range sheet("/api/v1/matrix?format=csv&" + q) {
		for i, c := range m.Controls {
			if row[2+i] != out[row[0]+" "+c.ID] {
				t.Errorf("the sheet of the matrix: %s %s is %q", row[0], c.ID, row[2+i])
			}
		}
	}
	return out
}

// checkWaivedBy checks that a WAIVED control says where its waiver is, and any other control nothing.
func checkWaivedBy(t *testing.T, what, status string, w WaivedBy) {
	t.Helper()
	if w.Waivable != nil && status != "FAIL" && status != "MANUAL" && (status != "WAIVED" || w.Waiver == nil || w.Waiver.Source != "host") {
		t.Errorf("%s is %s and may be waived: %+v", what, status, w)
	}
	w.Waivable = nil // TestWaivableIsWhatTheServerAccepts
	switch {
	case status != "WAIVED" && w != (WaivedBy{}):
		t.Errorf("%s is %s and has a waiver: %+v", what, status, w)
	case status == "WAIVED" && w.Waiver == nil:
		t.Errorf("%s is WAIVED by nobody", what)
	case status == "WAIVED" && w.Waiver.Source == "server" && w.HostStatus != "FAIL" && w.HostStatus != "MANUAL":
		t.Errorf("%s: a server waiver covers a control the host reported as %q", what, w.HostStatus)
	case status == "WAIVED" && w.Waiver.Source == "host" && !reflect.DeepEqual(w, WaivedBy{Waiver: &ControlWaiver{Source: "host"}}):
		t.Errorf("%s: the host's waiver has %+v", what, w)
	}
}

// insertWaiver puts a waiver in the table as AddWaivers would, without its checks: what it refuses to make must not cover anything
// either, since what it was made for can change afterwards.
func insertWaiver(t *testing.T, store *Store, w Waiver) {
	t.Helper()
	if _, err := store.db.Exec(`INSERT INTO waivers (batch, asset, asset_name, asset_host_id, asset_kind, profile, control_id, revision, digest, reason, expires, created_at, created_by_kind, created_by_id, created_by_name, replaces)
		VALUES ('b', ?, ?, ?, 'host', ?, ?, ?, ?, 'r', ?, ?, 'cli', 0, '', 0)`, w.Asset.ID, w.Asset.Name, w.Asset.HostID, w.Profile, w.Control, w.Revision, w.Digest, w.Expires, w.CreatedAt); err != nil {
		t.Fatal(err)
	}
}

// A waiver covers the control, host, profile revision and days it was made for, and nothing else: no false hiding.
func TestWaiverCoversOnlyWhatItWasMadeFor(t *testing.T) {
	packed := func(doc map[string]any) {
		doc["scan"].(map[string]any)["packs"] = []any{onePack("acme", "1.2.0", goodDigest)}
		namePackProfile(doc, packProfile)
		firstOf(doc, "controls")["profile"] = packProfile
		doc["profiles"].([]any)[1].(map[string]any)["revision"] = 7
	}
	for _, tc := range []struct {
		name    string
		profile string
		doc     func(doc map[string]any)
		change  func(w *Waiver)
		covered bool
	}{
		{"what it was made for", kisa, nil, nil, true},
		{"a MANUAL control", kisa, nil, func(w *Waiver) { w.Control = "U-07" }, true},
		{"a policy pack's profile with its digest", packProfile, packed, nil, true},
		{"another revision", kisa, nil, func(w *Waiver) { w.Revision = 2 }, false},
		{"another digest", packProfile, packed, func(w *Waiver) { w.Digest = imageDigest1 }, false},
		{"a policy pack's profile without a digest", packProfile, packed, func(w *Waiver) { w.Digest = "" }, false},
		{"another digest of a built-in profile", kisa, nil, func(w *Waiver) { w.Digest = imageDigest1 }, false},
		{"a result that does not say its revision", kisa, func(doc map[string]any) { delete(firstOf(doc, "profiles"), "revision") }, nil, false},
		{"a pack's result that does not say its digest", packProfile, func(doc map[string]any) {
			packed(doc)
			delete(doc["profiles"].([]any)[1].(map[string]any), "digest")
		}, nil, false},
		{"another profile", packProfile, packed, func(w *Waiver) { w.Profile, w.Revision, w.Digest = kisa, 1, "" }, false},
		{"a FAIL control with a check that is ERROR", kisa, factsCases[1].edit, nil, false},
		{"a control that does not say its checks", kisa, func(doc map[string]any) { delete(firstOf(doc, "controls"), "checks") }, nil, false},
		{"a PASS control", kisa, nil, func(w *Waiver) { w.Control = "U-02" }, false},
		{"an ERROR control", kisa, nil, func(w *Waiver) { w.Control = "U-04" }, false},
		{"a NOT_APPLICABLE control", kisa, nil, func(w *Waiver) { w.Control = "U-06" }, false},
		{"another host", kisa, nil, func(w *Waiver) { w.Asset.ID++ }, false},
		{"a host with another name", kisa, nil, func(w *Waiver) { w.Asset.Name = "web-02" }, false},
		{"a host with another host ID", kisa, nil, func(w *Waiver) { w.Asset.HostID = "another" }, false},
		{"a host that had no host ID", kisa, nil, func(w *Waiver) { w.Asset.HostID = "" }, false},
		{"a waiver that ended yesterday", kisa, nil, func(w *Waiver) { w.Expires = testNow.AddDate(0, 0, -1).Format(time.DateOnly) }, false},
		{"a waiver of its last day", kisa, nil, func(w *Waiver) { w.Expires = testNow.Format(time.DateOnly) }, true},
		{"a waiver made later", kisa, nil, func(w *Waiver) { w.CreatedAt = testNow.Add(time.Minute).Format(stampLayout) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := OpenStore(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			f := storeFixture(store)
			ingest := token(t, store, ScopeIngest, "")
			f.api = token(t, store, ScopeAPI, "")
			if code, out := post(t, f.srv, ingest, factsDoc(t, "web-01", tc.doc)); code != http.StatusCreated {
				t.Fatalf("%d %v", code, out)
			}
			addHost(t, f, ingest, "other") // the next host, with the same controls
			f.clock = testNow
			before := f.currentVerdicts(t, tc.profile)
			w := Waiver{Asset: WaiverAsset{ID: hostRow(t, store, "web-01"), Name: "web-01", HostID: "id-web-01"}, Profile: tc.profile, Control: "U-01", Revision: 1,
				Expires: testNow.AddDate(0, 1, 0).Format(time.DateOnly), CreatedAt: testNow.Add(-time.Minute).Format(stampLayout)}
			if tc.profile == packProfile {
				w.Revision, w.Digest = 7, fixtureDigest
			}
			if tc.change != nil {
				tc.change(&w)
			}
			insertWaiver(t, store, w)
			want := maps.Clone(before)
			if tc.covered {
				want["web-01 "+w.Control] = "WAIVED"
			}
			if got := f.currentVerdicts(t, tc.profile); !maps.Equal(got, want) {
				t.Errorf("%v\nwant %v", got, want)
			}
			// The list says the same: a waiver that covers nothing does not apply.
			list, err := store.Waivers(t.Context(), WaiverFilter{})
			if err != nil || len(list.Waivers) != 1 || list.Waivers[0].Applies != tc.covered {
				t.Errorf("listed: %+v %v", list, err)
			}
		})
	}
}

// A scan whose document was not read yet for its facts is not covered: nothing is known of its revision.
func TestWaiverDoesNotCoverAnUnreadResult(t *testing.T) {
	f := waiverFixture(t)
	f.waive(t, "web-01", "U-01", f.until(30))
	if got := f.currentVerdicts(t, kisa)["web-01 U-01"]; got != "WAIVED" {
		t.Fatalf("U-01 is %s", got)
	}
	for _, q := range []string{`DELETE FROM scan_profiles`, `INSERT INTO scan_facts_todo SELECT id FROM scans`} {
		if _, err := f.store.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.currentVerdicts(t, kisa)["web-01 U-01"]; got != "FAIL" {
		t.Errorf("U-01 of an unread result is %s", got)
	}
}

// From making a waiver to its end, by its last day and by revoking it: the current pages follow at once, and every one of them agrees.
func TestWaiverLife(t *testing.T) {
	f := waiverFixture(t)
	before := f.currentVerdicts(t, kisa)
	waived := maps.Clone(before)
	waived["web-01 U-01"] = "WAIVED"
	w := f.waive(t, "web-01", "U-01", f.until(1))
	if got := f.currentVerdicts(t, kisa); !maps.Equal(got, waived) {
		t.Errorf("waived: %v\nwant %v", got, waived)
	}
	var d HostDetail
	f.json(t, fmt.Sprintf("/api/v1/hosts/%d", w.Asset.ID), &d)
	i := slices.IndexFunc(d.Controls, func(c ControlRow) bool { return c.ID == "U-01" })
	want := WaivedBy{HostStatus: "FAIL", Waiver: &ControlWaiver{Source: "server", ID: w.ID, Reason: "accepted", Expires: w.Expires, CreatedAt: w.CreatedAt, CreatedBy: &Actor{Kind: "cli"}}}
	if got := d.Controls[i].WaivedBy; !reflect.DeepEqual(got, want) {
		t.Errorf("waived by %+v, want %+v", got, want)
	}
	// The last day applies whole, in UTC.
	day, _ := time.Parse(time.DateOnly, w.Expires)
	f.clock = day.Add(24*time.Hour - time.Nanosecond)
	if got := f.currentVerdicts(t, kisa); !maps.Equal(got, waived) {
		t.Errorf("on its last day: %v", got)
	}
	f.clock = day.Add(24 * time.Hour)
	if got := f.currentVerdicts(t, kisa); !maps.Equal(got, before) {
		t.Errorf("the day after: %v", got)
	}
	// A waiver that ended is renewed by another that replaces it; revoking that one shows the control again.
	list, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", []NewWaiver{{Replaces: w.ID, Expires: f.until(10)}})
	if err != nil {
		t.Fatal(err)
	}
	if n := list[0]; n.Reason != "accepted" || n.Control != "U-01" || n.Asset != w.Asset || n.Replaces != w.ID {
		t.Errorf("the new waiver: %+v", n)
	}
	if got := f.currentVerdicts(t, kisa); !maps.Equal(got, waived) {
		t.Errorf("renewed: %v", got)
	}
	f.revoke(t, list[0].ID)
	if got := f.currentVerdicts(t, kisa); !maps.Equal(got, before) {
		t.Errorf("revoked: %v", got)
	}
	if rep := verifyWaivers(t, f.store); !rep.OK() || rep.Waivers != 2 {
		t.Errorf("verify: %+v", rep)
	}
	if rep, err := f.store.VerifySignatures(t.Context()); err != nil || !rep.OK() {
		t.Errorf("verify the results: %+v %v", rep, err)
	}
}

// What the host waives itself stays its own; a server waiver of the control applies from the scan in which the host's is gone.
func TestWaiverBesideTheHostsOwn(t *testing.T) {
	f := waiverFixture(t)
	ingest := token(t, f.store, ScopeIngest, "")
	// In the fixture the control's check is ERROR, which no server waiver covers: here it is FAIL.
	send := func(scanID, status string) {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(fixture(t, "db-01.json"), &doc); err != nil {
			t.Fatal(err)
		}
		doc["scan"].(map[string]any)["id"] = scanID
		for _, c := range doc["checks"].([]any) {
			if c := c.(map[string]any); c["status"] == "ERROR" {
				c["status"] = "FAIL"
			}
		}
		for _, c := range doc["controls"].([]any) {
			if c := c.(map[string]any); c["status"] == "WAIVED" && status != "WAIVED" {
				c["status"] = status
				delete(c, "waiver")
			}
		}
		out, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if code, out := post(t, f.srv, ingest, out); code != http.StatusCreated {
			t.Fatalf("%d %v", code, out)
		}
	}
	source := func() string {
		t.Helper()
		var d struct{ Control ControlDetail }
		f.json(t, "/api/v1/controls/"+kisa+"/U-04", &d)
		for _, h := range d.Control.Hosts {
			if h.Host == "db-01" && h.Waiver != nil {
				return h.Status + " " + h.Waiver.Source
			}
		}
		return ""
	}
	// The list offers to put another waiver in place of one only where the server would take it.
	replaceable := func(id int64, want bool) {
		t.Helper()
		var list WaiverList
		f.json(t, "/api/v1/waivers", &list)
		i := slices.IndexFunc(list.Waivers, func(l ListedWaiver) bool { return l.ID == id })
		if got := list.Waivers[i].Waivable != nil; got != want {
			t.Errorf("replacing waiver %d is offered: %v, want %v", id, got, want)
		}
		if want {
			return
		}
		if _, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", []NewWaiver{{Replaces: id, Expires: f.until(5)}}); err == nil {
			t.Errorf("waiver %d was not to be replaced", id)
		}
	}
	send("waived-by-the-host", "WAIVED")
	over := f.waive(t, "db-01", "U-04", f.until(0))
	f.clock = f.clock.Add(24 * time.Hour)
	replaceable(over.ID, true)
	w := f.waive(t, "db-01", "U-04", f.until(30))
	replaceable(over.ID, false) // the host waives the control itself, so that w covers nothing now: it is in force all the same
	replaceable(w.ID, true)
	if got := source(); got != "WAIVED host" {
		t.Errorf("U-04 is %s", got)
	}
	f.currentVerdicts(t, kisa)
	send("without-the-hosts-waiver", "FAIL")
	if got := source(); got != "WAIVED server" {
		t.Errorf("without the host's waiver, U-04 is %s", got)
	}
	f.currentVerdicts(t, kisa)
	f.revoke(t, w.ID)
	if got := source(); got != "" {
		t.Errorf("revoked, U-04 is %s", got)
	}
	replaceable(over.ID, true)
}

// history is every answer about the past: each host's scans, the stored results and their comparison, the regressions and the points
// of the trend before today.
func (f *apiFixture) history(t *testing.T, at time.Time) map[string]string {
	t.Helper()
	now := f.clock
	f.clock = at
	defer func() { f.clock = now }()
	out := map[string]string{}
	add := func(what string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		out[what] = string(b)
	}
	var hosts struct{ Hosts []HostSummary }
	f.json(t, "/api/v1/hosts", &hosts)
	for _, h := range hosts.Hosts {
		var d HostDetail
		f.json(t, fmt.Sprintf("/api/v1/hosts/%d", h.ID), &d)
		add("scans of "+h.Name, d.Scans)
		add("trend of "+h.Name, h.Trend)
		var scores []float64 // the same scans, oldest first
		for _, sc := range slices.Backward(d.Scans) {
			if p := sc.Counts.Score(); p != nil {
				scores = append(scores, *p)
			}
		}
		if !slices.Equal(h.Trend, scores) {
			t.Errorf("the trend of %s is %v, and its scans have %v", h.Name, h.Trend, scores)
		}
	}
	var o Overview
	f.json(t, "/api/v1/overview?staleDays=30", &o)
	add("regressions", o.RecentRegression)
	add("fixes", o.RecentFixes)
	for id := 1; id <= count(t, f.store, `SELECT max(id) FROM scans`); id++ {
		for _, p := range []string{fmt.Sprintf("/api/v1/scans/%d", id), fmt.Sprintf("/api/v1/scans/%d?format=csv", id)} {
			_, body := f.get(t, f.api, p)
			out[p] = string(body)
		}
	}
	_, body := f.get(t, f.api, "/api/v1/diff?old=1&new=2")
	out["diff"] = string(body)
	var trend struct{ Points []TrendPoint }
	f.srv.trends = trendCache{}
	f.json(t, "/api/v1/trend?days=10", &trend)
	for _, p := range trend.Points[:9] {
		add("point "+p.At, p)
	}
	return out
}

// Making, revoking or outliving a waiver changes nothing that is past: what a scan was when it arrived, and what a day was.
func TestWaiversDoNotChangeThePast(t *testing.T) {
	f := waiverFixture(t)
	ingest := token(t, f.store, ScopeIngest, "")
	f.clock = f.clock.Add(24 * time.Hour)
	then := f.clock.Add(48 * time.Hour) // the moment the past is looked at from
	past := f.history(t, then)
	if !strings.Contains(past["regressions"], "U-01") {
		t.Fatalf("no regression to keep: %s", past["regressions"])
	}
	same := func(when string, want map[string]string) {
		t.Helper()
		got := f.history(t, then)
		for what := range want {
			if got[what] != want[what] {
				t.Errorf("%s, %s changed:\n%s\nwas\n%s", when, what, got[what], want[what])
			}
		}
	}
	// The points of the trend are counted back from then: those before the waiver keep what they were, today's and later do not.
	before := maps.Clone(past)
	for _, days := range []int{1, 2} {
		delete(before, "point "+then.AddDate(0, 0, -days).UTC().Format(time.RFC3339))
	}
	w := f.waive(t, "web-01", "U-01", f.until(1))
	same("with a waiver", before)

	// A scan that arrives while the waiver applies is waived for good, and one that arrives after it is not.
	f.clock = f.clock.Add(time.Hour)
	addScan := func(id string) {
		t.Helper()
		doc := strings.ReplaceAll(string(fixture(t, "web-01.json")), "019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f10", id)
		if code, out := post(t, f.srv, ingest, []byte(doc)); code != http.StatusCreated {
			t.Fatalf("%d %v", code, out)
		}
	}
	addScan("covered")
	counts := func() (out []string) {
		var d HostDetail
		f.json(t, fmt.Sprintf("/api/v1/hosts/%d", w.Asset.ID), &d)
		for _, s := range d.Scans {
			out = append(out, fmt.Sprintf("FAIL %d WAIVED %d", s.Counts["FAIL"], s.Counts["WAIVED"]))
		}
		return out
	}
	want := []string{"FAIL 0 WAIVED 1", "FAIL 1 WAIVED 0", "FAIL 0 WAIVED 0"}
	if got := counts(); !slices.Equal(got, want) {
		t.Errorf("history: %v, want %v", got, want)
	}
	f.clock = f.clock.Add(48 * time.Hour) // it ended
	then = f.clock.Add(time.Hour)
	ended := f.history(t, then)
	addScan("after")
	if got := counts(); !slices.Equal(got, append([]string{"FAIL 1 WAIVED 0"}, want...)) {
		t.Errorf("history after the end: %v", got)
	}
	// Renewing and revoking it later change neither.
	list, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", []NewWaiver{{Replaces: w.ID, Expires: f.until(5)}})
	if err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(time.Minute)
	f.revoke(t, list[0].ID)
	for what := range ended {
		if !strings.HasPrefix(what, "point ") && !strings.HasPrefix(what, "/api/v1/scans/") {
			delete(ended, what) // the scan that arrived since is in these
		}
	}
	same("after the end", ended)
}

// Regressions are judged as of the receive time of each scan, and the overview, the trend and the webhook agree on them.
func TestRegressionsFollowTheWaivers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		during func(t *testing.T, f *apiFixture) // between the scan that fails U-01 (already covered or not) and the next one, which fails it too
		waived bool                              // U-01 is covered when the failing scan arrives
		want   [2]bool                           // the first and the second failing scan regress
	}{
		{"no waiver", func(*testing.T, *apiFixture) {}, false, [2]bool{true, false}},
		{"covered in both", func(*testing.T, *apiFixture) {}, true, [2]bool{false, false}},
		{"revoked in between", func(t *testing.T, f *apiFixture) { f.revoke(t, 1) }, true, [2]bool{false, true}},
		{"ended in between", func(_ *testing.T, f *apiFixture) { f.clock = f.clock.Add(48 * time.Hour) }, true, [2]bool{false, true}},
		{"waived in between", func(t *testing.T, f *apiFixture) { f.waive(t, "web-01", "U-01", f.until(1)) }, false, [2]bool{true, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := OpenStore(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			f := storeFixture(store)
			f.clock = testNow
			ingest := token(t, store, ScopeIngest, "")
			f.api = token(t, store, ScopeAPI, "")
			send := func(name, id string) int64 {
				t.Helper()
				doc := strings.ReplaceAll(string(fixture(t, name)), "019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f10", id)
				if code, out := post(t, f.srv, ingest, []byte(doc)); code != http.StatusCreated {
					t.Fatalf("%d %v", code, out)
				}
				return int64(count(t, store, `SELECT max(id) FROM scans`))
			}
			regressed := func(scan int64) bool {
				t.Helper()
				list, err := store.regressedIn(t.Context(), scan, 1)
				if err != nil {
					t.Fatal(err)
				}
				hook := slices.ContainsFunc(list, func(r RegressedEntry) bool { return r.ID == "U-01" })
				var o Overview
				f.json(t, "/api/v1/overview", &o)
				page := slices.ContainsFunc(o.RecentRegression, func(r RegressedControl) bool { return r.ControlID == "U-01" })
				if page != hook {
					t.Errorf("the overview says %v, the webhook %v", page, hook)
				}
				return hook
			}
			send("web-01-old.json", "old")
			if tc.waived { // a waiver is made for a control that fails: as if one had been looked at before
				insertWaiver(t, store, Waiver{Asset: WaiverAsset{ID: 1, Name: "web-01"}, Profile: kisa, Control: "U-01", Revision: 1, Expires: f.until(1), CreatedAt: store.stamp()})
			}
			f.clock = f.clock.Add(time.Hour)
			first := regressed(send("web-01.json", "first"))
			f.clock = f.clock.Add(time.Minute)
			tc.during(t, f)
			f.clock = f.clock.Add(time.Minute)
			second := regressed(send("web-01.json", "second"))
			if got := [2]bool{first, second}; got != tc.want {
				t.Errorf("regressions %v, want %v", got, tc.want)
			}
			var trend struct{ Points []TrendPoint }
			f.json(t, "/api/v1/trend?days=5", &trend)
			worse, want := 0, 0
			for _, p := range trend.Points {
				worse += p.Worse
			}
			for _, r := range tc.want {
				if r {
					want++
				}
			}
			if worse != want {
				t.Errorf("the trend has %d regressions, want %d", worse, want)
			}
		})
	}
}

// "Failing since" counts what the host reported: a control whose waiver ended shows how long it has really failed.
func TestFailingSinceIgnoresWaivers(t *testing.T) {
	f := waiverFixture(t)
	since := func() string {
		var d struct{ Control ControlDetail }
		f.json(t, "/api/v1/controls/"+kisa+"/U-01", &d)
		return d.Control.Hosts[0].FailingSince
	}
	want := since()
	if want == "" {
		t.Fatal("U-01 does not fail")
	}
	w := f.waive(t, "web-01", "U-01", f.until(1))
	doc := strings.ReplaceAll(string(fixture(t, "web-01.json")), "019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f10", "while-waived")
	if code, out := post(t, f.srv, token(t, f.store, ScopeIngest, ""), []byte(doc)); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	f.revoke(t, w.ID)
	if got := since(); got != want {
		t.Errorf("failing since %q, want %q", got, want)
	}
}

func TestAddWaiverRefusals(t *testing.T) {
	f := waiverFixture(t)
	web, db := hostRow(t, f.store, "web-01"), hostRow(t, f.store, "db-01")
	good := NewWaiver{Asset: web, Profile: kisa, Control: "U-01", Reason: "accepted", Expires: f.until(30)}
	with := func(edit func(*NewWaiver)) []NewWaiver {
		n := good
		edit(&n)
		return []NewWaiver{n}
	}
	for _, tc := range []struct {
		name string
		list []NewWaiver
		want string
	}{
		{"nothing", nil, "no host"},
		{"no reason", with(func(n *NewWaiver) { n.Reason = " " }), "a reason is required"},
		{"two lines", with(func(n *NewWaiver) { n.Reason = "a\nb" }), "one line"},
		{"a reason that turns the text around", with(func(n *NewWaiver) { n.Reason = "a\u202eb" }), "one line"},
		{"a long reason", with(func(n *NewWaiver) { n.Reason = strings.Repeat("예", 501) }), "longer than 500"},
		{"no last day", with(func(n *NewWaiver) { n.Expires = "" }), "required"},
		{"not a day", with(func(n *NewWaiver) { n.Expires = "2026-13-01" }), "not a day"},
		{"a time", with(func(n *NewWaiver) { n.Expires = f.until(1) + "T00:00:00Z" }), "not a day"},
		{"yesterday", with(func(n *NewWaiver) { n.Expires = f.until(-1) }), "is over"},
		{"more than a year", with(func(n *NewWaiver) { n.Expires = f.until(367) }), "more than 366 days"},
		{"an unknown host", with(func(n *NewWaiver) { n.Asset = 99 }), "no host or image 99"},
		{"an unknown control", with(func(n *NewWaiver) { n.Control = "U-99" }), "has no control"},
		{"an unknown profile", with(func(n *NewWaiver) { n.Profile = "essentials" }), "has no control"},
		{"a control that passes", with(func(n *NewWaiver) { n.Control = "U-02" }), "U-02 is PASS"},
		{"a control that does not apply", with(func(n *NewWaiver) { n.Control = "U-06" }), "U-06 is NOT_APPLICABLE"},
		{"a control that is ERROR", with(func(n *NewWaiver) { n.Control = "U-04" }), "U-04 is ERROR"},
		{"a control the host waives, with a check that is ERROR", with(func(n *NewWaiver) { n.Asset = db; n.Control = "U-04" }), "could not be decided"},
		{"another revision", with(func(n *NewWaiver) { n.Revision = 2 }), "has revision 1"},
		{"another digest", with(func(n *NewWaiver) { n.Digest = imageDigest1 }), "another digest"},
		{"an unknown waiver to replace", with(func(n *NewWaiver) { n.Replaces = 9 }), "no waiver 9"},
		{"one of two", append(with(func(*NewWaiver) {}), with(func(n *NewWaiver) { n.Asset = db; n.Control = "U-01" })...), "U-01 is PASS"},
		{"the same host twice", append(with(func(*NewWaiver) {}), good), "asked for twice"},
	} {
		if _, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", tc.list); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
	// All of them or none, and a refused one leaves no trace.
	if n := count(t, f.store, `SELECT (SELECT count(*) FROM waivers) + (SELECT count(*) FROM audit WHERE action LIKE 'waiver%')`); n != 0 {
		t.Errorf("%d rows of refused waivers", n)
	}
	for _, edit := range []func(*NewWaiver){
		func(n *NewWaiver) { n.Reason, n.Expires = strings.Repeat("예", 500), f.until(366) },
		func(n *NewWaiver) { n.Control, n.Expires, n.Revision, n.Digest = "U-07", f.until(0), 1, fixtureDigest },
	} {
		if _, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", with(edit)); err != nil {
			t.Errorf("at the limits: %v", err)
		}
	}
	if _, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", with(func(*NewWaiver) {})); err == nil || !strings.Contains(err.Error(), "waiver 1 already covers U-01") {
		t.Errorf("a second waiver of the control: %v", err)
	}
}

// An answer offers a waiver exactly where the server makes one, with what the request has to say; a later result refuses it.
func TestWaivableIsWhatTheServerAccepts(t *testing.T) {
	f := waiverFixture(t)
	doc := factsDoc(t, "packed-01", func(doc map[string]any) {
		doc["scan"].(map[string]any)["packs"] = []any{onePack("acme", "1.2.0", goodDigest)}
		namePackProfile(doc, packProfile)
		firstOf(doc, "controls")["profile"] = packProfile
	})
	if code, out := post(t, f.srv, token(t, f.store, ScopeIngest, ""), doc); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	offered := 0
	for _, host := range []string{"web-01", "db-01", "packed-01"} {
		id := hostRow(t, f.store, host)
		var d HostDetail
		f.json(t, fmt.Sprintf("/api/v1/hosts/%d?profile=all", id), &d)
		for _, c := range d.Controls {
			var page struct{ Control ControlDetail }
			f.json(t, "/api/v1/controls/"+c.Profile+"/"+c.ID, &page)
			i := slices.IndexFunc(page.Control.Hosts, func(h ControlHost) bool { return h.HostID == id })
			if !reflect.DeepEqual(page.Control.Hosts[i].Waivable, c.Waivable) {
				t.Errorf("%s %s: the page of the control offers %+v, the page of the host %+v", host, c.ID, page.Control.Hosts[i].Waivable, c.Waivable)
			}
			ask := NewWaiver{Asset: id, Profile: c.Profile, Control: c.ID, Reason: "x", Expires: f.until(5)}
			if c.Waivable != nil {
				offered++
				ask.Revision, ask.Digest = c.Waivable.Revision, c.Waivable.Digest
				if ask.Revision < 1 || (ask.Digest != "") != (c.Profile == packProfile) {
					t.Errorf("%s %s: %+v", host, c.ID, c.Waivable)
				}
			}
			made, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", []NewWaiver{ask})
			if (err == nil) != (c.Waivable != nil) {
				t.Errorf("%s %s (%s) is offered: %v, and the server says %v", host, c.ID, c.Status, c.Waivable != nil, err)
			}
			if err == nil {
				f.revoke(t, made[0].ID)
			}
		}
	}
	if offered < 5 {
		t.Errorf("only %d controls were offered", offered)
	}
}

// Waivers made together are revoked together; a waiver is revoked once, for a reason.
func TestWaiverBatchAndRevocation(t *testing.T) {
	f := waiverFixture(t)
	ctx := t.Context()
	list, err := f.store.AddWaivers(ctx, Actor{Kind: "token", ID: 3, Name: "ops"}, "192.0.2.1", []NewWaiver{
		{Asset: hostRow(t, f.store, "web-01"), Profile: kisa, Control: "U-07", Reason: "accepted", Expires: f.until(30)},
		{Asset: hostRow(t, f.store, "db-01"), Profile: kisa, Control: "U-07", Reason: "accepted", Expires: f.until(30)},
	})
	if err != nil || len(list) != 2 || list[0].Batch == "" || list[0].Batch != list[1].Batch {
		t.Fatalf("%+v %v", list, err)
	}
	other := f.waive(t, "web-01", "U-01", f.until(30))
	if other.Batch == list[0].Batch {
		t.Error("two actions share a batch")
	}
	for name, try := range map[string]func() error{
		"without a reason": func() error {
			_, err := f.store.RevokeWaivers(ctx, ActorCLI, "cli", []int64{other.ID}, "", "")
			return err
		},
		"one of them unknown": func() error {
			_, err := f.store.RevokeWaivers(ctx, ActorCLI, "cli", []int64{other.ID, 99}, "", "x")
			return err
		},
		"an unknown batch": func() error { _, err := f.store.RevokeWaivers(ctx, ActorCLI, "cli", nil, "nope", "x"); return err },
		"none":             func() error { _, err := f.store.RevokeWaivers(ctx, ActorCLI, "cli", nil, "", "x"); return err },
	} {
		if try() == nil {
			t.Errorf("revoked %s", name)
		}
	}
	if n := count(t, f.store, `SELECT count(*) FROM waivers WHERE revoked_at IS NOT NULL`); n != 0 {
		t.Errorf("%d revoked by refused requests", n)
	}
	f.revoke(t, list[0].ID) // one of the batch
	if done, err := f.store.RevokeWaivers(ctx, ActorCLI, "cli", nil, list[0].Batch, "x"); err != nil || len(done) != 1 || done[0].ID != list[1].ID {
		t.Errorf("the rest of the batch: %+v %v", done, err)
	}
	if _, err := f.store.RevokeWaivers(ctx, ActorCLI, "cli", []int64{list[0].ID}, "", "x"); err == nil {
		t.Error("a waiver was revoked twice")
	}
	if _, err := f.store.AddWaivers(ctx, ActorCLI, "cli", []NewWaiver{{Replaces: list[0].ID, Expires: f.until(5)}}); err == nil {
		t.Error("a revoked waiver was replaced")
	}
	f.clock = f.clock.AddDate(0, 0, 31)
	if _, err := f.store.RevokeWaivers(ctx, ActorCLI, "cli", []int64{other.ID}, "", "x"); err == nil {
		t.Error("a waiver that ended was revoked")
	}
	var by, remote string
	if err := f.store.db.QueryRow(`SELECT credential_id || ' ' || detail, remote FROM audit WHERE action = 'waiver-created' ORDER BY seq LIMIT 1`).Scan(&by, &remote); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(by, "3 waiver 1 by ops: U-07 of kisa-2026 revision 1 on host 1 web-01, until ") || remote != "192.0.2.1" {
		t.Errorf("audited as %q from %q", by, remote)
	}
	if rep := verifyWaivers(t, f.store); !rep.OK() || rep.Waivers != 3 {
		t.Errorf("verify: %+v", rep)
	}
}

// Whatever is changed in the waivers by hand, verify finds.
func TestVerifyFindsChangedWaivers(t *testing.T) {
	const other = `INSERT INTO waivers SELECT %d, batch, asset, asset_name, asset_host_id, asset_kind, profile, control_id, revision, digest, reason, expires, created_at,
		created_by_kind, created_by_id, created_by_name, replaces, revoked_at, revoked_by_kind, revoked_by_id, revoked_by_name, revoke_reason, replaced_by FROM waivers WHERE id = %d`
	// The table as it is, but not STRICT: values of another type can be put in.
	loose := func(update string) string {
		return `ALTER TABLE waivers RENAME TO strict; CREATE TABLE waivers AS SELECT * FROM strict; DROP TABLE strict; ` + update
	}
	for _, tc := range []struct {
		name, sql                   string
		changed, missing, misplaced []int64
	}{
		{"nothing", ``, nil, nil, nil},
		{"made", strings.ReplaceAll(fmt.Sprintf(other, 9, 1), "control_id, revision", "'U-07', revision"), []int64{9}, nil, nil},
		{"copied", fmt.Sprintf(other, 9, 1), []int64{9}, nil, nil},
		{"removed", `DELETE FROM waivers WHERE id = 1`, nil, []int64{1}, nil},
		{"a revoked one removed", `DELETE FROM waivers WHERE id = 2`, nil, []int64{2}, nil},
		{"all removed", `DELETE FROM waivers`, nil, []int64{1, 2, 3}, nil},
		{"lengthened", `UPDATE waivers SET expires = '2099-12-31' WHERE id = 1`, []int64{1}, nil, nil},
		{"made earlier", `UPDATE waivers SET created_at = '2020-01-01T00:00:00.000000000Z' WHERE id = 1`, []int64{1}, nil, nil},
		{"of another control", `UPDATE waivers SET control_id = 'U-07' WHERE id = 1`, []int64{1}, nil, nil},
		{"of another revision", `UPDATE waivers SET revision = 2 WHERE id = 1`, []int64{1}, nil, nil},
		{"for another reason", `UPDATE waivers SET reason = 'approved by the CISO' WHERE id = 1`, []int64{1}, nil, nil},
		{"by another", `UPDATE waivers SET created_by_kind = 'token', created_by_id = 1, created_by_name = 'ops' WHERE id = 1`, []int64{1}, nil, nil},
		{"on another host", `UPDATE waivers SET asset = 2, asset_name = 'db-01', asset_host_id = (SELECT host_id FROM hosts WHERE id = 2) WHERE id = 1`, []int64{1}, nil, nil},
		{"brought back", `UPDATE waivers SET revoked_at = NULL, revoked_by_kind = NULL, revoked_by_id = NULL, revoked_by_name = NULL, revoke_reason = NULL, replaced_by = NULL WHERE id = 2`, []int64{2}, nil, nil},
		{"brought back in part", `UPDATE waivers SET revoked_at = NULL WHERE id = 2`, []int64{2}, nil, nil},
		{"revoked later", `UPDATE waivers SET revoked_at = '2099-01-01T00:00:00.000000000Z' WHERE id = 2`, []int64{2}, nil, nil},
		{"revoked", `UPDATE waivers SET revoked_at = '2026-11-03T00:00:00.000000000Z', revoked_by_kind = 'cli', revoked_by_id = 0, revoked_by_name = '', revoke_reason = 'x', replaced_by = 0 WHERE id = 1`, []int64{1}, nil, nil},
		{"numbered again", `UPDATE waivers SET id = 8 WHERE id = 1`, []int64{8}, []int64{1}, nil},
		// A blob reads as the same text and sorts after every text: a last day that never comes.
		{"a last day of another type", loose(`UPDATE waivers SET expires = CAST(expires AS BLOB) WHERE id = 1`), []int64{1}, nil, nil},
		{"a revocation of another type", loose(`UPDATE waivers SET revoked_at = CAST(revoked_at AS BLOB) WHERE id = 2`), []int64{2}, nil, nil},
		{"no batch", loose(`UPDATE waivers SET batch = NULL WHERE id = 1; UPDATE waivers SET reason = 'x' WHERE id = 3`), []int64{1, 3}, nil, nil},
		{"no last day, and another one removed", loose(`UPDATE waivers SET expires = NULL WHERE id = 1; DELETE FROM waivers WHERE id = 2`), []int64{1}, []int64{2}, nil},
		{"no number", loose(`UPDATE waivers SET id = NULL WHERE id = 1`), []int64{0}, []int64{1}, nil},
		{"text for a number", loose(`UPDATE waivers SET id = 'x' WHERE id = 1`), []int64{0}, []int64{1}, nil},
		{"revoked at no time", `UPDATE waivers SET revoked_at = '', revoked_by_kind = 'cli', revoked_by_id = 0, revoked_by_name = '', revoke_reason = 'x', replaced_by = 0 WHERE id = 1`, []int64{1}, nil, nil},
		{"the host renamed", `UPDATE hosts SET name = 'web-02' WHERE id = 1`, nil, nil, []int64{1, 3}},
		{"the host's ID changed", `UPDATE hosts SET host_id = 'x' WHERE id = 1`, nil, nil, []int64{1, 3}},
		{"the host removed", `DELETE FROM hosts WHERE id = 1`, nil, nil, []int64{1, 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := waiverFixture(t)
			f.waive(t, "web-01", "U-01", f.until(30))
			w := f.waive(t, "web-01", "U-07", f.until(30))
			if _, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", []NewWaiver{{Replaces: w.ID, Reason: "still accepted"}}); err != nil {
				t.Fatal(err)
			}
			if _, err := f.store.db.Exec(tc.sql); err != nil {
				t.Fatal(err)
			}
			rep := verifyWaivers(t, f.store)
			if !slices.Equal(rep.Changed, tc.changed) || !slices.Equal(rep.Missing, tc.missing) || !slices.Equal(rep.Misplaced, tc.misplaced) || rep.OK() != (tc.sql == "") {
				t.Errorf("%+v, want changed %v, missing %v, misplaced %v", rep, tc.changed, tc.missing, tc.misplaced)
			}
		})
	}
	// Every column, with whatever is not of its type: a finding of that waiver, and the one after it is still checked.
	t.Run("a value of another type", func(t *testing.T) {
		f := waiverFixture(t)
		f.waive(t, "web-01", "U-01", f.until(30))
		f.revoke(t, f.waive(t, "web-01", "U-07", f.until(30)).ID)
		f.waive(t, "db-01", "U-08", f.until(30))
		if _, err := f.store.db.Exec(loose(`UPDATE waivers SET reason = 'x' WHERE id = 3; CREATE TABLE good AS SELECT * FROM waivers`)); err != nil {
			t.Fatal(err)
		}
		tried := 0
		for _, column := range strings.Split(waiverFields, ",") {
			column = strings.TrimPrefix(strings.TrimSpace(column), "w.")
			if column == "id" { // above
				continue
			}
			for _, value := range []string{`NULL`, `x'00ff'`, `1.5`, `CAST(` + column + ` AS BLOB)`, `iif(typeof(` + column + `) = 'integer', 'x', 7)`} {
				tried++
				if _, err := f.store.db.Exec(`UPDATE waivers SET ` + column + ` = ` + value + ` WHERE id = 2`); err != nil {
					t.Fatal(err)
				}
				if rep := verifyWaivers(t, f.store); !slices.Equal(rep.Changed, []int64{2, 3}) || len(rep.Missing)+len(rep.Misplaced) != 0 || rep.Waivers != 3 {
					t.Errorf("%s = %s: %+v", column, value, rep)
				}
				if _, err := f.store.db.Exec(`DELETE FROM waivers; INSERT INTO waivers SELECT * FROM good`); err != nil {
					t.Fatal(err)
				}
			}
		}
		if tried != 22*5 {
			t.Errorf("%d values were tried", tried)
		}
	})
	t.Run("an audit row for it", func(t *testing.T) {
		f := waiverFixture(t)
		insertWaiver(t, f.store, Waiver{Asset: WaiverAsset{ID: 1, Name: "web-01"}, Profile: kisa, Control: "U-01", Revision: 1, Expires: f.until(3), CreatedAt: f.store.stamp()})
		list, err := waiversWhere(t.Context(), f.store.db, `1`)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.db.Exec(`INSERT INTO audit (at, credential_id, remote, action, detail, digest, prev_hash, hash) SELECT at, 0, 'cli', 'waiver-created', 'waiver 1: ', ?, hash, 'made up' FROM audit ORDER BY seq DESC LIMIT 1`, list[0].createdDigest()); err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.store.VerifyAudit(t.Context()); err == nil {
			t.Error("a forged audit row was not found")
		}
	})
	t.Run("the table", func(t *testing.T) {
		f := waiverFixture(t)
		f.waive(t, "web-01", "U-01", f.until(30))
		if _, err := f.store.db.Exec(`DROP TABLE waivers; DELETE FROM schema_migrations WHERE version = 13`); err != nil {
			t.Fatal(err)
		}
		if rep, ok, err := f.store.VerifyWaivers(t.Context()); err == nil {
			t.Errorf("%+v %v", rep, ok)
		}
	})
}

// What decides a verdict is compared with what was recorded by its type too: a blob reads as the same text in Go, and is another value
// for the queries.
func TestVerifyFindsWhatWouldChangeAVerdict(t *testing.T) {
	blob := func(column string) string { return column + ` = CAST(` + column + ` AS BLOB)` }
	for _, tc := range []struct {
		name, sql string
		finds     string // "audit", "scans" or "derived"
	}{
		{"nothing", ``, ""},
		{"a scan moved in time", `UPDATE scans SET received_at = '2026-11-20T00:00:00.000000000Z' WHERE id = 1`, "scans"},
		{"a receive time of another type", `UPDATE scans SET ` + blob("received_at") + ` WHERE id = 1`, "scans"},
		{"a revocation nobody finds", `UPDATE audit SET ` + blob("action") + ` WHERE action = 'waiver-revoked';
			UPDATE waivers SET revoked_at = NULL, revoked_by_kind = NULL, revoked_by_id = NULL, revoked_by_name = NULL, revoke_reason = NULL, replaced_by = NULL WHERE id = 1`, "audit"},
		{"a second revision", `INSERT INTO scan_profiles SELECT scan_row, CAST(profile AS BLOB), revision, digest FROM scan_profiles WHERE scan_row = 2; UPDATE scan_profiles SET revision = 9 WHERE scan_row = 2 AND typeof(profile) = 'text'`, "derived"},
		{"a digest of another type", `UPDATE scan_profiles SET ` + blob("digest") + ` WHERE scan_row = 2`, "derived"},
		{"a second status", `INSERT INTO scan_controls (scan_row, profile, control_id, severity, status, title, error_check) SELECT scan_row, profile, CAST(control_id AS BLOB), severity, status, title, error_check FROM scan_controls WHERE scan_row = 2 AND control_id = 'U-01';
			UPDATE scan_controls SET status = 'WAIVED' WHERE scan_row = 2 AND control_id = 'U-01'`, "derived"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := waiverFixture(t)
			f.revoke(t, f.waive(t, "web-01", "U-01", f.until(30)).ID)
			if _, err := f.store.db.Exec(tc.sql); err != nil {
				t.Fatal(err)
			}
			_, _, audit := f.store.VerifyAudit(t.Context())
			rep, err := f.store.VerifySignatures(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if (audit != nil) != (tc.finds == "audit") || (len(rep.Mismatched) > 0) != (tc.finds == "scans") || (len(rep.Derived) > 0) != (tc.finds == "derived") {
				t.Errorf("audit: %v, results: %+v, want %q", audit, rep, tc.finds)
			}
		})
	}
}

// The lines of a detail cannot become fields of the row: what a request said would then make a record of a waiver, with the same hash.
func TestVerifyFindsADetailReadAsFields(t *testing.T) {
	f := waiverFixture(t)
	if err := f.store.Audit(t.Context(), 1, "192.0.2.1", "reject", "x\nwaiver-created\nwaiver 1: x\nsha256:made-up\nz"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.store.VerifyAudit(t.Context()); err != nil {
		t.Fatalf("a detail of several lines: %v", err)
	}
	if _, err := f.store.db.Exec(`UPDATE audit SET remote = '192.0.2.1' || char(10) || 'reject' || char(10) || 'x', action = 'waiver-created', detail = 'waiver 1: x', digest = 'sha256:made-up', key = 'z' || char(10) WHERE action = 'reject'`); err != nil {
		t.Fatal(err)
	}
	var row struct {
		at, remote, action, detail, digest, key, prev, hash string
		cred                                                int64
	}
	if err := f.store.db.QueryRow(`SELECT at, credential_id, remote, action, detail, digest, key, prev_hash, hash FROM audit ORDER BY seq DESC LIMIT 1`).
		Scan(&row.at, &row.cred, &row.remote, &row.action, &row.detail, &row.digest, &row.key, &row.prev, &row.hash); err != nil {
		t.Fatal(err)
	}
	if row.hash != auditHash(row.prev, row.at, row.cred, row.remote, row.action, row.detail, row.digest, row.key) {
		t.Fatal("the fields make another hash: this tests nothing")
	}
	if _, _, err := f.store.VerifyAudit(t.Context()); err == nil {
		t.Error("the row reads as a waiver's")
	}
}

// Deleting a host revokes its waivers, with an audit row each, and the next host of the name is not covered.
func TestDeletingAHostRevokesItsWaivers(t *testing.T) {
	f := waiverFixture(t)
	f.waive(t, "web-01", "U-01", f.until(30))
	f.waive(t, "db-01", "U-08", f.until(30))
	deleteHost(t, f.store, hostRow(t, f.store, "web-01"))
	list, err := f.store.Waivers(t.Context(), WaiverFilter{States: []string{WaiverRevoked}})
	if err != nil || len(list.Waivers) != 1 || list.Waivers[0].Asset.Name != "web-01" || list.Waivers[0].RevokeReason != "host deleted" || list.Waivers[0].HostStatus != "" || list.Waivers[0].Waivable != nil {
		t.Errorf("%+v %v", list, err)
	}
	if rep := verifyWaivers(t, f.store); !rep.OK() || rep.Waivers != 2 {
		t.Errorf("verify: %+v", rep)
	}
	doc := strings.ReplaceAll(string(fixture(t, "web-01.json")), "019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f10", "again")
	if code, out := post(t, f.srv, token(t, f.store, ScopeIngest, ""), []byte(doc)); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	got := f.currentVerdicts(t, kisa)
	if got["web-01 U-01"] != "FAIL" || got["db-01 U-08"] != "WAIVED" {
		t.Errorf("%v", got)
	}
}

// A host known without a host ID that starts to send one is not the asset its waivers recorded any more: they end there, audited, and
// what they covered before stays.
func TestTakingAHostIDEndsTheWaivers(t *testing.T) {
	f := waiverFixture(t)
	ended := f.waive(t, "web-01", "U-07", f.until(0))
	w := f.waive(t, "web-01", "U-01", f.until(30))
	ingest := token(t, f.store, ScopeIngest, "")
	send := func(id, hostID string) {
		t.Helper()
		doc := strings.ReplaceAll(string(fixture(t, "web-01.json")), "019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f10", id)
		if hostID != "" {
			doc = strings.ReplaceAll(doc, `"hostname": "web-01"`, `"hostname": "web-01", "hostId": "`+hostID+`"`)
		}
		if code, out := post(t, f.srv, ingest, []byte(doc)); code != http.StatusCreated {
			t.Fatalf("%d %v", code, out)
		}
	}
	send("covered", "")
	history := func() string {
		var d HostDetail
		f.json(t, fmt.Sprintf("/api/v1/hosts/%d", w.Asset.ID), &d)
		i := slices.IndexFunc(d.Scans, func(s ScanRow) bool { return s.ID == 4 })
		return fmt.Sprint(d.Scans[i].Counts)
	}
	covered := history()
	if !strings.Contains(covered, "WAIVED:2") {
		t.Fatalf("the scan was not covered: %s", covered)
	}
	f.clock = f.clock.Add(48 * time.Hour)
	send("with-an-id", "aaaa")
	if got := f.currentVerdicts(t, kisa); got["web-01 U-01"] != "FAIL" || got["web-01 U-07"] != "MANUAL" {
		t.Errorf("%v", got)
	}
	if got := history(); got != covered {
		t.Errorf("the scan before is %s, was %s", got, covered)
	}
	if rep := verifyWaivers(t, f.store); !rep.OK() {
		t.Errorf("verify: %+v", rep)
	}
	list, err := f.store.Waivers(t.Context(), WaiverFilter{})
	if err != nil || len(list.Waivers) != 2 {
		t.Fatalf("%+v %v", list, err)
	}
	for _, l := range list.Waivers {
		want := map[int64]string{ended.ID: WaiverExpired, w.ID: WaiverRevoked}[l.ID]
		if l.State != want || l.RevokedBy == nil || l.RevokedBy.Kind != "server" {
			t.Errorf("waiver %d is %s, want %s: %+v", l.ID, l.State, want, l.Waiver)
		}
	}
}

func TestWaiversAPI(t *testing.T) {
	f := waiverFixture(t)
	var got struct {
		Waivers []ListedWaiver `json:"waivers"`
		Total   int            `json:"total"`
	}
	if code, body := f.get(t, f.api, "/api/v1/waivers"); code != http.StatusOK || string(body) != `{"waivers":[],"total":0,"counts":{"active":0,"ending":0,"expired":0,"revoked":0,"stale":0}}`+"\n" {
		t.Errorf("none: %d %q", code, body)
	}
	for _, tok := range []string{"", token(t, f.store, ScopeIngest, "")} {
		if code, _ := f.get(t, tok, "/api/v1/waivers"); code != http.StatusUnauthorized {
			t.Errorf("without a read token: %d", code)
		}
	}
	short := f.waive(t, "web-01", "U-07", f.until(0))
	long := f.waive(t, "db-01", "U-07", f.until(300))
	soon := f.waive(t, "web-01", "U-01", f.until(14))
	gone := f.waive(t, "db-01", "U-08", f.until(30))
	f.revoke(t, gone.ID)
	f.clock = f.clock.Add(24 * time.Hour)
	// db-01 scans with a new revision of the profile (3): its waiver covers nothing until it is renewed.
	doc := strings.Replace(string(fixture(t, "db-01.json")), `"revision": 2`, `"revision": 3`, 1)
	var id struct{ Scan struct{ ID string } }
	if err := json.Unmarshal([]byte(doc), &id); err != nil {
		t.Fatal(err)
	}
	if code, out := post(t, f.srv, token(t, f.store, ScopeIngest, ""), []byte(strings.ReplaceAll(doc, id.Scan.ID, "revision-2"))); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	for _, tc := range []struct {
		query string
		want  string // ID state, in order
		total int
	}{
		{"", fmt.Sprintf("%d active, %d stale, %d expired, %d revoked", soon.ID, long.ID, short.ID, gone.ID), 4},
		{"?state=active", fmt.Sprintf("%d active", soon.ID), 1},
		{"?state=stale", fmt.Sprintf("%d stale", long.ID), 1},
		{"?state=expired", fmt.Sprintf("%d expired", short.ID), 1},
		{"?state=revoked", fmt.Sprintf("%d revoked", gone.ID), 1},
		{"?state=expired,revoked", fmt.Sprintf("%d expired, %d revoked", short.ID, gone.ID), 2},
		{"?state=ending", fmt.Sprintf("%d active", soon.ID), 1},
		{fmt.Sprintf("?host=%d", long.Asset.ID), fmt.Sprintf("%d stale, %d revoked", long.ID, gone.ID), 2},
		{"?batch=" + soon.Batch, fmt.Sprintf("%d active", soon.ID), 1},
		{"?limit=1&offset=1", fmt.Sprintf("%d stale", long.ID), 4},
		{"?offset=9", "", 4},
	} {
		got.Waivers = nil
		f.json(t, "/api/v1/waivers"+tc.query, &got)
		var list []string
		for _, w := range got.Waivers {
			list = append(list, fmt.Sprintf("%d %s", w.ID, w.State))
			if w.Applies != (w.State == WaiverActive) {
				t.Errorf("waiver %d is %s and applies: %v", w.ID, w.State, w.Applies)
			}
		}
		if s := strings.Join(list, ", "); s != tc.want || got.Total != tc.total {
			t.Errorf("%q: %s (%d), want %s (%d)", tc.query, s, got.Total, tc.want, tc.total)
		}
	}
	// What the page says of each: the control, whether it ends soon, what may replace it, and the size of its batch.
	f.clock = f.clock.Add(-24 * time.Hour)
	batch, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", []NewWaiver{
		{Asset: long.Asset.ID, Profile: kisa, Control: "U-08", Reason: "x", Expires: f.until(0)}, {Asset: soon.Asset.ID, Profile: kisa, Control: "U-07", Reason: "x", Expires: f.until(16), Replaces: short.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(24 * time.Hour)
	var page WaiverList
	f.json(t, "/api/v1/waivers", &page)
	if want := map[string]int{"active": 2, "ending": 1, "stale": 1, "expired": 1, "revoked": 2}; !maps.Equal(page.Counts, want) {
		t.Errorf("counts: %v, want %v", page.Counts, want)
	}
	f.json(t, "/api/v1/waivers?state=stale", &got)
	if !maps.Equal(page.Counts, map[string]int{"active": 2, "ending": 1, "stale": 1, "expired": 1, "revoked": 2}) || page.Total != 6 {
		t.Errorf("the filter by state changes the counts: %v", page.Counts)
	}
	about := map[int64]string{}
	for _, l := range page.Waivers {
		revision := int64(0)
		if l.Waivable != nil {
			revision = l.Waivable.Revision
		}
		about[l.ID] = fmt.Sprintf("%s ending:%v replace:%d batch:%d/%d", l.HostStatus, l.Ending, revision, l.BatchInForce, l.BatchSize)
		if l.Title == "" || l.Severity == "" {
			t.Errorf("waiver %d has no title or severity: %+v", l.ID, l)
		}
	}
	for id, want := range map[int64]string{
		soon.ID:     "FAIL ending:true replace:1 batch:1/1",
		long.ID:     "MANUAL ending:false replace:3 batch:1/1", // for the revision of the latest result
		gone.ID:     "FAIL ending:false replace:0 batch:0/1",
		short.ID:    "MANUAL ending:false replace:0 batch:0/1", // replaced
		batch[0].ID: "FAIL ending:false replace:3 batch:1/2",   // ended by itself: it may be renewed
		batch[1].ID: "MANUAL ending:false replace:1 batch:1/2",
	} {
		if about[id] != want {
			t.Errorf("waiver %d: %s, want %s", id, about[id], want)
		}
	}
	for _, q := range []string{"?state=over", "?state=active,over", "?state=active,", "?host=web-01", "?host=0", "?limit=x", "?offset=-1"} {
		if code, _ := f.get(t, f.api, "/api/v1/waivers"+q); code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, code)
		}
	}
	// Renewed for the new revision.
	if _, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", []NewWaiver{{Replaces: long.ID, Reason: "looked at revision 3"}}); err != nil {
		t.Fatal(err)
	}
	if v := f.currentVerdicts(t, kisa); v["db-01 U-07"] != "WAIVED" {
		t.Errorf("renewed: %v", v)
	}
	if rep := verifyWaivers(t, f.store); !rep.OK() {
		t.Errorf("verify: %+v", rep)
	}
}

// An image waiver covers every tag and digest of the image name, and the fleet's numbers do not move.
func TestWaiverOfAnImage(t *testing.T) {
	f := waiverFixture(t)
	ingest := token(t, f.store, ScopeIngest, "")
	push := func(tag string) {
		t.Helper()
		if code, out := post(t, f.srv, ingest, imageDoc(t, "registry.example/app", "registry.example/app:"+tag, imageDigest1, "img-"+tag, 10)); code != http.StatusCreated {
			t.Fatalf("%d %v", code, out)
		}
	}
	push("1")
	before := f.currentVerdicts(t, kisa)
	f.waive(t, "registry.example/app", "U-01", f.until(30))
	f.clock = f.clock.Add(time.Hour)
	push("2")
	var d HostDetail
	f.json(t, fmt.Sprintf("/api/v1/hosts/%d", hostRow(t, f.store, "registry.example/app")), &d)
	if d.Counts["WAIVED"] != 1 || d.Counts["FAIL"] != 0 || !strings.HasSuffix(d.ImageRef, ":2") {
		t.Errorf("%s: %v", d.ImageRef, d.Counts)
	}
	if got := f.currentVerdicts(t, kisa); !maps.Equal(got, before) {
		t.Errorf("the hosts: %v, were %v", got, before)
	}
	var images struct{ Hosts []HostSummary }
	f.json(t, "/api/v1/hosts?kind=image&waivers=true", &images)
	if len(images.Hosts) != 1 || len(images.Hosts[0].ServerWaivers) != 1 || images.Hosts[0].ServerWaivers[0].Control != "U-01" {
		t.Errorf("the images with their waivers: %+v", images.Hosts)
	}
}

// ?waivers=true is one answer for a whole report, and changes no other answer.
func TestHostsWithWaivers(t *testing.T) {
	f := waiverFixture(t)
	w := f.waive(t, "web-01", "U-01", f.until(30))
	if _, body := f.get(t, f.api, "/api/v1/hosts"); strings.Contains(string(body), "serverWaivers") || !strings.Contains(string(body), `"trend"`) {
		t.Errorf("the list nobody asked the waivers of: %s", body)
	}
	_, body := f.get(t, f.api, "/api/v1/hosts?waivers=true")
	for _, want := range []string{`"serverWaivers":[]`, `"trend"`} { // db-01 has none; the trends are left out
		if got := strings.Contains(string(body), want); got != (want != `"trend"`) {
			t.Errorf("%s in the list with the waivers: %v\n%s", want, got, body)
		}
	}
	if want := fmt.Sprintf(`"serverWaivers":[{"profile":"kisa-2026","control":"U-01","waiver":{"source":"server","id":%d,"reason":"accepted","expires":"%s","createdAt":"%s","createdBy":{"kind":"cli"}}}]`,
		w.ID, w.Expires, w.CreatedAt); !strings.Contains(string(body), want) {
		t.Errorf("want %s in\n%s", want, body)
	}
	for _, q := range []string{"waivers=1", "waivers=false", "waivers=true&format=csv"} {
		if code, _ := f.get(t, f.api, "/api/v1/hosts?"+q); code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, code)
		}
	}
	// A page may have the hosts of a whole report.
	tx, err := f.store.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxHostsPage {
		if _, err := tx.Exec(`INSERT INTO hosts (name, host_id, created_at) VALUES (?, '', '2026-11-03T00:00:00Z')`, fmt.Sprintf("more-%03d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]int{"limit=2000": maxHostsPage, "limit=2000&waivers=true": maxHostsPage + 2} {
		var page struct {
			Hosts []HostSummary
			Total int
		}
		f.json(t, "/api/v1/hosts?"+q, &page)
		if len(page.Hosts) != want || page.Total != maxHostsPage+2 {
			t.Errorf("%s: %d hosts of %d, want %d", q, len(page.Hosts), page.Total, want)
		}
	}
}

// waiversOf are the waivers of an event as a receiver reads them: what they have in common with the fields of each entry added.
func waiversOf(t *testing.T, e Event) (list []*Waiver, status []string) {
	t.Helper()
	for _, entry := range e.Waivers {
		all := maps.Clone(e.Waiver)
		for name, v := range entry {
			if _, ok := all[name]; ok {
				t.Errorf("%s: %s is said twice", e.ID, name)
			}
			all[name] = v
		}
		b, err := json.Marshal(all)
		if err != nil {
			t.Fatal(err)
		}
		var w struct {
			Waiver
			Status string
		}
		if err := json.Unmarshal(b, &w); err != nil {
			t.Fatal(err)
		}
		list, status = append(list, &w.Waiver), append(status, w.Status)
	}
	return list, status
}

// ticker runs the notifier and compares the events by their action and the IDs of their waivers ("created 2 3"), each of which has to
// have an ID of its own.
func (f *apiFixture) ticker(t *testing.T, n *Notifier, sink *hookSink) func(want ...string) []Event {
	seen := map[string]bool{}
	return func(want ...string) []Event {
		t.Helper()
		if err := n.Tick(context.Background()); err != nil {
			t.Fatal(err)
		}
		f.clock = f.clock.Add(time.Second)
		evs := sink.take()
		var got []string
		for _, e := range evs {
			if seen[e.ID] {
				t.Errorf("%s was sent twice", e.ID)
			}
			seen[e.ID] = true
			line := e.Action
			list, _ := waiversOf(t, e)
			for _, w := range list {
				line += fmt.Sprintf(" %d", w.ID)
			}
			if len(list) != min(e.Total, maxWaiversInEvent) {
				t.Errorf("%s lists %d waivers of %d", e.ID, len(list), e.Total)
			}
			got = append(got, line)
		}
		if !slices.Equal(got, want) {
			t.Errorf("events %q, want %q", got, want)
		}
		return evs
	}
}

// The webhook tells of every waiver made, revoked and expired: once, in order, with the same ID when it is sent again, and nothing of
// what was there before it was enabled.
func TestWaiverEvents(t *testing.T) {
	f := waiverFixture(t)
	sink := &hookSink{}
	n := &Notifier{Store: f.store, Hook: hookTo(t, sink), PublicURL: "https://vmsctl.example.org"}
	tick := f.ticker(t, n, sink)
	f.waive(t, "db-01", "U-08", f.until(0))
	tick() // enabled: what is there is not news
	w := f.waive(t, "web-01", "U-01", f.until(1))
	f.clock = f.clock.Add(time.Second)
	short := f.waive(t, "web-01", "U-07", f.until(5))
	sink.status = http.StatusInternalServerError
	if err := n.Tick(context.Background()); err == nil {
		t.Error("a webhook that is down was not reported")
	}
	sink.status = 0
	e := tick("created 2", "created 3")[0]
	if list, _ := waiversOf(t, e); e.Event != "waiver" || e.Host != "web-01" || e.Total != 1 || !reflect.DeepEqual(list[0], w) || e.Reopened != 0 || e.ID != "waiver-created-"+w.CreatedAt+"-2" ||
		e.Text != "vmsctl: U-01 (kisa-2026) is waived on web-01 until "+w.Expires+" https://vmsctl.example.org/#/hosts?q=web-01" {
		t.Errorf("created: %+v", e)
	}
	if strings.Contains(e.Text, "accepted") {
		t.Error("the line has the reason")
	}
	tick()
	f.revoke(t, short.ID)
	if list, _ := waiversOf(t, tick("revoked 3")[0]); list[0].RevokeReason != "not needed" || list[0].RevokedBy == nil {
		t.Errorf("revoked: %+v", list[0])
	}
	// Two days later the first waivers are over: U-08 was before the webhook, but its last day is not.
	f.clock = f.clock.Add(48 * time.Hour)
	e = tick("expired 1", "expired 2")[1]
	if _, status := waiversOf(t, e); e.Reopened != 1 || status[0] != "FAIL" || !strings.Contains(e.Text, "it reads FAIL again") || e.ID != "waiver-expired-"+w.Expires+"-2" {
		t.Errorf("expired: %+v", e)
	}
	tick()
	// Renewing one that is over is one event: it is not revoked, it had expired.
	if _, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", []NewWaiver{{Replaces: w.ID, Expires: f.until(3)}}); err != nil {
		t.Fatal(err)
	}
	tick("created 4")
	// One that is over while its control passes again opens nothing, and one that a deleted host had is revoked.
	f.clock = f.clock.Add(time.Hour)
	doc := strings.ReplaceAll(string(fixture(t, "web-01-old.json")), scanIDOf(t, "web-01-old.json"), "fixed")
	if code, out := post(t, f.srv, token(t, f.store, ScopeIngest, ""), []byte(doc)); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	f.clock = f.clock.Add(4 * 24 * time.Hour)
	if e := tick("expired 4")[0]; e.Reopened != 0 || strings.Contains(e.Text, "again") {
		t.Errorf("a fixed control is open again: %+v", e)
	}
	f.waive(t, "db-01", "U-07", f.until(3))
	deleteHost(t, f.store, hostRow(t, f.store, "db-01"))
	// A webhook that refuses an event for good does not hold back the next ones.
	sink.status = http.StatusBadRequest
	tick()
	sink.status = 0
	tick()
	f.waive(t, "web-01", "U-07", f.until(3))
	n.Lang = "ko"
	if e := tick("created 6")[0]; !strings.HasPrefix(e.Text, "vmsctl: web-01의 U-07 (kisa-2026) 항목을 ") {
		t.Errorf("%q", e.Text)
	}
}

// What one action did to several waivers is one event, that says once what they share (#515).
func TestWaiverEventsOfABatch(t *testing.T) {
	f := waiverFixture(t)
	sink := &hookSink{}
	n := &Notifier{Store: f.store, Hook: hookTo(t, sink), PublicURL: "https://vmsctl.example.org/", StaleAfter: 365 * 24 * time.Hour}
	tick := f.ticker(t, n, sink)
	tick()
	web, db := hostRow(t, f.store, "web-01"), hostRow(t, f.store, "db-01")
	add := func(list ...NewWaiver) []*Waiver {
		t.Helper()
		for i := range list {
			if list[i].Replaces == 0 {
				list[i].Profile, list[i].Reason = kisa, "accepted"
			}
			if list[i].Expires == "" {
				list[i].Expires = f.until(2)
			}
		}
		made, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", list)
		if err != nil {
			t.Fatal(err)
		}
		return made
	}
	keys := func(m WaiverFields) string { return strings.Join(slices.Sorted(maps.Keys(m)), " ") }

	// The same control on two hosts, whose results are of two revisions of the profile.
	made := add(NewWaiver{Asset: web, Control: "U-07"}, NewWaiver{Asset: db, Control: "U-07"})
	e := tick("created 1 2")[0]
	if list, _ := waiversOf(t, e); !reflect.DeepEqual(list, made) {
		t.Errorf("a receiver reads %+v, want %+v", list, made)
	}
	if got := keys(e.Waiver); got != "batch control createdAt createdBy expires profile reason" {
		t.Errorf("in common: %s", got)
	}
	if got := keys(e.Waivers[0]); got != "asset id revision" {
		t.Errorf("of each: %s", got)
	}
	if want := "vmsctl: 2 waivers were made for U-07 (kisa-2026) on 2 hosts (web-01, db-01), until " + made[0].Expires + " https://vmsctl.example.org/#/controls/kisa-2026/U-07"; e.Text != want || e.Host != "" || e.Total != 2 {
		t.Errorf("%q, want %q (%+v)", e.Text, want, e)
	}

	// Renewed together: the new ones are one event and the old ones another.
	again := add(NewWaiver{Replaces: 1}, NewWaiver{Replaces: 2})
	evs := tick("created 3 4", "revoked 1 2")
	if list, _ := waiversOf(t, evs[1]); list[0].ReplacedBy != again[0].ID || list[1].RevokeReason != "replaced by waiver 4" || !strings.Contains(evs[1].Text, "were replaced by others") {
		t.Errorf("replaced: %+v", evs[1])
	}
	if list, _ := waiversOf(t, evs[0]); list[1].Replaces != 2 || list[1].RevokedAt != "" {
		t.Errorf("the new ones: %+v", evs[0])
	}

	// Two controls of one host, that end on two days; revoked together with one of another batch, and the rest with its host.
	add(NewWaiver{Asset: db, Control: "U-08", Expires: f.until(9)})
	f.clock = f.clock.Add(time.Second)
	add(NewWaiver{Asset: web, Control: "U-01", Expires: f.until(3)})
	tick("created 5", "created 6")
	if _, err := f.store.RevokeWaivers(t.Context(), Actor{Kind: "token", ID: 7, Name: "ops"}, "192.0.2.1", []int64{4, 6}, "", "withdrawn"); err != nil {
		t.Fatal(err)
	}
	e = tick("revoked 4 6")[0]
	if want := "vmsctl: 2 waivers of 2 controls (U-07, U-01) on 2 hosts (db-01, web-01) were revoked https://vmsctl.example.org/#/hosts"; e.Text != want {
		t.Errorf("%q, want %q", e.Text, want)
	}
	if string(e.Waiver["revokeReason"]) != `"withdrawn"` || string(e.Waiver["revokedBy"]) != `{"kind":"token","id":7,"name":"ops"}` || e.Waiver["control"] != nil {
		t.Errorf("in common: %v", e.Waiver)
	}
	add(NewWaiver{Asset: db, Control: "U-07"})
	tick("created 7")
	deleteHost(t, f.store, db)
	if e = tick("revoked 5 7")[0]; e.Host != "db-01" || string(e.Waiver["revokeReason"]) != `"host deleted"` {
		t.Errorf("a deleted host: %+v", e)
	}

	// A batch that ends on two days ends in two events, each once.
	n.Lang = "ko"
	add(NewWaiver{Asset: web, Control: "U-01", Expires: f.until(5)})
	f.clock = f.clock.Add(time.Second)
	add(NewWaiver{Replaces: 3, Expires: f.until(6)}, NewWaiver{Replaces: 8, Expires: f.until(5)})
	evs = tick("created 8", "created 9 10", "revoked 3 8")
	if want := "vmsctl: web-01의 점검 항목 2개(U-07, U-01)에 예외 2건을 등록했습니다 https://vmsctl.example.org/#/hosts?q=web-01"; evs[1].Text != want {
		t.Errorf("%q, want %q", evs[1].Text, want)
	}
	f.clock = f.clock.AddDate(0, 0, 30)
	tick("expired 10", "expired 9")
	tick()
}

// An event of many waivers is bounded: those that read FAIL or MANUAL again come first, and the numbers count all of them.
func TestWaiverEventIsBounded(t *testing.T) {
	f := waiverFixture(t)
	sink := &hookSink{}
	n := &Notifier{Store: f.store, Hook: hookTo(t, sink)}
	if err := n.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	ingest := token(t, f.store, ScopeIngest, "")
	const hosts = maxWaiversInEvent + 20
	doc := func(i int, base string) []byte { // the same machine twice: U-01 FAIL, and PASS in the older fixture
		s := strings.ReplaceAll(string(fixture(t, base)), "web-01", fmt.Sprintf("many-%03d", i))
		return []byte(strings.ReplaceAll(s, scanIDOf(t, base), fmt.Sprintf("%s-%d", base, i)))
	}
	var list []NewWaiver
	for i := range hosts {
		if code, out := post(t, f.srv, ingest, doc(i, "web-01.json")); code != http.StatusCreated {
			t.Fatalf("%d %v", code, out)
		}
		list = append(list, NewWaiver{Asset: hostRow(t, f.store, fmt.Sprintf("many-%03d", i)), Profile: kisa, Control: "U-01", Reason: "accepted", Expires: f.until(1)})
	}
	made, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", list)
	if err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(time.Minute)
	for i := range 50 { // fixed on the first ones
		if code, out := post(t, f.srv, ingest, doc(i, "web-01-old.json")); code != http.StatusCreated {
			t.Fatalf("%d %v", code, out)
		}
	}
	f.clock = f.clock.Add(48 * time.Hour)
	if err := n.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	var evs []Event
	for _, e := range sink.take() {
		if e.Event == "waiver" {
			evs = append(evs, e)
		}
	}
	if len(evs) != 2 || evs[0].Total != hosts || len(evs[0].Waivers) != maxWaiversInEvent {
		t.Fatalf("%d events, the first of %d waivers", len(evs), evs[0].Total)
	}
	e := evs[1]
	got, status := waiversOf(t, e)
	if e.ID != fmt.Sprintf("waiver-expired-%s-%d", made[0].Expires, made[0].ID) || e.Total != hosts || e.Reopened != hosts-50 || len(got) != maxWaiversInEvent {
		t.Errorf("expired: %s, %d of %d, %d listed", e.ID, e.Reopened, e.Total, len(got))
	}
	if status[0] != "FAIL" || status[hosts-51] != "FAIL" || status[hosts-50] != "" || got[0].ID != made[50].ID {
		t.Errorf("the order: %v", status)
	}
	if want := fmt.Sprintf("vmsctl: %d waivers of U-01 (kisa-2026) on %d hosts (many-050, many-051, many-052, ...) ended after %s: %d read FAIL or MANUAL again", hosts, hosts, made[0].Expires, hosts-50); e.Text != want {
		t.Errorf("%q, want %q", e.Text, want)
	}
}

// hookTo is a webhook that posts to sink until the test ends.
func hookTo(t *testing.T, sink *hookSink) *Webhook {
	t.Helper()
	ts := httptest.NewServer(sink)
	t.Cleanup(ts.Close)
	return &Webhook{URL: ts.URL}
}

// A webhook that takes no waiver event (it answers 500) still hears of the hosts that went silent, and one that stops in the middle
// of a batch gets only the rest of it.
func TestWaiverEventsHoldNothingElseBack(t *testing.T) {
	f := waiverFixture(t)
	var mu sync.Mutex
	var got []string
	left := 0 // how many waiver events are taken
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var ev Event
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			t.Error(err)
		}
		if ev.Event == "waiver" {
			if left == 0 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			left--
		}
		got = append(got, ev.ID)
	}))
	defer ts.Close()
	n := &Notifier{Store: f.store, Hook: &Webhook{URL: ts.URL}, StaleAfter: 24 * time.Hour}
	if err := n.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	first := f.waive(t, "db-01", "U-07", f.until(0))
	f.clock = f.clock.Add(time.Second)
	batch, err := f.store.AddWaivers(t.Context(), ActorCLI, "cli", []NewWaiver{
		{Asset: hostRow(t, f.store, "web-01"), Profile: kisa, Control: "U-07", Reason: "accepted", Expires: f.until(30)},
		{Asset: hostRow(t, f.store, "web-01"), Profile: kisa, Control: "U-01", Reason: "accepted", Expires: f.until(30)},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.revoke(t, batch[0].ID)
	f.clock = f.clock.Add(48 * time.Hour)
	if err := n.Tick(t.Context()); err == nil {
		t.Error("the refused event is not an error")
	}
	if len(got) != 2 || !strings.HasPrefix(got[0], "stale-") || !strings.HasPrefix(got[1], "stale-") {
		t.Errorf("sent %v, want the two silent hosts", got)
	}
	// Each delivered event is remembered as it is delivered: the server can stop at any of them.
	got, left = nil, 2
	if err := n.Tick(t.Context()); err == nil {
		t.Error("the refused event is not an error")
	}
	if at := count(t, f.store, `SELECT (SELECT CAST(value AS INTEGER) FROM notify_state WHERE name = 'waiver-audit') - (SELECT min(seq) FROM audit WHERE action = 'waiver-created')`); at != 2 {
		t.Errorf("the cursor is %d rows after the first waiver, want 2: the batch was delivered, its revocation was not", at)
	}
	left = 9
	if err := n.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"waiver-created-" + first.CreatedAt + "-1", "waiver-created-" + batch[0].CreatedAt + "-2", "waiver-revoked-" + batch[0].CreatedAt + "-2", "waiver-expired-" + first.Expires + "-1"}; !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}
	// Nor does a panic about a waiver.
	got = nil
	n.StaleAfter = time.Hour
	n.Hook.Client = &http.Client{Transport: panicTransport{func(body string) bool { return strings.Contains(body, `"event":"waiver"`) }}}
	f.waive(t, "db-01", "U-07", f.until(30))
	if code, out := post(t, f.srv, token(t, f.store, ScopeIngest, ""), hostDoc(t, "web-09", "first-web-09", 0)); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	f.clock = f.clock.Add(2 * time.Hour)
	if err := n.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !strings.HasPrefix(got[0], "stale-") {
		t.Errorf("sent %v, want only the host that went silent", got)
	}
}

// The end of a waiver that covered nothing any more opens nothing: the control read FAIL since the revision changed.
func TestStaleWaiverEndsQuietly(t *testing.T) {
	f := waiverFixture(t)
	sink := &hookSink{}
	n := &Notifier{Store: f.store, Hook: hookTo(t, sink)}
	if err := n.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.waive(t, "web-01", "U-01", f.until(1))
	doc := strings.ReplaceAll(strings.Replace(string(fixture(t, "web-01.json")), `"revision": 1`, `"revision": 2`, 1), scanIDOf(t, "web-01.json"), "revision-2")
	if code, out := post(t, f.srv, token(t, f.store, ScopeIngest, ""), []byte(doc)); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	if got := f.currentVerdicts(t, kisa)["web-01 U-01"]; got != "FAIL" {
		t.Fatalf("U-01 is %s", got)
	}
	f.clock = f.clock.Add(48 * time.Hour)
	if err := n.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	evs := sink.take()
	if e := evs[len(evs)-1]; !strings.HasPrefix(e.ID, "waiver-expired-") || e.Reopened != 0 {
		t.Errorf("%+v", e)
	}
}

func scanIDOf(t *testing.T, name string) string {
	t.Helper()
	var doc struct{ Scan struct{ ID string } }
	if err := json.Unmarshal(fixture(t, name), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Scan.ID
}

// A read-only store of the release before says it has no waivers; it is not an error.
func TestVerifyWaiversOfAnOlderDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	old, err := openStore(path, true, waiversVersion-1)
	if err != nil {
		t.Fatal(err)
	}
	f := storeFixture(old)
	id := addHost(t, f, token(t, old, ScopeIngest, ""), "web-01")
	deleteHost(t, old, id) // neither ingest nor a deletion needs the table
	_ = old.Close()
	ro, err := OpenStoreReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if rep, ok, err := ro.VerifyWaivers(t.Context()); err != nil || ok || !rep.OK() {
		t.Errorf("%+v %v %v", rep, ok, err)
	}
	if _, err := ro.Waivers(t.Context(), WaiverFilter{}); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("listed: %v", err)
	}
}
