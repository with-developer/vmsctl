package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
)

// addHost stores a scan of a new host: web-01's result, of a profile, with other statuses.
func (f *apiFixture) addHost(t *testing.T, name, profile string, status map[string]string) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(bytes.ReplaceAll(fixture(t, "web-01.json"), []byte(`"kisa-2026"`), []byte(`"`+profile+`"`)), &doc); err != nil {
		t.Fatal(err)
	}
	doc["scan"].(map[string]any)["id"] = "scan-of-" + name
	host := doc["host"].(map[string]any)
	host["hostname"], host["hostId"] = name, "id-of-"+name
	doc["controls"] = setStatus(doc["controls"].([]any), status)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := post(t, f.srv, token(t, f.store, ScopeIngest, ""), raw); code != http.StatusCreated {
		t.Fatalf("%s: %d %v", name, code, out)
	}
}

func names(hosts []HostRef) string {
	out := make([]string, len(hosts))
	for i, h := range hosts {
		out[i] = h.Name
	}
	return strings.Join(out, " ")
}

// The hosts of the overview's table are those with the lowest pass rate, each with its results by area; a waiver counts there as it
// does everywhere, and neither the hosts of another profile nor the images are among them.
func TestOverviewLowestHosts(t *testing.T) {
	f := newAPIFixture(t)
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	f.srv = New(Config{Store: f.store, Rate: 100000, Now: func() time.Time { return f.clock }, Content: content})
	all := func(status string) map[string]string {
		return map[string]string{"U-01": status, "U-02": status, "U-04": status, "U-06": status, "U-07": status}
	}
	f.addHost(t, "all-fail", kisa, all("FAIL"))
	f.addHost(t, "all-pass", kisa, all("PASS"))
	f.addHost(t, "nothing-decided", kisa, all("NOT_APPLICABLE"))
	f.addHost(t, "of-essentials", "essentials", all("FAIL"))
	if code, out := post(t, f.srv, token(t, f.store, ScopeIngest, ""), imageDoc(t, "ghcr.io/acme/app", "ghcr.io/acme/app:1", imageDigest1, "img", 10)); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	read := func() (o Overview, order string) {
		f.json(t, "/api/v1/overview?profile="+kisa, &o)
		refs := make([]HostRef, len(o.LowestHosts))
		for i, h := range o.LowestHosts {
			refs[i] = h.HostRef
			sum := Counts{}
			for _, counts := range h.Areas {
				for st, n := range counts {
					sum[st] += n
				}
			}
			if !maps.Equal(sum, h.Counts) {
				t.Errorf("%s: the areas add up to %v, and the host has %v", h.Name, sum, h.Counts)
			}
			if h.OS == "" || h.LastScanAt == "" {
				t.Errorf("%s: OS %q, last result %q", h.Name, h.OS, h.LastScanAt)
			}
		}
		return o, names(refs)
	}
	o, order := read()
	if want := "all-fail web-01 db-01 all-pass nothing-decided"; order != want {
		t.Errorf("the hosts are %q, want %q", order, want)
	}
	if len(o.LowestHosts) != o.Hosts {
		t.Errorf("%d of %d hosts", len(o.LowestHosts), o.Hosts)
	}
	first := o.LowestHosts[0]
	if first.Score == nil || *first.Score != 0 || first.Areas["accounts"]["FAIL"] == 0 {
		t.Errorf("the first host: score %v, areas %v", first.Score, first.Areas)
	}
	if last := o.LowestHosts[len(o.LowestHosts)-1]; last.Score != nil {
		t.Errorf("the last host has a pass rate: %v", *last.Score)
	}
	f.waive(t, "all-fail", "U-01", f.until(30))
	if o, _ = read(); o.LowestHosts[0].Areas["accounts"]["WAIVED"] != 1 || o.LowestHosts[0].Counts["WAIVED"] != 1 {
		t.Errorf("a waiver of U-01: areas %v", o.LowestHosts[0].Areas)
	}
	// A control the server's rules do not know (a newer vmsctl sent it) is in the areas too, also when a host has no other.
	unknown := func(controls []any) []any {
		for _, c := range controls {
			c.(map[string]any)["id"] = "X-" + c.(map[string]any)["id"].(string)
		}
		return setStatus(controls, map[string]string{"X-U-01": "FAIL"})
	}
	f.rescan(t, "web-01.json", "newer", unknown)
	if o, _ = read(); !slices.ContainsFunc(o.LowestHosts, func(h OverviewHost) bool { return h.Name == "web-01" && h.Areas["other"]["FAIL"] == 1 }) {
		t.Errorf("the controls the server does not know are missing: %+v", o.LowestHosts)
	}
	// The controls of no built-in profile have no area.
	f.addHost(t, "of-a-pack", "acme-2026", all("FAIL"))
	var pack Overview
	f.json(t, "/api/v1/overview?profile=acme-2026", &pack)
	if len(pack.LowestHosts) != 1 || pack.LowestHosts[0].Areas != nil || pack.LowestHosts[0].Counts["FAIL"] != 5 {
		t.Errorf("a pack's profile: %+v", pack.LowestHosts)
	}
}

// Of the many hosts the overview has only the first, and it names the first hosts that fail a control however far down the list they
// are.
func TestOverviewOfManyHosts(t *testing.T) {
	t.Parallel()
	f := newAPIFixture(t)
	for i := range 130 { // more than one part of nameFailingHosts
		f.addHost(t, fmt.Sprintf("bad-%03d", i), kisa, map[string]string{"U-01": "FAIL", "U-02": "FAIL", "U-04": "ERROR", "U-06": "MANUAL", "U-07": "MANUAL"})
	}
	f.addHost(t, "good-1", kisa, map[string]string{"U-01": "PASS", "U-04": "PASS", "U-06": "FAIL"})
	var o Overview
	f.json(t, "/api/v1/overview", &o)
	if len(o.LowestHosts) != overviewHosts || o.LowestHosts[0].Name != "bad-000" {
		t.Errorf("%d hosts, the first %+v", len(o.LowestHosts), o.LowestHosts[0])
	}
	named := map[string]string{}
	for _, c := range o.TopFailing {
		named[c.ID] = names(c.FailingHosts)
	}
	if named["U-01"] != "bad-000 bad-001 bad-002" || named["U-06"] != "good-1" {
		t.Errorf("the hosts that fail each control: %v", named)
	}
}

// The hosts that stopped reporting are named from the one that reported last; an image does not report on a schedule.
func TestOverviewSilentHosts(t *testing.T) {
	f := newAPIFixture(t)
	for _, name := range []string{"c", "a", "b"} {
		f.addHost(t, name, kisa, nil)
		f.clock = f.clock.Add(time.Hour)
	}
	var o Overview
	f.json(t, "/api/v1/overview", &o)
	if o.SilentHosts == nil || len(o.SilentHosts) != 0 {
		t.Errorf("silent hosts = %v, want an empty list", o.SilentHosts)
	}
	f.clock = f.clock.Add(30 * 24 * time.Hour)
	f.addHost(t, "back", kisa, nil)
	o = Overview{}
	f.json(t, "/api/v1/overview", &o)
	refs := make([]HostRef, len(o.SilentHosts))
	for i, h := range o.SilentHosts {
		refs[i] = h.HostRef
	}
	if names(refs) != "b a" || o.HostsStale != 5 {
		t.Errorf("silent hosts = %+v of %d", o.SilentHosts, o.HostsStale)
	}
}

// The list of profiles says how many hosts and images there are, whatever profile they were scanned with.
func TestProfilesCountHostsAndImages(t *testing.T) {
	f := newAPIFixture(t)
	f.addHost(t, "of-essentials", "essentials", nil)
	if code, out := post(t, f.srv, token(t, f.store, ScopeIngest, ""), imageDoc(t, "ghcr.io/acme/app", "ghcr.io/acme/app:1", imageDigest1, "img", 10)); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	var list struct{ Hosts, Images int }
	f.json(t, "/api/v1/profiles", &list)
	if list.Hosts != 3 || list.Images != 1 {
		t.Errorf("%d hosts and %d images, want 3 and 1", list.Hosts, list.Images)
	}
}

func TestCountLetters(t *testing.T) {
	letters := map[byte]string{}
	for _, status := range statusOrder {
		l := statusLetter[status]
		if letters[l] != "" || l != status[0] || l == waivedOnServer {
			t.Errorf("%s has the letter %c, which must be its first and its own", status, l)
		}
		letters[l] = status
	}
	for _, tc := range []struct {
		letters  string
		want     Counts
		onServer int
	}{
		{"", nil, 0},
		{"FPPF", Counts{"FAIL": 2, "PASS": 2}, 0},
		{"WwwMEN", Counts{"WAIVED": 3, "MANUAL": 1, "ERROR": 1, "NOT_APPLICABLE": 1}, 2},
	} {
		got, onServer := countLetters(tc.letters)
		if !maps.Equal(got, tc.want) || (got == nil) != (tc.want == nil) || onServer != tc.onServer {
			t.Errorf("%q: %v, %d on the server; want %v, %d", tc.letters, got, onServer, tc.want, tc.onServer)
		}
	}
}
