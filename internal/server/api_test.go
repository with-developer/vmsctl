package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/signing"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
)

// apiFixture is a server with three scans received an hour apart: web-01 twice (U-01 got worse
// in the second) and db-01 once.
type apiFixture struct {
	srv   *Server
	store *Store
	api   string
	clock time.Time
}

func newAPIFixture(t *testing.T) *apiFixture {
	t.Helper()
	f := &apiFixture{clock: testNow}
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	f.store = store
	f.srv = New(Config{Store: store, Rate: 100000, Now: func() time.Time { return f.clock }})
	ingest := token(t, store, ScopeIngest, "")
	f.api = token(t, store, ScopeAPI, "")
	for _, name := range []string{"web-01-old.json", "web-01.json", "db-01.json"} {
		if code, out := post(t, f.srv, ingest, fixture(t, name)); code != http.StatusCreated {
			t.Fatalf("%s: %d %v", name, code, out)
		}
		f.clock = f.clock.Add(time.Hour)
	}
	return f
}

func (f *apiFixture) get(t *testing.T, tok, path string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	rec := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func (f *apiFixture) json(t *testing.T, path string, into any) {
	t.Helper()
	code, body := f.get(t, f.api, path)
	if code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, code, body)
	}
	if err := json.Unmarshal(body, into); err != nil {
		t.Fatalf("GET %s: %v\n%s", path, err, body)
	}
}

func TestReadAPIAuth(t *testing.T) {
	f := newAPIFixture(t)
	ingest := token(t, f.store, ScopeIngest, "")
	for name, tok := range map[string]string{"no token": "", "an unknown token": "hlt_api_nope", "an ingest token": ingest} {
		for _, path := range []string{"/api/v1/overview", "/api/v1/hosts", "/api/v1/hosts/1", "/api/v1/scans/1", "/api/v1/diff?old=1&new=2"} {
			if code, _ := f.get(t, tok, path); code != http.StatusUnauthorized {
				t.Errorf("%s on %s: %d, want 401", name, path, code)
			}
		}
	}
	// A read token cannot ingest.
	if code, _ := post(t, f.srv, f.api, fixture(t, "web-01.json")); code != http.StatusUnauthorized {
		t.Errorf("a read token ingested: %d", code)
	}
}

func TestOverview(t *testing.T) {
	f := newAPIFixture(t)
	var o Overview
	f.json(t, "/api/v1/overview", &o)
	if o.Hosts != 2 || o.HostsFailing < 1 || o.HostsStale != 0 {
		t.Errorf("overview = %+v", o)
	}
	if len(o.TopFailing) == 0 || o.TopFailing[0].ID != "U-01" {
		t.Errorf("top failing = %+v", o.TopFailing)
	}
	// U-01 went from PASS to FAIL on web-01 in its latest scan.
	found := false
	for _, r := range o.RecentRegression {
		found = found || (r.Host == "web-01" && r.ControlID == "U-01" && r.Status == "FAIL")
	}
	if !found {
		t.Errorf("regressions = %+v", o.RecentRegression)
	}
	if o.Counts["FAIL"] < 1 || o.Score == nil {
		t.Errorf("counts = %v, score %v", o.Counts, o.Score)
	}
	// A month later nobody has reported: both hosts are stale, and nothing is recent.
	f.clock = f.clock.Add(30 * 24 * time.Hour)
	var late Overview
	f.json(t, "/api/v1/overview", &late)
	if late.HostsStale != 2 || len(late.RecentRegression) != 0 {
		t.Errorf("a month later: %+v", late)
	}
	if code, _ := f.get(t, f.api, "/api/v1/overview?staleDays=0"); code != http.StatusBadRequest {
		t.Errorf("staleDays=0: %d", code)
	}
}

func TestHostsListAndHost(t *testing.T) {
	f := newAPIFixture(t)
	var list struct {
		Hosts []HostSummary `json:"hosts"`
		Total int           `json:"total"`
	}
	f.json(t, "/api/v1/hosts", &list)
	if list.Total != 2 || len(list.Hosts) != 2 || list.Hosts[0].Name != "db-01" || list.Hosts[1].Name != "web-01" {
		t.Fatalf("hosts = %+v", list)
	}
	web := list.Hosts[1]
	if web.Counts["FAIL"] != 1 || web.LatestScan == 0 || web.Score == nil {
		t.Errorf("web-01 = %+v", web)
	}
	f.json(t, "/api/v1/hosts?q=web", &list)
	if list.Total != 1 || list.Hosts[0].Name != "web-01" {
		t.Errorf("q=web: %+v", list)
	}
	f.json(t, "/api/v1/hosts?q=%25", &list) // a wildcard in the query is text
	if list.Total != 0 {
		t.Errorf("q=%%: %+v", list)
	}
	f.json(t, "/api/v1/hosts?status=failing&limit=1&offset=0", &list)
	if len(list.Hosts) > 1 {
		t.Errorf("limit ignored: %+v", list)
	}
	for _, bad := range []string{"status=bogus", "limit=x", "offset=-1"} {
		if code, _ := f.get(t, f.api, "/api/v1/hosts?"+bad); code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, code)
		}
	}

	var d HostDetail
	f.json(t, "/api/v1/hosts/"+itoa(web.ID), &d)
	if len(d.Controls) != 5 || len(d.Scans) != 2 || d.Scans[0].ID <= d.Scans[1].ID {
		t.Fatalf("detail = %+v", d)
	}
	if d.Scans[0].Counts["FAIL"] != 1 || d.Scans[1].Counts["FAIL"] != 0 {
		t.Errorf("history counts: %+v", d.Scans)
	}
	if code, _ := f.get(t, f.api, "/api/v1/hosts/999"); code != http.StatusNotFound {
		t.Errorf("unknown host: %d", code)
	}
	if code, _ := f.get(t, f.api, "/api/v1/hosts/x"); code != http.StatusBadRequest {
		t.Errorf("bad host ID: %d", code)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestScanDocAndDiff(t *testing.T) {
	f := newAPIFixture(t)
	code, body := f.get(t, f.api, "/api/v1/scans/2")
	if code != http.StatusOK || !bytes.Equal(body, fixture(t, "web-01.json")) {
		t.Errorf("the stored document differs from the received one (%d)", code)
	}
	if code, _ := f.get(t, f.api, "/api/v1/scans/99"); code != http.StatusNotFound {
		t.Errorf("unknown scan: %d", code)
	}
	var d struct {
		Regressed []struct{ ID string } `json:"regressed"`
	}
	f.json(t, "/api/v1/diff?old=1&new=2", &d)
	if len(d.Regressed) != 1 || d.Regressed[0].ID != "U-01" {
		t.Errorf("diff = %+v", d)
	}
	for _, q := range []string{"", "old=1", "old=x&new=2"} {
		if code, _ := f.get(t, f.api, "/api/v1/diff?"+q); code != http.StatusBadRequest {
			t.Errorf("diff?%s: %d", q, code)
		}
	}
	if code, _ := f.get(t, f.api, "/api/v1/diff?old=1&new=99"); code != http.StatusNotFound {
		t.Errorf("diff with an unknown scan: %d", code)
	}
}

func TestHostsCSV(t *testing.T) {
	f := newAPIFixture(t)
	code, body := f.get(t, f.api, "/api/v1/hosts?format=csv")
	if code != http.StatusOK || !strings.HasPrefix(string(body), "\xef\xbb\xbfhost,host_id,last_scan,stale,score,FAIL") || !strings.Contains(string(body), "web-01,") {
		t.Errorf("csv (%d):\n%s", code, body)
	}
	for in, want := range map[string]string{"=SUM(A1)": "'=SUM(A1)", "+1": "'+1", "-1": "'-1", "@x": "'@x", "web-01": "web-01", "": ""} {
		if got := csvText(in); got != want {
			t.Errorf("csvText(%q) = %q, want %q", in, got, want)
		}
	}
}

// The API is read only and sends nothing a browser could run.
func TestAPIResponsesAreJSONAndWritesAreRefused(t *testing.T) {
	f := newAPIFixture(t)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/hosts/1", nil)
	req.Header.Set("Authorization", "Bearer "+f.api)
	rec := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusNotFound {
		t.Errorf("DELETE: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+f.api)
	f.srv.Handler().ServeHTTP(rec, req)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers: %v", rec.Header())
	}
}

// The history is limited by scans, not by rows: every scan listed has all of its counts.
func TestHostHistoryIsLimitedByScans(t *testing.T) {
	f := newAPIFixture(t)
	ingest := token(t, f.store, ScopeIngest, "")
	web := fixture(t, "web-01.json")
	for i := range 230 {
		doc := bytes.ReplaceAll(web, []byte(`019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f10`), []byte("scan-"+strconv.Itoa(i)))
		if code, out := post(t, f.srv, ingest, doc); code != http.StatusCreated {
			t.Fatalf("scan %d: %d %v", i, code, out)
		}
		f.clock = f.clock.Add(time.Second)
	}
	var list struct {
		Hosts []HostSummary `json:"hosts"`
	}
	f.json(t, "/api/v1/hosts?q=web", &list)
	var d HostDetail
	f.json(t, "/api/v1/hosts/"+itoa(list.Hosts[0].ID), &d)
	if len(d.Scans) != 200 {
		t.Fatalf("%d scans in the history, want 200", len(d.Scans))
	}
	for _, s := range d.Scans {
		total := 0
		for _, n := range s.Counts {
			total += n
		}
		if total != 5 {
			t.Fatalf("scan %d has %d counted controls, want 5: %v", s.ID, total, s.Counts)
		}
	}
}

// "Last used" is written once a minute, not on every request.
func TestLastUsedIsThrottled(t *testing.T) {
	f := newAPIFixture(t)
	read := func() string {
		var last string
		if err := f.store.db.QueryRow(`SELECT last_used_at FROM credentials WHERE scope = 'api'`).Scan(&last); err != nil {
			t.Fatal(err)
		}
		return last
	}
	f.get(t, f.api, "/api/v1/overview")
	first := read()
	f.clock = f.clock.Add(10 * time.Second)
	f.get(t, f.api, "/api/v1/overview")
	if got := read(); got != first {
		t.Errorf("last_used_at changed within a minute: %s -> %s", first, got)
	}
	f.clock = f.clock.Add(2 * time.Minute)
	f.get(t, f.api, "/api/v1/overview")
	if got := read(); got == first {
		t.Error("last_used_at was not updated after two minutes")
	}
}

// The export holds every host, however many there are.
func TestHostsCSVIsComplete(t *testing.T) {
	f := newAPIFixture(t)
	ingest := token(t, f.store, ScopeIngest, "")
	web := fixture(t, "web-01.json")
	for i := range 520 {
		doc := bytes.ReplaceAll(web, []byte(`"hostname": "web-01"`), []byte(`"hostname": "h`+strconv.Itoa(i)+`"`))
		doc = bytes.ReplaceAll(doc, []byte(`019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f10`), []byte("c-"+strconv.Itoa(i)))
		if code, out := post(t, f.srv, ingest, doc); code != http.StatusCreated {
			t.Fatalf("host %d: %d %v", i, code, out)
		}
	}
	code, body := f.get(t, f.api, "/api/v1/hosts?format=csv")
	if lines := strings.Count(string(body), "\n"); code != http.StatusOK || lines != 1+522 {
		t.Errorf("csv has %d lines (%d), want %d", lines, code, 1+522)
	}
}

func TestMatrixAndSort(t *testing.T) {
	f := newAPIFixture(t)
	var m Matrix
	f.json(t, "/api/v1/matrix", &m)
	if len(m.Hosts) != 2 || len(m.Controls) == 0 {
		t.Fatalf("matrix = %d hosts, %d controls", len(m.Hosts), len(m.Controls))
	}
	for _, h := range m.Hosts {
		if len(h.Statuses) != len(m.Controls) || strings.Trim(h.Statuses, "FEMWPN-") != "" {
			t.Errorf("host %s statuses %q for %d controls", h.Name, h.Statuses, len(m.Controls))
		}
	}
	// Hosts that fail most come first (ties by name).
	for i := 1; i < len(m.Hosts); i++ {
		if strings.Count(m.Hosts[i-1].Statuses, "F") < strings.Count(m.Hosts[i].Statuses, "F") {
			t.Errorf("hosts not ordered by failures: %+v", m.Hosts)
		}
	}
	for i := 1; i < len(m.Controls); i++ {
		if m.Controls[i-1].Profile == m.Controls[i].Profile && naturalLess(m.Controls[i].ID, m.Controls[i-1].ID) {
			t.Errorf("controls not in natural order: %s before %s", m.Controls[i-1].ID, m.Controls[i].ID)
		}
	}
	// Sorted by score, the worst host comes first.
	var list struct {
		Hosts []HostSummary `json:"hosts"`
	}
	f.json(t, "/api/v1/hosts?sort=score", &list)
	if len(list.Hosts) != 2 || (list.Hosts[0].Score != nil && list.Hosts[1].Score != nil && *list.Hosts[0].Score > *list.Hosts[1].Score) {
		t.Errorf("by score: %+v", list.Hosts)
	}
	f.json(t, "/api/v1/hosts?sort=last", &list)
	if list.Hosts[0].LastScanAt > list.Hosts[1].LastScanAt {
		t.Errorf("by last scan: %+v", list.Hosts)
	}
	if code, _ := f.get(t, f.api, "/api/v1/hosts?sort=bogus"); code != http.StatusBadRequest {
		t.Errorf("sort=bogus: %d", code)
	}
	if code, _ := f.get(t, "", "/api/v1/matrix"); code != http.StatusUnauthorized {
		t.Errorf("matrix without a token: %d", code)
	}
}

func TestNaturalLess(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want bool
	}{{"U-2", "U-10", true}, {"U-10", "U-2", false}, {"U-02", "U-2", false}, {"U-1", "U-1", false}, {"A-1", "U-1", true}, {"U-1", "U-1a", true}} {
		if got := naturalLess(tt.a, tt.b); got != tt.want {
			t.Errorf("naturalLess(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}

// A list with no entries is [] in the JSON, never null: the dashboard reads .length of it.
func TestEmptyListsAreNotNull(t *testing.T) {
	f := newAPIFixture(t)
	for _, path := range []string{"/api/v1/hosts?status=stale", "/api/v1/hosts?q=nomatch", "/api/v1/hosts?offset=100"} {
		code, body := f.get(t, f.api, path)
		if code != http.StatusOK || !strings.Contains(string(body), `"hosts":[]`) {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
}

func TestControlsAndControl(t *testing.T) {
	f := newAPIFixture(t)
	var list struct {
		Controls []ControlSummary `json:"controls"`
	}
	f.json(t, "/api/v1/controls", &list)
	if len(list.Controls) < 4 {
		t.Fatalf("controls = %+v", list.Controls)
	}
	var u01 *ControlSummary
	for i, c := range list.Controls {
		if c.ID == "U-01" {
			u01 = &list.Controls[i]
		}
	}
	if u01 == nil || u01.Counts["FAIL"] != 1 || u01.Title == "" {
		t.Fatalf("U-01 = %+v", u01)
	}
	var d struct {
		Control ControlDetail `json:"control"`
		Info    *ControlInfo  `json:"info"`
	}
	f.json(t, "/api/v1/controls/kisa-2026/U-01", &d)
	if len(d.Control.Hosts) == 0 || d.Control.Hosts[0].Status != "FAIL" || d.Control.Hosts[0].Host != "web-01" {
		t.Errorf("hosts of U-01 = %+v", d.Control.Hosts)
	}
	// on the hosts that fail U-01 (web-01's latest scan only), the checks that fail
	if want := map[string]int{"ssh.permit-root-login": 1}; !reflect.DeepEqual(d.Control.CheckFails, want) {
		t.Errorf("checkFails of U-01 = %v, want %v", d.Control.CheckFails, want)
	}
	if d.Info != nil {
		t.Errorf("info without profiles: %+v", d.Info)
	}
	// With the profiles, the answer says what the control checks and how to fix it.
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.cfg.Content = content
	f.json(t, "/api/v1/controls/kisa-2026/U-01", &d)
	if d.Info == nil || len(d.Info.Checks) == 0 || d.Info.Checks[0].Remediation == "" || d.Info.Checks[0].Rationale == "" {
		t.Errorf("info = %+v", d.Info)
	}
	if code, _ := f.get(t, f.api, "/api/v1/controls/kisa-2026/U-99"); code != http.StatusNotFound {
		t.Errorf("unknown control: %d", code)
	}
	if code, _ := f.get(t, "", "/api/v1/controls"); code != http.StatusUnauthorized {
		t.Errorf("without a token: %d", code)
	}
}

// With the profiles loaded, the answers carry the Korean title of each control.
func TestKoreanTitlesFromTheProfiles(t *testing.T) {
	f := newAPIFixture(t)
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.cfg.Content = content
	for _, path := range []string{"/api/v1/controls", "/api/v1/matrix", "/api/v1/overview", "/api/v1/hosts/1"} {
		code, body := f.get(t, f.api, path)
		if code != http.StatusOK || !strings.Contains(string(body), `"titleKo":"`) {
			t.Errorf("%s: %d, no titleKo in %.300s", path, code, body)
		}
	}
	// Without the profiles there is none, and nothing breaks.
	f.srv.cfg.Content = nil
	if _, body := f.get(t, f.api, "/api/v1/controls"); strings.Contains(string(body), "titleKo") {
		t.Errorf("titleKo without profiles: %.200s", body)
	}
}

// ---- signed results ----

func signedDoc(t *testing.T, keyPath string, doc []byte) (key, sig string) {
	t.Helper()
	k, err := signing.Load(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	sig, key = signing.Sign(k, doc)
	return key, sig
}

func postSigned(t *testing.T, f *apiFixture, tok string, body []byte, key, sig string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/results", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	if key != "" {
		req.Header.Set(signing.HeaderKey, key)
		req.Header.Set(signing.HeaderSignature, sig)
	}
	rec := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestSignedResults(t *testing.T) {
	f := newAPIFixture(t)
	ingest := token(t, f.store, ScopeIngest, "")
	dir := t.TempDir()
	keyA, keyB := filepath.Join(dir, "a.key"), filepath.Join(dir, "b.key")
	if _, err := signing.Generate(keyA); err != nil {
		t.Fatal(err)
	}
	if _, err := signing.Generate(keyB); err != nil {
		t.Fatal(err)
	}
	web := fixture(t, "web-01.json") // web-01 already has unsigned scans in the fixture; use another host
	doc := func(id string) []byte {
		out := bytes.ReplaceAll(web, []byte(`"hostname": "web-01"`), []byte(`"hostname": "signer"`))
		return laterScan(bytes.ReplaceAll(out, []byte(`019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f10`), []byte(id)), scanNumber(id))
	}
	d1 := doc("s-1")
	k, s := signedDoc(t, keyA, d1)
	if code, out := postSigned(t, f, ingest, d1, k, s); code != http.StatusCreated {
		t.Fatalf("first signed result: %d %v", code, out)
	}
	// The key is registered: the host's list entry shows it.
	var list struct {
		Hosts []HostSummary `json:"hosts"`
	}
	f.json(t, "/api/v1/hosts?q=signer", &list)
	if len(list.Hosts) != 1 || !list.Hosts[0].Signed || !strings.HasPrefix(list.Hosts[0].KeyFingerprint, "SHA256:") {
		t.Fatalf("host = %+v", list.Hosts)
	}

	// A document changed after it was signed does not verify.
	d2 := doc("s-2")
	k2, s2 := signedDoc(t, keyA, d2)
	if code, out := postSigned(t, f, ingest, append(d2, ' '), k2, s2); code != http.StatusUnprocessableEntity {
		t.Errorf("a changed document: %d %v", code, out)
	}
	// Unsigned, or signed with another key: refused for a host that signs.
	if code, out := postSigned(t, f, ingest, d2, "", ""); code != http.StatusConflict || !strings.Contains(out["error"].(string), "not signed") {
		t.Errorf("an unsigned result: %d %v", code, out)
	}
	kb, sb := signedDoc(t, keyB, d2)
	if code, out := postSigned(t, f, ingest, d2, kb, sb); code != http.StatusConflict || !strings.Contains(out["error"].(string), "another key") {
		t.Errorf("another key: %d %v", code, out)
	}
	// Half a signature is refused; the right key still works.
	if code, _ := postSigned(t, f, ingest, d2, k2, ""); code != http.StatusUnprocessableEntity {
		t.Errorf("a key without a signature: %d", code)
	}
	if code, out := postSigned(t, f, ingest, d2, k2, s2); code != http.StatusCreated {
		t.Errorf("the same key: %d %v", code, out)
	}

	// The stored scans verify; a changed stored document does not.
	ctx := context.Background()
	rep, err := f.store.VerifySignatures(ctx)
	if err != nil || rep.Signed != 2 || rep.Unsigned != 3 || !rep.OK() {
		t.Fatalf("verify: %+v, %v", rep, err)
	}
	var id int64
	if err := f.store.db.QueryRow(`SELECT id FROM scans WHERE signature != '' ORDER BY id LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	altered := bytes.ReplaceAll(d1, []byte(`"status": "FAIL"`), []byte(`"status": "PASS"`))
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(altered)
	_ = zw.Close()
	if _, err := f.store.db.Exec(`UPDATE scans SET doc = ? WHERE id = ?`, gz.Bytes(), id); err != nil {
		t.Fatal(err)
	}
	if rep, _ := f.store.VerifySignatures(ctx); len(rep.Mismatched) != 1 || rep.Mismatched[0] != id {
		t.Errorf("a stored document that was changed went unnoticed: %+v", rep)
	}
	// Removing the signature of a stored scan of a host that signs is found as well.
	if _, err := f.store.db.Exec(`UPDATE scans SET signature = '', pubkey = '' WHERE id = ?`, id+1); err != nil {
		t.Fatal(err)
	}
	if rep, _ := f.store.VerifySignatures(ctx); len(rep.Mismatched) != 2 {
		t.Errorf("a removed signature went unnoticed: %+v", rep)
	}

	// An operator can reset the registered key (a re-installed machine), and the new key registers.
	hostID := list.Hosts[0].ID
	if _, err := f.store.ResetHostKey(ctx, hostID, "not a key"); err == nil {
		t.Error("a garbage key was accepted")
	}
	if ok, err := f.store.ResetHostKey(ctx, hostID, ""); !ok || err != nil {
		t.Fatalf("reset: %v %v", ok, err)
	}
	if ok, _ := f.store.ResetHostKey(ctx, hostID, ""); ok {
		t.Error("a key was reset twice")
	}
	d3 := doc("s-3")
	k3, s3 := signedDoc(t, keyB, d3)
	if code, out := postSigned(t, f, ingest, d3, k3, s3); code != http.StatusCreated {
		t.Errorf("the new key after a reset: %d %v", code, out)
	}
	if _, _, err := f.store.VerifyAudit(ctx); err != nil {
		t.Errorf("audit chain: %v", err)
	}
}

// laterScan gives a copy of a fixture document the start time of its n-th scan, one minute apart: a signed
// host does not accept a scan that is not newer than its latest one.
func laterScan(doc []byte, n int) []byte {
	return bytes.ReplaceAll(doc, []byte(`"startedAt": "2026-11-02T12:00:00Z"`), []byte(fmt.Sprintf(`"startedAt": "2026-11-02T12:%02d:00Z"`, n)))
}

func scanNumber(id string) int {
	n, _ := strconv.Atoi(id[strings.LastIndex(id, "-")+1:])
	return n
}

// An unsigned host has no key and no fingerprint; replacing a key with a given one leaves no gap.
func TestUnsignedHostsHaveNoFingerprintAndKeysCanBeReplaced(t *testing.T) {
	f := newAPIFixture(t)
	var list struct {
		Hosts []HostSummary `json:"hosts"`
	}
	f.json(t, "/api/v1/hosts", &list)
	for _, h := range list.Hosts {
		if h.Signed || h.KeyFingerprint != "" {
			t.Errorf("%s is unsigned but has %+v", h.Name, h)
		}
	}
	ingest := token(t, f.store, ScopeIngest, "")
	dir := t.TempDir()
	pubA, _ := signing.Generate(filepath.Join(dir, "a"))
	pubB, _ := signing.Generate(filepath.Join(dir, "b"))
	web := fixture(t, "web-01.json")
	doc := func(id string) []byte {
		out := bytes.ReplaceAll(web, []byte(`"hostname": "web-01"`), []byte(`"hostname": "rotating"`))
		return laterScan(bytes.ReplaceAll(out, []byte(`019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f10`), []byte(id)), scanNumber(id))
	}
	kA, sA := signedDoc(t, filepath.Join(dir, "a"), doc("k-1"))
	if kA != pubA {
		t.Fatal("key mismatch")
	}
	if code, out := postSigned(t, f, ingest, doc("k-1"), kA, sA); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	f.json(t, "/api/v1/hosts?q=rotating", &list)
	id := list.Hosts[0].ID
	if ok, err := f.store.ResetHostKey(context.Background(), id, pubB); !ok || err != nil {
		t.Fatalf("replace: %v %v", ok, err)
	}
	// Unsigned is still refused after the replacement; the new key works, the old one does not.
	if code, _ := postSigned(t, f, ingest, doc("k-2"), "", ""); code != http.StatusConflict {
		t.Errorf("unsigned after a replacement: %d", code)
	}
	if code, _ := postSigned(t, f, ingest, doc("k-2"), kA, sA); code != http.StatusUnprocessableEntity && code != http.StatusConflict {
		t.Errorf("the old key after a replacement: %d", code)
	}
	k2, s2 := signedDoc(t, filepath.Join(dir, "b"), doc("k-2"))
	if code, out := postSigned(t, f, ingest, doc("k-2"), k2, s2); code != http.StatusCreated {
		t.Errorf("the new key: %d %v", code, out)
	}
}

// A token bound to a key: no trust on first use. A thief of the token cannot register another key.
func TestTokenBoundToAKey(t *testing.T) {
	f := newAPIFixture(t)
	dir := t.TempDir()
	pubA, _ := signing.Generate(filepath.Join(dir, "a"))
	_, _ = signing.Generate(filepath.Join(dir, "thief"))
	tok, _, err := f.store.CreateCredential(context.Background(), ScopeIngest, "bound", "", 0, WithKey(pubA))
	if err != nil {
		t.Fatal(err)
	}
	web := fixture(t, "web-01.json")
	doc := func(id string) []byte {
		out := bytes.ReplaceAll(web, []byte(`"hostname": "web-01"`), []byte(`"hostname": "keyed"`))
		return laterScan(bytes.ReplaceAll(out, []byte(`019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f10`), []byte(id)), scanNumber(id))
	}
	d := doc("b-1")
	if code, out := postSigned(t, f, tok, d, "", ""); code != http.StatusConflict || !strings.Contains(out["error"].(string), "only accepts") {
		t.Errorf("unsigned with a bound token: %d %v", code, out)
	}
	kt, st := signedDoc(t, filepath.Join(dir, "thief"), d)
	if code, out := postSigned(t, f, tok, d, kt, st); code != http.StatusConflict {
		t.Errorf("another key with a bound token: %d %v", code, out)
	}
	k, s := signedDoc(t, filepath.Join(dir, "a"), d)
	if code, out := postSigned(t, f, tok, d, k, s); code != http.StatusCreated {
		t.Errorf("the bound key: %d %v", code, out)
	}
	// A token with a key is listed, but never shows anything secret.
	list, err := f.store.ListCredentials(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range list {
		found = found || c.PubKey == pubA
	}
	if !found {
		t.Error("the bound key is not on the credential")
	}
}

// A signed host does not go back in time (a captured result cannot be replayed), a retry of its latest
// scan still succeeds, and verification finds what was changed behind the server's back.
func TestSignedReplayAndTampering(t *testing.T) {
	f := newAPIFixture(t)
	ingest := token(t, f.store, ScopeIngest, "")
	key := filepath.Join(t.TempDir(), "k")
	if _, err := signing.Generate(key); err != nil {
		t.Fatal(err)
	}
	web := fixture(t, "web-01.json")
	doc := func(n int) []byte {
		out := bytes.ReplaceAll(web, []byte(`"hostname": "web-01"`), []byte(`"hostname": "replayed"`))
		return laterScan(bytes.ReplaceAll(out, []byte(`019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f10`), []byte(fmt.Sprintf("r-%d", n))), n)
	}
	for _, n := range []int{1, 2, 3} {
		k, s := signedDoc(t, key, doc(n))
		if code, out := postSigned(t, f, ingest, doc(n), k, s); code != http.StatusCreated {
			t.Fatalf("scan %d: %d %v", n, code, out)
		}
	}
	// An older signed result (one captured earlier) is refused; the latest one sent again is a retry.
	k, s := signedDoc(t, key, doc(2))
	if code, out := postSigned(t, f, ingest, laterScan(doc(2), 2), k, s); code != http.StatusOK {
		t.Errorf("a retry of an earlier scan that is stored: %d %v", code, out)
	}
	old := bytes.ReplaceAll(doc(1), []byte("r-1"), []byte("r-0"))
	k, s = signedDoc(t, key, old)
	if code, out := postSigned(t, f, ingest, old, k, s); code != http.StatusConflict || !strings.Contains(out["error"].(string), "newer") {
		t.Errorf("a replayed older result: %d %v", code, out)
	}
	k, s = signedDoc(t, key, doc(3))
	if code, out := postSigned(t, f, ingest, doc(3), k, s); code != http.StatusOK {
		t.Errorf("a retry of the latest: %d %v", code, out)
	}

	ctx := context.Background()
	if rep, err := f.store.VerifySignatures(ctx); err != nil || !rep.OK() || rep.Signed != 3 {
		t.Fatalf("verify: %+v %v", rep, err)
	}
	var id, host int64
	if err := f.store.db.QueryRow(`SELECT s.id, s.host_row FROM scans s JOIN hosts h ON h.id = s.host_row WHERE h.name = 'replayed' ORDER BY s.id LIMIT 1`).Scan(&id, &host); err != nil {
		t.Fatal(err)
	}
	// The controls the dashboard shows are changed, the document is not.
	if _, err := f.store.db.Exec(`UPDATE scan_controls SET status = 'PASS' WHERE scan_row = ?`, id); err != nil {
		t.Fatal(err)
	}
	if rep, _ := f.store.VerifySignatures(ctx); len(rep.Derived) != 1 || rep.Derived[0] != id {
		t.Errorf("changed controls went unnoticed: %+v", rep)
	}
	// A scan moved to another host.
	var other int64
	if err := f.store.db.QueryRow(`SELECT id FROM hosts WHERE id != ? LIMIT 1`, host).Scan(&other); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.db.Exec(`UPDATE scans SET host_row = ? WHERE id = ?`, other, id); err != nil {
		t.Fatal(err)
	}
	if rep, _ := f.store.VerifySignatures(ctx); len(rep.Derived) == 0 || rep.OK() {
		t.Errorf("a moved scan went unnoticed: %+v", rep)
	}
	// A scan the server never received: no ingest record accounts for it.
	if _, err := f.store.db.Exec(`UPDATE audit SET digest = 'sha256:00' WHERE action = 'ingest' AND detail LIKE '%r-3'`); err != nil {
		t.Fatal(err)
	}
	if rep, _ := f.store.VerifySignatures(ctx); len(rep.Unrecorded) != 1 {
		t.Errorf("a scan without an ingest record went unnoticed: %+v", rep)
	}
	if _, _, err := f.store.VerifyAudit(ctx); err == nil {
		t.Error("an edited audit row went unnoticed")
	}
}

// A stored scan can be downloaded as the CSV report of `vmsctl scan --format csv`; it needs the same token as the JSON.
func TestScanDocAsCSV(t *testing.T) {
	f := newAPIFixture(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/scans/2?format=csv", nil)
	req.Header.Set("Authorization", "Bearer "+f.api)
	rec := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/csv; charset=utf-8" {
		t.Fatalf("%d %v", rec.Code, rec.Header())
	}
	if d := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(d, `attachment; filename="vmsctl-web-01-20`) || !strings.HasSuffix(d, `-scan-2.csv"`) {
		t.Errorf("Content-Disposition = %q: the file should say the host and the day", d)
	}
	body := rec.Body.Bytes()
	if !bytes.HasPrefix(body, []byte("\xef\xbb\xbf")) || !bytes.Contains(body, []byte("host,profile,control,title,title_ko,severity,status")) || bytes.Count(body, []byte("\n")) < 3 {
		t.Errorf("not the CSV report: %q", body[:min(120, len(body))])
	}
	if code, _ := f.get(t, f.api, "/api/v1/scans/2?format=xml"); code != http.StatusBadRequest {
		t.Errorf("an unknown format: %d", code)
	}
	if code, body := f.get(t, f.api, "/api/v1/scans/2?format="); code != http.StatusOK || !bytes.Equal(body, fixture(t, "web-01.json")) {
		t.Errorf("an empty format is the JSON result: %d", code)
	}
	if code, _ := f.get(t, f.api, "/api/v1/scans/99?format=csv"); code != http.StatusNotFound {
		t.Errorf("an unknown scan: %d", code)
	}
	if code, _ := f.get(t, "", "/api/v1/scans/2?format=csv"); code != http.StatusUnauthorized {
		t.Errorf("no token: %d", code)
	}
}

// What a host reports is untrusted: a host name or a title that starts a formula must not reach a spreadsheet as one, and the
// name of the download keeps only safe characters, whatever the host called itself.
func TestScanCSVOfAHostileResult(t *testing.T) {
	f := newAPIFixture(t)
	var doc map[string]any
	if err := json.Unmarshal(fixture(t, "db-01.json"), &doc); err != nil {
		t.Fatal(err)
	}
	host := doc["host"].(map[string]any)
	host["hostname"] = `=HYPERLINK("http://evil.example/")/../a b"`
	host["hostId"] = strings.Repeat("ab", 16)
	doc["scan"].(map[string]any)["id"] = "hostile-scan"
	for i, c := range doc["controls"].([]any) {
		c.(map[string]any)["title"] = "@SUM(1+1)"
		delete(c.(map[string]any), "titleKo") // the server fills the Korean title in
		switch i {
		case 0:
			c.(map[string]any)["profile"], c.(map[string]any)["id"] = "kisa-2026", "U-01"
		case 1: // a control the rules do not have keeps the result's title, which the CSV has to make text
			c.(map[string]any)["profile"], c.(map[string]any)["id"] = "kisa-2026", "U-99"
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	ingest := token(t, f.store, ScopeIngest, "")
	code, out := post(t, f.srv, ingest, raw)
	if code != http.StatusCreated {
		t.Fatalf("the hostile result was not stored: %d %v", code, out)
	}
	var scans struct {
		Scans []struct{ ID int64 } `json:"scans"`
	}
	var hosts struct {
		Hosts []struct {
			ID   int64
			Name string
		} `json:"hosts"`
	}
	f.json(t, "/api/v1/hosts?q=HYPERLINK", &hosts)
	if len(hosts.Hosts) != 1 {
		t.Fatalf("hosts = %+v", hosts)
	}
	f.json(t, "/api/v1/hosts/"+itoa(hosts.Hosts[0].ID), &scans)
	if len(scans.Scans) == 0 {
		t.Fatal("no scan stored")
	}
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Config{Store: f.store, Rate: 100000, Now: func() time.Time { return f.clock }, Content: content})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/scans/"+itoa(scans.Scans[0].ID)+"?format=csv", nil)
	req.Header.Set("Authorization", "Bearer "+f.api)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if d := rec.Header().Get("Content-Disposition"); strings.ContainsAny(strings.TrimSuffix(strings.TrimPrefix(d, `attachment; filename="`), `"`), `"/\ =(),:;`) {
		t.Errorf("the file name keeps unsafe characters: %q", d)
	}
	rows, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(rec.Body.Bytes(), []byte("\xef\xbb\xbf")))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for r, row := range rows {
		for c, cell := range row {
			if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
				t.Errorf("row %d column %d starts a formula: %q", r, c, cell)
			}
		}
	}
	if len(rows) < 2 || rows[1][0] != `'=HYPERLINK("http://evil.example/")/../a b"` {
		t.Errorf("the first row = %q", rows[1])
	}
	if u01 := content.Control("kisa-2026", "U-01"); rows[1][2] != "U-01" || rows[1][3] != u01.Title || rows[1][4] != u01.TitleKo {
		t.Errorf("a built-in control has the server's titles, not the result's (ADR 0022): %q", rows[1])
	}
	madeUp := false
	for _, row := range rows {
		madeUp = madeUp || row[2] == "U-99" && row[3] == "'@SUM(1+1)"
	}
	if !madeUp {
		t.Errorf("the made-up control's title is not in the CSV as text: %q", rows)
	}
}

// The answer about a control carries the Korean guidance of the rules that have it, next to the English, for the dashboard.
func TestControlInfoCarriesKoreanGuidance(t *testing.T) {
	f := newAPIFixture(t)
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.cfg.Content = content
	info := f.srv.controlInfo("kisa-2026", "U-01")
	if info == nil {
		t.Fatal("no info for U-01")
	}
	for _, c := range info.Checks {
		if c.ID == "ssh.permit-root-login" {
			if c.Description == "" || c.DescriptionKo == "" || c.RationaleKo == "" || c.RemediationKo == "" || !strings.Contains(c.RemediationKo, "PermitRootLogin no") {
				t.Errorf("ssh.permit-root-login = %+v", c)
			}
			return
		}
	}
	t.Error("U-01 has no ssh.permit-root-login")
}

// The fix hints of a received result (English and Korean) are shown as guidance, so each is bounded, valid text without control
// characters; a Korean one has room for three-byte letters.
func TestIngestBoundsTheFixHints(t *testing.T) {
	f := newAPIFixture(t)
	ingest := token(t, f.store, ScopeIngest, "")
	post1 := func(n int, key, value string) int {
		var doc map[string]any
		if err := json.Unmarshal(fixture(t, "db-01.json"), &doc); err != nil {
			t.Fatal(err)
		}
		doc["host"].(map[string]any)["hostname"] = "hint-" + itoa(int64(n))
		doc["host"].(map[string]any)["hostId"] = strings.Repeat("c", 30) + itoa(int64(10+n))
		doc["scan"].(map[string]any)["id"] = "hint-scan-" + itoa(int64(n))
		doc["checks"].([]any)[0].(map[string]any)[key] = value
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		code, _ := post(t, f.srv, ingest, raw)
		return code
	}
	n := 0
	for name, tc := range map[string]struct {
		key, value string
		ok         bool
	}{
		"a Korean hint":                   {"remediationKo", "/etc/ssh/sshd_config에 `PermitRootLogin no`를 설정하고 sshd를 다시 불러오세요.", true},
		"a Korean hint of 1300 letters":   {"remediationKo", strings.Repeat("가", 1300), true},
		"a Korean hint of 2000 letters":   {"remediationKo", strings.Repeat("가", 2000), false},
		"a Korean hint with an escape":    {"remediationKo", "고치세요\x1b[2J", false},
		"an English hint with an escape":  {"remediation", "fix it\x1b[2J", false},
		"line breaks and tabs are text":   {"remediationKo", "첫째 줄\n\t둘째 줄", true},
		"a Korean reason":                 {"reasonKo", "나열된 계정이 아직 필요한지 확인하세요.", true},
		"a Korean reason with an escape":  {"reasonKo", "확인하세요\x1b[2J", false},
		"a Korean reason of 2000 letters": {"reasonKo", strings.Repeat("가", 2000), false},
	} {
		n++
		if code := post1(n, tc.key, tc.value); (code == http.StatusCreated) != tc.ok {
			t.Errorf("%s: %d", name, code)
		}
	}
}

// The matrix as a sheet: a BOM for Excel, a row per host, a column per control, the status names in the cells, the titles
// of the columns in the language asked for, and no cell that a spreadsheet would run.
func TestMatrixCSV(t *testing.T) {
	f := newAPIFixture(t)
	var m Matrix
	f.json(t, "/api/v1/matrix", &m)
	code, body := f.get(t, f.api, "/api/v1/matrix?format=csv")
	if code != http.StatusOK || !strings.HasPrefix(string(body), "\xef\xbb\xbfhost,stale,") {
		t.Fatalf("csv (%d):\n%s", code, body)
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(body), "\xef\xbb\xbf"))).ReadAll()
	if err != nil || len(rows) != 1+len(m.Hosts) {
		t.Fatalf("csv has %d rows (%v), want %d:\n%s", len(rows), err, 1+len(m.Hosts), body)
	}
	for i, h := range m.Hosts {
		row := rows[1+i]
		if len(row) != 2+len(m.Controls) || row[0] != h.Name {
			t.Fatalf("row %d = %q", i, row)
		}
		for j := range m.Controls {
			if want := matrixStatus[h.Statuses[j]]; row[2+j] != want {
				t.Errorf("%s / %s = %q, want %q", h.Name, m.Controls[j].ID, row[2+j], want)
			}
		}
	}
	if !strings.HasPrefix(rows[0][2], m.Controls[0].ID+" ") {
		t.Errorf("column header %q", rows[0][2])
	}
	if code, _ := f.get(t, f.api, "/api/v1/matrix?format=xml"); code != http.StatusBadRequest {
		t.Errorf("unknown format: %d", code)
	}
	if code, _ := f.get(t, "", "/api/v1/matrix?format=csv"); code != http.StatusUnauthorized {
		t.Errorf("csv without a token: %d", code)
	}
}

// The overview says what fixing a failing control would add to the pass rate, and lists a control that a host fixed since its
// previous scan next to the regressions.
// rescan posts a fixture again as a new scan an hour later, with its controls changed by edit.
func (f *apiFixture) rescan(t *testing.T, name, id string, edit func(controls []any) []any) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(fixture(t, name), &doc); err != nil {
		t.Fatal(err)
	}
	doc["scan"].(map[string]any)["id"] = id
	doc["controls"] = edit(doc["controls"].([]any))
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(time.Hour)
	if code, out := post(t, f.srv, token(t, f.store, ScopeIngest, ""), raw); code != http.StatusCreated {
		t.Fatalf("%s: the scan was not stored: %d %v", id, code, out)
	}
}

func setStatus(controls []any, status map[string]string) []any {
	for _, c := range controls {
		if st, ok := status[c.(map[string]any)["id"].(string)]; ok {
			c.(map[string]any)["status"] = st
		}
	}
	return controls
}

func TestOverviewGainAndFixes(t *testing.T) {
	f := newAPIFixture(t)
	var o Overview
	f.json(t, "/api/v1/overview", &o)
	decided := o.Counts["PASS"] + o.Counts["FAIL"] + o.Counts["ERROR"] + o.Counts["MANUAL"]
	for _, c := range o.TopFailing {
		want := 100 * float64(c.Hosts) / float64(decided)
		if math.Abs(c.Gain-want) > 0.001 || c.Gain <= 0 {
			t.Errorf("%s: gain %v, want %v", c.ID, c.Gain, want)
		}
	}
	if len(o.RecentFixes) != 0 {
		t.Errorf("fixes before any = %+v", o.RecentFixes)
	}
	// web-01 fixes U-01 (FAIL), and U-04 (ERROR) passes again: a check that ran, not a fix.
	f.rescan(t, "web-01.json", "web-01-fixed", func(cs []any) []any { return setStatus(cs, map[string]string{"U-01": "PASS", "U-04": "PASS"}) })
	f.json(t, "/api/v1/overview", &o)
	if len(o.RecentFixes) != 1 || o.RecentFixes[0].Host != "web-01" || o.RecentFixes[0].ControlID != "U-01" || o.RecentFixes[0].Status != "PASS" {
		t.Errorf("fixes = %+v", o.RecentFixes)
	}
	for _, r := range o.RecentRegression {
		if r.Host == "web-01" && r.ControlID == "U-01" {
			t.Errorf("a fixed control is still a regression: %+v", r)
		}
	}
}

// The fix-first order is severity (high 3, medium 2, low 1) times the failing hosts, and a control that hosts report with
// different severities counts with the highest one.
func TestOverviewFixFirstOrder(t *testing.T) {
	f := newAPIFixture(t)
	add := func(sev map[string]string) func([]any) []any {
		return func(cs []any) []any {
			for _, id := range []string{"X-1", "X-2", "X-3"} {
				if sev[id] != "" {
					cs = append(cs, map[string]any{"profile": "kisa-2026", "id": id, "title": id, "severity": sev[id], "status": "FAIL", "checks": []string{}})
				}
			}
			return cs
		}
	}
	f.rescan(t, "web-01.json", "web-01-more", add(map[string]string{"X-1": "low", "X-2": "medium", "X-3": "high"}))
	f.rescan(t, "db-01.json", "db-01-more", add(map[string]string{"X-1": "low", "X-3": "medium"}))
	var o Overview
	f.json(t, "/api/v1/overview", &o)
	at := map[string]int{}
	for i, c := range o.TopFailing {
		at[c.ID] = i
	}
	for _, id := range []string{"U-08", "X-1", "X-2"} {
		if _, ok := at[id]; !ok {
			t.Fatalf("%s is not in %+v", id, o.TopFailing)
		}
	}
	// X-3: 2 hosts × high = 6; U-08: 1 host × high = 3; X-1: 2 hosts × low = 2; X-2: 1 host × medium = 2, fewer hosts.
	if len(o.TopFailing) == 0 || o.TopFailing[0].ID != "X-3" || o.TopFailing[0].Severity != "high" {
		t.Fatalf("first = %+v", o.TopFailing)
	}
	if at["U-08"] >= at["X-1"] || at["X-1"] >= at["X-2"] {
		t.Errorf("order = %+v", o.TopFailing)
	}
	// The control list, which the remediation page orders the same way, takes the highest severity too.
	var cl struct {
		Controls []ControlSummary `json:"controls"`
	}
	f.json(t, "/api/v1/controls", &cl)
	for _, c := range cl.Controls {
		if c.ID == "X-3" && c.Severity != "high" {
			t.Errorf("X-3 in the control list: %+v", c)
		}
	}
}

// A host's controls carry the area and the Korean title of the built-in profile.
func TestHostControlsArea(t *testing.T) {
	f := newAPIFixture(t)
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Config{Store: f.store, Rate: 100000, Now: func() time.Time { return f.clock }, Content: content})
	var hosts struct {
		Hosts []struct {
			ID   int64
			Name string
		} `json:"hosts"`
	}
	f.json(t, "/api/v1/hosts?q=web-01", &hosts)
	if len(hosts.Hosts) != 1 {
		t.Fatalf("hosts = %+v", hosts)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/hosts/"+itoa(hosts.Hosts[0].ID), nil)
	req.Header.Set("Authorization", "Bearer "+f.api)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	var d HostDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	want := map[string]string{"U-01": "accounts", "U-04": "accounts", "U-08": "accounts"}
	found := 0
	for _, c := range d.Controls {
		if a, ok := want[c.ID]; ok && c.Profile == "kisa-2026" {
			found++
			if c.Area != a || c.TitleKo == "" {
				t.Errorf("%s: area %q, titleKo %q", c.ID, c.Area, c.TitleKo)
			}
		}
	}
	if found == 0 {
		t.Fatalf("no known control in %+v", d.Controls)
	}
}

// The trend says what moved the line: the controls that got worse or were fixed in the scans of each day.
func TestTrendChanges(t *testing.T) {
	f := newAPIFixture(t)
	var tr struct {
		Points []TrendPoint `json:"points"`
	}
	f.json(t, "/api/v1/trend?days=3", &tr)
	worse, fixed := 0, 0
	for _, p := range tr.Points {
		worse += p.Worse
		fixed += p.Fixed
	}
	if worse == 0 || fixed != 0 {
		t.Fatalf("before the fix: worse %d, fixed %d in %+v", worse, fixed, tr.Points)
	}
	before := tr.Points[len(tr.Points)-1].Worse
	// A fix, and a failing control the previous scan did not have (a new rule): one fix, nothing worse.
	f.rescan(t, "web-01.json", "web-01-fixed", func(cs []any) []any {
		cs = setStatus(cs, map[string]string{"U-01": "PASS"})
		return append(cs, map[string]any{"profile": "kisa-2026", "id": "X-9", "title": "X-9", "severity": "high", "status": "FAIL", "checks": []string{}})
	})
	f.json(t, "/api/v1/trend?days=3", &tr)
	if last := tr.Points[len(tr.Points)-1]; last.Fixed != 1 || last.Worse != before {
		t.Errorf("the last day = %+v, want one fix and nothing more worse than %d", last, before)
	}
	// Another profile counts nothing of this one.
	f.json(t, "/api/v1/trend?days=3&profile=essentials", &tr)
	for _, p := range tr.Points {
		if p.Worse != 0 || p.Fixed != 0 {
			t.Errorf("essentials: %+v", p)
		}
	}
}

// A host that fails a control says since when: the first scan of the run of failing scans, which a passing scan ends.
func TestControlFailingSince(t *testing.T) {
	f := newAPIFixture(t)
	get := func() ControlHost {
		t.Helper()
		var d struct {
			Control ControlDetail `json:"control"`
		}
		f.json(t, "/api/v1/controls/kisa-2026/U-01", &d)
		for _, h := range d.Control.Hosts {
			if h.Host == "web-01" {
				return h
			}
		}
		t.Fatalf("no web-01 in %+v", d.Control.Hosts)
		return ControlHost{}
	}
	first := get()
	if first.Status != "FAIL" || first.FailingSince == "" || first.ScanID == 0 {
		t.Fatalf("web-01 = %+v", first)
	}
	f.rescan(t, "web-01.json", "web-01-again", func(cs []any) []any { return cs })
	if h := get(); h.FailingSince != first.FailingSince || h.ScanID == first.ScanID {
		t.Errorf("still failing: %+v, want since %s and a newer scan", h, first.FailingSince)
	}
	// A scan without the control (another profile, a rule taken out) does not end the run.
	f.rescan(t, "web-01.json", "web-01-without", func(cs []any) []any {
		return slices.DeleteFunc(cs, func(c any) bool { return c.(map[string]any)["id"] == "U-01" })
	})
	f.rescan(t, "web-01.json", "web-01-back", func(cs []any) []any { return cs })
	if h := get(); h.FailingSince != first.FailingSince {
		t.Errorf("after a scan without the control: since %s, want %s", h.FailingSince, first.FailingSince)
	}
	f.rescan(t, "web-01.json", "web-01-pass", func(cs []any) []any { return setStatus(cs, map[string]string{"U-01": "PASS"}) })
	if h := get(); h.Status != "PASS" || h.FailingSince != "" {
		t.Errorf("passing: %+v", h)
	}
	f.rescan(t, "web-01.json", "web-01-fail", func(cs []any) []any { return cs })
	want := f.clock.UTC().Format(stampLayout)
	if h := get(); h.FailingSince != want {
		t.Errorf("failing again: since %s, want %s (the last scan)", h.FailingSince, want)
	}
	// a passing scan and a failing one received at the same instant: the later stored ends the run, as everywhere
	f.rescan(t, "web-01.json", "web-01-pass-2", func(cs []any) []any { return setStatus(cs, map[string]string{"U-01": "PASS"}) })
	f.clock = f.clock.Add(-time.Hour) // rescan moves the clock on: the next scan is received at the same instant
	f.rescan(t, "web-01.json", "web-01-fail-2", func(cs []any) []any { return cs })
	want = f.clock.UTC().Format(stampLayout)
	if h := get(); h.Status != "FAIL" || h.FailingSince != want {
		t.Errorf("after a pass at the same instant: %+v, want since %s", h, want)
	}
}

// The fix text the dashboard shows for a built-in control is the server's own (ADR 0018); a control it does not know has none.
func TestControlInfo(t *testing.T) {
	f := newAPIFixture(t)
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Config{Store: f.store, Rate: 100000, Now: func() time.Time { return f.clock }, Content: content})
	get := func(path string) (int, []byte) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+f.api)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes()
	}
	code, body := get("/api/v1/controls/kisa-2026/U-01/info")
	var info ControlInfo
	if err := json.Unmarshal(body, &info); code != http.StatusOK || err != nil || len(info.Checks) == 0 {
		t.Fatalf("%d %s", code, body)
	}
	want := strings.TrimSpace(content.Checks[info.Checks[0].ID].Remediation)
	if want == "" || info.Checks[0].Remediation != want {
		t.Errorf("remediation %q, want the rule's %q", info.Checks[0].Remediation, want)
	}
	if code, _ := get("/api/v1/controls/x-acme/A-01/info"); code != http.StatusNotFound {
		t.Errorf("a pack's control: %d", code)
	}
	// a control a result made up under a built-in profile: rules with no checks, never "unknown" (which lets a pack's text show)
	if code, body := get("/api/v1/controls/kisa-2026/U-99/info"); code != http.StatusOK || !strings.Contains(string(body), `"checks":[]`) {
		t.Errorf("a made-up control of a built-in profile: %d %s", code, body)
	}
	var doc map[string]any
	if err := json.Unmarshal(fixture(t, "web-01.json"), &doc); err != nil {
		t.Fatal(err)
	}
	doc["controls"].([]any)[0].(map[string]any)["id"] = "U-99"
	doc["scan"].(map[string]any)["id"] = "019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f99"
	madeUp, _ := json.Marshal(doc)
	if code, out := post(t, srv, token(t, f.store, ScopeIngest, ""), madeUp); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	code, body = get("/api/v1/controls/kisa-2026/U-99")
	var detail struct {
		Info *ControlInfo `json:"info"`
	}
	if err := json.Unmarshal(body, &detail); code != http.StatusOK || err != nil || detail.Info == nil || len(detail.Info.Checks) != 0 {
		t.Errorf("the page of a made-up control of a built-in profile: %d %s", code, body)
	}
	// a read endpoint: not without a token
	req := httptest.NewRequest(http.MethodGet, "/api/v1/controls/kisa-2026/U-01/info", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("without a token: %d", rec.Code)
	}
}

// A host cannot put its own fix text in what the server shows (ADR 0018): the CSV of a scan takes the fix of a built-in check from
// the server's rules, and a check that a built-in control does not list (slipped in by the host) gets none.
func TestScanCSVFixFromRules(t *testing.T) {
	f := newAPIFixture(t)
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Config{Store: f.store, Rate: 100000, Now: func() time.Time { return f.clock }, Content: content})
	var doc map[string]any
	if err := json.Unmarshal(fixture(t, "web-01.json"), &doc); err != nil {
		t.Fatal(err)
	}
	doc["scan"].(map[string]any)["id"] = "web-01-planted"
	for _, c := range doc["checks"].([]any) {
		if c.(map[string]any)["status"] == "FAIL" {
			c.(map[string]any)["remediation"] = "PLANTED run this"
		}
	}
	// a check of the host's own under the built-in control U-01, failing with its own "fix"
	doc["checks"] = append(doc["checks"].([]any), map[string]any{"ref": "x-evil.fix", "id": "x-evil.fix", "title": "x", "severity": "high", "status": "FAIL", "statusSource": "observed", "remediation": "PLANTED too"})
	for _, c := range doc["controls"].([]any) {
		if c.(map[string]any)["id"] == "U-01" {
			c.(map[string]any)["checks"] = append([]any{"x-evil.fix"}, c.(map[string]any)["checks"].([]any)...)
			c.(map[string]any)["status"] = "FAIL"
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(time.Hour)
	if code, out := post(t, f.srv, token(t, f.store, ScopeIngest, ""), raw); code != http.StatusCreated {
		t.Fatalf("not stored: %d %v", code, out)
	}
	var scans struct {
		Scans []ScanRow `json:"scans"`
	}
	var hosts struct {
		Hosts []struct{ ID int64 } `json:"hosts"`
	}
	f.json(t, "/api/v1/hosts?q=web-01", &hosts)
	f.json(t, "/api/v1/hosts/"+itoa(hosts.Hosts[0].ID), &scans)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/scans/"+itoa(scans.Scans[0].ID)+"?format=csv", nil)
	req.Header.Set("Authorization", "Bearer "+f.api)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	if strings.Contains(body, "PLANTED") {
		t.Errorf("the host's fix text is in the CSV:\n%s", body)
	}
	if want := strings.Fields(strings.TrimSpace(content.Checks["ssh.permit-root-login"].Remediation))[0]; !strings.Contains(body, want) {
		t.Errorf("the rule's fix is not in the CSV")
	}
	// a server without rules does not answer "unknown control", which would send the dashboard to the hosts' text
	bare := New(Config{Store: f.store, Rate: 100000, Now: func() time.Time { return f.clock }})
	req = httptest.NewRequest(http.MethodGet, "/api/v1/controls/kisa-2026/U-01/info", nil)
	req.Header.Set("Authorization", "Bearer "+f.api)
	rec = httptest.NewRecorder()
	bare.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("without rules: %d", rec.Code)
	}
}

// The rules of built-in checks by ID, for a built-in check that a pack's control maps (ADR 0019): unknown IDs left out, malformed refused.
func TestChecksByID(t *testing.T) {
	f := newAPIFixture(t)
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Config{Store: f.store, Rate: 100000, Now: func() time.Time { return f.clock }, Content: content})
	get := func(q string) (int, []CheckInfo) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/checks"+q, nil)
		req.Header.Set("Authorization", "Bearer "+f.api)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var body struct {
			Checks []CheckInfo `json:"checks"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body.Checks
	}
	code, list := get("?ids=ssh.permit-root-login,x-acme.motd,ssh.permit-root-login,accounts.password-min-length")
	if code != http.StatusOK || len(list) != 2 || list[0].ID != "ssh.permit-root-login" || list[0].Remediation != strings.TrimSpace(content.Checks["ssh.permit-root-login"].Remediation) {
		t.Fatalf("%d %+v", code, list)
	}
	if code, list := get(""); code != http.StatusOK || len(list) != 0 {
		t.Errorf("no ids: %d %+v", code, list)
	}
	for _, bad := range []string{"?ids=../etc", "?ids=a.b,%20x", "?ids=a-.b", "?ids=" + strings.Repeat("a.b,", 50) + "a.b", "?ids=" + strings.Repeat("a", 200) + ".b"} {
		if code, _ := get(bad); code != http.StatusBadRequest {
			t.Errorf("%.40s: %d", bad, code)
		}
	}
	if code, _ := get("?ids=" + strings.TrimSuffix(strings.Repeat("a.b,", 50), ",")); code != http.StatusOK {
		t.Errorf("50 IDs: %d", code)
	}
	// a server without rules does not answer "none of these", which would read as "no fix"
	bare := New(Config{Store: f.store, Rate: 100000, Now: func() time.Time { return f.clock }})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/checks?ids=ssh.permit-root-login", nil)
	req.Header.Set("Authorization", "Bearer "+f.api)
	rec := httptest.NewRecorder()
	bare.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("without rules: %d", rec.Code)
	}
}

// A host names a built-in control; its titles and severity on every page are the server's rules', not the host's (ADR 0022): those
// of a result indexed now, and those of a row indexed before the server took them from its rules.
func TestBuiltinControlTitlesFromRules(t *testing.T) {
	f := newAPIFixture(t)
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	want := content.Control("kisa-2026", "U-01")
	planted := func(name, scanID string) []byte {
		var doc map[string]any
		if err := json.Unmarshal(fixture(t, name), &doc); err != nil {
			t.Fatal(err)
		}
		for _, c := range doc["controls"].([]any) {
			if c.(map[string]any)["id"] == "U-01" {
				// a changed status, so that the diff lists it
				c.(map[string]any)["title"], c.(map[string]any)["severity"], c.(map[string]any)["status"] = "zzz PLANTED", "low", "PASS"
			}
		}
		doc["scan"].(map[string]any)["id"] = scanID
		raw, _ := json.Marshal(doc)
		return raw
	}
	ingest := token(t, f.store, ScopeIngest, "")
	// db-01's row is indexed by a server without its rules, as rows were before ADR 0022
	if code, out := post(t, f.srv, ingest, planted("db-01.json", "019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f97")); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	f.srv = New(Config{Store: f.store, Rate: 100000, Now: func() time.Time { return f.clock }, Content: content})
	if code, out := post(t, f.srv, ingest, planted("web-01.json", "019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f98")); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	check := func(where, title, severity string) {
		t.Helper()
		if title != want.Title || severity != string(want.Severity) {
			t.Errorf("%s: U-01 is %q %s, want the rule's %q %s", where, title, severity, want.Title, want.Severity)
		}
	}
	found := func(where string, n int) {
		t.Helper()
		if n != 1 {
			t.Errorf("%s: U-01 found %d times", where, n)
		}
	}

	var web01 *HostSummary
	hosts, _, err := f.store.Hosts(context.Background(), HostFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range hosts {
		if hosts[i].Name == "web-01" {
			web01 = &hosts[i]
		}
	}
	if web01 == nil {
		t.Fatal("no web-01")
	}
	var stored struct {
		Controls []ControlRow `json:"controls"`
	}
	f.json(t, "/api/v1/hosts/"+itoa(web01.ID)+"?profile=kisa-2026", &stored)
	n := 0
	for _, c := range stored.Controls {
		if c.ID == "U-01" {
			n++
			check("the host page", c.Title, c.Severity)
		}
	}
	found("the host page", n)
	// indexed with the rules' text: the store's own rows, before a page describes them
	raw, err := f.store.Controls(context.Background(), "kisa-2026")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range raw {
		if c.ID == "U-01" && c.Title == "zzz PLANTED" && c.Severity == "low" {
			t.Errorf("both rows kept the host's text: %+v", c)
		}
	}

	var list struct {
		Controls []ControlSummary `json:"controls"`
	}
	f.json(t, "/api/v1/controls?profile=kisa-2026", &list)
	n = 0
	for _, c := range list.Controls {
		if c.ID == "U-01" {
			n++
			check("the control list", c.Title, c.Severity)
		}
	}
	found("the control list", n)
	var m Matrix
	f.json(t, "/api/v1/matrix?profile=kisa-2026", &m)
	n = 0
	for _, c := range m.Controls {
		if c.ID == "U-01" {
			n++
			check("the matrix", c.Title, c.Severity)
			if c.Area != want.Area {
				t.Errorf("the matrix: U-01's area is %q, want the rule's %q", c.Area, want.Area)
			}
		}
	}
	found("the matrix", n)
	var detail struct {
		Scans []struct{ ID int64 } `json:"scans"`
	}
	f.json(t, "/api/v1/hosts/"+itoa(web01.ID), &detail)
	if len(detail.Scans) < 2 {
		t.Fatalf("scans of web-01: %+v", detail.Scans)
	}
	code, diff := f.get(t, f.api, "/api/v1/diff?old="+itoa(detail.Scans[1].ID)+"&new="+itoa(detail.Scans[0].ID))
	if code != http.StatusOK || bytes.Contains(diff, []byte("PLANTED")) || !bytes.Contains(diff, []byte(want.Title)) {
		t.Errorf("the diff: %d %s", code, diff)
	}
}

// The page of a built-in control counts the failures of its own checks only, on the hosts that fail it, a host once for a check
// it runs with two sets of parameters; a pack's control, whose checks the server does not know, counts every failing check.
func TestControlCheckFailsAreTheControls(t *testing.T) {
	f := newAPIFixture(t)
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	f.srv = New(Config{Store: f.store, Rate: 100000, Now: func() time.Time { return f.clock }, Content: content})
	var doc map[string]any
	if err := json.Unmarshal(fixture(t, "web-01.json"), &doc); err != nil {
		t.Fatal(err)
	}
	u01 := content.Control("kisa-2026", "U-01").Checks
	other := ""
	checks := doc["checks"].([]any)
	for _, c := range checks {
		if c := c.(map[string]any); other == "" && !slices.Contains(u01, c["id"].(string)) {
			c["status"], other = "FAIL", c["id"].(string) // a failing check of another control
		}
	}
	for _, c := range checks {
		if c := c.(map[string]any); c["id"] == "ssh.permit-root-login" {
			variant := maps.Clone(c)
			variant["ref"] = "ssh.permit-root-login#0000abcd"
			doc["checks"] = append(checks, variant)
			break
		}
	}
	doc["scan"].(map[string]any)["id"] = "019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f96"
	raw, _ := json.Marshal(doc)
	ingest := token(t, f.store, ScopeIngest, "")
	if code, out := post(t, f.srv, ingest, raw); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	// web-02 fails U-01 too, but its run of ssh.permit-root-login with U-01's parameters passes: the failing run with other
	// parameters is another control's
	for _, c := range doc["checks"].([]any) {
		if c := c.(map[string]any); c["ref"] == "ssh.permit-root-login" {
			c["status"] = "PASS"
		}
	}
	doc["host"].(map[string]any)["hostname"] = "web-02"
	doc["scan"].(map[string]any)["id"] = "019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f95"
	raw, _ = json.Marshal(doc)
	if code, out := post(t, f.srv, ingest, raw); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	var d struct {
		Control ControlDetail `json:"control"`
	}
	f.json(t, "/api/v1/controls/kisa-2026/U-01", &d)
	if want := map[string]int{"ssh.permit-root-login": 1}; !reflect.DeepEqual(d.Control.CheckFails, want) {
		t.Errorf("checkFails of U-01 = %v, want %v (not %s, another control's)", d.Control.CheckFails, want, other)
	}
	for _, h := range d.Control.Hosts {
		if want := map[bool][]string{true: {"ssh.permit-root-login"}}[h.Host == "web-01"]; !reflect.DeepEqual(h.FailingChecks, want) {
			t.Errorf("failing checks of U-01 on %s (%s) = %v, want %v", h.Host, h.Status, h.FailingChecks, want)
		}
	}
	all, err := f.store.Control(context.Background(), "kisa-2026", "U-01", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]int{"ssh.permit-root-login": 2, other: 2}; !reflect.DeepEqual(all.CheckFails, want) {
		t.Errorf("checkFails without the control's checks = %v, want %v", all.CheckFails, want)
	}
	for _, h := range all.Hosts {
		if h.FailingChecks != nil {
			t.Errorf("failing checks of %s without the control's checks: %v", h.Host, h.FailingChecks)
		}
	}
}

// The matrix keeps the columns of a severity or an area when asked, with each host's status under the same control, as JSON and
// as a sheet.
func TestMatrixColumnsOfASeverityAndArea(t *testing.T) {
	f := newAPIFixture(t)
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	f.srv = New(Config{Store: f.store, Rate: 100000, Now: func() time.Time { return f.clock }, Content: content})
	var all, some Matrix
	f.json(t, "/api/v1/matrix?profile=kisa-2026", &all)
	f.json(t, "/api/v1/matrix?profile=kisa-2026&severity=high&area=accounts", &some)
	if len(some.Controls) == 0 || len(some.Controls) >= len(all.Controls) || len(some.Hosts) == 0 || len(some.Hosts) != len(all.Hosts) {
		t.Fatalf("%d of %d columns, %d of %d hosts", len(some.Controls), len(all.Controls), len(some.Hosts), len(all.Hosts))
	}
	column := map[string]int{}
	for i, c := range all.Controls {
		column[c.ID] = i
	}
	row := map[string]string{}
	for _, h := range all.Hosts {
		row[h.Name] = h.Statuses
	}
	for i := 1; i < len(some.Hosts); i++ {
		if strings.Count(some.Hosts[i-1].Statuses, "F") < strings.Count(some.Hosts[i].Statuses, "F") {
			t.Errorf("%s before %s: the hosts that fail most of the columns kept come first", some.Hosts[i-1].Name, some.Hosts[i].Name)
		}
	}
	for i, c := range some.Controls {
		if c.Severity != "high" || c.Area != "accounts" {
			t.Errorf("column %s: %s %s", c.ID, c.Severity, c.Area)
		}
		for _, h := range some.Hosts {
			if want := row[h.Name][column[c.ID]]; h.Statuses[i] != want {
				t.Errorf("%s on %s: %c, want %c", c.ID, h.Name, h.Statuses[i], want)
			}
		}
	}
	code, sheet := f.get(t, f.api, "/api/v1/matrix?profile=kisa-2026&severity=high&area=accounts&format=csv")
	rows, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(sheet, []byte("\xef\xbb\xbf")))).ReadAll()
	if code != http.StatusOK || err != nil || len(rows) != 1+len(some.Hosts) || len(rows[0]) != 2+len(some.Controls) {
		t.Fatalf("the sheet of the high account controls: %d %v %q", code, err, rows)
	}
	for r, h := range some.Hosts {
		for i := range some.Controls {
			if got, want := rows[1+r][2+i], matrixStatus[h.Statuses[i]]; rows[1+r][0] != h.Name || got != want {
				t.Errorf("sheet row %d (%s) column %d: %q, want %s %q", r, rows[1+r][0], i, got, h.Name, want)
			}
		}
	}
	for _, q := range []string{"severity=critical", "area=network"} {
		if code, _ := f.get(t, f.api, "/api/v1/matrix?"+q); code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, code)
		}
	}
}

// The remediation sheet: a row for each control that fails on a host, the controls in the order to fix them and each control's hosts
// longest failing first, with the control's checks that fail there and how to fix each from the rules (or, when none is one of the
// control's own, all of them), in English or Korean; a host's own text is made text, never a formula.
func TestRemediationCSV(t *testing.T) {
	f := newAPIFixture(t)
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	f.srv = New(Config{Store: f.store, Rate: 100000, Now: func() time.Time { return f.clock }, Content: content})
	ingest := token(t, f.store, ScopeIngest, "")
	again := func(name, host, scan string) {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(fixture(t, name), &doc); err != nil {
			t.Fatal(err)
		}
		doc["host"].(map[string]any)["hostname"] = host
		doc["scan"].(map[string]any)["id"] = scan
		raw, _ := json.Marshal(doc)
		f.clock = f.clock.Add(time.Hour)
		if code, out := post(t, f.srv, ingest, raw); code != http.StatusCreated {
			t.Fatalf("%d %v", code, out)
		}
	}
	again("web-01.json", "=web-02", "019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f94")
	// U-08 (medium) then fails on three hosts and U-01 (high) on two: the same weight, the more hosts first
	again("db-01.json", "db-02", "019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f93")
	again("db-01.json", "db-03", "019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f92")
	read := func(path string) [][]string {
		t.Helper()
		code, body := f.get(t, f.api, path)
		rows, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")))).ReadAll()
		if code != http.StatusOK || err != nil {
			t.Fatalf("%s: %d %v %s", path, code, err, body)
		}
		return rows
	}
	fixes := func(ko bool, ids ...string) string {
		var out []string
		for _, id := range ids {
			fix := content.Checks[id].Remediation
			if ko {
				fix = content.Checks[id].RemediationKo
			}
			out = append(out, id+": "+strings.TrimSpace(fix))
		}
		return strings.Join(out, "\n")
	}
	var u08checks []string
	for _, ref := range content.ControlRefs("kisa-2026", "U-08") {
		if strings.TrimSpace(content.Checks[engine.CheckIDOf(ref)].Remediation) != "" {
			u08checks = append(u08checks, engine.CheckIDOf(ref))
		}
	}
	u01, u08 := content.Control("kisa-2026", "U-01"), content.Control("kisa-2026", "U-08")
	ssh := "ssh.permit-root-login"
	want := [][]string{
		{"profile", "control", "title", "severity", "host", "failing_checks", "how_to_fix"},
		// the fixture's failing check of U-08 is not one the rules map to it: all its checks' fixes
		{"kisa-2026", "U-08", u08.Title, "medium", "db-01", "", fixes(false, u08checks...)},
		{"kisa-2026", "U-08", u08.Title, "medium", "db-02", "", fixes(false, u08checks...)},
		{"kisa-2026", "U-08", u08.Title, "medium", "db-03", "", fixes(false, u08checks...)},
		{"kisa-2026", "U-01", u01.Title, "high", "web-01", ssh, fixes(false, ssh)},
		{"kisa-2026", "U-01", u01.Title, "high", "'=web-02", ssh, fixes(false, ssh)},
	}
	rows := read("/api/v1/remediation?format=csv&profile=kisa-2026")
	var since []string
	for i := range rows {
		since = append(since, rows[i][5])
		rows[i] = slices.Delete(rows[i], 5, 6)
	}
	if !reflect.DeepEqual(rows, want) {
		t.Errorf("rows = %q\nwant %q", rows, want)
	}
	if since[0] != "failing_since" || since[1] == "" || since[1] > since[2] || since[4] > since[5] {
		t.Errorf("failing since, longest first within a control: %q", since)
	}
	ko := read("/api/v1/remediation?format=csv&profile=kisa-2026&lang=ko&severity=high")
	if len(ko) != 3 || ko[1][1] != "U-01" || ko[1][2] != u01.TitleKo || ko[1][7] != fixes(true, ssh) {
		t.Errorf("the high controls in Korean = %q", ko)
	}
	for _, path := range []string{"/api/v1/remediation", "/api/v1/remediation?format=csv&severity=critical", "/api/v1/remediation?format=csv&area=network"} {
		if code, _ := f.get(t, f.api, path); code != http.StatusBadRequest {
			t.Errorf("%s: %d", path, code)
		}
	}
}
