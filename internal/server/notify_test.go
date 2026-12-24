package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type hookSink struct {
	mu     sync.Mutex
	events []Event
	status int
	sigs   []string
	bodies [][]byte
}

func (h *hookSink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.status != 0 && h.status != 200 {
		w.WriteHeader(h.status)
		return
	}
	var ev Event
	if err := json.Unmarshal(body, &ev); err == nil {
		h.events = append(h.events, ev)
	}
	h.sigs = append(h.sigs, r.Header.Get(HeaderWebhookSignature))
	h.bodies = append(h.bodies, body)
}

func (h *hookSink) take() []Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := h.events
	h.events = nil
	return out
}

func TestNotifierReportsRegressionsAndSilentHostsOnce(t *testing.T) {
	sink := &hookSink{}
	ts := httptest.NewServer(sink)
	defer ts.Close()

	f := &apiFixture{clock: testNow}
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	f.store = store
	store.now = func() time.Time { return f.clock }
	f.srv = New(Config{Store: store, Rate: 100000, Now: func() time.Time { return f.clock }})
	ingest := token(t, store, ScopeIngest, "")

	secret := []byte("s3cret")
	n := &Notifier{Store: store, Hook: &Webhook{URL: ts.URL, Secret: secret}, StaleAfter: 7 * 24 * time.Hour, PublicURL: "https://vmsctl.example.org:8443/"}
	ctx := context.Background()
	if err := n.Tick(ctx); err != nil { // an empty database: the cursor is set
		t.Fatal(err)
	}
	for _, name := range []string{"web-01-old.json", "web-01.json", "db-01.json"} {
		if code, out := post(t, f.srv, ingest, fixture(t, name)); code != http.StatusCreated {
			t.Fatalf("%s: %d %v", name, code, out)
		}
		f.clock = f.clock.Add(time.Hour)
	}
	// A webhook that is down gets the event when it is back: the cursor stays where it was.
	sink.mu.Lock()
	sink.status = 500
	sink.mu.Unlock()
	if err := n.Tick(ctx); err == nil {
		t.Fatal("a failing webhook was not reported")
	}
	sink.mu.Lock()
	sink.status = 0
	sink.mu.Unlock()
	if err := n.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	evs := sink.take()
	if len(evs) != 1 || evs[0].Event != "regression" || evs[0].Host != "web-01" || len(evs[0].Regressed) == 0 {
		t.Fatalf("events = %+v", evs)
	}
	if !strings.Contains(evs[0].Text, "web-01") || strings.Contains(string(sink.bodies[0]), "evidence") {
		t.Errorf("text %q, body %s", evs[0].Text, sink.bodies[0])
	}
	// the host list searched for its name (a row ID can go to another host after a delete), also at the end of the text
	link := "https://vmsctl.example.org:8443/#/hosts?q=web-01"
	if evs[0].URL != link || !strings.HasSuffix(evs[0].Text, " "+link) {
		t.Errorf("url %q, text %q; want %s", evs[0].URL, evs[0].Text, link)
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(sink.bodies[0])
	if want := "sha256=" + hex.EncodeToString(mac.Sum(nil)); sink.sigs[0] != want {
		t.Errorf("signature %q, want %q", sink.sigs[0], want)
	}
	// Nothing is reported twice.
	if err := n.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if evs := sink.take(); len(evs) != 0 {
		t.Errorf("reported again: %+v", evs)
	}

	// Silent hosts: once per latest scan.
	f.clock = f.clock.Add(8 * 24 * time.Hour)
	sink.mu.Lock()
	sink.status = 503
	sink.mu.Unlock()
	if err := n.Tick(ctx); err == nil || !strings.Contains(err.Error(), "503") || strings.Contains(err.Error(), ts.URL) {
		t.Errorf("a failing webhook: %v", err)
	}
	sink.mu.Lock()
	sink.status = 0
	sink.mu.Unlock()
	if err := n.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	evs = sink.take()
	if len(evs) != 2 {
		t.Fatalf("silent: %+v", evs)
	}
	for _, e := range evs {
		if e.Event != "stale" || e.LastScan == "" || e.URL != "https://vmsctl.example.org:8443/#/hosts?q="+e.Host || !strings.HasSuffix(e.Text, " "+e.URL) {
			t.Errorf("event %+v", e)
		}
	}
	if err := n.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if evs := sink.take(); len(evs) != 0 {
		t.Errorf("silent hosts reported again: %+v", evs)
	}
}

func TestValidateWebhookURL(t *testing.T) {
	for url, ok := range map[string]bool{
		"https://hooks.example.com/x":   true,
		"http://127.0.0.1:9000/x":       true,
		"http://localhost:9000/x":       true,
		"http://hooks.example.com/x":    false,
		"https://user:pw@example.com/x": false,
		"ftp://example.com/x":           false,
		"not a url":                     false,
		"https:///path":                 false,
	} {
		if err := ValidateWebhookURL(url); (err == nil) != ok {
			t.Errorf("%q: %v", url, err)
		}
	}
}

// Enabling the webhook reports no history, not even the hosts that are silent already; an event the
// webhook refuses for good does not hold back the ones after it; a scan that reuses a deleted row's ID
// is still seen.
func TestNotifierBaselineRejectionAndReusedRows(t *testing.T) {
	sink := &hookSink{}
	ts := httptest.NewServer(sink)
	defer ts.Close()
	f := newAPIFixture(t) // three scans an hour apart, then the clock moves
	ingest := token(t, f.store, ScopeIngest, "")
	f.store.now = func() time.Time { return f.clock }
	n := &Notifier{Store: f.store, Hook: &Webhook{URL: ts.URL}, StaleAfter: 24 * time.Hour}
	ctx := context.Background()

	f.clock = f.clock.Add(10 * 24 * time.Hour) // every host is silent when the webhook is first enabled
	if err := n.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if evs := sink.take(); len(evs) != 0 {
		t.Errorf("history was reported: %+v", evs)
	}

	// The newest scan is deleted with its host, and a new scan comes after it (it took its row before migration
	// 0011, ADR 0024): it is still looked at.
	ingestAt(t, f, ingest, 1, f.clock) // web-01, after the old state
	if err := n.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	sink.take()
	var id int64
	if err := f.store.db.QueryRow(`SELECT MAX(id) FROM scans`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	var host int64
	if err := f.store.db.QueryRow(`SELECT host_row FROM scans WHERE id = ?`, id).Scan(&host); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.DeleteHost(ctx, host); err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(time.Hour)
	for _, name := range []string{"web-01-old.json", "web-01.json"} {
		if code, out := post(t, f.srv, ingest, fixture(t, name)); code != http.StatusCreated {
			t.Fatalf("%s: %d %v", name, code, out)
		}
		f.clock = f.clock.Add(time.Hour)
	}
	// A webhook that refuses the event for good (400) is not asked again, and the next tick is quiet.
	sink.mu.Lock()
	sink.status = 400
	sink.mu.Unlock()
	if err := n.Tick(ctx); err != nil {
		t.Fatalf("a refused event wedged the notifier: %v", err)
	}
	sink.mu.Lock()
	sink.status = 0
	sink.mu.Unlock()
	if err := n.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	for _, e := range sink.take() {
		if e.Event == "regression" {
			t.Errorf("a refused event was sent again: %+v", e)
		}
	}
}

func TestNotifierTextLanguage(t *testing.T) {
	for _, tc := range []struct {
		lang, regression, stale string
	}{
		{"", "vmsctl: web-01 got worse: 2 control(s) now fail (U-01, U-02)", "vmsctl: web-01 has not reported since 2026-11-01"},
		{"en", "vmsctl: web-01 got worse: 2 control(s) now fail (U-01, U-02)", "vmsctl: web-01 has not reported since 2026-11-01"},
		{"ko", "vmsctl: 호스트 web-01에서 점검 항목 2개가 새로 실패했습니다 (U-01, U-02)", "vmsctl: 호스트 web-01의 결과가 2026-11-01 이후 오지 않습니다"},
	} {
		n := &Notifier{Lang: tc.lang}
		if got := n.regressionText("web-01", 2, "U-01, U-02"); got != tc.regression {
			t.Errorf("lang %q regression = %q, want %q", tc.lang, got, tc.regression)
		}
		if got := n.staleText("web-01", "2026-11-01"); got != tc.stale {
			t.Errorf("lang %q stale = %q, want %q", tc.lang, got, tc.stale)
		}
	}
}

func TestValidatePublicURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://vmsctl.example.org:8443": true, "http://10.0.0.5:8443/": true,
		"https://example.org/vmsctl": false, "ftp://example.org": false, "https://": false, "https://u:p@example.org": false,
		"https://example.org/?a=b": false, "https://example.org/?": false, "https://example.org/#": false, "https://example.org/#/hosts": false,
		"https://example.org/a b": false, "example.org": false,
	} {
		if err := ValidatePublicURL(raw); (err == nil) != ok {
			t.Errorf("%s: %v, want ok=%v", raw, err, ok)
		}
	}
}

// An event links to the host list, or the image list, searched for the name; nothing without a public URL.
func TestEventLink(t *testing.T) {
	n := &Notifier{PublicURL: "https://vmsctl.example.org:8443/"}
	ev := Event{Host: "ghcr.io/acme/web:1.4"}
	n.setText(&ev, hostPage(kindImage, ev.Host), "vmsctl: ghcr.io/acme/web:1.4 got worse")
	if want := "https://vmsctl.example.org:8443/#/images?q=ghcr.io%2Facme%2Fweb%3A1.4"; ev.URL != want || ev.Text != "vmsctl: ghcr.io/acme/web:1.4 got worse "+want {
		t.Errorf("url %q, text %q", ev.URL, ev.Text)
	}
	plain := Event{Host: "web-01"}
	(&Notifier{}).setText(&plain, hostPage(kindHost, plain.Host), "text")
	if plain.URL != "" || plain.Text != "text" {
		t.Errorf("without a public URL: %+v", plain)
	}
}

// panicTransport panics, with the URL and the body it was to send, for the requests that on picks, and passes the others on.
type panicTransport struct{ on func(body string) bool }

func (p panicTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	if p.on(string(body)) {
		panic(r.URL.String() + string(body))
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return http.DefaultTransport.RoundTrip(r)
}

// A panic in a tick does not end the server: it is logged with its place, not with what it said, the database can be used, and the event is
// sent by a later tick. What was sent before it is not sent again.
func TestNotifierGoesOnAfterAPanic(t *testing.T) {
	sink := &hookSink{}
	ts := httptest.NewServer(sink)
	defer ts.Close()
	f := newAPIFixture(t)
	ingest := token(t, f.store, ScopeIngest, "")
	for _, name := range []string{"web-01-old.json", "web-01.json"} { // web-02 gets worse too, after web-01
		if code, out := post(t, f.srv, ingest, bytes.ReplaceAll(fixture(t, name), []byte("web-01"), []byte("web-02"))); code != http.StatusCreated {
			t.Fatalf("%s: %d %v", name, code, out)
		}
		f.clock = f.clock.Add(time.Hour)
	}
	var panics atomic.Int32
	hook := &Webhook{URL: ts.URL + "/s3cret", Client: &http.Client{Transport: panicTransport{func(body string) bool {
		return strings.Contains(body, "web-02") && panics.Add(1) <= 5
	}}}}
	var logs bytes.Buffer
	n := &Notifier{Store: f.store, Hook: hook, Logger: slog.New(slog.NewTextHandler(&logs, nil)), Lost: func(err error) { t.Error(err) }}
	if err := f.store.setState(t.Context(), "scan-cursor", cursor("", 0)); err != nil { // everything is new
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.Run(ctx, time.Millisecond)
	}()
	var sent []string
	for deadline := time.Now().Add(30 * time.Second); !slices.Contains(sent, "regression web-02") && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		for _, ev := range sink.take() {
			sent = append(sent, ev.Event+" "+ev.Host)
		}
	}
	cancel()
	<-done
	if want := []string{"regression web-01", "regression web-02"}; !slices.Equal(sent, want) {
		t.Errorf("sent %q, want %q", sent, want)
	}
	log := logs.String()
	if n := strings.Count(log, `level=ERROR msg="background work panicked: this is a bug of vmsctl, please report it" work=webhook at="server.panicTransport.RoundTrip`); n != 5 ||
		!strings.Contains(log, "server.(*Webhook).Send notify.go:") {
		t.Errorf("the log says %d times where the panic was, want 5: %s", n, log)
	}
	if strings.Contains(log, "s3cret") || strings.Contains(log, "web-0") {
		t.Errorf("the log has what the panic said: %s", log)
	}
}
