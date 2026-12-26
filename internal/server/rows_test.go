package server

import (
	"bytes"
	"context"
	"database/sql/driver"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/output"
)

// panicRows panics when it is read, as the code that reads it could.
type panicRows struct{ driver.Rows }

func (panicRows) Next([]driver.Value) error { panic("s3cret") }

// panicIn makes the nth query from now on panic while its rows are read, and returns how many queries there were since.
func (w *watchedDB) panicIn(n int) (queries *int) {
	queries = new(int)
	w.rows = func(rs driver.Rows) driver.Rows {
		if *queries++; *queries == n {
			return panicRows{rs}
		}
		return rs
	}
	return queries
}

// After a panic between a query and the end of its rows the connection, the only one, is free again: net/http goes on after a request
// that panicked, and Background after its work. Every query of the pages and of the other work that reads many rows panics once.
// Nothing here ends a context, which would close the rows too, some time later.
func TestAPanicGivesTheConnectionBack(t *testing.T) {
	t.Parallel()
	doc := bytes.ReplaceAll(fixture(t, "db-01.json"), []byte("019a43c2-0000-7000-8000-000000000002"), []byte("019a43c2-0000-7000-8000-000000000009"))
	res, err := output.ReadResult(bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	works := map[string]func(ctx context.Context, f *apiFixture){
		"verify":                 func(ctx context.Context, f *apiFixture) { _, _ = f.store.VerifySignatures(ctx) },
		"verify the waivers":     func(ctx context.Context, f *apiFixture) { _, _, _ = f.store.VerifyWaivers(ctx) },
		"verify the audit chain": func(ctx context.Context, f *apiFixture) { _, _, _ = f.store.VerifyAudit(ctx) },
		"read the trend":         func(ctx context.Context, f *apiFixture) { _ = f.store.ReadTrendScans(ctx) },
		"a signed result": func(ctx context.Context, f *apiFixture) {
			_, _ = f.store.IngestScan(ctx, &Credential{ID: 1, Scope: ScopeIngest}, res, doc, "test", WithSignature("key", "signature"))
		},
	}
	for _, path := range []string{
		"session", "profiles", "overview", "trend", "hosts", "hosts?format=csv", "labels", "matrix", "controls", "remediation?format=csv", "controls/kisa-2026/U-01",
		"hosts/1", "hosts/1/agent", "scans/1", "diff?old=1&new=2", "waivers",
	} {
		works[path] = func(ctx context.Context, f *apiFixture) {
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/"+path, nil)
			req.Header.Set("Authorization", "Bearer "+f.api)
			rec := httptest.NewRecorder()
			f.srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
			}
		}
	}
	for name, work := range works {
		t.Run(name, func(t *testing.T) {
			f := newAPIFixture(t)
			w, _ := watch(t, f.store)
			for n := 1; ; n++ {
				queries := w.panicIn(n)
				panicked := func() (what any) {
					defer func() { what = recover() }()
					work(context.WithoutCancel(t.Context()), f)
					return nil
				}()
				if *queries < n {
					if n == 1 || panicked != nil {
						t.Errorf("%d queries, then the panic %v", *queries, panicked)
					}
					return
				}
				if f.store.db.Stats().InUse > 0 {
					t.Errorf("a panic in query %d of %d keeps the connection", n, *queries)
					f = newAPIFixture(t)
					w, _ = watch(t, f.store)
				}
			}
		})
	}
}

// A panic over one scan, wherever it is, is reported as that, with its place and not what it said. The other scans are still checked, and it
// makes no finding of them: neither of an earlier one of the same host, nor of one from before the host had the ID that the scan says.
func TestVerifyGoesOnAfterAPanic(t *testing.T) {
	f := newAPIFixture(t)
	ingest := token(t, f.store, ScopeIngest, "")
	for i, hostID := range []string{"", "late"} {
		doc := bytes.ReplaceAll(hostDoc(t, "late", "late-"+strconv.Itoa(i), i), []byte(`"hostId":"id-late"`), []byte(`"hostId":"`+hostID+`"`))
		if code, out := post(t, f.srv, ingest, bytes.ReplaceAll(doc, []byte(`"hostId":"",`), nil)); code != http.StatusCreated {
			t.Fatal(code, out)
		}
		f.clock = f.clock.Add(time.Hour)
	}
	const changed = 3 // the only scan of its host
	if _, err := f.store.db.Exec(`UPDATE scan_controls SET status = 'MANUAL' WHERE scan_row = ?`, changed); err != nil {
		t.Fatal(err)
	}
	w, _ := watch(t, f.store)
	places := map[int64]map[string]bool{} // of the panics, by scan
	for n := 1; ; n++ {
		queries := w.panicIn(n)
		rep, stopped := f.store.VerifySignatures(t.Context())
		if *queries < n {
			if !slices.Equal(rep.Derived, []int64{changed}) || len(rep.Panicked) != 0 || rep.PanickedAt != "" || stopped != nil {
				t.Errorf("without a panic: %+v", rep)
			}
			break
		}
		if stopped != nil { // in a query about all scans
			if !strings.HasPrefix(stopped.Error(), "the check panicked: this is a bug of vmsctl, please report it (at server.panicRows.Next rows_test.go:") {
				t.Errorf("query %d: %v", n, stopped)
			}
			continue
		}
		if len(rep.Panicked) != 1 {
			t.Fatalf("query %d: %+v, want one scan in Panicked", n, rep)
		}
		id := rep.Panicked[0]
		want := []int64{changed}
		if id == changed {
			want = nil
		}
		var undecided []int64
		if id == 5 && strings.Contains(rep.PanickedAt, "server.storedDoc ") { // before it was known what ID the document says
			undecided = []int64{4}
		}
		if !slices.Equal(rep.Derived, want) || !slices.Equal(rep.Undecided, undecided) || len(rep.Mismatched)+len(rep.Unrecorded)+len(rep.NoHost)+len(rep.Mistyped)+len(rep.Hosts) != 0 || rep.Unsigned != 5 || rep.OK() {
			t.Errorf("a panic over scan %d: %+v, want %v in Derived", id, rep, want)
		}
		if !strings.HasPrefix(rep.PanickedAt, "server.panicRows.Next rows_test.go:") || !strings.Contains(rep.PanickedAt, " maintain.go:") || strings.Contains(rep.PanickedAt, "s3cret") {
			t.Errorf("at %q", rep.PanickedAt)
		}
		if places[id] == nil {
			places[id] = map[string]bool{}
		}
		places[id][rep.PanickedAt] = true
	}
	for id := int64(1); id <= 5; id++ {
		want := 8 // the document, four queries of the facts, the controls, the checks and the profiles
		if id == changed {
			want = 6 // the controls differ: the rest is not read
		}
		if len(places[id]) != want {
			t.Errorf("scan %d: panics at %v", id, places[id])
		}
	}
}

// A panic of the driver as it starts a query loses the connection for good. No check of "server verify" waits for it then: each ends with an
// error that says where the panic was and not what it said, and keeps what it found, and so does what comes after it.
func TestVerifyEndsWhenTheConnectionIsLost(t *testing.T) {
	checks := map[string]func(*Store) (panicked []int64, err error){
		"audit": func(s *Store) ([]int64, error) { _, _, err := s.VerifyAudit(t.Context()); return nil, err },
		"signatures": func(s *Store) ([]int64, error) {
			rep, err := s.VerifySignatures(t.Context())
			return rep.Panicked, err
		},
		"waivers": func(s *Store) ([]int64, error) { _, _, err := s.VerifyWaivers(t.Context()); return nil, err },
	}
	f := newAPIFixture(t)
	for name, check := range checks {
		t.Run(name, func(t *testing.T) {
			scans := map[int64]bool{}
			for n := 1; ; n++ {
				path := filepath.Join(t.TempDir(), "s.db") // each panic takes the store with it
				if err := f.store.Backup(t.Context(), path); err != nil {
					t.Fatal(err)
				}
				store, err := OpenStore(path)
				if err != nil {
					t.Fatal(err)
				}
				defer store.Close()
				w, _ := watch(t, store)
				left := n
				w.after = func() {
					if left--; left == 0 {
						panic("s3cret")
					}
				}
				type result struct {
					panicked  []int64
					err, next error
				}
				done := make(chan result, 1)
				go func() {
					var r result
					r.panicked, r.err = check(store)
					w.after = func() {}
					_, _, r.next = store.VerifyWaivers(t.Context())
					done <- r
				}()
				var r result
				select {
				case r = <-done:
				case <-time.After(10 * time.Second):
					t.Fatalf("query %d: the check waits", n)
				}
				if left > 0 {
					if n == 1 || r.err != nil || r.next != nil {
						t.Errorf("without a panic, after %d queries: %v, %v", n-1, r.err, r.next)
					}
					break
				}
				if r.err == nil || !strings.HasPrefix(r.err.Error(), "the check panicked and lost the connection to the database: this is a bug of vmsctl, please report it (at server.") ||
					strings.Contains(r.err.Error(), "s3cret") || r.next == nil {
					t.Errorf("query %d: %v, then %v", n, r.err, r.next)
				}
				for _, id := range r.panicked {
					scans[id] = true
				}
			}
			if name == "signatures" && len(scans) != 3 {
				t.Errorf("panics over the scans %v, want each of 3", scans)
			}
		})
	}
}
