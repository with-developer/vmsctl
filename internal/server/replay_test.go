package server

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/signing"
)

// signer sends the signed results of a host, web-01 unless another one is set.
type signer struct {
	f           *apiFixture
	tok, key    string
	host        string
	base        time.Time // the start of a scan is given as the seconds after it
	unsigned    bool
	lastRefusal string
}

func newSigner(t *testing.T, f *apiFixture) *signer {
	t.Helper()
	key := filepath.Join(t.TempDir(), "k")
	if _, err := signing.Generate(key); err != nil {
		t.Fatal(err)
	}
	return &signer{f: f, tok: token(t, f.store, ScopeIngest, ""), key: key, host: "web-01", base: f.clock}
}

// doc is the result of a scan that started a number of seconds after the base.
func (s *signer) doc(t *testing.T, id string, start int, of profileStatuses) []byte {
	t.Helper()
	raw := string(scanDoc(t, s.host, id, of))
	at := s.base.Add(time.Duration(start) * time.Second).UTC().Format(time.RFC3339)
	out := strings.Replace(raw, `"startedAt":"2026-11-02T12:00:00Z"`, `"startedAt":"`+at+`"`, 1)
	if out == raw && at != "2026-11-02T12:00:00Z" {
		t.Fatal("the start time of the fixture is not where it was")
	}
	return []byte(out)
}

func (s *signer) send(t *testing.T, doc []byte) int {
	t.Helper()
	key, sig := "", ""
	if !s.unsigned {
		key, sig = signedDoc(t, s.key, doc)
	}
	code, out := postSigned(t, s.f, s.tok, doc, key, sig)
	s.lastRefusal, _ = out["error"].(string)
	return code
}

// #764: two signed scans with other profiles at the same time are both accepted, whichever comes first.
func TestSignedScansOfTwoProfilesAtTheSameTime(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second int // when each started
	}{
		{"in the same second", 100, 100},
		{"the second one started later", 100, 130},
		{"the second one started earlier and took longer", 130, 100},
		{"nearly an hour earlier", 3700, 101},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := emptyFixture(t)
			s := newSigner(t, f)
			f.clock = f.clock.Add(2 * time.Hour)
			if code := s.send(t, s.doc(t, "a", tc.first, profileStatuses{kisa: {"U-01": "FAIL"}})); code != http.StatusCreated {
				t.Fatalf("the first: %d %s", code, s.lastRefusal)
			}
			if code := s.send(t, s.doc(t, "b", tc.second, profileStatuses{essentials: {"ES-01": "FAIL"}})); code != http.StatusCreated {
				t.Fatalf("the second: %d %s", code, s.lastRefusal)
			}
			var h HostDetail
			f.json(t, "/api/v1/hosts/1?profile=all", &h)
			if len(h.Results) != 2 || len(h.Scans) != 2 {
				t.Errorf("the host has %d results of %d scans", len(h.Results), len(h.Scans))
			}
			if rep, err := f.store.VerifySignatures(t.Context()); err != nil || !rep.OK() || rep.Signed != 2 {
				t.Errorf("verify: %+v %v", rep, err)
			}
		})
	}
}

// What a signed result has to be newer than. kisa started at 1000 and essentials at 2000; the host's scan with both at 500.
func TestSignedResultsDoNotGoBackInAProfile(t *testing.T) {
	const same, none, overlap = "latest scan with the same profile (", "latest scan, as it has no control of any profile (", "more than an hour before"
	one := func(profile string) profileStatuses { return profileStatuses{profile: {"C-1": "PASS"}} }
	two := profileStatuses{kisa: {"C-1": "PASS"}, essentials: {"C-1": "PASS"}}
	for _, tc := range []struct {
		name  string
		start int
		of    profileStatuses
		want  string // "" is accepted
	}{
		{"older than its profile", 999, one(kisa), same},
		{"in the second of its profile", 1000, one(kisa), same},
		{"between the two", 1001, one(kisa), ""},
		{"between the two, of the newer profile", 1001, one(essentials), same},
		{"of both, newer than one of them", 1500, two, same},
		{"of both, in the second of the newer one", 2000, two, same},
		{"of both, newer than both", 2001, two, ""},
		{"of a profile the host never had", 10, one("x-pack"), ""},
		{"of a profile the host never had, long ago", 2000 - 3601, one("x-pack"), overlap},
		{"of no profile, newer than one of them", 1500, profileStatuses{}, none},
		{"of no profile, newer than both", 2001, profileStatuses{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := emptyFixture(t)
			s := newSigner(t, f)
			f.clock = f.clock.Add(2 * time.Hour)
			for i, doc := range [][]byte{s.doc(t, "both", 500, two), s.doc(t, "k", 1000, one(kisa)), s.doc(t, "e", 2000, one(essentials))} {
				if code := s.send(t, doc); code != http.StatusCreated {
					t.Fatalf("%d: %d %s", i, code, s.lastRefusal)
				}
			}
			doc := s.doc(t, "new", tc.start, tc.of)
			if _, ok := tc.of["x-pack"]; ok {
				doc = []byte(strings.Replace(string(doc), `"scan":{`, `"scan":{"packs":[{"name":"p","version":"1","digest":"sha256:`+strings.Repeat("b", 64)+`"}],`, 1))
			}
			code := s.send(t, doc)
			if tc.want == "" && code != http.StatusCreated || tc.want != "" && (code != http.StatusConflict || !strings.Contains(s.lastRefusal, tc.want)) {
				t.Errorf("%d %q, want %q", code, s.lastRefusal, tc.want)
			}
		})
	}
}

// A scan without a control is of no profile: whatever comes after it is newer, so that it cannot come back once it is pruned.
func TestSignedResultWithoutAControlIsNotOvertaken(t *testing.T) {
	f := emptyFixture(t)
	s := newSigner(t, f)
	for _, tc := range []struct {
		id    string
		start int
		of    profileStatuses
		want  int
	}{
		{"k", 10, profileStatuses{kisa: {"U-01": "PASS"}}, http.StatusCreated},
		{"none", 20, profileStatuses{}, http.StatusCreated},
		{"late", 19, profileStatuses{essentials: {"ES-01": "PASS"}}, http.StatusConflict},
		{"next", 21, profileStatuses{essentials: {"ES-01": "PASS"}}, http.StatusCreated},
	} {
		if code := s.send(t, s.doc(t, tc.id, tc.start, tc.of)); code != tc.want {
			t.Errorf("%s: %d %s", tc.id, code, s.lastRefusal)
		}
		if tc.want == http.StatusConflict && !strings.Contains(s.lastRefusal, "latest scan, which has no control of any profile (") {
			t.Errorf("%s: %s", tc.id, s.lastRefusal)
		}
	}
}

// Whatever a host sends in whatever order, and whatever is pruned or deleted with its profile in between, a result that was received once
// and is not stored any more is never accepted again, and no profile goes back to an older result.
func TestSignedResultsAreNeverReplayed(t *testing.T) {
	t.Parallel()
	seeds := 40
	if testing.Short() {
		seeds = 5
	}
	var mu sync.Mutex
	seen := map[string]int{} // in all worlds together
	t.Cleanup(func() {       // after the worlds, which run beside each other
		for _, what := range []string{"accepted", "accepted out of order", "refused", "pruned", "deleted", "replay of a pruned one", "replay of a deleted one", "retry"} {
			if seen[what] == 0 {
				t.Errorf("the test never had: %s", what)
			}
		}
		t.Log(seen)
	})
	for seed := range seeds {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			here := map[string]int{}
			defer func() {
				mu.Lock()
				defer mu.Unlock()
				for what, n := range here {
					seen[what] += n
				}
			}()
			replayWorld(t, rand.New(rand.NewPCG(uint64(seed), 764)), here)
		})
	}
}

// replayWorld has a host send results with some of three profiles, and somebody send them again.
func replayWorld(t *testing.T, rnd *rand.Rand, seen map[string]int) {
	f := emptyFixture(t)
	s := newSigner(t, f)
	all := []string{kisa, essentials, "x-pack"}
	type sent struct {
		doc      []byte
		id       string
		start    int
		profiles []string
		deleted  bool // the results of one of its profiles were deleted after it was received
	}
	var accepted []sent
	stored := func(id string) bool {
		var n int
		if err := f.store.db.QueryRow(`SELECT count(*) FROM scans WHERE scan_id = ?`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n > 0
	}
	newest := map[string]int{} // profile → the start of its latest accepted result
	latest := 0
	for i := range 60 {
		f.clock = f.clock.Add(time.Duration(rnd.IntN(600)) * time.Second)
		now := int(f.clock.Sub(s.base).Seconds())
		switch {
		case rnd.IntN(10) < 1:
			if profile := deleteSome(t, f, rnd, all); profile != "" {
				seen["deleted"]++
				for i := range accepted {
					accepted[i].deleted = accepted[i].deleted || slices.Contains(accepted[i].profiles, profile)
				}
			}
		case rnd.IntN(10) < 2:
			n, err := f.store.Prune(t.Context(), time.Duration(1+rnd.IntN(3600))*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			seen["pruned"] += n
		case len(accepted) > 0 && rnd.IntN(10) < 5:
			old := accepted[rnd.IntN(len(accepted))]
			was := stored(old.id)
			switch code := s.send(t, old.doc); {
			case was && code == http.StatusOK:
				seen["retry"]++
			case !was && code == http.StatusConflict && old.deleted:
				seen["replay of a deleted one"]++
			case !was && code == http.StatusConflict:
				seen["replay of a pruned one"]++
			default:
				t.Fatalf("step %d: %s (%v, started %d) was sent again: %d %s", i, old.id, old.profiles, old.start, code, s.lastRefusal)
			}
		default:
			next := sent{id: fmt.Sprintf("s-%d", i), start: max(1, now-rnd.IntN(900))}
			of := profileStatuses{}
			for _, p := range all {
				if rnd.IntN(5) < 2 { // none at all now and then
					of[p] = map[string]string{"C-1": "FAIL"}
					next.profiles = append(next.profiles, p)
				}
			}
			doc := string(s.doc(t, next.id, next.start, of))
			next.doc = []byte(strings.Replace(doc, `"scan":{`, `"scan":{"packs":[{"name":"p","version":"1","digest":"sha256:`+strings.Repeat("b", 64)+`"}],`, 1))
			switch code := s.send(t, next.doc); code {
			case http.StatusCreated:
				for _, p := range next.profiles {
					if next.start <= newest[p] {
						t.Fatalf("step %d: %s goes back from %d to %d", i, p, newest[p], next.start)
					}
					newest[p] = next.start
				}
				seen["accepted"]++
				if next.start <= latest {
					seen["accepted out of order"]++
				}
				latest = max(latest, next.start)
				accepted = append(accepted, next)
			case http.StatusConflict:
				seen["refused"]++
			default:
				t.Fatalf("step %d: %d %s", i, code, s.lastRefusal)
			}
		}
	}
	if rep, err := f.store.VerifySignatures(t.Context()); err != nil || !rep.OK() {
		t.Errorf("verify: %+v %v", rep, err)
	}
}

// A stored start time that cannot be read refuses the next signed result: what it is compared with is not known.
func TestSignedResultBesideAnUnreadableStartTime(t *testing.T) {
	f := emptyFixture(t)
	s := newSigner(t, f)
	if code := s.send(t, s.doc(t, "a", 1, profileStatuses{kisa: {"U-01": "PASS"}})); code != http.StatusCreated {
		t.Fatal(code)
	}
	if _, err := f.store.db.Exec(`UPDATE scans SET started_at = 'yesterday'`); err != nil {
		t.Fatal(err)
	}
	if code := s.send(t, s.doc(t, "b", 2, profileStatuses{essentials: {"ES-01": "PASS"}})); code != http.StatusConflict || !strings.Contains(s.lastRefusal, "unreadable") {
		t.Errorf("%d %s", code, s.lastRefusal)
	}
}
