package server

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const site = "https://vmsctl.example.org"

// send sends a request as a page of the server's own site would, with a token or a session (or neither), and edit's changes.
func (f *apiFixture) send(method, path, body string, tok string, session *http.Cookie, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = "vmsctl.example.org"
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if session != nil {
		req.AddCookie(session)
		req.Header.Set("Origin", site)
	}
	for _, e := range edit {
		e(req)
	}
	rec := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func (f *apiFixture) session(t *testing.T, tok string) *http.Cookie {
	t.Helper()
	rec, c := login(t, f, tok)
	if c == nil {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	return c
}

func (f *apiFixture) credential(t *testing.T, scope, name, bound string, life time.Duration, opts ...CredentialOption) (string, int64) {
	t.Helper()
	tok, id, err := f.store.CreateCredential(t.Context(), scope, name, bound, life, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return tok, id
}

// Every kind of credential on every path of the API: what it may do, and nothing else. A path that is not in the table fails.
func TestWhoMayDoWhat(t *testing.T) {
	const (
		open     = "open"     // no credential in the request's headers: signing in (the token is in the body) and out
		ingest   = "ingest"   // send results, as an agent too
		agent    = "agent"    // ingest, by a token bound to a host
		read     = "read"     // GET
		scan     = "scan"     // ask a host for a scan
		waive    = "waive"    // make and revoke waivers
		notFound = "notFound" // answers without looking
	)
	routes := map[string]string{
		"POST /api/v1/results":                     ingest,
		"POST /api/v1/agent/poll":                  ingest,
		"POST /api/v1/agent/jobs/{id}/fail":        agent,
		"POST /api/v1/hosts/{id}/scan":             scan,
		"POST /api/v1/waivers":                     waive,
		"POST /api/v1/waivers/{id}/revoke":         waive,
		"POST /api/v1/login":                       open,
		"POST /api/v1/logout":                      open,
		"GET /healthz":                             open,
		"GET /api/v1/session":                      read,
		"GET /api/v1/profiles":                     read,
		"GET /api/v1/overview":                     read,
		"GET /api/v1/trend":                        read,
		"GET /api/v1/labels":                       read,
		"GET /api/v1/hosts":                        read,
		"GET /api/v1/matrix":                       read,
		"GET /api/v1/controls":                     read,
		"GET /api/v1/remediation":                  read,
		"GET /api/v1/controls/{profile}/{id}":      read,
		"GET /api/v1/controls/{profile}/{id}/info": read,
		"GET /api/v1/checks":                       read,
		"GET /api/v1/hosts/{id}":                   read,
		"GET /api/v1/hosts/{id}/agent":             read,
		"GET /api/v1/scans/{id}":                   read,
		"GET /api/v1/diff":                         read,
		"GET /api/v1/waivers":                      read,
		"GET /{path...}":                           notFound,
	}
	// The table has every route the server registers.
	files, err := fs.Glob(os.DirFS("."), "*.go")
	if err != nil {
		t.Fatal(err)
	}
	registered := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`mux\.Handle(?:Func)?\("([^"]+)"`).FindAllStringSubmatch(string(src), -1) {
			registered[m[1]] = true
		}
	}
	if got, want := slices.Sorted(maps.Keys(registered)), slices.Sorted(maps.Keys(routes)); !slices.Equal(got, want) {
		t.Fatalf("the server has the routes\n%q\nand the table\n%q", got, want)
	}

	f := waiverFixture(t)
	f.srv.cfg.PollHold = time.Millisecond
	type who struct {
		name    string
		tok     string
		session *http.Cookie
		may     []string
	}
	key := "MCowBQYDK2VwAyEA"
	var all []who
	add := func(name, scope, bound string, may []string, opts ...CredentialOption) {
		tok, _ := f.credential(t, scope, name, bound, 0, opts...)
		all = append(all, who{name: name, tok: tok, may: may})
		if scope != ScopeIngest {
			sess := f.session(t, tok)
			all = append(all, who{name: "the session of " + name, session: sess, may: may})
		}
		// The same token when it is over: neither it nor its session does anything.
		gone, id := f.credential(t, scope, name+", revoked", bound, 0, opts...)
		over, _ := f.credential(t, scope, name+", expired", bound, time.Hour, opts...)
		all = append(all, who{name: name + ", revoked", tok: gone}, who{name: name + ", expired", tok: over})
		if scope != ScopeIngest {
			all = append(all, who{name: "the session of " + name + ", revoked", session: f.session(t, gone)}, who{name: "the session of " + name + ", expired", session: f.session(t, over)})
		}
		if ok, err := f.store.RevokeCredential(t.Context(), id); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	f.srv.limiter = newLimiter(func() time.Time { f.clock = f.clock.Add(time.Second); return f.clock }) // logins are limited, which this is not about
	add("ingest", ScopeIngest, "", []string{ingest})
	add("ingest of a host", ScopeIngest, "web-01", []string{ingest, agent})
	add("ingest of images", ScopeIngest, "ghcr.io/acme/*", []string{ingest, agent})
	add("ingest with a key", ScopeIngest, "db-01", []string{ingest, agent}, WithKey(key))
	add("api", ScopeAPI, "", []string{read})
	add("operator", ScopeOperator, "", []string{read, scan})
	add("admin", ScopeAdmin, "", []string{read, scan, waive})
	admin, _ := f.credential(t, ScopeAdmin, "signed out", "", 0)
	out := f.session(t, admin)
	if rec := f.send(http.MethodPost, "/api/v1/logout", "", "", out); rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	all = append(all, who{name: "nobody"}, who{name: "a made-up token", tok: "hlt_adm_nope"}, who{name: "a made-up session", session: &http.Cookie{Name: SessionCookie, Value: "nope"}},
		who{name: "an admin who signed out", session: out}, who{name: "an api token with the prefix of an admin's", tok: "hlt_adm_" + strings.TrimPrefix(f.api, "hlt_api_")})
	f.clock = f.clock.Add(2 * time.Hour)

	before := dump(t, f.store)
	order := slices.Sorted(maps.Keys(routes))
	const logout = "POST /api/v1/logout" // last: it ends the sessions
	order = append(slices.DeleteFunc(order, func(r string) bool { return r == logout }), logout)
	for _, route := range order {
		needs := routes[route]
		method, path, _ := strings.Cut(route, " ")
		path = strings.NewReplacer("{path...}", "api/v1/nothing", "{profile}", kisa, "controls/{profile}/{id}", "controls/"+kisa+"/U-01", "{id}", "99999").Replace(path)
		for _, c := range all {
			// The body is one no handler accepts, so nothing changes: only who may come that far is asked.
			rec := f.send(method, path, "[]", c.tok, c.session)
			passed := rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden
			may := needs == open || needs == notFound || slices.Contains(c.may, needs)
			if passed != may || rec.Code == http.StatusInternalServerError {
				t.Errorf("%s by %s: %d %s", route, c.name, rec.Code, rec.Body)
			}
			// A reader is told that it may not, someone else that they are not known.
			if want := http.StatusForbidden; !may && slices.Contains(c.may, read) && (needs == scan || needs == waive) && rec.Code != want {
				t.Errorf("%s by %s: %d, want %d", route, c.name, rec.Code, want)
			}
		}
	}
	after := dump(t, f.store)
	for _, table := range []string{"waivers", "agent_jobs", "scans"} {
		if after["rows "+table] != before["rows "+table] {
			t.Errorf("%s changed:\n%s", table, after["rows "+table])
		}
	}
}

// Deleting is for the command line of the server's machine (ADR 0023, 0028): no token has a way to delete a host, the results of one of its
// profiles or a scan, an admin's neither, nor does the session of one.
func TestNoTokenDeletesResults(t *testing.T) {
	f := waiverFixture(t)
	admin, _ := f.credential(t, ScopeAdmin, "kim", "", 0)
	c := f.session(t, admin)
	host := fmt.Sprintf("/api/v1/hosts/%d", hostRow(t, f.store, "web-01"))
	before := count(t, f.store, `SELECT count(*) FROM scans`)
	for _, r := range []struct{ method, path string }{
		{http.MethodPost, host + "/profiles/delete"}, {http.MethodPost, host + "/delete"}, {http.MethodDelete, host + "/profiles/" + kisa}, {http.MethodDelete, host}, {http.MethodPost, host},
		{http.MethodDelete, host + "?profile=" + kisa}, {http.MethodDelete, "/api/v1/scans/1"}, {http.MethodPost, "/api/v1/scans/1/delete"},
	} {
		for _, rec := range []*httptest.ResponseRecorder{f.send(r.method, r.path, `{"profile":"kisa-2026"}`, admin, nil), f.send(r.method, r.path, `{"profile":"kisa-2026"}`, "", c)} {
			if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: %d %s", r.method, r.path, rec.Code, rec.Body)
			}
		}
	}
	if n := count(t, f.store, `SELECT count(*) FROM scans`); n != before {
		t.Errorf("%d scans, want the %d there were", n, before)
	}
}

// What the session and the login answers say of the token that acts.
func TestSessionSaysWhoActs(t *testing.T) {
	f := waiverFixture(t)
	for scope, want := range map[string]string{
		ScopeAPI:      `{"authenticated":true,"canScan":false,"canWaive":false,"name":"kim","scope":"api"}`,
		ScopeOperator: `{"authenticated":true,"canScan":true,"canWaive":false,"name":"kim","scope":"operator"}`,
		ScopeAdmin:    `{"authenticated":true,"canScan":true,"canWaive":true,"name":"kim","scope":"admin"}`,
	} {
		tok, _ := f.credential(t, scope, "kim", "", 0)
		rec, c := login(t, f, tok)
		if got := strings.TrimSpace(rec.Body.String()); got != `{"name":"kim","ok":true,"scope":"`+scope+`"}` {
			t.Errorf("login: %s", got)
		}
		for _, rec := range []*httptest.ResponseRecorder{f.send(http.MethodGet, "/api/v1/session", "", "", c), f.send(http.MethodGet, "/api/v1/session", "", tok, nil)} {
			if got := strings.TrimSpace(rec.Body.String()); got != want {
				t.Errorf("session: %s, want %s", got, want)
			}
		}
	}
}

func TestAdminTokenIsNotBoundToAHost(t *testing.T) {
	f := waiverFixture(t)
	if _, _, err := f.store.CreateCredential(t.Context(), ScopeAdmin, "a", "web-01", 0); err == nil {
		t.Error("an admin token was bound to a host")
	}
}

// answer is an answer of the write API.
type waiverAnswer struct {
	Batch   string
	Waivers []*Waiver
	Error   string
}

func answerOf(t *testing.T, rec *httptest.ResponseRecorder) waiverAnswer {
	t.Helper()
	var a waiverAnswer
	if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
		t.Fatalf("%d %q: %v", rec.Code, rec.Body, err)
	}
	return a
}

// A page of another site cannot make or revoke a waiver with the session of an admin, nor through a proxy that adds an admin's token to
// every request.
func TestWaiverWritesFromAnotherSite(t *testing.T) {
	f := waiverFixture(t)
	admin, _ := f.credential(t, ScopeAdmin, "kim", "", 0)
	c := f.session(t, admin)
	w := f.waive(t, "web-01", "U-07", f.until(5))
	header := func(name, value string) func(*http.Request) {
		return func(r *http.Request) {
			if value == "" {
				r.Header.Del(name)
			} else {
				r.Header.Set(name, value)
			}
		}
	}
	for path, body := range map[string]string{
		"/api/v1/waivers": fmt.Sprintf(`{"waivers":[{"host":%d,"profile":"kisa-2026","control":"U-01","reason":"x","expires":%q}]}`, hostRow(t, f.store, "web-01"), f.until(5)),
		fmt.Sprintf("/api/v1/waivers/%d/revoke", w.ID): `{"reason":"x"}`,
	} {
		for _, tc := range []struct {
			name string
			edit func(*http.Request)
		}{
			{"no Origin", header("Origin", "")},
			{"Origin null", header("Origin", "null")},
			{"another site", header("Origin", "https://evil.example")},
			{"a site that starts the same", header("Origin", site+".evil.example")},
			{"another port", header("Origin", site+":8443")},
			{"no content type", header("Content-Type", "")},
			{"a form", header("Content-Type", "application/x-www-form-urlencoded")},
			{"a form with files", header("Content-Type", "multipart/form-data; boundary=x")},
			{"text", header("Content-Type", "text/plain; application/json")},
		} {
			if rec := f.send(http.MethodPost, path, body, "", c, tc.edit); rec.Code != http.StatusUnauthorized {
				t.Errorf("%s by a session, %s: %d", path, tc.name, rec.Code)
			}
		}
		for _, ct := range []string{"", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "text/plain"} {
			if rec := f.send(http.MethodPost, path, body, admin, nil, header("Content-Type", ct), header("Origin", "https://evil.example")); rec.Code != http.StatusUnsupportedMediaType {
				t.Errorf("%s through a proxy, content type %q: %d", path, ct, rec.Code)
			}
		}
		for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodGet, http.MethodHead} {
			rec := f.send(method, path, body, "", c)
			if read := path == "/api/v1/waivers" && (method == http.MethodGet || method == http.MethodHead); !read && rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusNotFound {
				t.Errorf("%s %s: %d", method, path, rec.Code)
			}
			if h := rec.Header().Get("Access-Control-Allow-Origin"); h != "" {
				t.Errorf("%s %s allows %s", method, path, h)
			}
		}
	}
	if n := count(t, f.store, `SELECT count(*) FROM waivers WHERE revoked_at IS NULL`); n != 1 {
		t.Errorf("%d waivers in force, want the one there was", n)
	}
	// The page itself may, on the port it is served from too.
	if rec := f.send(http.MethodPost, fmt.Sprintf("/api/v1/waivers/%d/revoke", w.ID), `{"reason":"x"}`, "", c, func(r *http.Request) {
		r.Host = "vmsctl.example.org:8443"
		r.Header.Set("Origin", site+":8443")
	}); rec.Code != http.StatusOK {
		t.Errorf("the page itself: %d %s", rec.Code, rec.Body)
	}
}

// Making, replacing and revoking over the API, by a token and by a session, is what the command line does, by the token.
func TestWaiverWriteAPI(t *testing.T) {
	f := waiverFixture(t)
	f.srv.cfg.BehindProxy = true
	admin, id := f.credential(t, ScopeAdmin, "kim", "", 0)
	c := f.session(t, admin)
	web, db := hostRow(t, f.store, "web-01"), hostRow(t, f.store, "db-01")
	from := func(r *http.Request) { r.Header.Set("X-Forwarded-For", "10.0.0.1, 192.0.2.7") }
	do := func(status int, path, body string, session bool) waiverAnswer {
		t.Helper()
		f.clock = f.clock.Add(time.Second)
		tok, ck := admin, (*http.Cookie)(nil)
		if session {
			tok, ck = "", c
		}
		rec := f.send(http.MethodPost, path, body, tok, ck, from)
		if rec.Code != status {
			t.Fatalf("%s %s: %d %s, want %d", path, body, rec.Code, rec.Body, status)
		}
		return answerOf(t, rec)
	}
	me := Actor{Kind: "token", ID: id, Name: "kim"}

	made := do(http.StatusCreated, "/api/v1/waivers", fmt.Sprintf(`{"waivers":[
		{"host":%d,"profile":"kisa-2026","control":"U-07","revision":1,"digest":%q,"reason":" accepted ","expires":%q},
		{"host":%d,"profile":"kisa-2026","control":"U-07","revision":2,"reason":"accepted","expires":%q}]}`, web, fixtureDigest, f.until(30), db, f.until(30)), true)
	if len(made.Waivers) != 2 || made.Batch == "" || made.Waivers[0].Batch != made.Batch || made.Waivers[1].Batch != made.Batch || made.Waivers[0].Reason != "accepted" || made.Waivers[0].CreatedBy != me {
		t.Fatalf("%+v", made)
	}
	if v := f.currentVerdicts(t, kisa); v["web-01 U-07"] != "WAIVED" || v["db-01 U-07"] != "WAIVED" {
		t.Errorf("%v", v)
	}
	// Replaced, with another control in the same batch.
	next := do(http.StatusCreated, "/api/v1/waivers", fmt.Sprintf(`{"waivers":[{"replaces":%d,"expires":%q},{"host":%d,"profile":"kisa-2026","control":"U-01","reason":"b","expires":%q}]}`,
		made.Waivers[0].ID, f.until(60), web, f.until(60)), false)
	if w := next.Waivers[0]; w.Replaces != made.Waivers[0].ID || w.Reason != "accepted" || w.Expires != f.until(60) || w.Asset.ID != web {
		t.Errorf("%+v", w)
	}
	// One, then the rest of a batch: by a waiver of it that is revoked already too.
	gone := do(http.StatusOK, fmt.Sprintf("/api/v1/waivers/%d/revoke", next.Waivers[0].ID), `{"reason":"fixed"}`, true)
	if len(gone.Waivers) != 1 || gone.Waivers[0].RevokeReason != "fixed" || *gone.Waivers[0].RevokedBy != me {
		t.Errorf("%+v", gone.Waivers)
	}
	gone = do(http.StatusOK, fmt.Sprintf("/api/v1/waivers/%d/revoke", next.Waivers[0].ID), `{"reason":"all of it","wholeBatch":true}`, false)
	if len(gone.Waivers) != 1 || gone.Waivers[0].ID != next.Waivers[1].ID {
		t.Errorf("%+v", gone.Waivers)
	}
	if v := f.currentVerdicts(t, kisa); v["web-01 U-07"] != "MANUAL" || v["web-01 U-01"] != "FAIL" || v["db-01 U-07"] != "WAIVED" {
		t.Errorf("%v", v)
	}
	// Each is audited with the token and where the request came from.
	if n := count(t, f.store, fmt.Sprintf(`SELECT count(*) FROM audit WHERE action LIKE 'waiver-%%' AND credential_id = %d AND remote = '192.0.2.7' AND detail LIKE 'waiver _ by kim: %%'`, id)); n != 7 {
		t.Errorf("%d audit rows, want 4 made and 3 revoked", n)
	}
	if rep := verifyWaivers(t, f.store); !rep.OK() || rep.Waivers != 4 {
		t.Errorf("verify: %+v", rep)
	}
}

// What is refused, with which status, and that a refused request changes nothing.
func TestWaiverWriteAPIRefusals(t *testing.T) {
	f := waiverFixture(t)
	admin, _ := f.credential(t, ScopeAdmin, "kim", "", 0)
	web, db := hostRow(t, f.store, "web-01"), hostRow(t, f.store, "db-01")
	there := f.waive(t, "db-01", "U-07", f.until(1))
	f.clock = f.clock.Add(48 * time.Hour)
	inForce := f.waive(t, "db-01", "U-08", f.until(30))
	f.clock = f.clock.Add(time.Second)
	before := dump(t, f.store)
	good := fmt.Sprintf(`"host":%d,"profile":"kisa-2026","control":"U-01","reason":"x","expires":%q`, web, f.until(5))
	one := func(fields string) string { return `{"waivers":[{` + fields + `}]}` }
	const add = "/api/v1/waivers"
	revoke := func(id int64) string { return fmt.Sprintf("/api/v1/waivers/%d/revoke", id) }
	for _, tc := range []struct {
		name, path, body string
		status           int
		want             string
	}{
		{"nothing", add, ``, 400, "send {"},
		{"not JSON", add, `waivers=1`, 400, "send {"},
		{"none", add, `{"waivers":[]}`, 400, "no host"},
		{"one without the list", add, `{` + good + `}`, 400, "send {"},
		{"two objects", add, one(good) + one(good), 400, "send {"},
		{"a misspelled revision", add, one(good + `,"revison":1`), 400, "send {"},
		{"a revision of text", add, one(good + `,"revision":"1"`), 400, "send {"},
		{"a revision that was not found", add, one(good + `,"revision":null`), 400, "send {"},
		{"a digest that was not found", add, one(good + `,"digest":null`), 400, "send {"},
		{"revision 0", add, one(good + `,"revision":0`), 400, "waivers[0]: revision is"},
		{"an empty digest", add, one(good + `,"digest":""`), 400, "waivers[0]: digest is"},
		{"another revision than the page showed", add, one(good + `,"revision":2`), 409, "has revision 1"},
		{"another digest than the page showed", add, one(good + `,"digest":"` + imageDigest1 + `"`), 409, "another digest"},
		{"no control", add, fmt.Sprintf(`{"waivers":[{"host":%d,"profile":"kisa-2026","reason":"x","expires":%q}]}`, web, f.until(5)), 400, "say what is waived"},
		{"host 0", add, one(strings.Replace(good, fmt.Sprintf(`"host":%d`, web), `"host":0`, 1)), 400, "host is the ID"},
		{"an unknown host", add, one(strings.Replace(good, fmt.Sprintf(`"host":%d`, web), `"host":999`, 1)), 404, "no host or image 999"},
		{"a control that passes", add, one(strings.Replace(good, "U-01", "U-02", 1)), 409, "U-02 is PASS"},
		{"a control that is ERROR", add, one(strings.Replace(good, "U-01", "U-04", 1)), 409, "U-04 is ERROR"},
		{"an unknown control of a long name", add, one(strings.Replace(good, "U-01", strings.Repeat("U", 100000), 1)), 409, "has no control"},
		{"no reason", add, one(strings.Replace(good, `"reason":"x"`, `"reason":" "`, 1)), 400, "a reason is required"},
		{"two lines", add, one(strings.Replace(good, `"reason":"x"`, `"reason":"x\ny"`, 1)), 400, "one line"},
		{"too long", add, one(strings.Replace(good, f.until(5), f.until(367), 1)), 400, "more than 366 days"},
		{"a day of a long name", add, one(strings.Replace(good, f.until(5), strings.Repeat("9", 100000), 1)), 400, "is not a day"},
		{"one that is covered", add, one(fmt.Sprintf(`"host":%d,"profile":"kisa-2026","control":"U-08","reason":"x","expires":%q`, db, f.until(5))), 409, "already covers"},
		{"the second of two", add, `{"waivers":[{` + good + `},{"replaces":99}]}`, 404, "no waiver 99"},
		{"the same twice", add, `{"waivers":[{` + good + `},{` + good + `}]}`, 400, "asked for twice"},
		{"one replaced twice", add, fmt.Sprintf(`{"waivers":[{"replaces":%d},{"replaces":%d}]}`, inForce.ID, inForce.ID), 400, "replaced twice"},
		{"one replaced and asked for", add, fmt.Sprintf(`{"waivers":[{"replaces":%d},{"host":%d,"profile":"kisa-2026","control":"U-08","reason":"x","expires":%q}]}`, inForce.ID, db, f.until(5)), 400, "asked for twice"},
		{"replaces with a host", add, one(good + fmt.Sprintf(`,"replaces":%d`, inForce.ID)), 400, "leave them out"},
		{"replaces 0", add, one(`"replaces":0`), 400, "replaces is a waiver ID"},
		{"too many", add, `{"waivers":[` + strings.Repeat(`{"replaces":1},`, maxWaiverBatch) + `{"replaces":1}]}`, 400, "at most 5000"},
		{"too large", add, one(`"reason":"` + strings.Repeat("x", maxWaiverBody) + `"`), 413, "may not exceed"},
		{"revoke without a reason", revoke(inForce.ID), `{}`, 400, "a reason is required"},
		{"revoke without a body", revoke(inForce.ID), ``, 400, "send {"},
		{"revoke with a misspelled field", revoke(inForce.ID), `{"reason":"x","batch":true}`, 400, "send {"},
		{"revoke, too large", revoke(inForce.ID), `{"reason":"` + strings.Repeat("x", 9000) + `"}`, 413, "may not exceed"},
		{"revoke an unknown one", revoke(99), `{"reason":"x"}`, 404, "no waiver 99"},
		{"revoke the batch of an unknown one", revoke(99), `{"reason":"x","wholeBatch":true}`, 404, "no waiver 99"},
		{"revoke one that is over", revoke(there.ID), `{"reason":"x"}`, 409, "ended after"},
		{"revoke a batch that is over", revoke(there.ID), `{"reason":"x","wholeBatch":true}`, 409, "is in force"},
		{"revoke no number", "/api/v1/waivers/x/revoke", `{"reason":"x"}`, 400, "not a waiver ID"},
	} {
		rec := f.send(http.MethodPost, tc.path, tc.body, admin, nil)
		if a := answerOf(t, rec); rec.Code != tc.status || !strings.Contains(a.Error, tc.want) || len(a.Error) > 400 {
			t.Errorf("%s: %d %.300q, want %d %q", tc.name, rec.Code, a.Error, tc.status, tc.want)
		}
	}
	after := dump(t, f.store)
	for _, table := range []string{"waivers", "audit"} {
		if before["rows "+table] != after["rows "+table] {
			t.Errorf("%s changed", table)
		}
	}
	// A trouble of the server's own is not described.
	if _, err := f.store.db.Exec(`ALTER TABLE waivers RENAME TO elsewhere`); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{add, revoke(inForce.ID)} {
		body := one(good)
		if path != add {
			body = `{"reason":"x"}`
		}
		if rec := f.send(http.MethodPost, path, body, admin, nil); rec.Code != 500 || answerOf(t, rec).Error != "the server could not complete the request" {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
		}
	}
}

// Requests are limited by address before the token is looked at, and by token before the body is read.
func TestWaiverWriteLimits(t *testing.T) {
	f := waiverFixture(t)
	f.srv.cfg.Rate = 3
	admin, _ := f.credential(t, ScopeAdmin, "kim", "", 0)
	codes := map[int]int{}
	try := func(tok, addr string, n int) {
		clear(codes)
		for range n {
			rec := f.send(http.MethodPost, "/api/v1/waivers", `{}`, tok, nil, func(r *http.Request) { r.RemoteAddr = addr })
			codes[rec.Code]++
			if rec.Code == http.StatusTooManyRequests && rec.Header().Get("Retry-After") == "" {
				t.Error("no Retry-After")
			}
		}
	}
	if try(admin, "192.0.2.1:1", 5); codes[400] != 3 || codes[429] != 2 {
		t.Errorf("a token: %v", codes)
	}
	if try("hlt_adm_nope", "192.0.2.2:1", 35); codes[401] != 30 || codes[429] != 5 {
		t.Errorf("an address: %v", codes)
	}
	unread := &readCounter{}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/waivers", unread)
	req.Header.Set("Content-Type", "application/json")
	f.srv.Handler().ServeHTTP(httptest.NewRecorder(), req)
	if unread.n != 0 {
		t.Error("the body of a request without a credential was read")
	}
}

type readCounter struct{ n int }

func (r *readCounter) Read([]byte) (int, error) { r.n++; return 0, io.EOF }
