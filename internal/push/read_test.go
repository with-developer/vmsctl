package push

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// A server's list as the read API pages it: total hosts, each page from ?offset=, at most limit (the server's own cap).
func listServer(t *testing.T, total func(offset int) int, host func(i int) Host, limit int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hlt_ing_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		n := total(offset)
		page := []Host{}
		for i := offset; i < n && i < offset+limit; i++ {
			page = append(page, host(i))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"hosts": page, "total": n})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestReaderHosts(t *testing.T) {
	plain := func(i int) Host {
		return Host{ID: int64(i + 1), Name: "h" + strconv.Itoa(i), Kind: "host", Labels: map[string]string{"env": "prod"}}
	}
	for _, tc := range []struct {
		name  string
		total func(offset int) int
		host  func(i int) Host
		limit int
		q     HostQuery
		want  int
		err   string
	}{
		{"every page, whatever the server's page size", func(int) int { return 1203 }, plain, 100, HostQuery{Label: "env=prod", Kind: "host"}, 1203, ""},
		{"more than the most", func(int) int { return 2001 }, plain, 500, HostQuery{}, 0, "more than 2000"},
		{"a host added while the list is read", func(o int) int { return 600 + o/500 }, plain, 500, HostQuery{}, 0, "changed while it was read"},
		{"a host removed while the list is read", func(o int) int { return 600 - o/500 }, plain, 500, HostQuery{}, 0, "changed while it was read"},
		{"a server that ignores the label", func(int) int { return 3 }, func(i int) Host { h := plain(i); h.Labels = nil; return h }, 500, HostQuery{Label: "env=prod"}, 0, "did not filter"},
		{"a server that ignores the kind", func(int) int { return 3 }, func(i int) Host { h := plain(i); h.Kind = ""; return h }, 500, HostQuery{Kind: "host"}, 0, "did not filter"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := NewReader(opts(listServer(t, tc.total, tc.host, tc.limit).URL))
			if err != nil {
				t.Fatal(err)
			}
			hosts, err := r.Hosts(context.Background(), tc.q, 2000)
			switch {
			case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
				t.Errorf("err %v, want %q", err, tc.err)
			case tc.err == "" && (err != nil || len(hosts) != tc.want):
				t.Errorf("%d hosts, err %v; want %d", len(hosts), err, tc.want)
			}
		})
	}
}

// The waivers of the server come with the list, of a whole report in one answer; a server that does not know them says nothing.
func TestReaderHostsWithWaivers(t *testing.T) {
	for name, tc := range map[string]struct {
		waivers bool
		answer  string
		query   string // of the only request
		check   func(h Host) bool
	}{
		"asked for": {true, `{"total":1,"hosts":[{"id":1,"serverWaivers":[{"profile":"p","control":"C","waiver":{"source":"server","id":7,"reason":"r","expires":"2027-01-01","createdBy":{"kind":"token","id":2,"name":"kim"},"later":1}}]}]}`,
			"limit=2000&offset=0&sort=name&waivers=true", func(h Host) bool {
				return len(h.ServerWaivers) == 1 && h.ServerWaivers[0].Control == "C" && h.ServerWaivers[0].Waiver.ID == 7 && h.ServerWaivers[0].Waiver.CreatedBy.Name == "kim"
			}},
		"none":                 {true, `{"total":1,"hosts":[{"id":1,"serverWaivers":[]}]}`, "limit=2000&offset=0&sort=name&waivers=true", func(h Host) bool { return h.ServerWaivers != nil && len(h.ServerWaivers) == 0 }},
		"a server before 1.2":  {true, `{"total":1,"hosts":[{"id":1}]}`, "limit=2000&offset=0&sort=name&waivers=true", func(h Host) bool { return h.ServerWaivers == nil }},
		"not asked for":        {false, `{"total":1,"hosts":[{"id":1}]}`, "limit=500&offset=0&sort=name", func(h Host) bool { return h.ServerWaivers == nil }},
		"an answer of another": {true, `{"total":1,"hosts":[{"id":1,"serverWaivers":[{"waiver":{"id":"7"}}]}]}`, "limit=2000&offset=0&sort=name&waivers=true", nil},
	} {
		t.Run(name, func(t *testing.T) {
			var queries []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				queries = append(queries, r.URL.RawQuery)
				_, _ = w.Write([]byte(tc.answer))
			}))
			defer srv.Close()
			r, err := NewReader(opts(srv.URL))
			if err != nil {
				t.Fatal(err)
			}
			hosts, err := r.Hosts(t.Context(), HostQuery{Waivers: tc.waivers}, 2000)
			if len(queries) != 1 || queries[0] != tc.query {
				t.Errorf("asked %q, want %q", queries, tc.query)
			}
			switch {
			case tc.check == nil && err == nil:
				t.Error("no error")
			case tc.check != nil && (err != nil || len(hosts) != 1 || !tc.check(hosts[0])):
				t.Errorf("%+v, %v", hosts, err)
			}
		})
	}
}

// A list too large to read says what to do about it.
func TestReaderHostsTooLarge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 16<<20+1))
	}))
	defer srv.Close()
	r, err := NewReader(opts(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Hosts(t.Context(), HostQuery{}, 2000); err == nil || err.Error() != "the server's answer is larger than 16 MiB: narrow the list (--label)" {
		t.Errorf("err %v", err)
	}
}
