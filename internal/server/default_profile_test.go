package server

import (
	"bytes"
	"fmt"
	"net/http"
	"testing"
	"time"
)

// The default profile is the one most hosts were scanned with: images count only when no host has a result (ADR 0016:
// an image's numbers are not the fleet's). Otherwise one image scanned with another profile can open the dashboard on a
// profile no host has, and every host page starts empty.
func TestDefaultProfileIsOfTheHosts(t *testing.T) {
	for _, tc := range []struct {
		name          string
		hosts, images []string // the profile of each host and of each image
		want          string
		wantOrder     []string
	}{
		{name: "a tie of a host and an image", hosts: []string{"kisa-2026"}, images: []string{"essentials"}, want: "kisa-2026", wantOrder: []string{"kisa-2026", "essentials"}},
		{name: "more images than hosts", hosts: []string{"kisa-2026", "kisa-2026"}, images: []string{"essentials", "essentials", "essentials"}, want: "kisa-2026", wantOrder: []string{"kisa-2026", "essentials"}},
		{name: "images break a tie of hosts", hosts: []string{"kisa-2026", "essentials"}, images: []string{"essentials"}, want: "essentials", wantOrder: []string{"essentials", "kisa-2026"}},
		{name: "a tie of hosts goes by name", hosts: []string{"kisa-2026", "essentials"}, want: "essentials", wantOrder: []string{"essentials", "kisa-2026"}},
		{name: "only images", images: []string{"essentials", "kisa-2026", "kisa-2026"}, want: "kisa-2026", wantOrder: []string{"kisa-2026", "essentials"}},
		{name: "a host profile no image uses", hosts: []string{"essentials"}, images: []string{"kisa-2026", "kisa-2026"}, want: "essentials", wantOrder: []string{"essentials", "kisa-2026"}},
		{name: "nothing", want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := OpenStore(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			f := &apiFixture{store: store, clock: testNow}
			f.srv = New(Config{Store: store, Rate: 100000, Now: func() time.Time { return f.clock }})
			ingest := token(t, store, ScopeIngest, "")
			f.api = token(t, store, ScopeAPI, "")
			n := 0
			send := func(doc []byte, profile string) {
				t.Helper()
				n++
				f.clock = f.clock.Add(time.Minute)
				doc = bytes.ReplaceAll(doc, []byte(`"kisa-2026"`), []byte(`"`+profile+`"`))
				if code, out := post(t, f.srv, ingest, doc); code != http.StatusCreated {
					t.Fatalf("scan %d: %d %v", n, code, out)
				}
			}
			for i, profile := range tc.hosts {
				doc := bytes.ReplaceAll(fixture(t, "web-01.json"), []byte(`"hostname": "web-01"`), []byte(fmt.Sprintf(`"hostname": "host-%d"`, i)))
				doc = bytes.ReplaceAll(doc, []byte(`019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f10`), []byte(fmt.Sprintf("host-scan-%d", i)))
				send(doc, profile)
			}
			for i, profile := range tc.images {
				name := fmt.Sprintf("ghcr.io/acme/app-%d", i)
				send(imageDoc(t, name, name+":1", imageDigest1, fmt.Sprintf("image-scan-%d", i), i), profile)
			}
			var pr struct {
				Profiles []ProfileUse `json:"profiles"`
				Default  string       `json:"default"`
			}
			f.json(t, "/api/v1/profiles", &pr)
			if pr.Default != tc.want {
				t.Errorf("default = %q, want %q (profiles %+v)", pr.Default, tc.want, pr.Profiles)
			}
			var order []string
			for _, p := range pr.Profiles {
				order = append(order, p.ID)
			}
			if fmt.Sprint(order) != fmt.Sprint(tc.wantOrder) {
				t.Errorf("order = %v, want %v", order, tc.wantOrder)
			}
			// hosts keeps its meaning (hosts and images), and fleet.hosts counts the hosts alone.
			for _, p := range pr.Profiles {
				var hosts, all int
				for _, h := range tc.hosts {
					if h == p.ID {
						hosts++
						all++
					}
				}
				for _, i := range tc.images {
					if i == p.ID {
						all++
					}
				}
				if p.Hosts != all {
					t.Errorf("%s: hosts = %d, want %d (hosts and images)", p.ID, p.Hosts, all)
				}
				if got := 0; p.Fleet != nil {
					got = p.Fleet.Hosts
					if got != hosts {
						t.Errorf("%s: fleet.hosts = %d, want %d", p.ID, got, hosts)
					}
				} else if hosts != 0 {
					t.Errorf("%s: no fleet, want %d hosts", p.ID, hosts)
				}
			}
			// The pages without a choice use the same profile.
			if tc.want != "" {
				var ov Overview
				f.json(t, "/api/v1/overview", &ov)
				if ov.Profile != tc.want {
					t.Errorf("the overview is of %q, want %q", ov.Profile, tc.want)
				}
			}
		})
	}
}
