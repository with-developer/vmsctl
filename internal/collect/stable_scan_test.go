package collect_test

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/collect"
	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
)

// overlaid is a collector whose facts are said to be known less well than they are.
type overlaid struct {
	engine.Collector
	overlay func(*engine.Facts)
}

func (o overlaid) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	f, err := o.Collector.Collect(ctx, h)
	if err == nil {
		o.overlay(&f)
	}
	return f, err
}

// overlaidFinder is an overlaid collector that also tells who can write a file.
type overlaidFinder struct {
	overlaid
	engine.WriterFinder
}

// everyField names the fields of the facts, and every key of those that are maps: a map and its keys overlap.
func everyField(facts any) []string {
	var fields []string
	v := reflect.ValueOf(facts).Elem()
	for i := range v.NumField() {
		name := v.Type().Field(i).Tag.Get("json")
		if f := v.Field(i); f.Kind() == reflect.Map {
			for _, k := range f.MapKeys() {
				fields = append(fields, name+"."+k.String())
			}
		}
		fields = append(fields, name)
	}
	slices.Sort(fields)
	return fields
}

// The same host gives the same result document every time, byte for byte but for the times and the scan's ID, with every built-in
// check: as it is, and with everything a collector reports marked unknown or partial in ways that overlap (#556).
func TestSameHostGivesTheSameResult(t *testing.T) {
	t.Parallel()
	const scans = 15
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for id := range content.Profiles {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	// The passwd stack of a container image of AlmaLinux 10, whose system-auth is not there: the facts are incomplete, and the hash
	// of new passwords is not determined either.
	host := plantedHost().AddFile("/etc/pam.d/passwd", "password substack system-auth\n-password optional pam_gnome_keyring.so use_authtok\n", 0o644, 0, 0).
		AddFile("/var/lib/dpkg/status", "Package: openssh-server\nStatus: install ok installed\nVersion: 1:9.6p1-3\nArchitecture: amd64\n\n", 0o644, 0, 0)
	for _, tt := range []struct {
		name    string
		overlay func(*engine.Facts)
	}{
		{"as it is", func(*engine.Facts) {}},
		{"incomplete, with unknown fields", func(f *engine.Facts) { f.Complete, f.Unknown = false, everyField(f.Value) }},
		{"unknown fields", func(f *engine.Facts) { f.Complete, f.Unknown = true, everyField(f.Value) }},
		{"partial fields", func(f *engine.Facts) { f.Complete, f.Partial = true, everyField(f.Value) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var collectors []engine.Collector
			for _, c := range collect.All() {
				if w, ok := c.(engine.WriterFinder); ok {
					collectors = append(collectors, overlaidFinder{overlaid{c, tt.overlay}, w})
					continue
				}
				collectors = append(collectors, overlaid{c, tt.overlay})
			}
			e, err := engine.New(content, collectors...)
			if err != nil {
				t.Fatal(err)
			}
			var first []string
			for n := range scans {
				res, err := e.Scan(context.Background(), hostfs.NewTestHost(host, nil, false), engine.Options{
					Profiles: ids, Now: func() time.Time { return time.Unix(0, 0) }, CollectorTimeout: time.Minute})
				if err != nil {
					t.Fatal(err)
				}
				res.Scan.ID = ""
				for i := range res.Checks {
					res.Checks[i].DurationMs = 0
				}
				for i := range res.Collectors {
					res.Collectors[i].DurationMs = 0
					// sockets needs a live host; no other may fail, or the checks that read it would only say so
					if res.Collectors[i].Status != "ok" && res.Collectors[i].Name != "sockets" {
						t.Fatalf("collector %s: %s", res.Collectors[i].Name, res.Collectors[i].Error)
					}
				}
				doc, err := json.MarshalIndent(res, "", " ")
				if err != nil {
					t.Fatal(err)
				}
				lines := strings.Split(string(doc), "\n")
				if n == 0 {
					first = lines
				}
				if slices.Equal(lines, first) {
					continue
				}
				for i := range min(len(lines), len(first)) {
					if lines[i] != first[i] {
						t.Fatalf("scan %d differs from the first at line %d:\n%s\n%s", n+1, i+1, lines[i], first[i])
					}
				}
				t.Fatalf("scan %d has %d lines, the first %d", n+1, len(lines), len(first))
			}
		})
	}
}
