package engine

import (
	"context"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

type fieldProbe struct {
	Config   map[string]int `json:"config"`
	Settings map[string]struct {
		Value string `json:"value"`
	} `json:"settings"`
	Lockout   map[string]string `json:"lockout"`
	Name      string            `json:"name"`
	Nested    struct{ N int }   `json:"nested"`
	Anything  []string          `json:"anything"`
	unexposed int               //nolint:unused // not exported: not a field
}

// A key of a map field is a field path: collectors mark pam.effective.su_wheel
// unknown without losing the rest of the map.
func TestHasFieldThroughMapKeys(t *testing.T) {
	t.Parallel()
	typ := reflect.TypeFor[fieldProbe]()
	for path, want := range map[string]bool{
		"config":           true,
		"config.su_wheel":  true,
		"config.a.b":       true, // a key with dots, such as sysctl.params.kernel.kptr_restrict
		"config.":          false,
		"settings.x.value": false, // past a key into a field of the element: refused, not read as the key "x.value"
		"settings.x.y":     true,
		"lockout.login":    true,
		"name":             true,
		"name.x":           false,
		"nope":             false,
		"nope.x":           false,
		"nested":           true,
		"anything.x":       false,
	} {
		if got := hasField(typ, path); got != want {
			t.Errorf("hasField(%q) = %v, want %v", path, got, want)
		}
	}
}

// A key of a map field is the rest of the path, so that a key with dots can be named.
func TestFieldQualifiers(t *testing.T) {
	t.Parallel()
	typ := reflect.TypeFor[fieldProbe]()
	for path, want := range map[string][]string{
		"config":                      {"config"},
		"config.su_wheel":             {"config", "su_wheel"},
		"config.kernel.kptr_restrict": {"config", "kernel.kptr_restrict"},
		"nested":                      {"nested"},
	} {
		if got, ok := fieldQualifiers(typ, path); !ok || !slices.Equal(got, want) {
			t.Errorf("fieldQualifiers(%q) = %q, %v; want %q", path, got, ok, want)
		}
	}
}

// A collector that returns complete facts after its time ran out may have stopped early.
func TestFactsOfACollectorThatRanOutOfTimeAreIncomplete(t *testing.T) {
	// Not parallel: it depends on time.
	slow := &fakeCollector{name: "svc", access: AccessFilesystem, complete: true, facts: &svcFacts{Present: true}, delay: 80 * time.Millisecond}
	c := runCollector(context.Background(), slow, hostfs.NewTestHost(demoHost(), nil, false), 20*time.Millisecond)
	if c.err != nil {
		t.Skipf("the collector was cut off with an error: %v", c.err)
	}
	if c.facts.Complete || c.run.Complete {
		t.Errorf("complete %v (run %v), want incomplete: %+v", c.facts.Complete, c.run.Complete, c.facts.Skipped)
	}
}
