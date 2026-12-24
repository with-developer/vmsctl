package engine

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// The same facts give the same outcome every time, also when what could not be observed overlaps: a field that is not determined
// of a collector that saw only a part, or a key of a map that is itself not determined. cel-go stops at the first of the unknown
// patterns that match a read, in no fixed order, so the reason named one more or one fewer of them from run to run (#556).
func TestOverlappingUnknownsGiveOneReason(t *testing.T) {
	const (
		incomplete = "svc: incomplete observation"
		config     = "svc.config: not determined"
		login      = "svc.config.permitrootlogin: not determined"
		other      = "svc.config.other.key: not determined"
		users      = "svc.users: incomplete observation"
	)
	read := `svc.config.permitrootlogin.value == "no"`
	overUsers := func(where string) *Check {
		return &Check{Violations: &ViolationsSpec{Over: "svc.users", As: "u", Where: where, Key: "u.name", Text: "u.name"}}
	}
	fields := []string{"config.permitrootlogin", "config.other.key"}
	tests := []struct {
		name             string
		check            *Check
		complete         bool
		unknown, partial []string
		status           Status
		want             []string // the parts of the reason, in order
	}{
		{"one read", &Check{Expect: read}, false, fields, nil, StatusError, []string{incomplete, login, other}},
		{"and", &Check{Expect: "has(svc.config.permitrootlogin) && " + read}, false, fields, nil, StatusError, []string{incomplete, login, other}},
		{"or", &Check{Expect: "!has(svc.config.permitrootlogin) || " + read}, false, fields, nil, StatusError, []string{incomplete, login, other}},
		{"conditional", &Check{Expect: read + " ? svc.present : false"}, false, fields, nil, StatusError, []string{incomplete, login, other}},
		{"applies", &Check{Applies: read, Expect: "true"}, false, fields, nil, StatusError, []string{incomplete, login, other}},
		{"show", &Check{Manual: &ManualSpec{Guidance: "g", Show: "svc.config.permitrootlogin.value"}}, false, fields, nil, StatusManual,
			[]string{incomplete, login, other}},
		{"setting", &Check{Setting: &SettingSpec{Fact: "svc.config.permitrootlogin", In: []string{"no"}, Absent: "fail"}}, false, fields, nil,
			StatusError, []string{incomplete, login, other}},
		{"a map and its key", &Check{Expect: read}, true, append([]string{"config"}, fields...), nil, StatusError, []string{config, login, other}},
		{"a key and its map", &Check{Expect: read}, true, append(fields[:2:2], "config"), nil, StatusError, []string{login, other, config}},
		{"only the key", &Check{Expect: read}, true, fields, nil, StatusError, []string{login}},
		{"where", overUsers(`u.name == "nobody" || svc.config.permitrootlogin.value == "yes"`), false, fields, []string{"users"},
			StatusError, []string{incomplete, login, other, users}},
		{"exists", overUsers(`svc.users.exists(o, o.name != u.name && o.uid > 0 && svc.config.permitrootlogin.value == "yes")`), true,
			append([]string{"config"}, fields...), nil, StatusPass, nil},
		{"all", overUsers(`svc.users.all(o, o.uid == 0 && svc.config.permitrootlogin.value == "yes")`), true,
			append([]string{"config"}, fields...), nil, StatusError, []string{config, login, other}},
		// What was seen decides, whatever the rest is: false && unknown, true || unknown.
		{"false and unknown", &Check{Expect: read + " && 1 > 2"}, false, fields, nil, StatusFail, nil},
		{"true or unknown", &Check{Expect: read + " || 1 < 2"}, false, fields, nil, StatusPass, nil},
		{"seen part fails", overUsers("u.uid == 0"), false, fields, []string{"users"}, StatusFail, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := demoSvc()
			svc.facts.Config["other.key"] = facts.Setting{Value: "x", Explicit: true}
			tt.check.ID = "x.y"
			e, err := New(&Content{Checks: map[string]*Check{"x.y": tt.check}}, svc)
			if err != nil {
				t.Fatal(err)
			}
			env := &evalEnv{ctx: context.Background(), os: hostfs.OS{ID: "debian", Family: hostfs.FamilyDebian}, collected: map[string]*collected{
				"svc": {facts: Facts{Value: svc.facts, Complete: tt.complete, Unknown: tt.unknown, Partial: tt.partial, Skipped: []string{"test"}}},
			}}
			first := env.evaluate(e.compiled["x.y"], nil)
			for range 1000 {
				if o := env.evaluate(e.compiled["x.y"], nil); !reflect.DeepEqual(o, first) || o.status != tt.status {
					t.Fatalf("%s (%q), first %s (%q); want %s every time", o.status, o.reason, first.status, first.reason, tt.status)
				}
			}
			reason := strings.TrimSuffix(strings.TrimPrefix(first.reason, "g (evidence unavailable: "), ")")
			reason = strings.TrimPrefix(reason, "cannot decide whether the check applies: ")
			var parts []string
			for _, p := range strings.Split(reason, "; ") {
				if p, _, _ = strings.Cut(p, " ("); p != "" {
					parts = append(parts, p)
				}
			}
			if !reflect.DeepEqual(parts, tt.want) {
				t.Errorf("the reason names %q, want %q", parts, tt.want)
			}
		})
	}
}
