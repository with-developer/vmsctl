package config

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// dashboardWaivers holds what the dashboard writes for the operator to copy into vmsctl.yaml (web/src/lib/waiver.ts); its tests keep
// these files equal to the dashboard's output.
const dashboardWaivers = "../../web/src/lib/testdata/waivers"

// load reads a file of dashboardWaivers with Load, from a copy only the user can write (a checkout's mode depends on its umask).
func loadDashboardWaivers(t *testing.T, name string) *File {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dashboardWaivers, name+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := Load(write(t, t.TempDir(), "vmsctl.yaml", string(data), 0o600))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return f
}

func TestDashboardWaivers(t *testing.T) {
	a, b := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	type want struct {
		revision int
		digest   string
		hosts    []string // the host names the waiver's patterns match, exactly
	}
	hostile := []string{"web-*", "*", `a"b`, "x\n    hosts: [\"*\"]", "db-[0-9]?", `back\slash`, "\u202erev", "name: injected", "# comment", "- '*'", "{x: y}"}
	tests := []struct {
		name   string
		reason string
		want   []want
	}{
		{"single", "Accepted by the security team (SEC-142)", []want{{15, "", []string{"web-01"}}}},
		{"several", "보안팀 승인", []want{{15, "", []string{"db-01", "web-01", "web-02"}}}},
		{"revisions", "Legacy hosts until the migration", []want{{14, "", []string{"legacy-01"}}, {15, "", []string{"web-01", "web-02"}}}},
		{"pack", "Accepted", []want{{3, a, []string{"web-02", "web-03"}}, {3, b, []string{"web-01"}}}},
		{"hostile", `ok" - control: U-01 reason: x expires: 2099-01-01 # \ end ` + "\U0001f3f4\U000e0067\U000e007f", []want{{15, "", hostile}}},
	}
	// names no waiver may match: what a pattern that escaped its quoting, or kept a glob character, would
	decoys := []string{"web-01", "web-", "db-1", "db-01", "x", "a", "ab", "back/slash", "rev", "anything", ""}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := loadDashboardWaivers(t, tt.name)
			if err := f.ValidateProfiles(content(), []string{"kisa-2026"}); err != nil {
				t.Fatal(err)
			}
			if len(f.Waivers) != len(tt.want) || f.Profile != "" || f.Params != nil || f.Attestations != nil {
				t.Fatalf("file %+v", f)
			}
			for i, w := range f.Waivers {
				want := tt.want[i]
				if w.Check != "" || w.Errors || w.Revision != want.revision || w.Digest != want.digest || w.Reason != tt.reason || w.Expires != "2027-03-31" {
					t.Errorf("waiver %d: %+v", i, w)
				}
				if len(w.Hosts) != len(want.hosts) {
					t.Fatalf("waiver %d: hosts %q, want patterns for %q", i, w.Hosts, want.hosts)
				}
				// each pattern matches one of the names, as the engine matches hosts (path.Match), and nothing else
				for _, pattern := range w.Hosts {
					var matched []string
					for _, name := range slices.Concat(want.hosts, slices.DeleteFunc(slices.Clone(decoys), func(d string) bool { return slices.Contains(want.hosts, d) })) {
						if ok, err := path.Match(pattern, name); err != nil {
							t.Fatalf("pattern %q: %v", pattern, err)
						} else if ok {
							matched = append(matched, name)
						}
					}
					if len(matched) != 1 || !slices.Contains(want.hosts, matched[0]) {
						t.Errorf("pattern %q matches %q", pattern, matched)
					}
				}
			}
		})
	}
	t.Run("hostile-ids", func(t *testing.T) {
		// A control and a profile a host made up stay one value each (validation then refuses them as unknown).
		f := loadDashboardWaivers(t, "hostile-ids")
		if len(f.Waivers) != 1 {
			t.Fatalf("waivers %+v", f.Waivers)
		}
		w := f.Waivers[0]
		if w.Control != "U-18\"\n  - check: files.shadow-perms" || w.Profile != "kisa\"\n    revision: 99" || w.Check != "" || w.Revision != 1 || !slices.Equal(w.Hosts, []string{"web-01"}) {
			t.Errorf("waiver %+v", w)
		}
	})
}

// The dashboard's "copy entries only" is the waiver without its first line, to add at the end of a file's waivers.
func TestDashboardWaiverEntriesAppend(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(dashboardWaivers, "revisions.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	entries, ok := strings.CutPrefix(string(data), "waivers:\n")
	if !ok {
		t.Fatalf("no waivers: line in %q", data)
	}
	f, err := Load(write(t, t.TempDir(), "vmsctl.yaml", valid+entries, 0o600))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Validate(content(), "kisa-2026"); err != nil {
		t.Fatal(err)
	}
	if len(f.Waivers) != 4 || f.Waivers[2].Revision != 14 || f.Waivers[3].Revision != 15 {
		t.Errorf("waivers %+v", f.Waivers)
	}
}
