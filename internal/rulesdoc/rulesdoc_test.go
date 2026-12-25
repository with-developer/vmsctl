package rulesdoc

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/with-developer/vmsctl/internal/collect"
	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
)

var update = flag.Bool("update", false, "rewrite docs/rules.md")

// docs/rules.md is what Render makes of the built-in content. After changing
// a rule or a profile, run `make docs`.
func TestRulesDocIsUpToDate(t *testing.T) {
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	got := Render(content)
	path := filepath.Join("..", "..", "docs", "rules.md")
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v; run `make docs`", err)
	}
	if string(want) != got {
		t.Error("docs/rules.md is out of date; run `make docs`")
	}
}

// docs/rules.ko.md is what RenderKo makes of the built-in content. After changing a rule or a profile, run `make docs`.
func TestRulesKoDocIsUpToDate(t *testing.T) {
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	got := RenderKo(content)
	path := filepath.Join("..", "..", "docs", "rules.ko.md")
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v; run `make docs`", err)
	}
	if string(want) != got {
		t.Error("docs/rules.ko.md is out of date; run `make docs`")
	}
}

// site/ko/kisa/index.html is what RenderKISASiteKo makes of the KISA profile. After changing a rule or a profile, run `make docs`.
func TestKISASiteKoIsUpToDate(t *testing.T) {
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RenderKISASiteKo(content, "kisa-2026")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("..", "..", "site", "ko", "kisa", "index.html")
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v; run `make docs`", err)
	}
	if string(want) != got {
		t.Error("site/ko/kisa/index.html is out of date; run `make docs`")
	}
	// Text from a rule is escaped, and every control has its section.
	for _, c := range content.Profiles["kisa-2026"].Controls {
		if !strings.Contains(got, `id="`+anchorID(c.ID)+`"`) {
			t.Errorf("no section for %s", c.ID)
		}
	}
	if strings.Contains(got, "<script") {
		t.Error("the page has a script")
	}
}

// site/stig/<dir>/index.html is what renderStigSiteEn makes of each STIG profile.
func TestStigSiteIsUpToDate(t *testing.T) {
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	for id := range content.Profiles {
		if strings.HasPrefix(id, "stig-") && !slices.ContainsFunc(stigSites, func(s stigSite) bool { return s.profile == id }) {
			t.Errorf("%s has no page", id)
		}
	}
	guide := string(mustRead(t, filepath.Join("..", "..", "docs", "stig.md")))
	for _, site := range stigSites {
		t.Run(site.profile, func(t *testing.T) {
			got, err := renderStigSiteEn(content, site)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("..", "..", "site", "stig", site.dir, "index.html")
			if *update {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v; run `make docs`", err)
			}
			if string(want) != got {
				t.Errorf("%s is out of date; run `make docs`", path)
			}
			prof := content.Profiles[site.profile]
			for _, c := range prof.Controls {
				if !strings.Contains(got, `id="`+anchorID(c.ID)+`"`) {
					t.Errorf("no section for %s", c.ID)
				}
			}
			// The numbers of the page are those of the profile and of the guide (docs/stig.md says them too).
			if !strings.Contains(prof.Title, site.version) || prof.StandardControls != site.controls ||
				!strings.Contains(guide, fmt.Sprintf("the %d controls (of the %d of %s)", len(prof.Controls), site.controls, site.version)) {
				t.Errorf("the profile, docs/stig.md and the page disagree about %s, %d and %d", site.version, site.controls, len(prof.Controls))
			}
			// The page names what it does not cover, and the numbers it states are the profile's.
			if !strings.Contains(got, "not a complete STIG assessment") || !strings.Contains(got, "<code>package</code> = <code>chrony</code>") || strings.Contains(got, "<script") {
				t.Error("the page lacks its disclaimer or the parameters of the generic checks")
			}
		})
	}
}

func TestInlineEscapesAndMakesCodeSpans(t *testing.T) {
	for in, want := range map[string]string{
		"plain":              "plain",
		"run `a < b` now":    "run <code>a &lt; b</code> now",
		"<script>x</script>": "&lt;script&gt;x&lt;/script&gt;",
		"unpaired ` tick":    "unpaired ` tick",
		"`one` and `two`":    "<code>one</code> and <code>two</code>",
	} {
		if got := inline(in); got != want {
			t.Errorf("inline(%q) = %q, want %q", in, got, want)
		}
	}
}

// Every built-in check has Korean text, and the Korean reference shows it (a check that falls back to English would
// show up as Hangul missing from its section).
func TestRulesKoDocIsKorean(t *testing.T) {
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	doc := RenderKo(content)
	for id, ck := range content.Checks {
		i := strings.Index(doc, "#### `"+id+"`")
		if i < 0 {
			continue // a check no profile maps
		}
		section := doc[i:]
		if j := strings.Index(section[5:], "\n#### "); j >= 0 {
			section = section[:j+5]
		}
		if !strings.Contains(section, "**이유.**") && ck.Rationale != "" {
			t.Errorf("%s: no reason in the Korean reference", id)
		}
		if ck.DescriptionKo == "" {
			t.Errorf("%s: no Korean description", id)
		}
	}
}

// docs/facts.md is what RenderFacts makes of the fact types of the collectors. After changing one, run `make docs`.
func TestFactsDocIsUpToDate(t *testing.T) {
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(content, collect.All()...)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RenderFacts(e, os.DirFS(filepath.Join("..", "..")), "internal/collect", "internal/facts")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("..", "..", "docs", "facts.md")
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v; run `make docs`", err)
	}
	if string(want) != got {
		t.Error("docs/facts.md is out of date; run `make docs`")
	}
	// The comments of the Go fields are attached: a known one is in its row.
	for _, doc := range []string{"| `sshd.config` | map of setting | Config holds the effective global settings", "| `sshd.config{}.explicit` | bool | Explicit is true when the value is set in a configuration file"} {
		if !strings.Contains(got, doc) {
			t.Errorf("the reference lacks the description %q", doc)
		}
	}
	for _, name := range []string{"## `sshd`", "`sshd.config`", "`login_defs`"} {
		if !strings.Contains(got, name) {
			t.Errorf("the reference lacks %s", name)
		}
	}
}

// The READMEs say how many checks there are.
func TestReadmesCountTheChecks(t *testing.T) {
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	for file, format := range map[string]string{"README.md": "%d checks behind them", "README.ko.md": "점검 %d개로"} {
		data, err := os.ReadFile(filepath.Join("..", "..", file))
		if err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf(format, len(content.Checks)); !strings.Contains(string(data), want) {
			t.Errorf("%s does not say %q", file, want)
		}
	}
}

func TestRenderCoversEveryControlAndCheck(t *testing.T) {
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	out := Render(content)
	for _, p := range content.Profiles {
		for _, c := range p.Controls {
			if !strings.Contains(out, "| "+c.ID+" |") {
				t.Errorf("control %s is missing", c.ID)
			}
			for _, ref := range c.Checks {
				if !strings.Contains(out, "#### `"+ref+"`") {
					t.Errorf("check %s is missing", ref)
				}
			}
		}
	}
	if Render(content) != out {
		t.Error("Render is not deterministic")
	}
}

func TestFactDocsRefuseTwoTypesOfOneName(t *testing.T) {
	src := fstest.MapFS{
		"a/a.go": {Data: []byte("package a\n\n// T is one.\ntype T struct {\n\t// X is x.\n\tX string `json:\"x\"`\n}\n")},
		"b/b.go": {Data: []byte("package b\n\n// T is another.\ntype T struct{}\n")},
	}
	if _, err := fieldDocs(src, []string{"a", "b"}); err == nil || !strings.Contains(err.Error(), "declared twice") {
		t.Errorf("err = %v", err)
	}
	// A group comment is nobody's comment.
	grouped := fstest.MapFS{"c/c.go": {Data: []byte("package c\n\n// The group.\ntype (\n\tA struct{}\n\tB struct{}\n)\n")}}
	docs, err := fieldDocs(grouped, []string{"c"})
	if err != nil || docs["A"] != "" || docs["B"] != "" {
		t.Errorf("docs = %v %v", docs, err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
