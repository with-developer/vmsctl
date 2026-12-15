package output

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
)

func readFixture(t *testing.T, name string) *engine.Result {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "report", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	res, err := ReadResult(f)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func ids(list []ControlChange) string {
	var out []string
	for _, c := range list {
		out = append(out, c.ID)
	}
	return strings.Join(out, ",")
}

func TestDiffResults(t *testing.T) {
	older, newer := readFixture(t, "web-01-old.json"), readFixture(t, "web-01.json")
	d := DiffResults("old.json", older, "new.json", newer)
	if ids(d.Regressed) != "U-01" || len(d.Fixed)+len(d.Changed)+len(d.Added)+len(d.Removed) != 0 || d.Unchanged != 4 || len(d.Notes) != 0 {
		t.Fatalf("diff = %+v", d)
	}
	c := d.Regressed[0]
	if c.Old != engine.StatusPass || c.New != engine.StatusFail || len(c.Checks) != 1 || c.Checks[0].Ref != "ssh.permit-root-login" {
		t.Errorf("control change = %+v", c)
	}

	// The other way round, the same change is a fix, and nothing is lost.
	back := DiffResults("new.json", newer, "old.json", older)
	if ids(back.Fixed) != "U-01" || len(back.Regressed) != 0 || len(back.Notes) != 1 || !strings.Contains(back.Notes[0], "changes read backwards") {
		t.Errorf("reversed diff = %+v", back)
	}

	same := DiffResults("a", newer, "b", newer)
	if len(same.Regressed)+len(same.Fixed)+len(same.Changed) != 0 || same.Unchanged != len(newer.Controls) {
		t.Errorf("a result against itself changed: %+v", same)
	}
}

// Different hosts and revisions are compared with a note; controls found in one result only are added or removed.
func TestDiffDifferentHostsAndRevisions(t *testing.T) {
	d := DiffResults("web.json", readFixture(t, "web-01.json"), "db.json", readFixture(t, "db-01.json"))
	notes := strings.Join(d.Notes, "|")
	if !strings.Contains(notes, "different hosts (web-01 and db-01)") || !strings.Contains(notes, "revision 1 to 2") {
		t.Errorf("notes = %q", notes)
	}
	if len(d.Added)+len(d.Removed) == 0 {
		t.Errorf("no control added or removed: %+v", d)
	}
}

// FAIL to ERROR is a change, not a regression; ERROR to FAIL neither.
func TestDiffClassification(t *testing.T) {
	mk := func(status engine.Status) *engine.Result {
		return &engine.Result{
			Host:     engine.HostInfo{Hostname: "h"},
			Scan:     engine.ScanInfo{StartedAt: "2026-11-01T00:00:00Z"},
			Controls: []engine.ControlResult{{Profile: "p", ID: "U-1", Title: "t", Severity: engine.SeverityHigh, Status: status, Checks: []string{}}},
		}
	}
	for _, tt := range []struct {
		old, new engine.Status
		want     string // regressed, fixed or changed
	}{
		{engine.StatusPass, engine.StatusFail, "regressed"},
		{engine.StatusManual, engine.StatusError, "regressed"},
		{engine.StatusNotApplicable, engine.StatusFail, "regressed"},
		{engine.StatusFail, engine.StatusPass, "fixed"},
		{engine.StatusError, engine.StatusFail, "changed"},
		{engine.StatusFail, engine.StatusWaived, "changed"}, // a waiver is not a fix
		{engine.StatusWaived, engine.StatusFail, "changed"},
		{engine.StatusFail, engine.StatusError, "changed"},
		{engine.StatusPass, engine.StatusManual, "changed"},
		{engine.StatusManual, engine.StatusPass, "changed"},
	} {
		d := DiffResults("a", mk(tt.old), "b", mk(tt.new))
		got := map[string]int{"regressed": len(d.Regressed), "fixed": len(d.Fixed), "changed": len(d.Changed)}
		if got[tt.want] != 1 || got["regressed"]+got["fixed"]+got["changed"] != 1 {
			t.Errorf("%s → %s: %v, want %s", tt.old, tt.new, got, tt.want)
		}
	}
}

func TestWriteDiff(t *testing.T) {
	d := DiffResults("old.json", readFixture(t, "web-01-old.json"), "new.json", readFixture(t, "web-01.json"))
	var table bytes.Buffer
	if err := WriteDiff(&table, d, "table", Options{}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"vmsctl diff web-01", "Regressed (1)", "U-01", "PASS → FAIL", "1 regressed, 0 fixed"} {
		if !strings.Contains(table.String(), want) {
			t.Errorf("table lacks %q:\n%s", want, table.String())
		}
	}
	var js bytes.Buffer
	if err := WriteDiff(&js, d, "json", Options{}); err != nil {
		t.Fatal(err)
	}
	var back Diff
	if err := json.Unmarshal(js.Bytes(), &back); err != nil || len(back.Regressed) != 1 {
		t.Errorf("json: %v, %+v", err, back)
	}
	if err := WriteDiff(&bytes.Buffer{}, d, "yaml", Options{}); err == nil {
		t.Error("unknown format accepted")
	}
	// Text from a result cannot drive the terminal.
	d.New.Host = "evil\x1b[2J"
	var esc bytes.Buffer
	if err := WriteDiff(&esc, d, "table", Options{}); err != nil || strings.Contains(esc.String(), "\x1b") {
		t.Errorf("escape sequence in the table: %q", esc.String())
	}
}

// The status of a control can stay the same while a check of it goes wrong; and a control that is
// new in the later result and failing counts as getting worse.
func TestDiffCheckLevelAndAddedControls(t *testing.T) {
	mk := func(a, b engine.Status, extra ...engine.ControlResult) *engine.Result {
		return &engine.Result{
			Host: engine.HostInfo{Hostname: "h"},
			Scan: engine.ScanInfo{StartedAt: "2026-11-01T00:00:00Z"},
			Controls: append([]engine.ControlResult{{Profile: "p", ID: "U-05", Title: "t", Severity: engine.SeverityHigh,
				Status: engine.StatusFail, Checks: []string{"a", "b"}}}, extra...),
			Checks: []engine.CheckResult{{Ref: "a", Title: "A", Status: a}, {Ref: "b", Title: "B", Status: b}},
		}
	}
	d := DiffResults("o", mk(engine.StatusFail, engine.StatusPass), "n", mk(engine.StatusFail, engine.StatusFail))
	if ids(d.Regressed) != "U-05" || d.Regressions() != 1 || len(d.Regressed[0].Checks) != 1 || d.Regressed[0].Checks[0].Ref != "b" {
		t.Errorf("a check that went wrong in a failing control: %+v", d)
	}
	// A check that got better is only a change.
	d = DiffResults("o", mk(engine.StatusFail, engine.StatusFail), "n", mk(engine.StatusFail, engine.StatusPass))
	if ids(d.Changed) != "U-05" || d.Regressions() != 0 {
		t.Errorf("a check that got better: %+v", d)
	}
	added := engine.ControlResult{Profile: "p", ID: "U-68", Title: "new", Severity: engine.SeverityLow, Status: engine.StatusFail, Checks: []string{}}
	d = DiffResults("o", mk(engine.StatusFail, engine.StatusFail), "n", mk(engine.StatusFail, engine.StatusFail, added))
	if ids(d.Added) != "U-68" || d.Regressions() != 1 {
		t.Errorf("a failing control that is new: %+v", d)
	}
	added.Status = engine.StatusPass
	if d = DiffResults("o", mk(engine.StatusFail, engine.StatusFail), "n", mk(engine.StatusFail, engine.StatusFail, added)); d.Regressions() != 0 {
		t.Errorf("a passing control that is new counted: %+v", d)
	}
}

// Scans that differ in who ran them or with what are not directly comparable.
func TestDiffNotesPrivilegesAndTool(t *testing.T) {
	older, newer := readFixture(t, "web-01-old.json"), readFixture(t, "web-01.json")
	newer.Scan.Privileges.EUID = 1000
	newer.Scan.Tool.Version = "v9.9.9"
	newer.Scan.Target = engine.TargetInfo{Kind: "root", Root: "/mnt"}
	newer.Host.HostID = "aaaa"
	older.Host.HostID = "bbbb"
	notes := strings.Join(DiffResults("o", older, "n", newer).Notes, "|")
	for _, want := range []string{"as root and the other did not", "different targets (the running host and the root /mnt)", "versions differ", "different host IDs"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q: %s", want, notes)
		}
	}
}

// Two scans of an image are of the same target when they name the same image, whatever build of it (image ID) they read, and
// the user each scan ran as changes nothing about the files of an image.
func TestDiffNotesOfImages(t *testing.T) {
	image := func(digest string, euid int64) *engine.Result {
		r := readFixture(t, "web-01.json")
		r.Scan.Target = engine.TargetInfo{Kind: "root", Root: "image:ghcr.io/acme/app:1.4", Image: &engine.ImageInfo{Ref: "ghcr.io/acme/app:1.4", Digest: digest}}
		r.Scan.Privileges.EUID = euid
		return r
	}
	if d := DiffResults("o", image("sha256:aa", 0), "n", image("sha256:bb", 1000)); len(d.Notes) != 0 {
		t.Errorf("two scans of one image: %v", d.Notes)
	}
	// Another tag of the image is the same target too; so is a result from before scan.target.image, which names the
	// image only in its root.
	newTag := image("sha256:bb", 0)
	newTag.Scan.Target = engine.TargetInfo{Kind: "root", Root: "image:ghcr.io/acme/app:1.5", Image: &engine.ImageInfo{Ref: "ghcr.io/acme/app:1.5@sha256:bb"}}
	old := image("", 0)
	old.Scan.Target = engine.TargetInfo{Kind: "root", Root: "image:ghcr.io/acme/app:1.3"}
	if d := DiffResults("o", old, "n", newTag); len(d.Notes) != 0 {
		t.Errorf("an older result and another tag of the image: %v", d.Notes)
	}
	host := readFixture(t, "web-01.json")
	notes := strings.Join(DiffResults("o", host, "n", image("sha256:aa", host.Scan.Privileges.EUID)).Notes, "|")
	if !strings.Contains(notes, "different targets (the running host and the image ghcr.io/acme/app)") {
		t.Errorf("a host and an image: %s", notes)
	}
	// A registry's port is not a tag.
	if got := repository("localhost:5000/app"); got != "localhost:5000/app" {
		t.Errorf("repository = %q", got)
	}
}

// With more than one profile the table says which one a control is from.
func TestDiffTableShowsProfileWhenThereAreSeveral(t *testing.T) {
	d := &Diff{Regressed: []ControlChange{
		{Profile: "kisa-2026", ID: "U-01", Title: "t", Severity: engine.SeverityLow, Old: engine.StatusPass, New: engine.StatusFail},
		{Profile: "other", ID: "U-01", Title: "t", Severity: engine.SeverityLow, Old: engine.StatusPass, New: engine.StatusFail},
	}}
	var b bytes.Buffer
	if err := WriteDiff(&b, d, "table", Options{}); err != nil || !strings.Contains(b.String(), "kisa-2026 U-01") || !strings.Contains(b.String(), "other U-01") {
		t.Errorf("%v\n%s", err, b.String())
	}
}

// Lists without entries are [] in the JSON, not null.
func TestDiffJSONListsAreNeverNull(t *testing.T) {
	older := readFixture(t, "web-01.json")
	d := DiffResults("a", older, "b", older)
	var buf bytes.Buffer
	if err := WriteDiff(&buf, d, "json", Options{}); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"regressed", "fixed", "changed", "added", "removed", "notes"} {
		if !strings.Contains(buf.String(), `"`+key+`": []`) {
			t.Errorf("%s is not []:\n%s", key, buf.String())
		}
	}
}

// A profile with the same revision and another content, and policy packs that differ, are said in a diff.
func TestDiffNotesContentAndPacks(t *testing.T) {
	a, b := readFixture(t, "web-01.json"), readFixture(t, "web-01.json")
	b.Profiles[0].Digest = "sha256:" + strings.Repeat("a", 64)
	d := DiffResults("a", a, "b", b)
	if len(d.Notes) != 1 || !strings.Contains(d.Notes[0], "same revision but another content") {
		t.Errorf("notes = %v", d.Notes)
	}
	pack := engine.PackInfo{Name: "acme", Version: "1.0.0", Digest: "sha256:" + strings.Repeat("b", 64)}
	a, b = readFixture(t, "web-01.json"), readFixture(t, "web-01.json")
	b.Scan.Packs = []engine.PackInfo{pack}
	d = DiffResults("a", a, "b", b)
	if len(d.Notes) != 1 || !strings.Contains(d.Notes[0], "different policy packs (none and acme 1.0.0") {
		t.Errorf("notes = %v", d.Notes)
	}
	a.Scan.Packs = []engine.PackInfo{pack}
	if d = DiffResults("a", a, "b", b); len(d.Notes) != 0 {
		t.Errorf("the same pack was reported as different: %v", d.Notes)
	}
}

// Titles and IDs that come from a policy pack are escaped like the rest of what is printed.
func TestTableEscapesControlCharactersInTitlesAndIDs(t *testing.T) {
	res := readFixture(t, "web-01.json")
	res.Controls[0].Title = "Restrict \x1b[2K\r login"
	res.Controls[0].ID = "X-\x1b[1A01"
	for i := range res.Checks {
		res.Checks[i].Title = "check \x1b[2K title"
		res.Checks[i].ID = "x-a\x1b.b"
	}
	var buf bytes.Buffer
	if err := Write(&buf, res, "table", Options{Verbose: true}); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(buf.String(), "\x1b\r") {
		t.Errorf("a control character reached the table:\n%q", buf.String())
	}
}

// --lang ko shows the Korean titles of controls and checks where they exist, and the English ones elsewhere.
func TestDiffTableInKorean(t *testing.T) {
	older, newer := readFixture(t, "web-01-old.json"), readFixture(t, "web-01.json")
	for i := range newer.Controls {
		if newer.Controls[i].ID == "U-01" {
			newer.Controls[i].TitleKo = "한글 제목 U-01"
		}
	}
	for i := range newer.Checks {
		newer.Checks[i].TitleKo = "한글 점검 " + newer.Checks[i].Ref
	}
	d := DiffResults("old.json", older, "new.json", newer)
	var ko, en bytes.Buffer
	if err := WriteDiff(&ko, d, "table", Options{Lang: "ko"}); err != nil {
		t.Fatal(err)
	}
	if err := WriteDiff(&en, d, "table", Options{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ko.String(), "한글 제목 U-01") || !strings.Contains(ko.String(), "한글 점검 ") {
		t.Errorf("Korean table lacks the Korean titles:\n%s", ko.String())
	}
	if strings.Contains(en.String(), "한글") {
		t.Errorf("English table has Korean text:\n%s", en.String())
	}
	var js bytes.Buffer
	if err := WriteDiff(&js, d, "json", Options{Lang: "ko"}); err != nil || !strings.Contains(js.String(), `"titleKo"`) {
		t.Errorf("the JSON carries titleKo: %v", err)
	}
}
