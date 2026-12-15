package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
)

const testPackCheck = `id: x-acme.motd-present
version: 1
title: /etc/motd is owned by root
severity: low
description: Checks the owner of /etc/motd.
rationale: A banner anyone can edit is no banner.
remediation: chown root /etc/motd
file:
  paths: [/etc/motd]
  owner: [root]
  mode: "0644"
  missing: error
tests:
  - name: as required
    files:
      /etc/motd: {mode: "0644"}
    want: PASS
  - name: writable
    files:
      /etc/motd: {mode: "0666"}
    want: FAIL
  - name: missing
    input: absent
    want: ERROR
`

const testPackProfile = `id: x-acme-baseline
revision: 1
title: Acme baseline
controls:
  - id: A-01
    title: The banner is root's
    severity: low
    checks: [x-acme.motd-present]
`

// writePack makes a pack in a new directory: path → content; names ending in / are directories.
func writePack(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	chmodTree(t, dir)
	return dir
}

// chmodTree makes the directories 0755 and the files 0644, whatever the umask was.
func chmodTree(t *testing.T, dir string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.Chmod(p, 0o755)
		}
		if d.Type().IsRegular() {
			return os.Chmod(p, 0o644)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func goodPack() map[string]string {
	return map[string]string{
		"pack.yaml":                      "format: 1\nname: acme\nversion: 1.2.0\ndescription: Acme's baseline\n",
		"rules/x-acme/motd-present.yaml": testPackCheck,
		"profiles/x-acme-baseline.yaml":  testPackProfile,
	}
}

func TestLoadPack(t *testing.T) {
	dir := writePack(t, goodPack())
	p, err := LoadPack(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "acme" || p.Version != "1.2.0" || len(p.Files) != 3 || !strings.HasPrefix(p.Digest, "sha256:") {
		t.Fatalf("%+v", p)
	}
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := content.Extend(p.Source)
	if err != nil || len(pc.Checks) != 1 || len(pc.Profiles) != 1 {
		t.Fatalf("%+v %v", pc, err)
	}
	// The digest follows the bytes, and only the bytes.
	again, _ := LoadPack(dir)
	if again.Digest != p.Digest {
		t.Error("the digest of the same pack differs")
	}
	if err := os.WriteFile(filepath.Join(dir, "profiles/x-acme-baseline.yaml"), []byte(testPackProfile+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	changed, err := LoadPack(dir)
	if err != nil || changed.Digest == p.Digest {
		t.Errorf("a changed profile has the digest of the old one: %v", err)
	}
}

func TestLoadPackRefuses(t *testing.T) {
	with := func(extra map[string]string, drop ...string) map[string]string {
		m := goodPack()
		for _, d := range drop {
			delete(m, d)
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"no manifest":          {with(nil, "pack.yaml"), "pack.yaml is missing"},
		"a stray file":         {with(map[string]string{"README.md": "x"}), `"README.md" is not part of a pack`},
		"a stray .yml":         {with(map[string]string{"rules/x-acme/other.yml": "x"}), "nothing else is allowed there"},
		"a file in rules":      {with(map[string]string{"rules/stray.yaml": "x"}), "rules/<area>/<name>.yaml"},
		"nested too deep":      {with(map[string]string{"rules/x-acme/sub/a.yaml": "x"}), "nothing else is allowed there"},
		"a bad file name":      {with(map[string]string{"profiles/Bad_Name.yaml": "x"}), "profiles/<id>.yaml"},
		"a profile directory":  {with(map[string]string{"profiles/sub/a.yaml": "x"}), "profiles/<id>.yaml"},
		"an unknown field":     {with(map[string]string{"pack.yaml": "format: 1\nname: acme\nversion: 1\nextra: x\n"}), `line 4: unknown key "extra"`},
		"format 2":             {with(map[string]string{"pack.yaml": "format: 2\nname: acme\nversion: 1\n"}), "format must be 1"},
		"a bad name":           {with(map[string]string{"pack.yaml": "format: 1\nname: Acme Inc\nversion: 1\n"}), "name must be lowercase kebab case"},
		"no version":           {with(map[string]string{"pack.yaml": "format: 1\nname: acme\n"}), "version is required"},
		"needs a newer vmsctl": {with(map[string]string{"pack.yaml": "format: 1\nname: acme\nversion: 1\nrequires_vmsctl: v99.0.0\n"}), "needs vmsctl v99.0.0 or later"},
		"the old key":          {with(map[string]string{"pack.yaml": "format: 1\nname: acme\nversion: 1\nrequires_hostlint: v0.15.0\n"}), "call it requires_vmsctl"},
		"a big file":           {with(map[string]string{"rules/x-acme/big.yaml": strings.Repeat("a", maxPackFile+1)}), "larger than 256 KiB"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writePack(t, tc.files)
			// "needs a newer vmsctl" only holds for release builds: a dev build skips the check.
			_, err := LoadPack(dir)
			if name == "needs a newer vmsctl" && err == nil {
				t.Skip("a development build does not check requires_vmsctl")
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestLoadPackTrust(t *testing.T) {
	dir := writePack(t, goodPack())
	// A file anyone in the group could change.
	if err := os.Chmod(filepath.Join(dir, "rules/x-acme/motd-present.yaml"), 0o664); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPack(dir); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Errorf("a group-writable file: %v", err)
	}
	chmodTree(t, dir)
	if err := os.Chmod(filepath.Join(dir, "rules"), 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPack(dir); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Errorf("a world-writable directory: %v", err)
	}
	chmodTree(t, dir)
	// A symbolic link is refused, also one that stays inside the pack.
	if err := os.Symlink("motd-present.yaml", filepath.Join(dir, "rules/x-acme/alias.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPack(dir); err == nil || !strings.Contains(err.Error(), "nothing else is allowed there") {
		t.Errorf("a symbolic link: %v", err)
	}
	// Nothing outside the pack is read through a link in its place either.
	os.Remove(filepath.Join(dir, "rules/x-acme/alias.yaml"))
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "x.yaml"), []byte(testPackCheck), 0o644); err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(filepath.Join(dir, "rules"))
	if err := os.Symlink(outside, filepath.Join(dir, "rules")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPack(dir); err == nil {
		t.Error("rules/ was a link to a directory outside the pack")
	}
	if _, err := LoadPack(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing directory")
	}
}

func TestLoadPackTooManyEntries(t *testing.T) {
	files := goodPack()
	for i := 0; i <= maxPackEntries; i++ {
		files["profiles/p"+strings.Repeat("a", i%20)+string(rune('a'+i%26))+strings.Repeat("b", i/26)+".yaml"] = "x"
	}
	dir := writePack(t, files)
	if _, err := LoadPack(dir); err == nil {
		t.Error("a directory with too many entries was read")
	}
}

// The old key requires_hostlint is refused with the new name, whatever it says (ADR 0017).
func TestRequiresOldKeyRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		m  PackManifest
		ok bool
	}{
		"new key":     {PackManifest{Format: 1, Name: "acme", Version: "1", RequiresVmsctl: "v0.15.0"}, true},
		"old key":     {PackManifest{Format: 1, Name: "acme", Version: "1", RequiresHostlint: "v0.15.0"}, false},
		"both keys":   {PackManifest{Format: 1, Name: "acme", Version: "1", RequiresVmsctl: "v0.15.0", RequiresHostlint: "v0.15.0"}, false},
		"new too new": {PackManifest{Format: 1, Name: "acme", Version: "1", RequiresVmsctl: "v9.0.0"}, false},
		"neither":     {PackManifest{Format: 1, Name: "acme", Version: "1"}, true},
	} {
		if err := checkManifest(&tc.m, "v0.27.0"); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRequiresVmsctl(t *testing.T) {
	m := func(req string) *PackManifest {
		return &PackManifest{Format: 1, Name: "acme", Version: "1", RequiresVmsctl: req}
	}
	for _, tc := range []struct {
		requires, current string
		ok                bool
	}{
		{"v0.15.0", "v0.15.0", true},
		{"v0.15.0", "v0.16.1", true},
		{"v0.15.0", "v1.0.0", true},
		{"v0.15.0", "v0.14.9", false},
		{"v0.15.0", "v0.9.0", false},
		{"v0.15.0", "v0.15.0-rc1", false},
		{"v0.15.0", "v0.14.0-3-gabc1234", false},
		{"v0.15.0", "v0.15.1-rc1", true},
		{"v0.15.0", "dev", true},
		{"v0.15.0", "(devel)", true},
		{"", "v0.1.0", true},
		{"0.15", "v0.15.0", false},
	} {
		err := checkManifest(m(tc.requires), tc.current)
		if (err == nil) != tc.ok {
			t.Errorf("requires %q with %q: %v", tc.requires, tc.current, err)
		}
	}
}

func TestManifestFields(t *testing.T) {
	for name, files := range map[string]string{
		"two documents":            "format: 1\nname: acme\nversion: 1\n---\nformat: 1\nname: other\nversion: 2\n",
		"a version with an escape": "format: 1\nname: acme\nversion: \"1.0\\e[2J\"\n",
		"a version with a space":   "format: 1\nname: acme\nversion: \"1 0\"\n",
	} {
		g := goodPack()
		g["pack.yaml"] = files
		if _, err := LoadPack(writePack(t, g)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestControlWaiverNeedsAProfileWhenTwoHaveTheControl(t *testing.T) {
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	// Two profiles with a control of the same ID.
	other := *content.Profiles["essentials"]
	other.ID = "twin"
	other.Controls = append([]engine.Control(nil), other.Controls...)
	other.Controls[0].ID = "U-01"
	content.Profiles["twin"] = &other
	f := &File{Waivers: []Waiver{{Control: "U-01", Revision: 15, Reason: "x", Expires: "2099-01-01"}}}
	err = f.ValidateProfiles(content, []string{"kisa-2026", "twin"})
	if err == nil || !strings.Contains(err.Error(), "more than one scanned profile has the control") {
		t.Errorf("err = %v", err)
	}
	f.Waivers[0].Profile = "kisa-2026"
	if err := f.ValidateProfiles(content, []string{"kisa-2026", "twin"}); err != nil {
		t.Errorf("err = %v", err)
	}
	// One profile: no need to say.
	f.Waivers[0].Profile = ""
	if err := f.ValidateProfiles(content, []string{"kisa-2026"}); err != nil {
		t.Errorf("err = %v", err)
	}
}

// A control waiver for a profile the scan does not use does not stop it (an agent scans one profile per job): it is
// still checked against that profile, and a profile nobody knows is an error. The checks that do not need the profile
// still apply when it cannot be checked.
func TestControlWaiverForAnotherProfile(t *testing.T) {
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	rev, dg := content.Profiles["kisa-2026"].Revision, "sha256:"+strings.Repeat("0", 64)
	for name, tc := range map[string]struct {
		w    Waiver
		want string // "" for no error
	}{
		"another profile":                {Waiver{Control: "U-01", Profile: "kisa-2026", Revision: rev, Reason: "x", Expires: "2099-01-01"}, ""},
		"another profile, no revision":   {Waiver{Control: "U-01", Profile: "kisa-2026", Reason: "x", Expires: "2099-01-01"}, "needs the profile revision"},
		"another profile, no such ctl":   {Waiver{Control: "U-99", Profile: "kisa-2026", Revision: rev, Reason: "x", Expires: "2099-01-01"}, `the profile kisa-2026 has no control "U-99"`},
		"another profile, errors":        {Waiver{Control: "U-01", Profile: "kisa-2026", Revision: rev, Reason: "x", Expires: "2099-01-01", Errors: true}, "errors applies to check waivers"},
		"an unknown profile":             {Waiver{Control: "U-01", Profile: "kisa-2025", Revision: rev, Reason: "x", Expires: "2099-01-01"}, `unknown profile "kisa-2025"`},
		"an unknown profile, bad expiry": {Waiver{Control: "U-01", Profile: "kisa-2025", Revision: rev, Reason: "x", Expires: "soon"}, "expires must be a date"},
		"a pack profile not loaded":      {Waiver{Control: "AC-1", Profile: "x-acme", Revision: 1, Digest: dg, Reason: "x", Expires: "2099-01-01"}, ""},
		"a pack profile, no revision":    {Waiver{Control: "AC-1", Profile: "x-acme", Digest: dg, Reason: "x", Expires: "2099-01-01"}, "needs the profile revision"},
		"a pack profile, no digest":      {Waiver{Control: "AC-1", Profile: "x-acme", Revision: 1, Reason: "x", Expires: "2099-01-01"}, "needs its digest"},
		"a pack profile, no reason":      {Waiver{Control: "AC-1", Profile: "x-acme", Revision: 1, Digest: dg, Expires: "2099-01-01"}, "reason is required"},
		"a pack profile, bad host":       {Waiver{Control: "AC-1", Profile: "x-acme", Revision: 1, Digest: dg, Reason: "x", Expires: "2099-01-01", Hosts: []string{"["}}, "host pattern"},
		"no profile named, not scanned":  {Waiver{Control: "U-01", Revision: rev, Reason: "x", Expires: "2099-01-01"}, "if the waiver is for another profile, name it"},
		"check and control, elsewhere":   {Waiver{Check: "ssh-root-login", Control: "U-01", Profile: "x-acme", Reason: "x", Expires: "2099-01-01"}, "exactly one of check and control"},
	} {
		f := &File{Waivers: []Waiver{tc.w}}
		err := f.ValidateProfiles(content, []string{"essentials"})
		if (tc.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

// Pack profiles are not named after their pack: with a pack loaded, a pack profile nobody knows is a typo, not the
// profile of a pack that is not loaded, and a waiver naming it would never apply.
func TestControlWaiverForAnUnknownPackProfile(t *testing.T) {
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	p, err := LoadPack(writePack(t, goodPack()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := content.Extend(p.Source); err != nil {
		t.Fatal(err)
	}
	dg := content.ProfileDigest(content.Profiles["x-acme-baseline"])
	for name, tc := range map[string]struct {
		w    Waiver
		want string // "" for no error
	}{
		"the loaded pack's profile, not scanned": {Waiver{Control: "A-01", Profile: "x-acme-baseline", Revision: 1, Digest: dg, Reason: "x", Expires: "2099-01-01"}, ""},
		"a pack profile with a typo":             {Waiver{Control: "A-01", Profile: "x-acme-basline", Revision: 1, Digest: dg, Reason: "x", Expires: "2099-01-01"}, `unknown profile "x-acme-basline"`},
	} {
		f := &File{Waivers: []Waiver{tc.w}}
		err := f.ValidateProfiles(content, []string{"essentials"})
		if (tc.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}
