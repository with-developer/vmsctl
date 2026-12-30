package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/config"
	"github.com/with-developer/vmsctl/internal/engine"
)

// --no-config scans as if there were no vmsctl.yaml: no file is looked for in the working directory or named with --config,
// so its waivers, parameters and profile do not apply, and a file that would be refused does not stop the scan.
func TestScanWithoutTheConfigFile(t *testing.T) {
	// Not parallel: it changes the working directory.
	img := packImage(t, 0o644)
	dir := t.TempDir()
	t.Chdir(dir)
	// The second place is in the test's directory, not /etc/vmsctl: a file there on this machine does not change the test.
	defer func(l [][]string) { config.Locations = l }(config.Locations)
	config.Locations = [][]string{config.Locations[0], {filepath.Join(dir, "etc-vmsctl.yaml")}}

	// The baseline, with no file anywhere: a check that fails, to be waived below.
	base, _ := scanJSON(t, "--image-tar", img)
	failing := ""
	for _, c := range base.Checks {
		if c.Status == engine.StatusFail {
			failing = c.ID
			break
		}
	}
	if failing == "" {
		t.Fatal("no failing check in the baseline scan")
	}
	statusOf := func(res *engine.Result, id string) engine.Status {
		for _, c := range res.Checks {
			if c.ID == id {
				return c.Status
			}
		}
		return ""
	}
	waiver := "waivers:\n  - check: " + failing + "\n    reason: accepted\n    expires: 2099-01-31\n"

	tests := []struct {
		name    string
		file    string // the name of the file written to the working directory, if any
		content string
		mode    os.FileMode
		args    []string
		want    engine.Status // the status of the failing check
		profile string
	}{
		{"the file of the working directory applies", "vmsctl.yaml", waiver, 0o644, nil, engine.StatusWaived, "kisa-2026"},
		{"--no-config ignores its waiver", "vmsctl.yaml", waiver, 0o644, []string{"--no-config"}, engine.StatusFail, "kisa-2026"},
		{"--no-config ignores its profile", "vmsctl.yaml", "profile: essentials\n", 0o644, []string{"--no-config"}, "", "kisa-2026"},
		{"the file of the second place applies", "etc-vmsctl.yaml", "profile: essentials\n", 0o644, nil, "", "essentials"},
		{"--no-config ignores the file of the second place", "etc-vmsctl.yaml", waiver, 0o644, []string{"--no-config"}, engine.StatusFail, "kisa-2026"},
		// A file the scan would refuse (writable by others) or would stop at (the old name) is not looked at.
		{"--no-config does not check a file it does not read", "vmsctl.yaml", waiver, 0o666, []string{"--no-config"}, engine.StatusFail, "kisa-2026"},
		{"--no-config does not look for the old name", "hostlint.yaml", waiver, 0o644, []string{"--no-config"}, engine.StatusFail, "kisa-2026"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(dir, tt.file)
			if err := os.WriteFile(path, []byte(tt.content), tt.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tt.mode); err != nil { // past the umask
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Remove(path) })
			res, _ := scanJSON(t, append([]string{"--image-tar", img}, tt.args...)...)
			if tt.want != "" {
				if got := statusOf(res, failing); got != tt.want {
					t.Errorf("%s = %s, want %s", failing, got, tt.want)
				}
			}
			if len(res.Profiles) != 1 || res.Profiles[0].ID != tt.profile {
				t.Errorf("profiles = %+v, want %s", res.Profiles, tt.profile)
			}
			if tt.want == engine.StatusFail && len(res.Waivers) != 0 {
				t.Errorf("waiver notes = %+v, want none", res.Waivers)
			}
		})
	}
}

// --config names a file to read and --no-config says to read none: given both, the scan stops instead of picking one. A
// baseline is not pushed either.
func TestScanNoConfigConflicts(t *testing.T) {
	t.Parallel()
	cfg := filepath.Join(t.TempDir(), "vmsctl.yaml")
	if err := os.WriteFile(cfg, []byte("profile: essentials\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	img := packImage(t, 0o644)
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"--config", cfg, "--no-config"}, "--config and --no-config exclude each other"},
		{[]string{"--no-config", "--config", cfg}, "--config and --no-config exclude each other"},
		// An empty --config (a variable that was not set) is still a --config the user gave.
		{[]string{"--no-config", "--config="}, "--config and --no-config exclude each other"},
		// A baseline sent to a server would replace the host's result, its waived controls as new failures.
		{[]string{"--no-config", "--push", "https://vmsctl.example.org:8443"}, "--no-config is for a scan to compare with, not one to push"},
	}
	for _, tt := range tests {
		code, stdout, stderr := run(context.Background(), t, append([]string{"scan", "--image-tar", img}, tt.args...)...)
		if code != ExitError || !strings.Contains(stderr, tt.want) || stdout != "" {
			t.Errorf("%v: exit %d\n%s", tt.args, code, stderr)
		}
	}
}
