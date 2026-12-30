//go:build linux

package cli

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/server"
)

// A scan with a policy pack is sent to the fleet server like any other (ADR 0016): the result is stored as it is, the pack's
// profile is one the dashboard can choose, and the host's page names the pack.
func TestPushWithAPack(t *testing.T) {
	// Not parallel: it sets environment variables.
	store, err := server.OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	srv := httptest.NewServer(server.New(server.Config{Store: store, Rate: 100000}).Handler())
	t.Cleanup(srv.Close)
	ctx := context.Background()
	ingest, _, err := store.CreateCredential(ctx, server.ScopeIngest, "img", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	api, _, err := store.CreateCredential(ctx, server.ScopeAPI, "read", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMSCTL_TOKEN", ingest)
	root := fakeRoot(t)
	pack := copyExamplePack(t)

	code, _, stderr := run(ctx, t, "scan", "--root", root, "--pack", pack, "-p", "x-acme-baseline", "--push", srv.URL, "--fail-on", "none")
	if code != ExitOK || !strings.Contains(stderr, "result sent to "+srv.URL) {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	get := func(path string, into any) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+api)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, resp.StatusCode, body)
		}
		if err := json.Unmarshal(body, into); err != nil {
			t.Fatalf("GET %s: %v\n%s", path, err, body)
		}
	}
	var profiles struct {
		Profiles []server.ProfileUse `json:"profiles"`
	}
	get("/api/v1/profiles", &profiles)
	if len(profiles.Profiles) != 1 || profiles.Profiles[0].ID != "x-acme-baseline" {
		t.Errorf("profiles: %+v", profiles.Profiles)
	}
	var host server.HostDetail
	get("/api/v1/hosts/1?profile=x-acme-baseline", &host)
	if len(host.Packs) != 1 || host.Packs[0].Name != "acme" || !strings.HasPrefix(host.Packs[0].Digest, "sha256:") {
		t.Errorf("packs of the host: %+v", host.Packs)
	}
	if len(host.Controls) == 0 {
		t.Error("the host has none of the pack's controls")
	}
}

// A pack gives the built-in checks their parameters (ADR 0012, the amendment), and what a file has beside the value that it asks for is
// in no output: the arguments of a core dump program, a forced command, a word that a password may not have.
func TestAPacksParametersShowNoSecret(t *testing.T) {
	t.Parallel()
	const secret = "s3cr3t-Token"
	root := fakeRoot(t)
	for name, content := range map[string]string{
		"etc/sysctl.d/10-core.conf":       "kernel.core_pattern = |/usr/bin/upload --token " + secret + "\nkernel.kexec_load_disabled = 1\n",
		"etc/ssh/sshd_config":             "LogLevel VERBOSE\nForceCommand /usr/bin/x " + secret + "\nSetEnv TOKEN=" + secret + "\nMatch User bob\n  LogLevel QUIET\n  ForceCommand /usr/bin/x " + secret + "\n",
		"etc/security/pwquality.conf":     "minlen = 8\nbadwords = " + secret + "\n",
		"etc/security/faillock.conf":      "deny = 9\n# " + secret + "\n",
		"usr/sbin/sshd":                   "",
		"etc/systemd/system/upload.timer": "[Timer]\n# " + secret + "\n",
	} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pack := copyExamplePack(t)
	prof := `id: x-acme-baseline
revision: 3
title: Acme baseline
controls:
  - {id: P-1, title: core, severity: low, checks: [sysctl.parameter], params: {sysctl.parameter: {name: kernel.core_pattern, value: core}}}
  - {id: P-2, title: sshd, severity: low, checks: [ssh.setting], params: {ssh.setting: {setting: loglevel, pattern: verbose}}}
  - {id: P-3, title: match, severity: low, checks: [ssh.match-setting], params: {ssh.match-setting: {setting: loglevel, pattern: verbose}}}
  - {id: P-4, title: words, severity: low, checks: [accounts.pwquality-file-setting], params: {accounts.pwquality-file-setting: {setting: minlen, min: "15"}}}
  - {id: P-5, title: lock, severity: low, checks: [accounts.lockout-setting], params: {accounts.lockout-setting: {setting: deny, pattern: "[1-3]"}}}
  - {id: P-6, title: unit, severity: low, checks: [services.unit-active], params: {services.unit-active: {unit: upload.timer}}}
`
	if err := os.WriteFile(filepath.Join(pack, "profiles", "x-acme-baseline.yaml"), []byte(prof), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "table", "sarif", "junit", "markdown", "csv"} {
		code, out, stderr := run(context.Background(), t, "scan", "--root", root, "--pack", pack, "-p", "x-acme-baseline", "--fail-on", "none", "--format", format)
		if code != ExitOK {
			t.Fatalf("%s: exit %d: %s", format, code, stderr)
		}
		if strings.Contains(out+stderr, secret) {
			t.Errorf("%s shows the secret", format)
		}
		if format != "json" {
			continue
		}
		var res engine.Result
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatal(err)
		}
		got := map[string]engine.Status{}
		for _, c := range res.Controls {
			got[c.ID] = c.Status
		}
		// This root has no libpwquality, whose version decides which files count, and nothing enables the timer.
		want := map[string]engine.Status{"P-1": engine.StatusFail, "P-2": engine.StatusPass, "P-3": engine.StatusFail, "P-4": engine.StatusError, "P-5": engine.StatusFail, "P-6": engine.StatusFail}
		if !maps.Equal(got, want) {
			t.Errorf("controls = %v, want %v\n%s", got, want, out)
		}
	}
}
