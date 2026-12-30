package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWarnTokenFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("hlt_ing_secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for mode, want := range map[os.FileMode]string{
		0o600: "",
		0o640: "", // a group that was given it
		0o644: "vmsctl: warning: the token file " + path + " can be read by every user (mode 0644): run chmod 600 on it\n",
	} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		warnTokenFile(&b, path)
		if b.String() != want {
			t.Errorf("mode %04o: %q, want %q", mode, b.String(), want)
		}
	}

	// It is still used: what fails here is the server, not the token.
	image := imageArchive(t, "app:1", map[string]string{"etc/os-release": "ID=debian\nVERSION_ID=\"12\"\n"})
	doc := filepath.Join(t.TempDir(), "result.json")
	if code, _, stderr := run(t.Context(), t, "scan", "--no-config", "--image-tar", image, "--format", "json", "--output", doc, "--fail-on", "none"); code != ExitOK {
		t.Fatalf("exit code %d: %s", code, stderr)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, stderr := run(t.Context(), t, "push", doc, "--server", "https://127.0.0.1:1", "--token-file", path)
	if strings.Count(stderr, "can be read by every user") != 1 || !strings.Contains(stderr, "connect") || strings.Contains(stderr, "secret") {
		t.Errorf("stderr %q", stderr)
	}
	var b bytes.Buffer
	if warnTokenFile(&b, ""); b.Len() > 0 { // the token came from VMSCTL_TOKEN
		t.Errorf("without a file: %q", b.String())
	}
}
