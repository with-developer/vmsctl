package cli

import (
	"bytes"
	"context"
	"database/sql"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// heldWriter holds back every write that holds mark until release is closed, and says on held when
// the first one arrives. The other writes go through.
type heldWriter struct {
	mark    string
	release chan struct{}
	held    chan struct{}
	once    sync.Once
	mu      sync.Mutex
	buf     bytes.Buffer
}

func (h *heldWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), h.mark) {
		h.once.Do(func() { close(h.held) })
		<-h.release
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.buf.Write(p)
}

func (h *heldWriter) String() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.buf.String()
}

// checkNoBackgroundWork fails the test if a prune loop or a notifier of "server run" still runs. It
// looks at every goroutine of the test binary: the tests of this package do not run in parallel.
func checkNoBackgroundWork(t *testing.T) {
	t.Helper()
	buf := make([]byte, 1<<20)
	stacks := string(buf[:runtime.Stack(buf, true)])
	for _, fn := range []string{"cli.pruneLoop", "(*Notifier).Run"} {
		if strings.Contains(stacks, fn) {
			t.Errorf("%s still runs after server run returned", fn)
		}
	}
}

// TestServerRunWaitsForItsBackgroundWork proves that "server run" does not return, and so does not
// close the database, while its prune loop or its notifier still runs: each is held in the middle of
// writing a log line when the command is told to stop, and the command must not return before it ends.
func TestServerRunWaitsForItsBackgroundWork(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		mark string // the log line the background work writes, and is held on
	}{
		// Scan 2 is older than the retention and not the latest of its host: the first prune deletes it.
		{"prune loop", []string{"--retention", "1h"}, "pruned old scans"},
		// A cursor the notifier cannot read: its first tick fails, and it logs the error.
		{"notifier", []string{"--retention", "0", "--webhook-url", "http://127.0.0.1:9/hook"}, "msg=webhook"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := filepath.Join(t.TempDir(), "server.db")
			schemaDB(t, db, latestSchema(t))
			raw, err := sql.Open("sqlite", "file:"+db)
			if err != nil {
				t.Fatal(err)
			}
			for _, q := range []string{
				`INSERT INTO scans (id, host_row, received_at, scan_id, started_at, schema_version, tool_version, digest, doc) VALUES (2, 1, '2026-10-01T00:00:00Z', 'scan-2', '2026-10-01T00:00:00Z', 1, '0.50.0', 'sha256:01', x'00')`,
				`INSERT INTO notify_state (name, value) VALUES ('scan-cursor', 'not a cursor')`,
			} {
				if _, err := raw.Exec(q); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
			}
			if err := raw.Close(); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			stderr := &heldWriter{mark: tc.mark, release: make(chan struct{}), held: make(chan struct{})}
			released := false
			release := func() {
				if !released {
					released = true
					close(stderr.release)
				}
			}
			defer release()
			var out bytes.Buffer
			listening := make(chan struct{})
			var once sync.Once
			stdout := &cancelOnWrite{w: &out, mark: "listening on", cancel: func() { once.Do(func() { close(listening) }) }}
			args := append([]string{"server", "--db", db, "run", "--listen", "127.0.0.1:0", "--plain-http"}, tc.args...)
			done := make(chan int, 1)
			go func() { done <- Execute(ctx, args, stdout, stderr) }()

			for _, wait := range []chan struct{}{stderr.held, listening} {
				select {
				case <-wait:
				case code := <-done:
					t.Fatalf("returned before the server listened and the background work logged: %d %q", code, stderr.String())
				}
			}
			cancel() // the server stops at once; the background work is in the middle of a log line
			select {
			case code := <-done:
				t.Fatalf("server run returned (%d) while its %s still ran", code, tc.name)
			case <-time.After(time.Second):
			}
			release()
			select {
			case code := <-done:
				if code != ExitOK && code != ExitInterrupted {
					t.Errorf("exit code %d: %q", code, stderr.String())
				}
			case <-time.After(30 * time.Second):
				t.Fatal("server run did not return once its background work could end")
			}
			if !strings.Contains(stderr.String(), tc.mark) {
				t.Errorf("the log line was lost: %q", stderr.String())
			}
			checkNoBackgroundWork(t)
		})
	}
}

// TestServerRunEndsItsBackgroundWorkWhenServeFails proves that waiting for the background work does
// not hang the command when the server fails to start: the context is still alive then, and the
// command must end the work itself.
func TestServerRunEndsItsBackgroundWorkWhenServeFails(t *testing.T) {
	db := filepath.Join(t.TempDir(), "server.db")
	args := []string{"server", "--db", db, "run", "--listen", "192.0.2.1:0", "--plain-http", "--retention", "1h", "--webhook-url", "http://127.0.0.1:9/hook"}
	var out, stderr bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- Execute(context.Background(), args, &out, &stderr) }()
	select {
	case code := <-done:
		if code != ExitError || !strings.Contains(stderr.String(), "only allowed on a loopback address") {
			t.Errorf("%d %q %q", code, out.String(), stderr.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("server run hung after the server failed to start")
	}
	checkNoBackgroundWork(t)
}
