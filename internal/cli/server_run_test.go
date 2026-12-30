package cli

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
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
	// Not parallel: it depends on time.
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
	// Not parallel: it depends on time.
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

// panicWriter panics, with what it was to write, on the first write that holds mark: a panic in the middle of the background work that logs it.
// With a database, the panic is that of its driver.
type panicWriter struct {
	mark string
	db   *sql.DB
	done bool // the panic happened: its log line comes after it
	mu   sync.Mutex
	buf  bytes.Buffer
	seen chan struct{} // closed when the line after the panic is there
}

func (w *panicWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case !w.done && strings.Contains(string(p), w.mark):
		w.done = true
		if w.db != nil {
			_ = w.db.QueryRow("SELECT 1")
		}
		panic("s3cret " + string(p))
	case w.done && strings.Contains(string(p), "panicked"):
		defer close(w.seen)
	}
	return w.buf.Write(p)
}

// panicDriver is a database whose driver panics in every query.
type panicDriver struct{}

func (panicDriver) Connect(context.Context) (driver.Conn, error) { return panicDriver{}, nil }
func (panicDriver) Driver() driver.Driver                        { return nil }
func (panicDriver) Prepare(string) (driver.Stmt, error)          { panic("s3cret") }
func (panicDriver) Begin() (driver.Tx, error)                    { panic("s3cret") }
func (panicDriver) Close() error                                 { return nil }

func (w *panicWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// A panic in any of the background work of "server run" is logged with its place, and the server goes on until it is stopped.
func TestServerRunGoesOnAfterAPanicInItsBackgroundWork(t *testing.T) {
	// Not parallel: it depends on time.
	for _, tc := range []struct {
		work, mark string
		args       []string
		sql        string
	}{
		{"prune", "pruned old scans", []string{"--retention", "1h"},
			`INSERT INTO scans (id, host_row, received_at, scan_id, started_at, schema_version, tool_version, digest, doc) VALUES (2, 1, '2026-10-01T00:00:00Z', 'scan-2', '2026-10-01T00:00:00Z', 1, '0.50.0', 'sha256:01', x'00')`},
		{"webhook", "msg=webhook", []string{"--retention", "0", "--webhook-url", "http://127.0.0.1:9/hook"},
			`INSERT INTO notify_state (name, value) VALUES ('scan-cursor', 'not a cursor')`},
		{"trend", "reading the scans of the trend", []string{"--retention", "0"}, `ALTER TABLE scans RENAME COLUMN received_at TO gone`},
	} {
		t.Run(tc.work, func(t *testing.T) {
			db := filepath.Join(t.TempDir(), "server.db")
			schemaDB(t, db, latestSchema(t))
			raw, err := sql.Open("sqlite", "file:"+db)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := raw.Exec(tc.sql); err != nil {
				t.Fatal(err)
			}
			if err := raw.Close(); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			stderr := &panicWriter{mark: tc.mark, seen: make(chan struct{})}
			done := make(chan int, 1)
			go func() {
				done <- Execute(ctx, append([]string{"server", "--db", db, "run", "--listen", "127.0.0.1:0", "--plain-http"}, tc.args...), io.Discard, stderr)
			}()
			select {
			case <-stderr.seen:
			case code := <-done:
				t.Fatalf("server run ended (%d): %s", code, stderr.String())
			}
			select {
			case code := <-done:
				t.Errorf("server run ended after the panic (%d): %s", code, stderr.String())
			case <-time.After(100 * time.Millisecond):
			}
			cancel()
			select {
			case code := <-done:
				if code != ExitOK && code != ExitInterrupted {
					t.Errorf("exit code %d: %s", code, stderr.String())
				}
			case <-time.After(30 * time.Second):
				t.Fatal("server run did not stop")
			}
			log := stderr.String()
			if !strings.Contains(log, `level=ERROR msg="background work panicked: this is a bug of vmsctl, please report it" work=`+tc.work+` at="cli.(*panicWriter).Write server_run_test.go:`) ||
				!strings.Contains(log, "server.Background.Run background.go:") {
				t.Errorf("the log does not say where the panic was: %s", log)
			}
			if strings.Contains(log, "s3cret") {
				t.Errorf("the log has what the panic said: %s", log)
			}
			checkNoBackgroundWork(t)
		})
	}
}

// A panic inside the database driver can take the only connection with it: the server says so and ends with an error, for a service manager to
// start it again, rather than stay up without its database.
func TestServerRunEndsWhenAPanicLosesTheDatabase(t *testing.T) {
	// Not parallel: it depends on time.
	db := filepath.Join(t.TempDir(), "server.db")
	schemaDB(t, db, latestSchema(t))
	raw, err := sql.Open("sqlite", "file:"+db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO notify_state (name, value) VALUES ('scan-cursor', 'not a cursor')`); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	stderr := &panicWriter{mark: "msg=webhook", db: sql.OpenDB(panicDriver{}), seen: make(chan struct{})}
	code := Execute(ctx, []string{"server", "--db", db, "run", "--listen", "127.0.0.1:0", "--plain-http", "--retention", "0", "--webhook-url", "http://127.0.0.1:9/hook"}, io.Discard, stderr)
	if log := stderr.String(); code != ExitError || !strings.Contains(log, "work=webhook") || !strings.Contains(log, "vmsctl: the connection to the database was lost in a panic") || strings.Contains(log, "s3cret") {
		t.Errorf("%d %s", code, log)
	}
	checkNoBackgroundWork(t)
}
