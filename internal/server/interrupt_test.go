package server

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/output"
)

// watchedDB opens connections that call after when a statement has run, before its caller goes on, and rows, if there is one, with
// what a query gave.
type watchedDB struct {
	driver driver.Driver
	dsn    string
	after  func()
	rows   func(driver.Rows) driver.Rows
}

func (w *watchedDB) Driver() driver.Driver { return w.driver }

func (w *watchedDB) Connect(context.Context) (driver.Conn, error) {
	c, err := w.driver.Open(w.dsn)
	if err != nil {
		return nil, err
	}
	return &watchedConn{c.(sqliteConn), w}, nil
}

// sqliteConn is what database/sql uses of a connection of the SQLite driver.
type sqliteConn interface {
	driver.Conn
	driver.ConnBeginTx
	driver.ConnPrepareContext
	driver.ExecerContext
	driver.QueryerContext
	driver.SessionResetter
	driver.Validator
}

type watchedConn struct {
	sqliteConn
	w *watchedDB
}

func (c *watchedConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	r, err := c.sqliteConn.ExecContext(ctx, query, args)
	c.w.after()
	return r, err
}

func (c *watchedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	r, err := c.sqliteConn.QueryContext(ctx, query, args)
	c.w.after()
	if err == nil && c.w.rows != nil {
		r = c.w.rows(r)
	}
	return r, err
}

// watch moves the store to a file and to connections that are watched, and returns them and a store that only reads the file.
func watch(t *testing.T, store *Store) (*watchedDB, *Store) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s.db")
	if err := store.Backup(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	w := &watchedDB{driver: store.db.Driver(), dsn: sqliteURI(path) + "?_txlock=immediate&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)", after: func() {}}
	_ = store.db.Close()
	store.db = sql.OpenDB(w)
	store.db.SetMaxOpenConns(1)
	if err := store.db.PingContext(t.Context()); err != nil { // it sets the journal mode, which changes the file
		t.Fatal(err)
	}
	reader, err := OpenStoreReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	return w, reader
}

// interruptAfter runs do with a context that ends when its nth statement has run, and reports whether there were that many.
func (w *watchedDB) interruptAfter(ctx context.Context, n int, do func(ctx context.Context) error) (interrupted bool, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	w.after = func() {
		if n--; n == 0 {
			cancel()
			// Time for the goroutine of database/sql that then rolls the transaction back. Were it too short, the commit would
			// find a context that ended and a transaction that did not, and return the context's error by itself.
			time.Sleep(5 * time.Millisecond)
		}
	}
	defer func() { w.after = func() {} }()
	err = do(ctx)
	return n <= 0, err
}

// Whichever statement of a transaction its context ends after, the last one before the commit included, the error is the context's:
// by it a command knows that it was interrupted (exit code 130). Nothing is changed then. (Prepared statements are not counted:
// see TestPreparedStatementOfAnInterruptedTransaction.)
func TestInterruptedTransactionGivesTheContextsError(t *testing.T) {
	result := bytes.ReplaceAll(fixture(t, "db-01.json"), []byte("019a43c2-0000-7000-8000-000000000002"), []byte("019a43c2-0000-7000-8000-000000000009"))
	res, err := output.ReadResult(bytes.NewReader(result))
	if err != nil {
		t.Fatal(err)
	}
	cred := &Credential{ID: 1, Scope: ScopeIngest}
	const online = `UPDATE hosts SET agent_profiles = 'kisa-2026', agent_seen_at = '9999-01-01T00:00:00.000000000Z'`
	const queued = `INSERT INTO agent_jobs (host_row, profile, requested_by, created_at, state) VALUES (1, 'kisa-2026', 1, '9999-01-01T00:00:00.000000000Z', 'queued')`
	for _, tc := range []struct {
		name, setUp string
		do          func(ctx context.Context, f *apiFixture) error
	}{
		{"prune", ``, func(ctx context.Context, f *apiFixture) error {
			n, err := f.store.Prune(ctx, time.Minute)
			if (n == 0) != (err != nil) {
				t.Errorf("prune: %d scans and %v", n, err)
			}
			return err
		}},
		{"delete a host", ``, func(ctx context.Context, f *apiFixture) error {
			_, err := f.store.DeleteHost(ctx, 1)
			return err
		}},
		{"delete the results of a profile", `INSERT INTO scans (host_row, received_at, scan_id, started_at, schema_version, tool_version, digest, doc)
			VALUES (1, '2099-01-01T00:00:00.000Z', 'x', '2026-11-02T12:00:00Z', 1, 'x', 'x', x'00')`, func(ctx context.Context, f *apiFixture) error {
			_, err := f.store.DeleteProfileResults(ctx, ActorCLI, "cli", 1, kisa)
			return err
		}},
		{"reset a host's key", `UPDATE hosts SET pubkey = 'key'`, func(ctx context.Context, f *apiFixture) error {
			_, err := f.store.ResetHostKey(ctx, 1, "")
			return err
		}},
		{"create a token", ``, func(ctx context.Context, f *apiFixture) error {
			_, _, err := f.store.CreateCredential(ctx, ScopeAPI, "test", "", 0)
			return err
		}},
		{"revoke a token", ``, func(ctx context.Context, f *apiFixture) error {
			_, err := f.store.RevokeCredential(ctx, 1)
			return err
		}},
		{"create a session", ``, func(ctx context.Context, f *apiFixture) error {
			_, err := f.store.CreateSession(ctx, 1)
			return err
		}},
		{"ingest", ``, func(ctx context.Context, f *apiFixture) error {
			_, err := f.store.IngestScan(ctx, cred, res, result, "test")
			return err
		}},
		{"audit", ``, func(ctx context.Context, f *apiFixture) error {
			return f.store.Audit(ctx, 0, "test", "test", "test")
		}},
		{"add a waiver", ``, func(ctx context.Context, f *apiFixture) error {
			_, err := f.store.AddWaivers(ctx, ActorCLI, "cli", []NewWaiver{{Asset: 1, Profile: kisa, Control: "U-01", Reason: "accepted", Expires: f.until(10)}})
			return err
		}},
		{"revoke a waiver", ``, func(ctx context.Context, f *apiFixture) error {
			_, err := f.store.RevokeWaivers(ctx, ActorCLI, "cli", []int64{1}, "", "not needed")
			return err
		}},
		{"request a scan", online, func(ctx context.Context, f *apiFixture) error {
			_, err := f.store.CreateJob(ctx, cred, "test", 1, kisa)
			return err
		}},
		{"claim a job", queued, func(ctx context.Context, f *apiFixture) error {
			job, err := f.store.ClaimJob(ctx, 1)
			if err == nil && job == nil {
				t.Error("claim a job: there was none")
			}
			return err
		}},
		{"claim no job", ``, func(ctx context.Context, f *apiFixture) error {
			_, err := f.store.ClaimJob(ctx, 1)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := waiverFixture(t)
			if tc.name == "revoke a waiver" {
				f.waive(t, "web-01", "U-01", f.until(10))
			} else if _, err := f.store.db.Exec(tc.setUp); err != nil {
				t.Fatal(err)
			}
			w, reader := watch(t, f.store)
			// SQLite counts for the reader what others committed.
			before := count(t, reader, `PRAGMA data_version`)
			for n := 1; ; n++ {
				interrupted, err := w.interruptAfter(t.Context(), n, func(ctx context.Context) error { return tc.do(ctx, f) })
				if !interrupted {
					if err != nil || n < 2 {
						t.Errorf("not interrupted, with %d statements: %v", n-1, err)
					}
					break
				}
				if !errors.Is(err, context.Canceled) {
					t.Errorf("interrupted after statement %d: %v, want the context's error", n, err)
				}
				if after := count(t, reader, `PRAGMA data_version`); after != before {
					t.Fatalf("interrupted after statement %d: the database was changed", n)
				}
			}
		})
	}
}

// A transaction that is over for another reason than its context is not taken for an interrupted one.
func TestCommitOfAFinishedTransaction(t *testing.T) {
	_, store := newTestServer(t)
	tx, err := store.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := commit(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if err := commit(t.Context(), tx); !errors.Is(err, sql.ErrTxDone) || errors.Is(err, context.Canceled) {
		t.Errorf("the second commit: %v, want only that the transaction is over", err)
	}
}

// A prepared statement is closed when the context of its transaction ends: the error is the context's here too.
func TestPreparedStatementOfAnInterruptedTransaction(t *testing.T) {
	_, store := newTestServer(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	w, err := newFactsWriter(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	if err := w.write(ctx, 1, &scanFacts{}); err != nil {
		t.Fatal(err)
	}
	cancel()
	for deadline := time.Now().Add(10 * time.Second); store.db.Stats().InUse > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the transaction was not rolled back")
		}
	}
	if err := w.write(ctx, 1, &scanFacts{}); !errors.Is(err, context.Canceled) {
		t.Errorf("%v, want the context's error", err)
	}
}
