package server

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

// panicDriver is a database whose driver panics in every query.
type panicDriver struct{}

func (panicDriver) Connect(context.Context) (driver.Conn, error) { return panicDriver{}, nil }
func (panicDriver) Driver() driver.Driver                        { return nil }
func (panicDriver) Prepare(string) (driver.Stmt, error)          { panic("s3cret") }
func (panicDriver) Begin() (driver.Tx, error)                    { panic("s3cret") }
func (panicDriver) Close() error                                 { return nil }

// After a panic inside the database driver, which keeps the only connection for good, the server is told to end; after another one, and
// after an error, it is not.
func TestBackgroundTellsWhenTheDatabaseIsLost(t *testing.T) {
	_, store := newTestServer(t)
	broken := sql.OpenDB(panicDriver{})
	broken.SetMaxOpenConns(1)
	for _, tc := range []struct {
		name string
		work func()
		at   string // "" for no panic
		want error
	}{
		{"in the database", func() { _ = broken.QueryRow("SELECT 1") }, "server.panicDriver.Prepare background_test.go:", ErrDatabaseLost},
		{"after the database answered", func() {
			var n int
			if err := store.db.QueryRow("SELECT 1").Scan(&n); err != nil || n != 1 {
				t.Error(n, err)
			}
			panic("s3cret")
		}, "server.TestBackgroundTellsWhenTheDatabaseIsLost.", nil},
		{"no panic", func() {}, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			var lost error
			Background{Logger: slog.New(slog.NewTextHandler(&logs, nil)), Lost: func(err error) { lost = err }}.Run("prune", tc.work)
			if !errors.Is(lost, tc.want) {
				t.Errorf("lost: %v, want %v", lost, tc.want)
			}
			log := logs.String()
			if (tc.at == "") != (log == "") || !strings.Contains(log, tc.at) || strings.Contains(log, "s3cret") {
				t.Errorf("log %q, want it to have only the place %q", log, tc.at)
			}
		})
	}
	if n := broken.Stats().InUse; n != 1 {
		t.Errorf("%d connections are in use after the panic of the driver, want the lost one: is ending the server still needed?", n)
	}
	Background{}.Run("prune", func() { panic("s3cret") }) // nobody to tell
}
