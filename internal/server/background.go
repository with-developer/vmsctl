package server

import (
	"errors"
	"log/slog"

	"github.com/with-developer/vmsctl/internal/panics"
)

// ErrDatabaseLost means that work of the server panicked inside the database driver.
var ErrDatabaseLost = errors.New("the connection to the database was lost in a panic, so the server ends: start it again")

// Background runs the work the server does besides answering requests. Nothing recovers from a panic in a goroutine: it would end the
// server for every host, with what the panic said on standard error, which can hold a value of one.
type Background struct {
	Logger *slog.Logger // nil for none
	// Lost is called with ErrDatabaseLost after a panic that passed through database/sql. That does not give the connection back then,
	// and it is the only one (OpenStore), so the server cannot go on: it would answer no request that needs the database.
	Lost func(error)
}

// Run runs a piece of work. A panic in it is logged as that of a request is (guardPanics), with its place and not what it said, and the
// server goes on: its work is receiving results and showing them. What the work had not finished is as after an error of it: a
// transaction is rolled back, and it is tried again when it would run next.
func (b Background) Run(name string, work func()) {
	defer func() {
		if recover() == nil {
			return
		}
		if b.Logger != nil {
			b.Logger.Error("background work panicked: this is a bug of vmsctl, please report it", "work", name, "at", panics.Site())
		}
		if b.Lost != nil && panics.Through("database/sql") {
			b.Lost(ErrDatabaseLost)
		}
	}()
	work()
}
