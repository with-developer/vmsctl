// Package server is vmsctl's fleet server: it receives scan results that hosts
// push, keeps them in SQLite and (in later changes) serves them to a dashboard.
// See docs/adr/0010-fleet-server-and-dashboard.md.
//
// A result is untrusted input from a possibly compromised host: it is validated,
// bounded and kept as text. The server has no channel to the hosts it knows about.
package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	_ "modernc.org/sqlite" // the pure-Go SQLite driver: the binary stays static

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/signing"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Store is the server's database.
type Store struct {
	db  *sql.DB
	now func() time.Time
	// maxDoc is maxStoredDoc; a test lowers it.
	maxDoc int64
	// schema and known are the database's schema version and the latest this vmsctl knows, set by OpenStoreReadOnly.
	schema, known int
	// made is true when OpenStore made the database: the file held none yet.
	made bool
	// scanIDMark says the schema keeps the highest scan ID ever given (migration 0011, ADR 0024): ingest gives a new scan
	// the next one. Without it (a database left at an older schema by a test) SQLite picks the ID, as before.
	scanIDMark bool
	// scanFacts says the schema has migration 0012: ingest keeps the facts of a scan (see scanFacts).
	scanFacts bool
	// waivers says the schema has migration 0013: the server keeps waivers.
	waivers bool
	// reported is what the hosts reported in the scans of the trend, kept in memory.
	reported reportedScans
}

// OpenStore opens (and creates) the database at path and applies the migrations: it sets a server up. A file that is
// not a vmsctl server database is made one only when it holds nothing yet (#481): one with tables of another
// application is refused and left as it is. A database whose schema is newer than this vmsctl knows is refused with
// ErrSchemaNewer, and left as it is.
// path ":memory:" gives a private in-memory database, for tests.
func OpenStore(path string, opts ...OpenOption) (*Store, error) {
	return openStore(path, true, 0, opts...)
}

// OpenOption adds to opening a database to change it.
type OpenOption func(*openOptions)

type openOptions struct {
	ctx      context.Context
	reading  func(results int)
	panicked func(results int, at string)
}

// WithContext stops the long part of an upgrade, reading the stored results, when ctx ends: opening the database fails,
// and the next time goes on from there.
func WithContext(ctx context.Context) OpenOption { return func(o *openOptions) { o.ctx = ctx } }

// OnReadingResults calls f with the number of stored results that are about to be read for an upgrade (see fillScanFacts).
// It can take minutes, in which the caller has nothing else to show.
func OnReadingResults(f func(results int)) OpenOption {
	return func(o *openOptions) { o.reading = f }
}

// OnPanickedResults calls f when the reading of stored results for an upgrade panicked, with their number and where the first was. The
// database opens all the same, and the next opening reads them again (see fillScanFacts).
func OnPanickedResults(f func(results int, at string)) OpenOption {
	return func(o *openOptions) { o.panicked = f }
}

// OpenExistingStore opens the vmsctl server database at path to change it, and applies the migrations as OpenStore
// does. It makes nothing: a file that is not there, or that is not a vmsctl server database (even an empty one), is
// refused and left as it is, as OpenStoreReadOnly refuses it.
func OpenExistingStore(path string, opts ...OpenOption) (*Store, error) {
	if path == ":memory:" {
		return nil, errors.New("an in-memory database is never an existing one")
	}
	return openStore(path, false, 0, opts...)
}

// openStore opens the database at path to change it; mayMake says whether a file with no vmsctl database in it yet may
// be made one. It applies the migrations up to version last (0: all of them; the tests set up older databases).
func openStore(path string, mayMake bool, last int, opts ...OpenOption) (*Store, error) {
	with := openOptions{ctx: context.Background(), reading: func(int) {}, panicked: func(int, string) {}}
	for _, o := range opts {
		o(&with)
	}
	if path != ":memory:" {
		if err := checkOldTarget(path); err != nil {
			return nil, err
		}
		if err := securePath(path, mayMake); err != nil {
			return nil, err
		}
	}
	// Write transactions start with BEGIN IMMEDIATE (_txlock): the server and the command
	// line share the file, and a transaction that reads and then writes must not fail
	// halfway on another process's commit.
	dsn := sqliteURI(path) + "?_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One writer at a time is what SQLite gives; one connection keeps it simple and
	// makes an in-memory database one database.
	db.SetMaxOpenConns(1)
	s := &Store{db: db, now: time.Now, maxDoc: maxStoredDoc}
	ctx := context.Background()
	// A database a newer vmsctl migrated is refused before anything is written (#479): this vmsctl does not know its
	// tables, constraints or triggers, so it must not serve or change it, as happens after going back to an earlier
	// release. So is a file that is not a vmsctl server database (#481), unless mayMake and it holds nothing yet: the
	// migrations would add the vmsctl tables to another application's file. One older than this vmsctl, or a new one,
	// is migrated. The journal mode is set only after this check: setting it rewrites the header of a database that is
	// not in WAL mode yet, such as a restored backup or another application's file.
	have, _, err := s.checkSchema(ctx, mayMake)
	if err != nil {
		_ = db.Close()
		return nil, openError(path, err)
	}
	s.made = have <= 0
	if path != ":memory:" {
		if _, err := db.ExecContext(ctx, `PRAGMA journal_mode=WAL`); err != nil { // kept in the file: it holds for every connection
			_ = db.Close()
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	err = s.migrateTo(ctx, last)
	if err == nil && s.scanFacts {
		err = s.fillFacts(with.ctx, with.reading, with.panicked)
	}
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// Again after the migrations: a newer vmsctl may have migrated the database since the check above.
	if _, _, err := s.schemaVersions(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// ErrSchemaNewer means the database was migrated by a newer vmsctl: this one does not know its tables.
var ErrSchemaNewer = errors.New("schema newer than this vmsctl knows")

// OpenStoreReadOnly opens an existing database to read it, as it is: no migration runs and its contents and schema
// are never changed, so a newer vmsctl can read (and back up) the database of the version it is about to replace,
// which can still open it. (SQLite itself may still write files as any reader does: in WAL mode it makes the -wal and
// -shm files, and the last connection to close moves the WAL into the database file.)
// A database whose schema is newer than this vmsctl knows is refused with ErrSchemaNewer, as OpenStore refuses it; an
// older one is opened, and SchemaVersion tells. A file that is not a vmsctl server database is refused.
func OpenStoreReadOnly(path string) (*Store, error) {
	if path == ":memory:" {
		return nil, errors.New("an in-memory database has nothing to read")
	}
	if err := checkOldTarget(path); err != nil {
		return nil, err
	}
	fi, err := os.Stat(path) //nolint:forbidigo // the server's own database, not the scanned host
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by other users (mode %04o): run chmod 600 on it", path, fi.Mode().Perm())
	}
	// query_only refuses every change through this connection. The journal mode is not set: a database in WAL mode
	// stays in it, and setting it would rewrite the header of one that is not. Transactions are deferred, so a reader
	// never takes the write lock the running server needs.
	dsn := sqliteURI(path) + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=query_only(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, now: time.Now, maxDoc: maxStoredDoc}
	have, known, err := s.checkSchema(context.Background(), false)
	if err != nil {
		_ = db.Close()
		return nil, openError(path, err)
	}
	s.schema, s.known = have, known
	return s, nil
}

// openError is the error of a database at path that could not be read. SQLite says no more than "unable to open database
// file" when this user may not open it, as after a backup was restored as root: the error then names the reason and
// what to do.
func openError(path string, err error) error {
	f, openErr := os.Open(path) //nolint:forbidigo,gosec // the server's own database (G304: --db)
	if openErr == nil {
		_ = f.Close()
	}
	if errors.Is(openErr, fs.ErrPermission) {
		return fmt.Errorf("%w: run this as the user the server runs as, or as root (a database that was restored from a backup has to be given to that user first: chown it)", openErr)
	}
	return fmt.Errorf("%s: %w", path, err)
}

// checkSchema returns the schema version of the database and the latest one this vmsctl knows, and refuses a database
// this vmsctl must not open: one whose schema is newer (ErrSchemaNewer), and a file that is not a vmsctl server
// database. Every way of opening the database decides with it. With mayMake, a file that holds nothing yet is not
// refused, and have is then -1 or 0 (see schemaVersions): an empty file, or one in which the first run stopped before
// its first migration was done. Only the commands that set a server up make a database. It only reads.
func (s *Store) checkSchema(ctx context.Context, mayMake bool) (have, known int, err error) {
	have, known, err = s.schemaVersions(ctx)
	if err != nil {
		return 0, 0, err
	}
	if have > 0 {
		// The tables of the first migration, which every vmsctl database has: another application may keep its own
		// schema_migrations table, with the same columns. A later migration may rebuild one of them (0010 drops hosts
		// and renames its copy to hosts), but within its transaction: a committed database always has all three.
		var core int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('hosts', 'scans', 'audit')`).Scan(&core); err != nil {
			return 0, 0, err
		}
		if core != 3 {
			return 0, 0, notVmsctl("it has a schema_migrations table, but not the tables of vmsctl")
		}
		return have, known, nil
	}
	// Anything but the table of migrations a first run made: another application's tables, indexes, views or
	// triggers. (Internal tables such as sqlite_sequence come only with tables of its own.)
	var other int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE name <> 'schema_migrations'`).Scan(&other); err != nil {
		return 0, 0, err
	}
	why := "it has no schema_migrations table"
	if have == 0 {
		why = "no migration was recorded"
	}
	switch {
	case other == 0 && mayMake:
		return have, known, nil
	case other == 0:
		why += `: only "vmsctl server run" and "vmsctl server token create" make a database`
	case mayMake:
		why += ", and it is not empty: vmsctl makes a database only in an empty file"
	}
	return 0, 0, notVmsctl(why)
}

// notVmsctl is the error of a file that is not a vmsctl server database, saying why.
func notVmsctl(why string) error { return fmt.Errorf("not a vmsctl server database (%s)", why) }

// schemaVersions returns the schema version of the database and the latest one this vmsctl knows, and refuses a
// database whose schema is newer with ErrSchemaNewer: both opening it to read and opening it to migrate do. have is -1
// when the database has no schema_migrations table, and 0 when it has one but no migration was recorded. A
// schema_migrations table of another kind than vmsctl's (another application's) is refused. It only reads.
func (s *Store) schemaVersions(ctx context.Context) (have, known int, err error) {
	known, err = knownSchema()
	if err != nil {
		return 0, 0, err
	}
	have, err = s.schemaVersionKnowing(ctx, known)
	if err != nil {
		return 0, 0, err
	}
	return have, known, nil
}

// schemaVersionKnowing is schemaVersions for a vmsctl that knows the migrations up to version known: the tests ask what
// an earlier release decides.
func (s *Store) schemaVersionKnowing(ctx context.Context, known int) (have int, err error) {
	var tables int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'`).Scan(&tables); err != nil {
		return 0, err
	}
	if tables == 0 {
		return -1, nil
	}
	// Other migration tools name their table schema_migrations too, without applied_at (and with versions such as
	// 20230101120000, which would read as a newer vmsctl's).
	var stamped int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('schema_migrations') WHERE name = 'applied_at'`).Scan(&stamped); err != nil {
		return 0, err
	}
	if stamped == 0 {
		return 0, notVmsctl("its schema_migrations table is not vmsctl's: it has no applied_at column")
	}
	var v sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil {
		return 0, err
	}
	if !v.Valid {
		return 0, nil
	}
	if int(v.Int64) > known {
		return 0, fmt.Errorf("%w: its schema version is %d, and this vmsctl knows up to %d: a newer vmsctl migrated it, so use that version", ErrSchemaNewer, v.Int64, known)
	}
	return int(v.Int64), nil
}

// Made says whether OpenStore made the database, in a file that held none yet (one that was not there, or empty).
func (s *Store) Made() bool { return s.made }

// SchemaVersion returns the schema version of a database opened with OpenStoreReadOnly, and the latest one this
// vmsctl knows: the database is older when have < known (a server of this version migrates it when it starts).
func (s *Store) SchemaVersion() (have, known int) { return s.schema, s.known }

// knownSchema is the latest schema version this vmsctl has a migration for.
func knownSchema() (int, error) {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return 0, err
	}
	latest := 0
	for _, e := range entries {
		v, err := migrationVersion(e.Name())
		if err != nil {
			return 0, err
		}
		latest = max(latest, v)
	}
	return latest, nil
}

// sqliteURI is path as a SQLite URI filename (https://www.sqlite.org/uri.html), so that any file name opens that file:
// in a URI ? starts the parameters, # a fragment and % an escape, so they are escaped (the driver also cuts its own
// parameters at the first ?), and an absolute path gets an empty authority, as one that starts with // would otherwise
// be read as a host. ":memory:" stays the in-memory database.
func sqliteURI(path string) string {
	var b strings.Builder
	b.WriteString("file:")
	if strings.HasPrefix(path, "/") {
		b.WriteString("//")
	}
	for i := 0; i < len(path); i++ {
		switch c := path[i]; c {
		case '%', '?', '#':
			fmt.Fprintf(&b, "%%%02X", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// oldTarget is the file that path opened before it was escaped (#445): SQLite read "file:"+path as a URI, so the name
// was cut at the first ? or # and its %HH escapes were decoded. It is "" when that is path itself, or when that path
// opened nothing (a NUL byte, or a path starting with // which was read as a host).
func oldTarget(path string) string {
	if strings.HasPrefix(path, "//") {
		return ""
	}
	cut := path
	if i := strings.IndexAny(cut, "?#"); i >= 0 {
		cut = cut[:i]
	}
	var b strings.Builder
	for i := 0; i < len(cut); i++ {
		if c := cut[i]; c == '%' && i+2 < len(cut) && isHex(cut[i+1]) && isHex(cut[i+2]) {
			v, _ := strconv.ParseUint(cut[i+1:i+3], 16, 8)
			b.WriteByte(byte(v))
			i += 2
		} else {
			b.WriteByte(c)
		}
	}
	old := b.String()
	if old == path || old == "" || strings.ContainsRune(old, 0) {
		return ""
	}
	return old
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// checkOldTarget refuses to start an empty database where an older vmsctl kept the data elsewhere: with a --db that
// holds ?, # or %, it made the named file empty (securePath) but SQLite wrote to oldTarget. Opening the empty file now
// would show a fleet with no hosts, scans or tokens and say nothing.
func checkOldTarget(path string) error {
	old := oldTarget(path)
	if old == "" {
		return nil
	}
	fi, err := os.Stat(path) //nolint:forbidigo // the server's own database, not the scanned host
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != 0 {
		return nil
	}
	ofi, err := os.Stat(old) //nolint:forbidigo // the file an older vmsctl used for the same --db
	if err != nil || !ofi.Mode().IsRegular() || ofi.Size() == 0 {
		return nil
	}
	chmod := ""
	if ofi.Mode().Perm()&0o077 != 0 { // SQLite made it, not securePath
		chmod = ", then run chmod 600 on it"
	}
	return fmt.Errorf("%s is empty, but vmsctl before this version kept the data of this --db in %s (it misread ?, # and %% in the path): stop the server and rename %s (and its -wal and -shm files) to %s%s", path, old, old, path, chmod)
}

// securePath makes sure the database is private: the file is created with mode 0600 (SQLite
// gives its -wal and -shm files the same mode), and one that others can read is refused. It
// holds the raw results of the whole fleet. A file that is not there is made only with mayMake.
func securePath(path string, mayMake bool) error {
	fi, err := os.Stat(path) //nolint:forbidigo // the server's own database, not the scanned host
	switch {
	case errors.Is(err, fs.ErrNotExist) && mayMake:
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:forbidigo,gosec // the server creates its own database (G304: --db)
		if err != nil {
			return err
		}
		return f.Close()
	case err != nil:
		return err
	case fi.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("%s can be read by other users (mode %04o): run chmod 600 on it", path, fi.Mode().Perm())
	}
	return nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// migrateTo applies the numbered SQL files in migrations/ that have not run yet, up to version last (0: all of them),
// each in its own transaction.
//
// A migration runs with foreign keys off, as SQLite's procedure for rebuilding a table asks
// (https://www.sqlite.org/lang_altertable.html#otheralter): dropping a table that others refer to with ON DELETE CASCADE
// would otherwise delete their rows. PRAGMA foreign_key_check runs before it commits, and a reference it broke fails it;
// foreign keys are on again afterwards. The pragma has no effect inside a transaction, so it is set on the one
// connection the migrations run on.
func (s *Store) migrateTo(ctx context.Context, last int) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return err
	}
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	applied := false
	for _, name := range names {
		version, err := migrationVersion(name)
		if err != nil {
			return err
		}
		if last > 0 && version > last {
			break
		}
		var done int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, version).Scan(&done); err != nil {
			return err
		}
		if done > 0 {
			continue
		}
		body, err := fs.ReadFile(migrationFS, "migrations/"+name)
		if err != nil {
			return err
		}
		if err := s.applyMigration(ctx, conn, version, string(body)); err != nil {
			return fmt.Errorf("migration %s: %w", name, err)
		}
		applied = true
	}
	if applied {
		// A migration that rebuilt a table wrote all of it to the write-ahead log.
		emptyWAL(ctx, conn)
	}
	// What the schema is after the migrations decides how ingest numbers scans, whether it keeps their facts, and whether there are
	// waivers.
	return conn.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'scan_id_mark'),
		EXISTS (SELECT 1 FROM schema_migrations WHERE version = ?), EXISTS (SELECT 1 FROM schema_migrations WHERE version = ?)`,
		scanFactsVersion, waiversVersion).Scan(&s.scanIDMark, &s.scanFacts, &s.waivers)
}

// emptyWAL gives back the space of the write-ahead log, which keeps the size it grew to. Only space: what was written is
// committed, so a failure (or a reader in another process that keeps the log in use) does not matter.
func emptyWAL(ctx context.Context, conn *sql.Conn) {
	var busy, logged, moved int
	_ = conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logged, &moved)
}

// applyMigration runs the statements of one migration (separated by lines holding only ";;") and records it, with
// foreign keys off (see migrateTo).
func (s *Store) applyMigration(ctx context.Context, conn *sql.Conn, version int, body string) (err error) {
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return err
	}
	defer func() {
		// Also when ctx ended: the connection goes back to the pool and must not keep foreign keys off.
		if _, onErr := conn.ExecContext(context.WithoutCancel(ctx), `PRAGMA foreign_keys = ON`); onErr != nil && err == nil {
			err = onErr
		}
	}()
	var off int
	if err := conn.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&off); err != nil {
		return err
	}
	if off != 0 {
		return errors.New("foreign keys could not be turned off")
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// Another process that opened the database at the same time may have applied it while this one waited for the
	// write lock.
	var applied int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, version).Scan(&applied); err != nil {
		return err
	}
	if applied > 0 {
		return nil
	}
	// Only what the migration breaks fails it: a broken reference already there (a row deleted with foreign keys off,
	// outside vmsctl) must not keep the server from starting.
	before, err := foreignKeyViolations(ctx, tx)
	if err != nil {
		return err
	}
	for _, stmt := range strings.Split(body, "\n;;\n") {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	after, err := foreignKeyViolations(ctx, tx)
	if err != nil {
		return err
	}
	for ref, n := range after {
		if n > before[ref] {
			return fmt.Errorf("%d rows of %s would refer to missing rows of %s", n-before[ref], ref.table, ref.parent)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, version, s.stamp()); err != nil {
		return err
	}
	return commit(ctx, tx)
}

// foreignKey is one foreign key of a table.
type foreignKey struct {
	table, parent string
	id            int
}

// foreignKeyViolations counts, for each foreign key, the rows that refer to a row that does not exist. Rows are counted
// rather than named: a rebuilt table without an INTEGER PRIMARY KEY gives its rows new rowids.
func foreignKeyViolations(ctx context.Context, tx *sql.Tx) (map[foreignKey]int, error) {
	rs, err := tx.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[foreignKey]int{}
	for rs.Next() {
		var fk foreignKey
		var row sql.NullInt64
		if err := rs.Scan(&fk.table, &row, &fk.parent, &fk.id); err != nil {
			return nil, err
		}
		out[fk]++
	}
	return out, rs.Err()
}

// migrationVersion is the number at the start of a migration file name ("0001_init.sql").
func migrationVersion(name string) (int, error) {
	digits, _, _ := strings.Cut(name, "_")
	n, err := strconv.Atoi(digits)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("migration file %q does not start with its version number", name)
	}
	return n, nil
}

// stampLayout has a fixed width, so that timestamps sort as text.
const stampLayout = "2006-01-02T15:04:05.000000000Z07:00"

func (s *Store) stamp() string { return s.now().UTC().Format(stampLayout) }

// Errors of an ingest that the caller answers with a status.
var (
	// ErrDuplicate means a scan with this ID was received for the host before, with other content.
	ErrDuplicate = errors.New("a scan with this ID was already received with different content")
	// ErrIdentity means the result claims a host the credential, or the known hosts, do not allow.
	ErrIdentity = errors.New("host identity conflict")
)

// IngestOption adds to an ingest.
type IngestOption func(*ingestOptions)

type ingestOptions struct{ key, sig string }

// WithSignature says the document was signed: key is the public key and sig the signature (both
// base64), already verified against the document by the caller.
func WithSignature(key, sig string) IngestOption {
	return func(o *ingestOptions) { o.key, o.sig = key, sig }
}

// IngestResult says what a received scan became.
type IngestResult struct {
	ScanRow    int64
	HostRow    int64
	ReceivedAt string
	Digest     string
	// Duplicate is true when the same document was received before: a retry. Nothing was stored.
	Duplicate bool
}

// IngestScan stores a validated result. raw is the document as received (kept
// unchanged next to the rows derived from it). It enforces the host identity rules of
// ADR 0010: a bound credential speaks for one host name and host ID; a known name never
// gets a second host ID; a scan ID is stored once per host. The same document sent again
// is a retry and is acknowledged without being stored twice.
func (s *Store) IngestScan(ctx context.Context, cred *Credential, res *engine.Result, raw []byte, remote string, opts ...IngestOption) (*IngestResult, error) {
	var in ingestOptions
	for _, o := range opts {
		o(&in)
	}
	sum := sha256.Sum256(raw)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTx(ctx, nil) // BEGIN IMMEDIATE: what is read here is still true when written
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// A token bound to a public key accepts only results signed with that key (no trust on first use).
	if cred.PubKey != "" && in.key != cred.PubKey {
		return nil, fmt.Errorf("%w: this token only accepts results signed with its key", ErrIdentity)
	}
	name, hostID := res.Host.Hostname, res.Host.HostID
	if cred.BoundName != "" {
		if !boundMatches(cred.BoundName, name) {
			return nil, fmt.Errorf("%w: the token is for host %q, the result is of %q: make the token with --host set to the name of this host", ErrIdentity, cred.BoundName, name)
		}
		// The first result pins the host ID; after that it must match. The pin is read in
		// this transaction, not taken from the request's earlier look at the credential.
		var pinned sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT bound_host_id FROM credentials WHERE id = ?`, cred.ID).Scan(&pinned); err != nil {
			return nil, err
		}
		switch {
		case pinned.String != "" && hostID != pinned.String:
			return nil, fmt.Errorf("%w: the host ID differs from the one this token was first used with", ErrIdentity)
		case pinned.String == "" && hostID != "":
			if _, err := tx.ExecContext(ctx, `UPDATE credentials SET bound_host_id = ? WHERE id = ? AND bound_host_id IS NULL`, hostID, cred.ID); err != nil {
				return nil, err
			}
		}
	}
	// A name that is known with another host ID is not merged: it may be another machine.
	var other int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE name = ? AND host_id != ? AND host_id != ''`, name, hostID).Scan(&other); err != nil {
		return nil, err
	}
	switch {
	case other > 0 && hostID != "":
		return nil, fmt.Errorf("%w: the name %q is known with another host ID (if the machine was re-installed, remove the old host: vmsctl server host delete)", ErrIdentity, name)
	case other > 0:
		return nil, fmt.Errorf("%w: the name %q is known with a host ID and this result has none", ErrIdentity, name)
	}
	// A name is a host or an image, not both: a result must not take over the row of the other kind.
	of := columnsOf(res)
	kind := of.kind
	// A prefix token is for the images of an organization's CI: it does not make hosts that count in the fleet's numbers.
	if kind != kindImage && strings.HasSuffix(cred.BoundName, "*") {
		return nil, fmt.Errorf("%w: a token bound to a prefix is for images, and this is the result of a host", ErrIdentity)
	}
	var otherKind int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE name = ? AND kind != ?`, name, kind).Scan(&otherKind); err != nil {
		return nil, err
	}
	if otherKind > 0 {
		return nil, fmt.Errorf("%w: the name %q is already used by %s", ErrIdentity, name, map[string]string{kindHost: "an image", kindImage: "a host"}[kind])
	}
	received := s.stamp()
	if hostID != "" {
		// A host that first sent no ID and now sends one is the same host: its row takes the ID. The waivers made for the
		// host without one end here: nothing shows that the machine is the one they were made for.
		var row int64
		switch err := tx.QueryRowContext(ctx, `UPDATE hosts SET host_id = ? WHERE name = ? AND host_id = '' RETURNING id`, hostID, name).Scan(&row); {
		case err == nil:
			if err := s.revokeWaiversOf(ctx, tx, received, actorServer, remote, row, "the host now sends a host ID"); err != nil {
				return nil, err
			}
		case !errors.Is(err, sql.ErrNoRows):
			return nil, err
		}
	}
	// Only a new host is inserted: an INSERT that a conflict turns into nothing would still use up an ID (hosts is
	// AUTOINCREMENT), and the IDs would grow with the results rather than the hosts.
	if _, err := tx.ExecContext(ctx, `INSERT INTO hosts (name, host_id, created_at, kind) SELECT ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM hosts WHERE name = ? AND host_id = ?)`,
		name, hostID, received, kind, name, hostID); err != nil {
		return nil, err
	}
	var hostRow int64
	var hostKey string
	if err := tx.QueryRowContext(ctx, `SELECT id, pubkey FROM hosts WHERE name = ? AND host_id = ?`, name, hostID).Scan(&hostRow, &hostKey); err != nil {
		return nil, err
	}
	// A host that has signed before keeps signing, with the same key: an unsigned result, or one
	// signed with another key, is what a thief of the token (or a compromised host) would send.
	switch {
	case hostKey != "" && in.key == "":
		return nil, fmt.Errorf("%w: this host sends signed results, and this one is not signed", ErrIdentity)
	case hostKey != "" && in.key != hostKey:
		return nil, fmt.Errorf("%w: signed with another key than the one registered for this host (reset it with: vmsctl server host reset-key)", ErrIdentity)
	case hostKey == "" && in.key != "":
		if _, err := tx.ExecContext(ctx, `UPDATE hosts SET pubkey = ? WHERE id = ?`, in.key, hostRow); err != nil {
			return nil, err
		}
	}
	// A new scan gets the ID after the highest ever given (ADR 0024), never one of a deleted scan; a retry that the
	// conflict turns into nothing inserts no row, so the trigger does not raise the mark and no ID is used up.
	insScan := `INSERT INTO scans (id, host_row, received_at, scan_id, started_at, schema_version, tool_version, digest, doc, pubkey, signature, packs, image_ref, image_digest)
		VALUES ((SELECT last + 1 FROM scan_id_mark), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (host_row, scan_id) DO NOTHING`
	if !s.scanIDMark {
		insScan = `INSERT INTO scans (host_row, received_at, scan_id, started_at, schema_version, tool_version, digest, doc, pubkey, signature, packs, image_ref, image_digest)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (host_row, scan_id) DO NOTHING`
	}
	r, err := tx.ExecContext(ctx, insScan,
		hostRow, received, of.scanID, of.startedAt, of.schemaVersion, of.toolVersion, digest, gz.Bytes(), in.key, in.sig, packsJSON(res.Scan.Packs), of.imageRef, of.imageDigest)
	if err != nil {
		return nil, err
	}
	if n, err := r.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		// Received before: the same document is a retry (acknowledged, not stored again), another is a conflict.
		var rowID int64
		var storedDigest, storedAt string
		if err := tx.QueryRowContext(ctx, `SELECT id, digest, received_at FROM scans WHERE host_row = ? AND scan_id = ?`, hostRow, res.Scan.ID).Scan(&rowID, &storedDigest, &storedAt); err != nil {
			return nil, err
		}
		if storedDigest != digest {
			return nil, ErrDuplicate
		}
		return &IngestResult{ScanRow: rowID, HostRow: hostRow, ReceivedAt: storedAt, Digest: digest, Duplicate: true}, nil
	}
	scanRow, err := r.LastInsertId()
	if err != nil {
		return nil, err
	}
	// What the list shows of the host comes from the result just stored, not from a retry of an older one (which
	// returned above).
	osName, labels := hostInfo(res)
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET os = ?, labels = ? WHERE id = ?`, osName, labels, hostRow); err != nil {
		return nil, err
	}
	insControl, err := tx.PrepareContext(ctx, `INSERT INTO scan_controls (scan_row, profile, control_id, severity, status, title) VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return nil, err
	}
	defer insControl.Close()
	for _, c := range res.Controls {
		if err := execPrepared(ctx, insControl, scanRow, c.Profile, c.ID, string(c.Severity), string(c.Status), indexedTitle(&c)); err != nil {
			return nil, err
		}
	}
	if s.scanFacts {
		facts, err := newFactsWriter(ctx, tx)
		if err != nil {
			return nil, err
		}
		defer facts.close()
		if err := facts.write(ctx, scanRow, factsOf(res)); err != nil {
			return nil, err
		}
	}
	insCheck, err := tx.PrepareContext(ctx, `INSERT INTO scan_checks (scan_row, ref, severity, status) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return nil, err
	}
	defer insCheck.Close()
	for _, c := range res.Checks {
		if !indexedCheck(&c) {
			continue
		}
		if err := execPrepared(ctx, insCheck, scanRow, c.Ref, string(c.Severity), string(c.Status)); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET last_scan_at = ? WHERE id = ?`, received, hostRow); err != nil {
		return nil, err
	}
	// A host that signs does not go back in time: a signed result older than the latest scan of the
	// host is a replay of one captured earlier (the scan ID alone would be accepted again after the
	// original was pruned).
	if in.key != "" {
		cur, err := time.Parse(time.RFC3339, res.Scan.StartedAt)
		if err != nil {
			return nil, fmt.Errorf("%w: the scan start time is not RFC 3339", ErrIdentity)
		}
		// Compared as instants (stored values may carry different offsets); one that cannot be read
		// refuses the result rather than skipping the check.
		rs, err := tx.QueryContext(ctx, `SELECT started_at FROM scans WHERE host_row = ? AND id != ?`, hostRow, scanRow)
		if err != nil {
			return nil, err
		}
		var latest time.Time
		for rs.Next() {
			var v string
			if err := rs.Scan(&v); err != nil {
				_ = rs.Close()
				return nil, err
			}
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				_ = rs.Close()
				return nil, fmt.Errorf("%w: a stored scan has an unreadable start time", ErrIdentity)
			}
			if t.After(latest) {
				latest = t
			}
		}
		if err := rs.Err(); err != nil {
			_ = rs.Close()
			return nil, err
		}
		_ = rs.Close()
		if !latest.IsZero() && !cur.After(latest) {
			return nil, fmt.Errorf("%w: a signed result must be newer than the host's latest scan (started %s)", ErrIdentity, latest.UTC().Format(time.RFC3339))
		}
	}
	if err := appendAuditKey(ctx, tx, received, cred.ID, remote, "ingest", ingestDetail(name, res.Scan.ID), digest, signing.Fingerprint(in.key)); err != nil {
		return nil, err
	}
	if err := commit(ctx, tx); err != nil {
		return nil, err
	}
	return &IngestResult{ScanRow: scanRow, HostRow: hostRow, ReceivedAt: received, Digest: digest}, nil
}

// ingestDetail is the detail of the audit row of an ingest, which ingestedNames reads.
func ingestDetail(host, scanID string) string { return "host " + host + " scan " + scanID }

// scanColumns is what the scans table keeps of a result besides the document and its packs (see packsJSON), and the kind of the
// host's row. Like hostInfo, indexedTitle and indexedCheck, it is what both ingest and "vmsctl server verify" take from a result.
type scanColumns struct {
	scanID, startedAt, toolVersion string
	schemaVersion                  int
	kind, imageRef, imageDigest    string
}

func columnsOf(res *engine.Result) scanColumns {
	c := scanColumns{scanID: res.Scan.ID, startedAt: res.Scan.StartedAt, toolVersion: res.Scan.Tool.Version, schemaVersion: res.SchemaVersion, kind: kindHost}
	if img := res.Scan.Target.Image; img != nil {
		c.kind, c.imageRef, c.imageDigest = kindImage, img.Ref, img.Digest // bounded by checkLimits
	}
	return c
}

// indexedTitle is the title of a control as scan_controls keeps it.
func indexedTitle(c *engine.ControlResult) string { return truncate(c.Title, 200) }

// indexedCheck reports whether scan_checks has a row for the check: passing checks can be read from the stored document; the
// rows are for what needs a look.
func indexedCheck(c *engine.CheckResult) bool {
	return c.Status != engine.StatusPass && c.Status != engine.StatusNotApplicable
}

// commit commits a transaction that was begun with ctx: every one that changes the database ends here. When ctx ends just before,
// database/sql has rolled the transaction back by itself, and Commit says ErrTxDone, not why: the error is then ctx's too, by
// which a command knows that it was interrupted.
func commit(ctx context.Context, tx *sql.Tx) error {
	err := tx.Commit()
	if errors.Is(err, sql.ErrTxDone) && ctx.Err() != nil {
		return fmt.Errorf("%w: %w", ctx.Err(), err)
	}
	return err
}

// execPrepared runs a statement that was prepared in a transaction begun with ctx. When ctx ends, database/sql closes the statement,
// and running it says that, not why: the error is then ctx's too.
func execPrepared(ctx context.Context, st *sql.Stmt, args ...any) error {
	_, err := st.ExecContext(ctx, args...)
	if err != nil && ctx.Err() != nil && !errors.Is(err, ctx.Err()) {
		return fmt.Errorf("%w: %w", ctx.Err(), err)
	}
	return err
}

// Audit records an event that is not an ingest (a rejected request, a token created).
func (s *Store) Audit(ctx context.Context, credentialID int64, remote, action, detail string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := appendAudit(ctx, tx, s.stamp(), credentialID, remote, action, detail); err != nil {
		return err
	}
	return commit(ctx, tx)
}

const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// auditHash chains an audit row to the one before it.
func auditHash(prev, at string, credentialID int64, remote, action, detail, digest, key string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\n%s\n%d\n%s\n%s\n%s\n%s", prev, at, credentialID, remote, action, detail, digest)
	if key != "" { // rows without a key hash as they always did
		fmt.Fprintf(h, "\n%s", key)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func appendAudit(ctx context.Context, tx *sql.Tx, at string, credentialID int64, remote, action, detail string) error {
	return appendAuditKey(ctx, tx, at, credentialID, remote, action, detail, "", "")
}

// appendAuditKey also records the fingerprint of the key a result was signed with: the chain then
// vouches for whether a stored scan was signed, and with what.
func appendAuditKey(ctx context.Context, tx *sql.Tx, at string, credentialID int64, remote, action, detail, digest, key string) error {
	prev := genesisHash
	err := tx.QueryRowContext(ctx, `SELECT hash FROM audit ORDER BY seq DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// Text from a result or a request is bounded before it is kept.
	detail = truncate(detail, 512)
	remote = truncate(remote, 128)
	_, err = tx.ExecContext(ctx, `INSERT INTO audit (at, credential_id, remote, action, detail, digest, key, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		at, credentialID, remote, action, detail, digest, key, prev, auditHash(prev, at, credentialID, remote, action, detail, digest, key))
	return err
}

// truncate cuts s to at most n bytes without splitting a character.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// VerifyAudit checks the hash chain of the audit table and returns the hash of the last
// row (to keep elsewhere: a changed or removed row breaks the chain from there on). The hash is of the fields as text, a line
// each, so two more things are checked: that every value has the type it was written with (a blob hashes as the same text, and no
// query that looks for the text finds it), and that only detail has more than one line (what a request said can be in it: moved
// to the fields beside it, its lines would make another row with the same hash).
func (s *Store) VerifyAudit(ctx context.Context) (rows int, last string, err error) {
	defer func() {
		if recover() != nil {
			err = s.verifyPanicked()
		}
	}()
	rs, err := s.db.QueryContext(ctx, `SELECT seq, at, credential_id, remote, action, detail, digest, key, prev_hash, hash,
		typeof(credential_id) = 'integer' AND typeof(at) = 'text' AND typeof(remote) = 'text' AND typeof(action) = 'text' AND typeof(detail) = 'text'
		  AND typeof(digest) = 'text' AND typeof(key) = 'text' AND typeof(prev_hash) = 'text' AND typeof(hash) = 'text'
		FROM audit ORDER BY seq`)
	if err != nil {
		return 0, "", err
	}
	defer rs.Close()
	prev := genesisHash
	for rs.Next() {
		var seq, cred int64
		var at, remote, action, detail, digest, key, prevHash, hash string
		var typed bool
		if err := rs.Scan(&seq, &at, &cred, &remote, &action, &detail, &digest, &key, &prevHash, &hash, &typed); err != nil {
			return rows, prev, err
		}
		if !typed || strings.Contains(at+remote+action+digest+key, "\n") || prevHash != prev || hash != auditHash(prev, at, cred, remote, action, detail, digest, key) {
			return rows, prev, fmt.Errorf("the audit chain breaks at row %d", seq)
		}
		prev = hash
		rows++
	}
	return rows, prev, rs.Err()
}

// maxLabels and the lengths bound what a result may put in the host list: it is shown on every page.
const (
	maxLabels     = 10
	maxLabelKey   = 32
	maxLabelValue = 64
	maxOSName     = 100
)

// hostInfo is the operating system name and the labels (as JSON) the host list keeps of a result: bounded, and
// only printable text, so what a host says about itself cannot break the page that shows it.
func hostInfo(res *engine.Result) (osName, labels string) {
	osName = strings.TrimSpace(res.Host.OS.Name)
	if !plainText(osName) { // a name with a stray control character falls back to the ID and version
		osName = ""
	}
	if osName == "" {
		osName = strings.TrimSpace(res.Host.OS.ID + " " + res.Host.OS.VersionID)
		if !plainText(osName) {
			osName = ""
		}
	}
	osName = truncate(osName, maxOSName)
	keys := make([]string, 0, len(res.Host.Labels))
	for k := range res.Host.Labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	kept := map[string]string{}
	for _, k := range keys {
		v := res.Host.Labels[k]
		if len(kept) == maxLabels {
			break
		}
		if k == "" || strings.Contains(k, "=") || len(k) > maxLabelKey || len(v) > maxLabelValue || !plainText(k) || !plainText(v) {
			continue
		}
		kept[k] = v
	}
	if len(kept) == 0 {
		return osName, ""
	}
	b, err := json.Marshal(kept)
	if err != nil {
		return osName, ""
	}
	return osName, string(b)
}

// plainText is valid UTF-8 with no control characters and no format characters (the right-to-left override and the
// zero-width ones among them): text a host chose that the list shows beside names the reader trusts.
func plainText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}

// packsJSON is the packs a result names, as the scans table keeps them: "" for none, and for packs checkLimits would
// refuse, which a result stored before the server checked them can name.
func packsJSON(packs []engine.PackInfo) string {
	if len(packs) == 0 || len(packs) > maxPacks || slices.ContainsFunc(packs, func(p engine.PackInfo) bool { return !validPack(p) }) {
		return ""
	}
	b, err := json.Marshal(packs)
	if err != nil {
		return ""
	}
	return string(b)
}
