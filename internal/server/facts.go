package server

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"maps"
	"runtime"
	"sync"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/output"
)

// scanFactsVersion is the migration that adds the facts of a scan. Whether a database has them is decided by it, not by its
// tables: one of them missing from a database that had the migration is an error, not a database of an earlier release.
const scanFactsVersion = 12

// scanFacts is what a waiver kept by the server has to match besides a control's status (ADR 0023 §2), as a result says
// it. Ingest, the migration of the scans stored before and "vmsctl server verify" all read it with factsOf. What a
// document does not say is kept as not known, never guessed: a waiver does not apply then.
type scanFacts struct {
	// profiles has the profiles with a control in the result (which checkLimits bounds) whose revision it says.
	profiles map[string]profileFact
	// errorChecks has the controls whose scan_controls.error_check is not 0: 1 when a check of the control is ERROR,
	// NULL when the result does not say which checks the control has.
	errorChecks map[controlKey]sql.NullInt64
}

type profileFact struct {
	revision int64
	digest   sql.NullString // NULL when the result has none, or one that is not a digest
}

type controlKey struct{ profile, id string }

// factsOf reads the facts from a result.
func factsOf(res *engine.Result) *scanFacts {
	f := &scanFacts{profiles: map[string]profileFact{}, errorChecks: map[controlKey]sql.NullInt64{}}
	checks := make(map[string]*engine.CheckResult, len(res.Checks))
	for i := range res.Checks {
		checks[res.Checks[i].Ref] = &res.Checks[i]
	}
	used := map[string]bool{}
	for i := range res.Controls {
		c := &res.Controls[i]
		used[c.Profile] = true
		switch {
		case c.Checks == nil: // not in the document: an empty list is one
			f.errorChecks[controlKey{c.Profile, c.ID}] = sql.NullInt64{}
		case c.HasErrorCheck(checks):
			f.errorChecks[controlKey{c.Profile, c.ID}] = sql.NullInt64{Int64: 1, Valid: true}
		}
	}
	for _, p := range res.Profiles {
		if !used[p.ID] || p.Revision < 1 {
			continue
		}
		fact := profileFact{revision: int64(p.Revision)}
		if digestRe.MatchString(p.Digest) {
			fact.digest = sql.NullString{String: p.Digest, Valid: true}
		}
		f.profiles[p.ID] = fact
	}
	return f
}

// factsWriter writes the facts of scans whose control rows are there, and takes the scans off scan_facts_todo.
type factsWriter struct{ profile, errorCheck, unknown, done *sql.Stmt }

func newFactsWriter(ctx context.Context, tx *sql.Tx) (*factsWriter, error) {
	w := &factsWriter{}
	for _, st := range []struct {
		to  **sql.Stmt
		sql string
	}{
		// The scan can be gone, or have its rows, by the time its document was read: another process prunes, or fills the
		// facts too. The document gives the same rows.
		{&w.profile, `INSERT INTO scan_profiles (scan_row, profile, revision, digest) SELECT id, ?, ?, ? FROM scans WHERE id = ? ON CONFLICT DO NOTHING`},
		{&w.errorCheck, `UPDATE scan_controls SET error_check = ? WHERE scan_row = ? AND profile = ? AND control_id = ?`},
		{&w.unknown, `UPDATE scan_controls SET error_check = NULL WHERE scan_row = ?`},
		{&w.done, `DELETE FROM scan_facts_todo WHERE scan_row = ?`},
	} {
		var err error
		if *st.to, err = tx.PrepareContext(ctx, st.sql); err != nil {
			w.close()
			return nil, err
		}
	}
	return w, nil
}

func (w *factsWriter) close() {
	for _, st := range []*sql.Stmt{w.profile, w.errorCheck, w.unknown, w.done} {
		if st != nil {
			_ = st.Close()
		}
	}
}

// write stores the facts of a scan; nil facts are those of a document that cannot be read.
func (w *factsWriter) write(ctx context.Context, scanRow int64, f *scanFacts) error {
	if f == nil {
		if _, err := w.unknown.ExecContext(ctx, scanRow); err != nil {
			return err
		}
		f = &scanFacts{}
	}
	for id, p := range f.profiles {
		if _, err := w.profile.ExecContext(ctx, id, p.revision, p.digest, scanRow); err != nil {
			return err
		}
	}
	for c, v := range f.errorChecks {
		if _, err := w.errorCheck.ExecContext(ctx, v, scanRow, c.profile, c.id); err != nil {
			return err
		}
	}
	_, err := w.done.ExecContext(ctx, scanRow)
	return err
}

// factsMatch reports whether the facts and the packs stored for a scan are what its document says. A scan whose document
// was not read for them yet has to have none.
func (s *Store) factsMatch(ctx context.Context, scanRow int64, res *engine.Result) (bool, error) {
	before, err := s.factsTodo(ctx, scanRow)
	if err != nil {
		return false, err
	}
	ok, err := s.factsAre(ctx, scanRow, res, before)
	if err != nil || ok || !before {
		return ok, err
	}
	// Another process can have read the document and stored the facts since the first look: they are all there then.
	if after, err := s.factsTodo(ctx, scanRow); err != nil || after {
		return false, err
	}
	return s.factsAre(ctx, scanRow, res, false)
}

// factsTodo reports whether the document of a scan was not read for its facts yet.
func (s *Store) factsTodo(ctx context.Context, scanRow int64) (todo bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM scan_facts_todo WHERE scan_row = ?)`, scanRow).Scan(&todo)
	return todo, err
}

// factsAre reports whether the facts and the packs stored for a scan are those of its document, or with todo none.
func (s *Store) factsAre(ctx context.Context, scanRow int64, res *engine.Result, todo bool) (bool, error) {
	var packs string
	if err := s.db.QueryRowContext(ctx, `SELECT packs FROM scans WHERE id = ?`, scanRow).Scan(&packs); err != nil {
		return false, err
	}
	want, wantPacks := factsOf(res), packsJSON(res.Scan.Packs)
	if todo {
		want = &scanFacts{}
		if packs == "" { // as a server from before migration 0008 left it
			wantPacks = ""
		}
	}
	if packs != wantPacks {
		return false, nil
	}
	// A value of another type, which only an edit by hand leaves, reads as -1: a difference, not an error.
	profiles := map[string]profileFact{}
	ps, err := s.db.QueryContext(ctx, `SELECT profile, iif(typeof(revision) = 'integer', revision, -1), digest, typeof(profile) = 'text' AND typeof(digest) IN ('text', 'null')
		FROM scan_profiles WHERE scan_row = ?`, scanRow)
	if err != nil {
		return false, err
	}
	defer ps.Close()
	for ps.Next() {
		var id string
		var p profileFact
		var typed bool
		if err := ps.Scan(&id, &p.revision, &p.digest, &typed); err != nil || !typed { // see derivedMatches
			return false, err
		}
		profiles[id] = p
	}
	if err := ps.Err(); err != nil || !maps.Equal(profiles, want.profiles) {
		return false, err
	}
	errorChecks := map[controlKey]sql.NullInt64{}
	cs, err := s.db.QueryContext(ctx, `SELECT profile, control_id, iif(typeof(error_check) IN ('integer', 'null'), error_check, -1) FROM scan_controls WHERE scan_row = ? AND error_check IS NOT 0`, scanRow)
	if err != nil {
		return false, err
	}
	defer cs.Close()
	for cs.Next() {
		var c controlKey
		var v sql.NullInt64
		if err := cs.Scan(&c.profile, &c.id, &v); err != nil {
			return false, err
		}
		errorChecks[c] = v
	}
	return maps.Equal(errorChecks, want.errorChecks), cs.Err()
}

const (
	// fillBatch is how many scans fillScanFacts stores in one transaction: a start that is stopped loses little.
	fillBatch = 500
	// maxFillWorkers bounds the documents expanded at the same time.
	maxFillWorkers = 8
)

// fillFacts runs fillScanFacts, after telling reading how many results it is about to read, if there are any.
func (s *Store) fillFacts(ctx context.Context, reading func(results int)) error {
	always := context.WithoutCancel(ctx) // with nothing to read, opening the database does not depend on ctx
	conn, err := s.db.Conn(always)
	if err != nil {
		return err
	}
	defer conn.Close()
	var n int
	if err := conn.QueryRowContext(always, `SELECT count(*) FROM scan_facts_todo t JOIN scans s ON s.id = t.scan_row`).Scan(&n); err != nil || n == 0 {
		return err
	}
	reading(n)
	if err := fillScanFacts(ctx, conn, fillBatch); err != nil {
		if ctx.Err() != nil { // whatever the driver makes of it
			err = ctx.Err()
		}
		return fmt.Errorf("reading the stored results for the upgrade: %w", err)
	}
	emptyWAL(ctx, conn)
	return nil
}

// fillScanFacts reads the facts of the scans in scan_facts_todo from their documents: after the upgrade that added them,
// those of every stored scan. Nearly all of its time is expanding and reading the documents, so that is spread over the
// processors, and done outside the transactions: the write lock is held only for a moment, and another process that uses
// the database gets it in between. Only a few documents are in memory at a time.
func fillScanFacts(ctx context.Context, conn *sql.Conn, batch int) error {
	for {
		n, err := fillSomeFacts(ctx, conn, batch)
		if err != nil || n == 0 {
			return err
		}
	}
}

// readScan is what fillSomeFacts read from the document of a scan.
type readScan struct {
	id    int64
	facts *scanFacts // nil when the document cannot be read
	packs string
}

// fillSomeFacts stores the facts of at most batch scans of scan_facts_todo and returns how many it did.
func fillSomeFacts(ctx context.Context, conn *sql.Conn, batch int) (int, error) {
	scans, err := readSomeFacts(ctx, conn, batch)
	if err != nil || len(scans) == 0 {
		return 0, err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	w, err := newFactsWriter(ctx, tx)
	if err != nil {
		return 0, err
	}
	defer w.close()
	for _, sc := range scans {
		if err := w.write(ctx, sc.id, sc.facts); err != nil {
			return 0, err
		}
		// A server from before migration 0008 kept no packs. A value that is there stays: if it is not the document's,
		// that is for "vmsctl server verify" to say.
		if sc.packs != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE scans SET packs = ? WHERE id = ? AND packs = ''`, sc.packs, sc.id); err != nil {
				return 0, err
			}
		}
	}
	return len(scans), tx.Commit()
}

// readSomeFacts reads the documents of at most batch scans of scan_facts_todo.
func readSomeFacts(ctx context.Context, conn *sql.Conn, batch int) ([]readScan, error) {
	rs, err := conn.QueryContext(ctx, `SELECT s.id, s.doc FROM scan_facts_todo t JOIN scans s ON s.id = t.scan_row ORDER BY t.scan_row LIMIT ?`, batch)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	type stored struct {
		id int64
		gz []byte
	}
	docs := make(chan stored)
	var scans []readScan
	var mu sync.Mutex
	var workers sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), maxFillWorkers) {
		workers.Go(func() {
			for d := range docs {
				sc := readScan{id: d.id}
				if doc, err := expandDoc(d.gz); err == nil {
					if res, err := output.ReadResult(bytes.NewReader(doc)); err == nil {
						sc.facts, sc.packs = factsOf(res), packsJSON(res.Scan.Packs)
					}
				}
				mu.Lock()
				scans = append(scans, sc)
				mu.Unlock()
			}
		})
	}
	for rs.Next() {
		var d stored
		if err = rs.Scan(&d.id, &d.gz); err != nil {
			break
		}
		docs <- d
	}
	close(docs)
	workers.Wait()
	if err == nil {
		err = rs.Err()
	}
	return scans, err
}
