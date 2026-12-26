package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/output"
	"github.com/with-developer/vmsctl/internal/panics"
	"github.com/with-developer/vmsctl/internal/signing"
)

// pruneBatch is how many scans one delete removes, so the single writer is never held for long.
const pruneBatch = 200

// Prune deletes the scans received before now-olderThan, except the latest scan of every host with each of its profiles: a
// host's last evidence is never removed, however old. The derived rows go with their scan. It returns how many
// scans were deleted. The audit table gets a row for each batch, in the transaction that deletes it: whatever stops the
// prune half way, what is gone is recorded. (A batch that ctx cuts off just as it commits can be missing from the
// number returned, not from the table.)
func (s *Store) Prune(ctx context.Context, olderThan time.Duration) (int, error) {
	if olderThan <= 0 {
		return 0, errors.New("the retention must be longer than zero")
	}
	cutoff := s.now().UTC().Add(-olderThan).Format(stampLayout)
	for total := 0; ; {
		n, err := s.pruneSome(ctx, cutoff)
		total += n
		if err != nil || n < pruneBatch {
			return total, err
		}
	}
}

// pruneSome deletes at most pruneBatch of the scans that Prune is about, and returns how many.
func (s *Store) pruneSome(ctx context.Context, cutoff string) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	//nolint:gosec // latestResultOf of constants: nothing a request says is in the text
	r, err := tx.ExecContext(ctx, `
		DELETE FROM scans WHERE id IN (
			SELECT id FROM scans s
			WHERE received_at < ?
			  AND id != (SELECT id FROM scans WHERE host_row = s.host_row ORDER BY received_at DESC, id DESC LIMIT 1)
			  AND NOT EXISTS (SELECT 1 FROM profile_scans p WHERE p.scan_row = s.id AND p.scan_row = `+latestResultOf("p.host_row", "p.profile")+`)
			LIMIT ?)`, cutoff, pruneBatch)
	if err != nil {
		return 0, err
	}
	n, err := r.RowsAffected()
	if err != nil || n == 0 {
		return 0, err
	}
	if err := appendAudit(ctx, tx, s.stamp(), 0, "maintenance", "prune", fmt.Sprintf("%d scans received before %s", n, cutoff)); err != nil {
		return 0, err
	}
	if err := commit(ctx, tx); err != nil {
		return 0, err
	}
	return int(n), nil
}

// Backup writes a consistent copy of the database to path, which must not exist, with mode 0600.
// It uses SQLite's VACUUM INTO, which is safe while the server is running.
func (s *Store) Backup(ctx context.Context, path string) error {
	if strings.ContainsRune(path, 0) {
		return errors.New("not a file name")
	}
	// The file is created private first (SQLite copies into an empty file), so it is never
	// readable by others, not even for a moment; an existing file is not overwritten.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:forbidigo,gosec // the server's own backup file (G304: the operator's path)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s exists: a backup does not overwrite", path)
	}
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// The connection takes URI file names, so a plain one that starts with "file:" would be read as a URI.
	if err := s.vacuumInto(ctx, sqliteURI(path)); err != nil {
		_ = os.Remove(path) //nolint:forbidigo // the empty file this call made
		return err
	}
	return nil
}

// vacuumInto runs VACUUM INTO uri. SQLite refuses it on a connection with query_only, as OpenStoreReadOnly opens it,
// although it only reads the database: query_only is lifted for this one statement on the same connection, and set
// again before the connection is used for anything else. If it cannot be set again, the store is closed.
func (s *Store) vacuumInto(ctx context.Context, uri string) (err error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var queryOnly int
	if err := conn.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&queryOnly); err != nil {
		return err
	}
	if queryOnly != 0 {
		if _, err := conn.ExecContext(ctx, `PRAGMA query_only = 0`); err != nil {
			return err
		}
		defer func() {
			if _, onErr := conn.ExecContext(context.WithoutCancel(ctx), `PRAGMA query_only = 1`); onErr != nil {
				_ = s.db.Close()
				if err == nil {
					err = onErr
				}
			}
		}()
	}
	_, err = conn.ExecContext(ctx, `VACUUM INTO ?`, uri)
	return err
}

// Stats counts what the database holds, for `vmsctl server stats`.
type Stats struct {
	Hosts, Scans, Credentials int
	Oldest, Newest            string
}

// Stats returns the counts of hosts, scans and tokens and the time range of the scans.
func (s *Store) Stats(ctx context.Context) (Stats, error) {
	var st Stats
	var oldest, newest sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT (SELECT COUNT(*) FROM hosts), (SELECT COUNT(*) FROM scans), (SELECT COUNT(*) FROM credentials WHERE revoked_at IS NULL),
		       (SELECT MIN(received_at) FROM scans), (SELECT MAX(received_at) FROM scans)`).Scan(&st.Hosts, &st.Scans, &st.Credentials, &oldest, &newest)
	st.Oldest, st.Newest = oldest.String, newest.String
	return st, err
}

// DeleteHost removes a host and everything received from it (its scans, with the rows derived from
// them). It is how an operator lets a re-installed machine, whose host ID changed, start again under
// the same name. Its waivers are revoked. The deletion is audited. It reports whether there was such a host.
func (s *Store) DeleteHost(ctx context.Context, id int64) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	var name string
	var scans int
	err = tx.QueryRowContext(ctx, `SELECT name, (SELECT COUNT(*) FROM scans WHERE host_row = hosts.id) FROM hosts WHERE id = ?`, id).Scan(&name, &scans)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM hosts WHERE id = ?`, id); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM notify_state WHERE name = ?`, "silent-"+strconv.FormatInt(id, 10)); err != nil {
		return false, err
	}
	at := s.stamp()
	if _, err := s.revokeWaiversOf(ctx, tx, at, ActorCLI, "cli", id, "", "host deleted"); err != nil {
		return false, err
	}
	if err := appendAudit(ctx, tx, at, 0, "cli", "host-deleted", fmt.Sprintf("host %d %s with %d scans", id, name, scans)); err != nil {
		return false, err
	}
	return true, commit(ctx, tx)
}

// HostList is the hosts and images of the database as `vmsctl server host list` shows them, without the counts of their results: the
// command reads the database of an earlier release too, which has no waivers to count with.
func (s *Store) HostList(ctx context.Context) ([]HostSummary, error) {
	return s.hostRows(ctx, s.db, "", 0, kindAny)
}

// SignatureReport is what VerifySignatures found.
type SignatureReport struct {
	Signed, Unsigned int
	// Mismatched are the scans whose stored document, signature, key or receive time does not match what the audit chain
	// recorded when they were received: a changed document, a removed or replaced signature, a scan moved in time (the
	// receive time decides which scan is the latest and which waivers covered it). A value of another type is a change.
	Mismatched []int64
	// Derived are the scans whose host, or whose own row and rows of controls, checks and facts (see scanFacts), as the server
	// uses them, differ from the stored document. The title and the severity are compared where they are the document's, for a
	// policy pack: those of a built-in control or check are of the rules of the release that received the scan (ADR 0022). A
	// database of an earlier release, opened to read it as it is, has no facts to compare.
	Derived []int64
	// Gone are the scans that do not exist but have a row in profile_scans, which only an edit of the database leaves: where such a
	// row is the latest of a host and a profile, the pages do not show the result that is.
	Gone []int64
	// Unrecorded are the scans that no ingest audit row accounts for (not received through the server).
	Unrecorded []int64
	// NoHost are the scans whose host does not exist: no page of the fleet counts them.
	NoHost []int64
	// Mistyped are the scans with a value of a type the server never writes (a NULL, or a blob that reads as the same text) in
	// their own row, besides what Mismatched is about, or in their host's. Neither this nor NoHost hides what else is wrong
	// with a scan: it is in the other lists too.
	Mistyped []int64
	// Hosts are the hosts (not scans) whose time of the last scan, operating system, labels or kind are not those of the last
	// result received of them, or whose last result is gone though a prune would have kept it (a prune leaves every host the
	// latest). 0 is one without a number. A host whose scans are all in the lists above is not compared.
	Hosts []int64
	// Panicked are the scans whose check panicked, a bug of vmsctl: nothing is known of them but what the other lists say.
	// PanickedAt is where the first of the panics was (panics.Site).
	Panicked   []int64
	PanickedAt string
	// Undecided are the scans without a host ID that another document would have to vouch for (see VerifySignatures), when the only ones
	// that could are in Panicked.
	Undecided []int64
}

// OK reports whether every check passed.
func (r SignatureReport) OK() bool {
	return len(r.Mismatched)+len(r.Derived)+len(r.Gone)+len(r.Unrecorded)+len(r.NoHost)+len(r.Mistyped)+len(r.Hosts)+len(r.Panicked) == 0
}

// rowTypes is, by the migration that added the columns, that the values of a scan s, and of its host h with the reference to it,
// have the types the server writes. received_at, digest, doc, pubkey and signature of the scan are not in it: see VerifySignatures.
var rowTypes = []struct {
	version    int
	scan, host string
}{
	{1, `typeof(s.scan_id) = 'text' AND typeof(s.started_at) = 'text' AND typeof(s.schema_version) = 'integer' AND typeof(s.tool_version) = 'text'`,
		`typeof(s.host_row) = 'integer' AND typeof(h.name) = 'text' AND typeof(h.host_id) = 'text' AND typeof(h.created_at) = 'text' AND typeof(h.last_scan_at) IN ('text', 'null')`},
	{4, `1`, `typeof(h.pubkey) = 'text'`},
	{6, `1`, `typeof(h.agent_seen_at) IN ('text', 'null') AND typeof(h.agent_profiles) = 'text'`},
	{7, `1`, `typeof(h.os) = 'text' AND typeof(h.labels) = 'text'`},
	{8, `typeof(s.packs) = 'text'`, `1`},
	{9, `typeof(s.image_ref) = 'text' AND typeof(s.image_digest) = 'text'`, `typeof(h.kind) = 'text'`},
}

// VerifySignatures checks every stored scan against what the hash-chained audit table recorded at its
// ingest (the digest of the document and the key it was signed with), against its signature, and
// against the rows derived from it, and every host against its last result. Whoever changes a stored
// document, strips or replaces its signature, moves a scan to another host or edits what the dashboard
// shows of a document has to rewrite the audit chain too,
// which the hash kept elsewhere ("vmsctl server verify" prints it) exposes. A database error is an
// error, not a finding. What was put in the rows is not an error: a document that cannot be read back (corrupt, cut off or
// emptied), a host that does not exist or a NULL is a finding of that scan, and the others are still checked. So is a
// panic over one; another panic is an error, which never says what the panic said. With an error comes what was found until then.
//
// It reads one snapshot of the database: scans that the running server receives, prunes or deletes with their host
// meanwhile are neither an error nor a finding. In WAL mode, which the server sets, that does not hold up its writes; a
// copy that no server has opened yet (a restored backup) is not in it, and cannot be opened to change it meanwhile.
func (s *Store) VerifySignatures(ctx context.Context) (rep SignatureReport, err error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return rep, err
	}
	defer func() {
		if recover() != nil {
			err = s.verifyPanicked()
		}
		if !errors.Is(err, errConnectionLost) {
			_ = tx.Rollback()
		}
	}()
	// A document can be received more than once (after a host was deleted, say): every ingest of a
	// digest is kept, and a stored scan has to match one of them.
	type ingested struct {
		key, at string
		seq     int64
	}
	recorded := map[string][]ingested{} // digest of a document → what its ingests recorded
	deleted := map[string]int64{}       // name of a host → the last audit row that says it was deleted
	// host → the profiles of which its results were deleted, which its documents still have
	profiles := map[int64]map[string]profileDeletion{}
	ar, err := tx.QueryContext(ctx, `SELECT seq, digest, key, at, action, iif(action = 'ingest', '', detail) FROM audit WHERE action IN ('ingest', 'host-deleted', '`+auditProfileDeleted+`') ORDER BY seq`)
	if err != nil {
		return rep, err
	}
	for ar.Next() {
		var digest, action, deletion string
		var in ingested
		if err := ar.Scan(&in.seq, &digest, &in.key, &in.at, &action, &deletion); err != nil {
			_ = ar.Close()
			return rep, err
		}
		switch action {
		case "host-deleted":
			deleted[deletedHost(deletion)] = in.seq
		case auditProfileDeleted:
			p, err := readProfileDeletion(in.seq, deletion)
			if err != nil {
				continue // it accounts for nothing: what is missing is a finding
			}
			if profiles[p.host] == nil {
				profiles[p.host] = map[string]profileDeletion{}
			}
			profiles[p.host][p.profile] = p
		default:
			recorded[digest] = append(recorded[digest], in)
		}
	}
	if err := ar.Err(); err != nil {
		return rep, err
	}
	_ = ar.Close()

	migrated, err := migrationTimes(ctx, tx)
	if err != nil {
		return rep, err
	}
	version := 0
	for v := range migrated {
		version = max(version, v)
	}
	images := "NULL, NULL"
	if version >= imagesVersion {
		images = textOrNull("s.image_ref") + ", " + textOrNull("s.image_digest")
	}
	var scanTypes, hostTypes []string
	for _, t := range rowTypes {
		if t.version <= version {
			scanTypes, hostTypes = append(scanTypes, t.scan), append(hostTypes, t.host)
		}
	}
	// A blob reads as the same text here, and sorts after every text where the latest scan is looked for: the types are checked
	// too. A NULL, which only an edit of the schema lets in, reads as "": the types tell it apart.
	//nolint:gosec // rowTypes are constants
	rs, err := tx.QueryContext(ctx, `SELECT s.id, iif(typeof(h.id) = 'integer', h.id, NULL),
		coalesce(s.received_at, ''), coalesce(s.digest, ''), coalesce(s.pubkey, ''), coalesce(s.signature, ''), coalesce(h.name, ''), coalesce(h.host_id, ''),
		typeof(s.received_at) = 'text' AND typeof(s.digest) = 'text' AND typeof(s.doc) = 'blob' AND typeof(s.pubkey) = 'text' AND typeof(s.signature) = 'text',
		`+strings.Join(scanTypes, " AND ")+` AND (h.id IS NULL OR `+strings.Join(hostTypes, " AND ")+`),
		`+textOrNull("s.scan_id")+`, `+textOrNull("s.started_at")+`, `+textOrNull("s.tool_version")+`, iif(typeof(s.schema_version) = 'integer', s.schema_version, NULL), `+images+`
		FROM scans s LEFT JOIN hosts h ON h.id = s.host_row ORDER BY s.id`)
	if err != nil {
		return rep, err
	}
	type row struct {
		id                                    int64
		host                                  sql.NullInt64 // NULL: there is no such host
		received, digest, key, sig, name, hid string
		sealed, typed                         bool // the types: of what the ingest recorded, and of the rest
		columns                               storedColumns
	}
	var rows []row
	for rs.Next() {
		var r row
		if err := rs.Scan(&r.id, &r.host, &r.received, &r.digest, &r.key, &r.sig, &r.name, &r.hid, &r.sealed, &r.typed,
			&r.columns.scanID, &r.columns.startedAt, &r.columns.toolVersion, &r.columns.schemaVersion, &r.columns.imageRef, &r.columns.imageDigest); err != nil {
			_ = rs.Close()
			return rep, err
		}
		rows = append(rows, r)
	}
	if err := rs.Err(); err != nil {
		return rep, err
	}
	_ = rs.Close()
	_, facts := migrated[scanFactsVersion]
	_, profileScans := migrated[profileScansVersion]
	// A host known without a host ID takes the ID of the first result that has one (see IngestScan), and its earlier
	// documents keep saying none. From then on every result of the host has the ID. So a document without an ID fits a host
	// with one only if it was received before the first stored document that says this ID, and not from a host of that name
	// that was deleted since. The rows of the audit table tell the order: their chain vouches for it, and it does not
	// depend on the clock. Without a document that says the ID, nothing shows that the host has it.
	type withoutID struct {
		id, host, seq int64
		name          string
	}
	var before []withoutID
	gotID := map[int64]int64{}  // host → the audit row of the first of its stored documents that says its ID
	unread := map[int64]bool{}  // the hosts with a scan whose check panicked
	latest := map[int64]int64{} // host → its latest scan
	last := map[int64]*lastResult{}
	check := func(r *row) (err error) {
		defer func() {
			if recover() == nil {
				return
			}
			if len(rep.Panicked) == 0 {
				rep.PanickedAt = panics.Site()
			}
			rep.Panicked, unread[r.host.Int64] = append(rep.Panicked, r.id), true
			if err = s.verifyPanicked(); !errors.Is(err, errConnectionLost) {
				err = nil // the other scans can be checked
			}
		}()
		if r.sig == "" {
			rep.Unsigned++
		} else {
			rep.Signed++
		}
		if !r.host.Valid {
			rep.NoHost = append(rep.NoHost, r.id)
		} else if l := last[r.host.Int64]; l == nil {
			last[r.host.Int64] = &lastResult{newest: r.received}
		} else {
			l.newest = max(l.newest, r.received)
		}
		if !r.typed {
			rep.Mistyped = append(rep.Mistyped, r.id)
		}
		ingests, ok := recorded[r.digest]
		if !ok {
			rep.Unrecorded = append(rep.Unrecorded, r.id)
			return nil
		}
		gz, err := storedDoc(ctx, tx, r.id)
		if err != nil {
			return fmt.Errorf("scan %d: %w", r.id, err)
		}
		doc, err := expandDoc(gz, s.maxDoc)
		if err != nil { // the database gave what it holds: an error here is about that
			rep.Mismatched = append(rep.Mismatched, r.id)
			return nil
		}
		sum := sha256.Sum256(doc)
		// The fingerprint is "" for an unsigned scan, as the ingest recorded it.
		ingest := slices.IndexFunc(ingests, func(in ingested) bool { return in.key == signing.Fingerprint(r.key) && in.at == r.received })
		switch {
		case !r.sealed,
			"sha256:"+hex.EncodeToString(sum[:]) != r.digest,
			ingest < 0,
			r.sig != "" && signing.Verify(r.key, r.sig, doc) != nil:
			rep.Mismatched = append(rep.Mismatched, r.id)
			return nil
		}
		res, err := output.ReadResult(bytes.NewReader(doc))
		if err != nil || (r.host.Valid && (res.Host.Hostname != r.name || (res.Host.HostID != r.hid && res.Host.HostID != ""))) {
			rep.Derived = append(rep.Derived, r.id) // a document that is not a result does not match either
			return nil
		}
		if r.hid != "" { // and so has a host
			seq := ingests[ingest].seq
			if first, ok := gotID[r.host.Int64]; res.Host.HostID == "" {
				before = append(before, withoutID{r.id, r.host.Int64, seq, r.name})
			} else if !ok || seq < first {
				gotID[r.host.Int64] = seq
			}
		}
		of := columnsOf(res)
		if seq := ingests[ingest].seq; r.host.Valid && seq > last[r.host.Int64].seq {
			osName, labels := hostInfo(res)
			*last[r.host.Int64] = lastResult{newest: last[r.host.Int64].newest, seq: seq, at: r.received, os: osName, labels: labels, kind: of.kind}
		}
		if !r.columns.match(of, r.received < migrated[imagesVersion]) {
			rep.Derived = append(rep.Derived, r.id)
			return nil
		}
		// Of the host's latest scan nothing is ever deleted (ErrProfileInUse): a deletion does not account for what is missing there.
		if r.id != latest[r.host.Int64] {
			res = withoutDeleted(res, profiles[r.host.Int64], ingests[ingest].seq)
		}
		matches, err := derivedMatches(ctx, tx, r.id, res, facts)
		if err == nil && matches && profileScans {
			matches, err = profileScansMatch(ctx, tx, r.id, res)
		}
		if err != nil {
			return fmt.Errorf("scan %d: %w", r.id, err)
		}
		if !matches {
			rep.Derived = append(rep.Derived, r.id)
		}
		return nil
	}
	received := map[int64]string{}
	for _, r := range rows { // by their IDs: of two received at the same time the later one is the latest
		if r.received >= received[r.host.Int64] {
			latest[r.host.Int64], received[r.host.Int64] = r.id, r.received
		}
	}
	for i := range rows {
		if err := check(&rows[i]); err != nil {
			return rep, err
		}
	}
	for _, r := range before {
		switch first, ok := gotID[r.host]; {
		case r.seq < deleted[r.name], ok && r.seq > first, !ok && !unread[r.host]:
			rep.Derived = append(rep.Derived, r.id)
		case !ok:
			rep.Undecided = append(rep.Undecided, r.id)
		}
	}
	slices.Sort(rep.Derived)
	rep.Derived = slices.Compact(rep.Derived) // the controls of such a scan can differ as well
	if profileScans {
		if rep.Gone, err = goneScans(ctx, tx); err != nil {
			return rep, err
		}
	}
	rep.Hosts, err = changedHosts(ctx, tx, migrated, last)
	return rep, err
}

// errConnectionLost means that a check of the database panicked where database/sql does not give the connection back.
var errConnectionLost = errors.New("the check panicked and lost the connection to the database")

// verifyPanicked is the error of a check of the database that panicked, for the deferred function that recovered from that: it says where
// the panic was, never what it said, which can hold a value of a host (ADR 0026). When it is errConnectionLost, the panic came while the
// driver started a query. Whatever needs the connection then, a rollback too, would wait for good: the database is closed, so that what comes
// next fails instead.
func (s *Store) verifyPanicked() error {
	bug := panics.Bug(panics.Site())
	if panics.Through("database/sql") && !panics.Through("database/sql.(*Rows)") {
		_ = s.db.Close()
		return fmt.Errorf("%w: %s", errConnectionLost, bug)
	}
	return fmt.Errorf("the check panicked: %s", bug)
}

// The migrations that added columns read from the document to rows that were there: a row from before keeps them empty. When a
// migration was applied is not in the audit chain, so whoever changes that too can empty these columns, and only that, unnoticed.
const (
	hostInfoVersion = 7 // hosts.os and hosts.labels
	imagesVersion   = 9 // hosts.kind, scans.image_ref and scans.image_digest
)

// migrationTimes is when each migration of the database was applied.
func migrationTimes(ctx context.Context, q queryer) (map[int]string, error) {
	rs, err := q.QueryContext(ctx, `SELECT version, coalesce(applied_at, '') FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[int]string{}
	for rs.Next() {
		var version int
		var at string
		if err := rs.Scan(&version, &at); err != nil {
			return nil, err
		}
		out[version] = at
	}
	return out, rs.Err()
}

// textOrNull is an SQL expression: a column when it is text. One of another type, which rowTypes tells, is not compared too.
func textOrNull(column string) string {
	return `iif(typeof(` + column + `) = 'text', ` + column + `, NULL)`
}

// differs reports whether a value read with textOrNull is there and not the wanted one.
func differs(got sql.NullString, want string) bool { return got.Valid && got.String != want }

// storedColumns are the scanColumns in a scan's row; those that are NULL are not compared.
type storedColumns struct {
	scanID, startedAt, toolVersion, imageRef, imageDigest sql.NullString
	schemaVersion                                         sql.NullInt64
}

// match reports whether the columns are those of the scan's document. A scan from before the server knew images
// (beforeImages) can have an image in its document and none in its row.
func (c *storedColumns) match(of scanColumns, beforeImages bool) bool {
	if differs(c.scanID, of.scanID) || differs(c.startedAt, of.startedAt) || differs(c.toolVersion, of.toolVersion) ||
		(c.schemaVersion.Valid && c.schemaVersion.Int64 != int64(of.schemaVersion)) {
		return false
	}
	if beforeImages && c.imageRef.String == "" && c.imageDigest.String == "" {
		return true
	}
	return !differs(c.imageRef, of.imageRef) && !differs(c.imageDigest, of.imageDigest)
}

// lastResult is what the stored scans say of a host.
type lastResult struct {
	newest string // when the latest of them by the server's clock was received: a prune keeps that one
	// Of the last one received, by the audit table, among the scans that are what it recorded: its ingest's row there (0 when
	// there is none), when that was, and what ingest wrote into the host's row.
	seq                  int64
	at, os, labels, kind string
}

// changedHosts returns the hosts whose row is not what the ingest of their last result wrote (see SignatureReport.Hosts). last
// has the hosts with a scan.
//
// The last result received is not always there: when the server's clock was set back, it is not the latest one by that clock, and
// a prune can delete it. The audit table still says when it was received; what it said of the operating system and the labels
// is gone, and not compared. Without that the host's row is not of a result. A result that a prune would have kept, later than all that
// are there, was removed by hand: the pages show an older one as the latest, whatever the host's row says.
func changedHosts(ctx context.Context, q queryer, migrated map[int]string, last map[int64]*lastResult) ([]int64, error) {
	infoColumns, kindColumn := "NULL, NULL", "NULL"
	if _, ok := migrated[hostInfoVersion]; ok {
		infoColumns = textOrNull("os") + ", " + textOrNull("labels")
	}
	if _, ok := migrated[imagesVersion]; ok {
		kindColumn = textOrNull("kind")
	}
	rs, err := q.QueryContext(ctx, `SELECT iif(typeof(id) = 'integer', id, 0), coalesce(name, ''), typeof(last_scan_at) IN ('text', 'null'), coalesce(last_scan_at, ''), `+infoColumns+`, `+kindColumn+` FROM hosts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	type host struct {
		id   int64
		at   string // the time of the last scan
		gone bool   // which is of no scan that is there: the audit table has to say it
		last *lastResult
	}
	changed := map[int64]bool{}
	hosts := map[string][]*host{} // by name
	for rs.Next() {
		var h host
		var name string
		var typed bool
		var osName, labels, kind sql.NullString
		if err := rs.Scan(&h.id, &name, &typed, &h.at, &osName, &labels, &kind); err != nil {
			return sortedIDs(changed), err
		}
		if h.last = last[h.id]; h.last == nil {
			changed[h.id] = true
			continue
		}
		l := h.last
		if l.seq == 0 { // each of its scans is a finding, and there is nothing to compare with
			continue
		}
		hosts[name] = append(hosts[name], &h)
		// A host from before the server knew images is one, whatever its documents say.
		if differs(kind, l.kind) && (kind.String != kindHost || l.at >= migrated[imagesVersion]) {
			changed[h.id] = true
		}
		switch {
		case !typed: // in SignatureReport.Mistyped
		case h.at != l.at:
			h.gone = true
		case osName.String == "" && labels.String == "" && h.at < migrated[hostInfoVersion]:
		case differs(osName, l.os) || differs(labels, l.labels):
			changed[h.id] = true
		}
	}
	if err := rs.Err(); err != nil {
		return sortedIDs(changed), err
	}
	_ = rs.Close()
	ar, err := q.QueryContext(ctx, `SELECT seq, at, detail FROM audit WHERE action = 'ingest'`)
	if err != nil {
		return sortedIDs(changed), err
	}
	defer ar.Close()
	for ar.Next() {
		var seq int64
		var at, detail string
		if err := ar.Scan(&seq, &at, &detail); err != nil {
			return sortedIDs(changed), err
		}
		names := ingestedNames(detail)
		for _, name := range names {
			for _, h := range hosts[name] {
				if seq <= h.last.seq {
					continue
				}
				if at == h.at {
					h.gone = false
				}
				if at > h.last.newest && len(names) == 1 { // for sure of this host
					changed[h.id] = true
				}
			}
		}
	}
	for _, list := range hosts {
		for _, h := range list {
			if h.gone {
				changed[h.id] = true
			}
		}
	}
	return sortedIDs(changed), ar.Err()
}

// ingestedNames is the name of the host in the detail of the audit row of an ingest (see ingestDetail), or the names it can be read
// as when the name or the scan ID has the words between them.
func ingestedNames(detail string) []string {
	const between = " scan "
	detail = strings.TrimPrefix(detail, "host ")
	var names []string
	for i := 0; ; i++ {
		n := strings.Index(detail[i:], between)
		if n < 0 {
			return names
		}
		i += n
		names = append(names, detail[:i])
	}
}

// deletedHost is the name in the detail of the audit row that DeleteHost writes.
func deletedHost(detail string) string {
	_, rest, _ := strings.Cut(strings.TrimPrefix(detail, "host "), " ")
	return rest[:max(strings.LastIndex(rest, " with "), 0)]
}

// derivedMatches reports whether the controls and the checks stored for a scan and (with facts) the scan's facts are what its
// document says.
func derivedMatches(ctx context.Context, q queryer, scanRow int64, res *engine.Result, facts bool) (bool, error) {
	if facts {
		if ok, err := factsMatch(ctx, q, scanRow, res); err != nil || !ok {
			return false, err
		}
	}
	// The title and the severity: ingest takes those of a built-in control or check from the server's rules (output.TrustTitles),
	// of the release it was then, and before v0.51.1 from the document. Only those of a policy pack are the document's for sure.
	want := map[string]indexed{}
	for i := range res.Controls {
		c := &res.Controls[i]
		row := indexed{status: string(c.Status)}
		if isPack(c.Profile) {
			row.severity, row.title = string(c.Severity), indexedTitle(c)
		}
		want[c.Profile+"\x00"+c.ID] = row
	}
	if ok, err := indexMatches(ctx, q, `SELECT coalesce(profile, '') || char(0) || coalesce(control_id, ''), coalesce(status, ''), coalesce(severity, ''), coalesce(title, ''),
		typeof(profile) = 'text' AND typeof(control_id) = 'text' AND typeof(status) = 'text' AND typeof(severity) = 'text' AND typeof(title) = 'text'
		FROM scan_controls WHERE scan_row = ?`, scanRow, want); err != nil || !ok {
		return false, err
	}
	want = map[string]indexed{}
	for i := range res.Checks {
		c := &res.Checks[i]
		if !indexedCheck(c) {
			continue
		}
		row := indexed{status: string(c.Status)}
		if isPack(c.ID) {
			row.severity = string(c.Severity)
		}
		want[c.Ref] = row
	}
	return indexMatches(ctx, q, `SELECT coalesce(ref, ''), coalesce(status, ''), coalesce(severity, ''), '',
		typeof(ref) = 'text' AND typeof(status) = 'text' AND typeof(severity) = 'text' FROM scan_checks WHERE scan_row = ?`, scanRow, want)
}

// profileScansVersion is the migration that made profile_scans.
const profileScansVersion = 15

// profileScansMatch reports whether profile_scans has the profiles of the document's controls for a scan, each with the host and the
// time of the scan (that a scan has no host is a finding of its own): which result of a host is its latest with a profile is read there.
func profileScansMatch(ctx context.Context, q queryer, scanRow int64, res *engine.Result) (bool, error) {
	rs, err := q.QueryContext(ctx, `SELECT coalesce(p.profile, ''), typeof(p.profile) = 'text' AND p.received_at IS s.received_at
		  AND (p.host_row IS s.host_row OR NOT EXISTS (SELECT 1 FROM hosts WHERE id = s.host_row))
		FROM profile_scans p JOIN scans s ON s.id = p.scan_row WHERE p.scan_row = ?`, scanRow)
	if err != nil {
		return false, err
	}
	defer rs.Close()
	got, want := map[string]bool{}, map[string]bool{}
	for rs.Next() {
		var profile string
		var same bool
		if err := rs.Scan(&profile, &same); err != nil || !same {
			return false, err
		}
		got[profile] = true
	}
	for i := range res.Controls {
		want[res.Controls[i].Profile] = true
	}
	return maps.Equal(got, want), rs.Err()
}

// goneScans are the scans that profile_scans has and scans does not (0: a value that is no number of a scan).
func goneScans(ctx context.Context, q queryer) ([]int64, error) {
	rs, err := q.QueryContext(ctx, `SELECT DISTINCT iif(typeof(scan_row) = 'integer', scan_row, 0) FROM profile_scans p WHERE NOT EXISTS (SELECT 1 FROM scans WHERE id = p.scan_row) ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var gone []int64
	for rs.Next() {
		var id int64
		if err := rs.Scan(&id); err != nil {
			return nil, err
		}
		gone = append(gone, id)
	}
	return gone, rs.Err()
}

// indexed is what a row of scan_controls or scan_checks says of a control or a check. A wanted severity of "", which no document
// has, says that neither it nor the title is compared.
type indexed struct{ status, severity, title string }

// indexMatches reports whether the rows a query gives for a scan (the key, the values of indexed, and whether all have the type
// they were written with) are the wanted ones. A row of another type beside the right one would read as the same one here, and
// not in the queries of the pages.
func indexMatches(ctx context.Context, q queryer, query string, scanRow int64, want map[string]indexed) (bool, error) {
	rs, err := q.QueryContext(ctx, query, scanRow)
	if err != nil {
		return false, err
	}
	defer rs.Close()
	seen := map[string]bool{}
	for rs.Next() {
		var key string
		var got indexed
		var typed bool
		if err := rs.Scan(&key, &got.status, &got.severity, &got.title, &typed); err != nil {
			return false, err
		}
		w, ok := want[key]
		if !typed || !ok || got.status != w.status || (w.severity != "" && got != w) {
			return false, nil
		}
		seen[key] = true
	}
	return len(seen) == len(want), rs.Err()
}

// ResetHostKey replaces the key registered for a host. newKey "" forgets it, so that the next signed
// result registers one (and until then unsigned results are accepted: prefer giving the new key). It
// is audited and reports whether the host had a key.
func (s *Store) ResetHostKey(ctx context.Context, id int64, newKey string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	var name, key string
	err = tx.QueryRowContext(ctx, `SELECT name, pubkey FROM hosts WHERE id = ?`, id).Scan(&name, &key)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && key == "") {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if newKey != "" && signing.Fingerprint(newKey) == "" {
		return false, errors.New("the new key is not an Ed25519 public key in base64")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET pubkey = ? WHERE id = ?`, newKey, id); err != nil {
		return false, err
	}
	detail := fmt.Sprintf("host %d %s, key %s forgotten", id, name, signing.Fingerprint(key))
	if newKey != "" {
		detail = fmt.Sprintf("host %d %s, key %s replaced by %s", id, name, signing.Fingerprint(key), signing.Fingerprint(newKey))
	}
	if err := appendAudit(ctx, tx, s.stamp(), 0, "cli", "host-key-reset", detail); err != nil {
		return false, err
	}
	return true, commit(ctx, tx)
}
