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
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/output"
	"github.com/with-developer/vmsctl/internal/signing"
)

// pruneBatch is how many scans one delete removes, so the single writer is never held for long.
const pruneBatch = 200

// Prune deletes the scans received before now-olderThan, except the latest scan of every host: a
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
	r, err := tx.ExecContext(ctx, `
		DELETE FROM scans WHERE id IN (
			SELECT id FROM scans s
			WHERE received_at < ?
			  AND id != (SELECT id FROM scans WHERE host_row = s.host_row ORDER BY received_at DESC, id DESC LIMIT 1)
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
	if err := tx.Commit(); err != nil {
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
	if err := s.revokeWaiversOf(ctx, tx, at, ActorCLI, "cli", id, "host deleted"); err != nil {
		return false, err
	}
	if err := appendAudit(ctx, tx, at, 0, "cli", "host-deleted", fmt.Sprintf("host %d %s with %d scans", id, name, scans)); err != nil {
		return false, err
	}
	return true, tx.Commit()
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
	// Derived are the scans whose host, control statuses or facts (see scanFacts), as the server uses them, differ from
	// the stored document (the individual check rows are not compared). A database of an earlier release, opened to read it
	// as it is, has no facts to compare.
	Derived []int64
	// Unrecorded are the scans that no ingest audit row accounts for (not received through the server).
	Unrecorded []int64
	// NoHost are the scans whose host does not exist: no page of the fleet counts them.
	NoHost []int64
	// Mistyped are the scans with a value of a type the server never writes (a NULL, or a blob that reads as the same text) in
	// their own row, besides what Mismatched is about, or in their host's. Neither this nor NoHost hides what else is wrong
	// with a scan: it is in the other lists too.
	Mistyped []int64
}

// OK reports whether every check passed.
func (r SignatureReport) OK() bool {
	return len(r.Mismatched)+len(r.Derived)+len(r.Unrecorded)+len(r.NoHost)+len(r.Mistyped) == 0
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
// against the rows derived from it. Whoever changes a stored document, strips or replaces its signature,
// moves a scan to another host or edits what the dashboard shows has to rewrite the audit chain too,
// which the hash kept elsewhere ("vmsctl server verify" prints it) exposes. A database error is an
// error, not a finding. What was put in the rows is not an error: a document that cannot be read back (corrupt, cut off or
// emptied), a host that does not exist or a NULL is a finding of that scan, and the others are still checked.
//
// It reads one snapshot of the database: scans that the running server receives, prunes or deletes with their host
// meanwhile are neither an error nor a finding. In WAL mode, which the server sets, that does not hold up its writes; a
// copy that no server has opened yet (a restored backup) is not in it, and cannot be opened to change it meanwhile.
func (s *Store) VerifySignatures(ctx context.Context) (SignatureReport, error) {
	var rep SignatureReport
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return rep, err
	}
	defer func() { _ = tx.Rollback() }()
	// A document can be received more than once (after a host was deleted, say): every ingest of a
	// digest is kept, and a stored scan has to match one of them.
	type ingested struct {
		key, at string
		seq     int64
	}
	recorded := map[string][]ingested{} // digest of a document → what its ingests recorded
	deleted := map[string]int64{}       // name of a host → the last audit row that says it was deleted
	ar, err := tx.QueryContext(ctx, `SELECT seq, digest, key, at, iif(action = 'host-deleted', detail, '') FROM audit WHERE action IN ('ingest', 'host-deleted') ORDER BY seq`)
	if err != nil {
		return rep, err
	}
	for ar.Next() {
		var digest, deletion string
		var in ingested
		if err := ar.Scan(&in.seq, &digest, &in.key, &in.at, &deletion); err != nil {
			_ = ar.Close()
			return rep, err
		}
		if deletion != "" {
			deleted[deletedHost(deletion)] = in.seq
			continue
		}
		recorded[digest] = append(recorded[digest], in)
	}
	if err := ar.Err(); err != nil {
		return rep, err
	}
	_ = ar.Close()

	var version int
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		return rep, err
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
		`+strings.Join(scanTypes, " AND ")+` AND (h.id IS NULL OR `+strings.Join(hostTypes, " AND ")+`)
		FROM scans s LEFT JOIN hosts h ON h.id = s.host_row ORDER BY s.id`)
	if err != nil {
		return rep, err
	}
	type row struct {
		id                                    int64
		host                                  sql.NullInt64 // NULL: there is no such host
		received, digest, key, sig, name, hid string
		sealed, typed                         bool // the types: of what the ingest recorded, and of the rest
	}
	var rows []row
	for rs.Next() {
		var r row
		if err := rs.Scan(&r.id, &r.host, &r.received, &r.digest, &r.key, &r.sig, &r.name, &r.hid, &r.sealed, &r.typed); err != nil {
			_ = rs.Close()
			return rep, err
		}
		rows = append(rows, r)
	}
	if err := rs.Err(); err != nil {
		return rep, err
	}
	_ = rs.Close()
	var facts bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = ?)`, scanFactsVersion).Scan(&facts); err != nil {
		return rep, err
	}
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
	gotID := map[int64]int64{} // host → the audit row of the first of its stored documents that says its ID
	for _, r := range rows {
		if r.sig == "" {
			rep.Unsigned++
		} else {
			rep.Signed++
		}
		if !r.host.Valid {
			rep.NoHost = append(rep.NoHost, r.id)
		}
		if !r.typed {
			rep.Mistyped = append(rep.Mistyped, r.id)
		}
		ingests, ok := recorded[r.digest]
		if !ok {
			rep.Unrecorded = append(rep.Unrecorded, r.id)
			continue
		}
		gz, err := storedDoc(ctx, tx, r.id)
		if err != nil {
			return rep, fmt.Errorf("scan %d: %w", r.id, err)
		}
		doc, err := expandDoc(gz)
		if err != nil { // the database gave what it holds: an error here is about that
			rep.Mismatched = append(rep.Mismatched, r.id)
			continue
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
			continue
		}
		res, err := output.ReadResult(bytes.NewReader(doc))
		if err != nil || (r.host.Valid && (res.Host.Hostname != r.name || (res.Host.HostID != r.hid && res.Host.HostID != ""))) {
			rep.Derived = append(rep.Derived, r.id) // a document that is not a result does not match either
			continue
		}
		if r.hid != "" { // and so has a host
			seq := ingests[ingest].seq
			if first, ok := gotID[r.host.Int64]; res.Host.HostID == "" {
				before = append(before, withoutID{r.id, r.host.Int64, seq, r.name})
			} else if !ok || seq < first {
				gotID[r.host.Int64] = seq
			}
		}
		matches, err := derivedMatches(ctx, tx, r.id, res, facts)
		if err != nil {
			return rep, fmt.Errorf("scan %d: %w", r.id, err)
		}
		if !matches {
			rep.Derived = append(rep.Derived, r.id)
		}
	}
	for _, r := range before {
		if first, ok := gotID[r.host]; !ok || r.seq > first || r.seq < deleted[r.name] {
			rep.Derived = append(rep.Derived, r.id)
		}
	}
	slices.Sort(rep.Derived)
	rep.Derived = slices.Compact(rep.Derived) // the controls of such a scan can differ as well
	return rep, nil
}

// deletedHost is the name in the detail of the audit row that DeleteHost writes.
func deletedHost(detail string) string {
	_, rest, _ := strings.Cut(strings.TrimPrefix(detail, "host "), " ")
	return rest[:max(strings.LastIndex(rest, " with "), 0)]
}

// derivedMatches reports whether the controls stored for a scan and (with facts) the scan's facts are what its document
// says.
func derivedMatches(ctx context.Context, q queryer, scanRow int64, res *engine.Result, facts bool) (bool, error) {
	if facts {
		if ok, err := factsMatch(ctx, q, scanRow, res); err != nil || !ok {
			return false, err
		}
	}
	// A row of another type beside the right one would read as the same control here, and not in the queries of the pages. (A
	// NULL would not read as text at all.)
	rs, err := q.QueryContext(ctx, `SELECT coalesce(profile, ''), coalesce(control_id, ''), coalesce(status, ''), typeof(profile) = 'text' AND typeof(control_id) = 'text' AND typeof(status) = 'text' FROM scan_controls WHERE scan_row = ?`, scanRow)
	if err != nil {
		return false, err
	}
	defer rs.Close()
	got := map[string]string{}
	for rs.Next() {
		var p, id, st string
		var typed bool
		if err := rs.Scan(&p, &id, &st, &typed); err != nil || !typed {
			return false, err
		}
		got[p+"\x00"+id] = st
	}
	if err := rs.Err(); err != nil || len(got) != len(res.Controls) {
		return false, err
	}
	for _, c := range res.Controls {
		if got[c.Profile+"\x00"+c.ID] != string(c.Status) {
			return false, nil
		}
	}
	return true, nil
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
	return true, tx.Commit()
}
