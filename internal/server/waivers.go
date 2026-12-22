package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/with-developer/vmsctl/internal/engine"
)

// Waivers kept by the server (ADR 0023). A waiver accepts one control of one host or image, for a reason, until a day. Nothing
// of it is written into the rows derived from a result: the server's verdict on a control is computed when it is read, by
// verdictSQL, as of a time T. Only three choices of T are used:
//
//   - now, for the current state;
//   - the moment of a point of the trend;
//   - the time a scan was received, for a past scan and for a change between two scans.

// waiversVersion is the migration that adds the waivers table.
const waiversVersion = 13

const (
	// waiverFitsAsset is that the asset swa is the one the waiver sww was made for: the row with its number still has the name
	// and the host ID the waiver recorded. A host that had no ID may take one (IngestScan revokes its waivers then): a waiver
	// that was revoked keeps covering what it covered before.
	waiverFitsAsset = `swa.id = sww.asset AND swa.name = sww.asset_name
		AND (swa.host_id = sww.asset_host_id OR (sww.asset_host_id = '' AND sww.revoked_at IS NOT NULL))`
	// waiverFitsProfile is that the profile swp of a scan is the one the waiver sww was written for: its revision and, when the
	// waiver names one (always, for a policy pack's), its digest. A scan whose document was not read yet has no row here, and a
	// digest the document does not say is NULL, which equals nothing.
	waiverFitsProfile = `swp.profile = sww.profile AND swp.revision = sww.revision
		AND (swp.digest = sww.digest OR (sww.digest = '' AND substr(sww.profile, 1, 2) != '` + engine.PackPrefix + `'))`
)

// waiverSQL is an SQL expression: the ID of the waiver that covers a control of a scan as of a time, or NULL. c is the alias of
// the control's row of scan_controls, host an expression of the scan's host row and at one of the time (in stampLayout). None of
// them may come from a request. This is the only place that decides whether a waiver applies. (CROSS JOIN makes SQLite look for a
// waiver of the control first: there is none for nearly every control, and the rest is looked up only for those that have one.)
//
// Only what the host reported as FAIL or MANUAL is covered, with no check that is ERROR, so that nothing undecided is hidden and
// nothing ever becomes PASS.
func waiverSQL(c, host, at string) string {
	return `(CASE WHEN ` + c + `.status IN ('FAIL', 'MANUAL') AND ` + c + `.error_check = 0 THEN (
		SELECT sww.id FROM waivers sww
		CROSS JOIN hosts swa ON ` + waiverFitsAsset + `
		CROSS JOIN scan_profiles swp ON swp.scan_row = ` + c + `.scan_row AND ` + waiverFitsProfile + `
		WHERE sww.asset = ` + host + ` AND sww.profile = ` + c + `.profile AND sww.control_id = ` + c + `.control_id
		  AND sww.created_at <= ` + at + ` AND (sww.revoked_at IS NULL OR sww.revoked_at > ` + at + `) AND sww.expires >= substr(` + at + `, 1, 10)
		ORDER BY sww.id DESC LIMIT 1) END)`
}

// verdictSQL is an SQL expression: the server's verdict on a control of a scan as of a time, WAIVED when a waiver covers it and
// otherwise the status the host reported. Its arguments are those of waiverSQL.
func verdictSQL(c, host, at string) string {
	return `CASE WHEN ` + waiverSQL(c, host, at) + ` IS NOT NULL THEN 'WAIVED' ELSE ` + c + `.status END`
}

// mayDifferSQL is an SQL condition for a comparison of two scans of a host: whether the server's verdicts on a control of the two (the
// aliases c and p of its rows, p NULL when that scan does not have it) can differ at all. They cannot when the host reported the
// same status in both and the control never had a waiver there, which is nearly every control: those need no verdict.
func mayDifferSQL(c, p, host string) string {
	return `(` + c + `.status IS NOT ` + p + `.status OR EXISTS (SELECT 1 FROM waivers sww WHERE sww.asset = ` + host + ` AND sww.profile = ` + c + `.profile AND sww.control_id = ` + c + `.control_id))`
}

// WaivedBy is what an answer adds to a control that reads WAIVED: where the waiver is, and for one of the server what the host
// reported.
type WaivedBy struct {
	HostStatus string         `json:"hostStatus,omitempty"`
	Waiver     *ControlWaiver `json:"waiver,omitempty"`
}

// ControlWaiver is the waiver of a control: Source "server" for one kept by the server, with its fields, or "host" for one of
// the host's vmsctl.yaml, whose reason is in the document the host sent.
type ControlWaiver struct {
	Source    string `json:"source"`
	ID        int64  `json:"id,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Expires   string `json:"expires,omitempty"`
	CreatedAt string `json:"createdAt,omitempty"`
	CreatedBy *Actor `json:"createdBy,omitempty"`
}

// waiverColumns are the columns a waiverScan reads, of the waivers row w joined by waiverSQL.
const waiverColumns = `w.id, w.reason, w.expires, w.created_at, w.created_by_kind, w.created_by_id, w.created_by_name`

type waiverScan struct {
	id, byID                                  sql.NullInt64
	reason, expires, created, byKind, bySaved sql.NullString
}

func (w *waiverScan) dest() []any {
	return []any{&w.id, &w.reason, &w.expires, &w.created, &w.byKind, &w.byID, &w.bySaved}
}

// verdict is the server's verdict on a control the host reported as status, and what the answer says of its waiver.
func (w *waiverScan) verdict(status string) (string, WaivedBy) {
	switch {
	case w.id.Valid:
		return "WAIVED", WaivedBy{HostStatus: status, Waiver: &ControlWaiver{Source: "server", ID: w.id.Int64, Reason: w.reason.String, Expires: w.expires.String,
			CreatedAt: w.created.String, CreatedBy: &Actor{Kind: w.byKind.String, ID: w.byID.Int64, Name: w.bySaved.String}}}
	case status == "WAIVED":
		return status, WaivedBy{Waiver: &ControlWaiver{Source: "host"}}
	}
	return status, WaivedBy{}
}

// Actor is who made or revoked a waiver: the command line of the server's machine, a token (by its ID and the name it had), or
// the server itself.
type Actor struct {
	Kind string `json:"kind"` // "cli", "token" or "server"
	ID   int64  `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// ActorCLI is the command line on the server's machine.
var ActorCLI = Actor{Kind: "cli"}

// actorServer is the server, for a waiver that ends because its asset is not the one it was made for any more.
var actorServer = Actor{Kind: "server"}

// WaiverAsset is the host or image a waiver is for, as it was when the waiver was made.
type WaiverAsset struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	HostID string `json:"hostId"`
	Kind   string `json:"kind"`
}

// Waiver is a waiver kept by the server. It is never edited: another one replaces it.
type Waiver struct {
	ID       int64       `json:"id"`
	Batch    string      `json:"batch"` // shared by the waivers made in one action
	Asset    WaiverAsset `json:"asset"`
	Profile  string      `json:"profile"`
	Control  string      `json:"control"`
	Revision int64       `json:"revision"`
	Digest   string      `json:"digest,omitempty"` // of a policy pack's profile
	Reason   string      `json:"reason"`
	Expires  string      `json:"expires"` // the last day it applies (UTC)

	CreatedAt string `json:"createdAt"`
	CreatedBy Actor  `json:"createdBy"`
	Replaces  int64  `json:"replaces,omitempty"`

	RevokedAt    string `json:"revokedAt,omitempty"`
	RevokedBy    *Actor `json:"revokedBy,omitempty"`
	RevokeReason string `json:"revokeReason,omitempty"`
	ReplacedBy   int64  `json:"replacedBy,omitempty"`
}

// waiverDigest is the digest of a list of fields, each quoted so that no two lists read the same.
func waiverDigest(what string, fields ...any) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\n", what)
	for _, f := range fields {
		fmt.Fprintf(h, "%q\n", fmt.Sprint(f))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// createdDigest is the digest of what the waiver says, as the audit row of its creation records it.
func (w *Waiver) createdDigest() string {
	return waiverDigest("vmsctl server waiver created", w.ID, w.Batch, w.Asset.ID, w.Asset.Name, w.Asset.HostID, w.Asset.Kind,
		w.Profile, w.Control, w.Revision, w.Digest, w.Reason, w.Expires, w.CreatedAt, w.CreatedBy.Kind, w.CreatedBy.ID, w.CreatedBy.Name, w.Replaces)
}

// revokedDigest is the digest of the waiver's revocation, as the audit row of it records it.
func (w *Waiver) revokedDigest() string {
	by := Actor{}
	if w.RevokedBy != nil {
		by = *w.RevokedBy
	}
	return waiverDigest("vmsctl server waiver revoked", w.createdDigest(), w.RevokedAt, by.Kind, by.ID, by.Name, w.RevokeReason, w.ReplacedBy)
}

// ended reports whether the waiver's last day is before the day of at (a time in stampLayout).
func (w *Waiver) ended(at string) bool { return w.Expires < dayOf(at) }

// dayOf is the day of a time in stampLayout.
func dayOf(at string) string { return at[:min(len(at), len(time.DateOnly))] }

// queryer is a database, a connection or a transaction.
type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// waiverFields are the columns readWaiver reads, of the waivers row w.
const waiverFields = `w.id, w.batch, w.asset, w.asset_name, w.asset_host_id, w.asset_kind, w.profile, w.control_id, w.revision, w.digest, w.reason, w.expires,
	w.created_at, w.created_by_kind, w.created_by_id, w.created_by_name, w.replaces,
	w.revoked_at, w.revoked_by_kind, w.revoked_by_id, w.revoked_by_name, w.revoke_reason, w.replaced_by`

// readWaiver reads a row of waiverFields, and what follows them into more.
func readWaiver(rs *sql.Rows, more ...any) (*Waiver, error) {
	var w Waiver
	var at, kind, name, reason sql.NullString
	var by, next sql.NullInt64
	if err := rs.Scan(append([]any{&w.ID, &w.Batch, &w.Asset.ID, &w.Asset.Name, &w.Asset.HostID, &w.Asset.Kind, &w.Profile, &w.Control, &w.Revision, &w.Digest, &w.Reason, &w.Expires,
		&w.CreatedAt, &w.CreatedBy.Kind, &w.CreatedBy.ID, &w.CreatedBy.Name, &w.Replaces, &at, &kind, &by, &name, &reason, &next}, more...)...); err != nil {
		return nil, err
	}
	if at.Valid {
		w.RevokedAt, w.RevokedBy, w.RevokeReason, w.ReplacedBy = at.String, &Actor{Kind: kind.String, ID: by.Int64, Name: name.String}, reason.String, next.Int64
	}
	return &w, nil
}

// waiversWhere reads the waivers that a condition on the waivers row w selects, in the order they were made.
func waiversWhere(ctx context.Context, q queryer, where string, args ...any) ([]*Waiver, error) {
	rs, err := q.QueryContext(ctx, `SELECT `+waiverFields+` FROM waivers w WHERE `+where+` ORDER BY w.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []*Waiver
	for rs.Next() {
		w, err := readWaiver(rs)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rs.Err()
}

// Limits of a waiver (ADR 0023 §1).
const (
	maxWaiverReason = 500 // characters
	maxWaiverDays   = 366
	// maxWaiverBatch bounds the waivers of one action, which are one transaction.
	maxWaiverBatch = 5000
)

// NewWaiver asks for a waiver.
type NewWaiver struct {
	Asset            int64 // the host row: a host or an image
	Profile, Control string
	// Revision and Digest are of the profile the finding was looked at with; the waiver is refused when the asset's latest
	// result has others. 0 and "" take those of the latest result.
	Revision int64
	Digest   string
	Reason   string
	Expires  string // YYYY-MM-DD, the last day it applies
	// Replaces is the waiver this one takes the place of (0: none): it is revoked in the same transaction. Asset, Profile and
	// Control are then those of the old one, and an empty Reason or Expires is the old one's.
	Replaces int64
}

// WaiverError is why waivers are not made or not revoked, in words for the person who asked: they name hosts, controls and waivers, which
// everyone who reads the fleet can see. Any other error of AddWaivers and RevokeWaivers is the server's own trouble.
type WaiverError struct {
	Kind WaiverErrorKind
	msg  string
}

func (e *WaiverError) Error() string { return e.msg }

// WaiverErrorKind is what a WaiverError is about.
type WaiverErrorKind int

// Kinds of a WaiverError.
const (
	WaiverInvalid  WaiverErrorKind = iota // the request itself: a reason or a day that is missing or wrong
	WaiverMissing                         // it names a host, a waiver or a batch that is not there
	WaiverConflict                        // what it asks for does not fit the latest result or the waivers there are
)

func waiverErr(kind WaiverErrorKind, format string, args ...any) error {
	return &WaiverError{Kind: kind, msg: fmt.Sprintf(format, args...)}
}

// checkWaiverText checks a reason: required, one line, bounded.
func checkWaiverText(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	switch {
	case reason == "":
		return "", waiverErr(WaiverInvalid, "a reason is required")
	case !plainText(reason):
		return "", waiverErr(WaiverInvalid, "the reason is one line of text, without control characters")
	case utf8.RuneCountInString(reason) > maxWaiverReason:
		return "", waiverErr(WaiverInvalid, "the reason is longer than %d characters", maxWaiverReason)
	}
	return reason, nil
}

// checkWaiverDay checks the last day of a waiver made at the time at.
func checkWaiverDay(day string, at time.Time) error {
	if day == "" {
		return waiverErr(WaiverInvalid, "the last day the waiver applies is required (YYYY-MM-DD)")
	}
	t, err := time.Parse(time.DateOnly, day)
	if err != nil || t.Format(time.DateOnly) != day {
		return waiverErr(WaiverInvalid, "%.40q is not a day (YYYY-MM-DD)", day)
	}
	today := at.UTC().Truncate(24 * time.Hour)
	last := today.AddDate(0, 0, maxWaiverDays)
	switch {
	case t.Before(today):
		return waiverErr(WaiverInvalid, "%s is over (today is %s, UTC)", day, today.Format(time.DateOnly))
	case t.After(last):
		return waiverErr(WaiverInvalid, "%s is more than %d days away: a waiver lasts until %s at most", day, maxWaiverDays, last.Format(time.DateOnly))
	}
	return nil
}

// AddWaivers makes waivers, all of them or none, as one batch. Each is audited with the digest of what it says. remote is where
// the request came from, for the audit table ("cli" for the command line).
func (s *Store) AddWaivers(ctx context.Context, by Actor, remote string, list []NewWaiver) ([]*Waiver, error) {
	switch {
	case len(list) == 0:
		return nil, waiverErr(WaiverInvalid, "no host to waive the control on")
	case len(list) > maxWaiverBatch:
		return nil, waiverErr(WaiverInvalid, "at most %d waivers are made at once", maxWaiverBatch)
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	batch := hex.EncodeToString(id[:])
	tx, err := s.db.BeginTx(ctx, nil) // BEGIN IMMEDIATE: what is read here is still true when written
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.now()
	at := now.UTC().Format(stampLayout)
	out := make([]*Waiver, 0, len(list))
	replaced := map[int64]bool{}
	var olds []*Waiver
	for _, n := range list {
		if n.Replaces != 0 && replaced[n.Replaces] {
			return nil, waiverErr(WaiverInvalid, "waiver %d is replaced twice", n.Replaces)
		}
		replaced[n.Replaces] = true
		w, old, err := addWaiver(ctx, tx, by, remote, batch, n, now, at)
		if err != nil {
			return nil, err
		}
		if old != nil {
			old.ReplacedBy = w.ID
			olds = append(olds, old)
		}
		out = append(out, w)
	}
	// Once all are made: the audit rows of each action are then together, which the webhook makes one event.
	for _, old := range olds {
		if err := revokeWaiver(ctx, tx, at, by, remote, old, fmt.Sprintf("replaced by waiver %d", old.ReplacedBy), old.ReplacedBy); err != nil {
			return nil, err
		}
	}
	return out, tx.Commit()
}

// addWaiver makes one waiver, and returns it with the one it replaces, which the caller revokes.
func addWaiver(ctx context.Context, tx *sql.Tx, by Actor, remote, batch string, n NewWaiver, now time.Time, at string) (w, old *Waiver, err error) {
	if n.Replaces != 0 {
		if old, err = waiverToEnd(ctx, tx, n.Replaces); err != nil {
			return nil, nil, err
		}
		n.Asset, n.Profile, n.Control = old.Asset.ID, old.Profile, old.Control
		if n.Reason == "" {
			n.Reason = old.Reason
		}
		if n.Expires == "" {
			n.Expires = old.Expires
		}
	}
	reason, err := checkWaiverText(n.Reason)
	if err != nil {
		return nil, nil, err
	}
	if err := checkWaiverDay(n.Expires, now); err != nil {
		return nil, nil, err
	}
	w = &Waiver{Batch: batch, Asset: WaiverAsset{ID: n.Asset}, Profile: n.Profile, Control: n.Control, Reason: reason, Expires: n.Expires, CreatedAt: at, CreatedBy: by, Replaces: n.Replaces}
	if err := fillFromLatest(ctx, tx, w, n); err != nil {
		return nil, nil, err
	}
	// One waiver at a time covers a control of an asset: which one applies, and what revoking it does, is then never a question.
	same, err := waiversWhere(ctx, tx, `w.asset = ? AND w.profile = ? AND w.control_id = ? AND w.revision = ? AND w.digest = ? AND w.revoked_at IS NULL AND w.expires >= ? AND w.id != ?`,
		w.Asset.ID, w.Profile, w.Control, w.Revision, w.Digest, dayOf(at), n.Replaces)
	if err != nil {
		return nil, nil, err
	}
	if slices.ContainsFunc(same, func(o *Waiver) bool { return o.Batch == batch }) {
		return nil, nil, waiverErr(WaiverInvalid, "%s of %s on %s is asked for twice", w.Control, w.Profile, w.Asset.Name)
	}
	if len(same) > 0 {
		return nil, nil, waiverErr(WaiverConflict, "waiver %d already covers %s of %s on %s until %s: replace it to change it", same[0].ID, w.Control, w.Profile, w.Asset.Name, same[0].Expires)
	}
	r, err := tx.ExecContext(ctx, `INSERT INTO waivers (batch, asset, asset_name, asset_host_id, asset_kind, profile, control_id, revision, digest, reason, expires,
		created_at, created_by_kind, created_by_id, created_by_name, replaces) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		w.Batch, w.Asset.ID, w.Asset.Name, w.Asset.HostID, w.Asset.Kind, w.Profile, w.Control, w.Revision, w.Digest, w.Reason, w.Expires,
		w.CreatedAt, by.Kind, by.ID, by.Name, w.Replaces)
	if err != nil {
		return nil, nil, err
	}
	if w.ID, err = r.LastInsertId(); err != nil {
		return nil, nil, err
	}
	if err := appendAuditKey(ctx, tx, at, by.ID, remote, auditWaiverCreated, waiverAuditDetail(w, fmt.Sprintf("until %s, batch %s", w.Expires, w.Batch)), w.createdDigest(), ""); err != nil {
		return nil, nil, err
	}
	return w, old, nil
}

// fillFromLatest gives a new waiver what the asset and its latest result say: a waiver is written for a finding that is there,
// with the profile revision it was found with.
func fillFromLatest(ctx context.Context, tx *sql.Tx, w *Waiver, n NewWaiver) error {
	a := &w.Asset
	var scan sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT name, host_id, kind, (SELECT id FROM scans WHERE host_row = hosts.id ORDER BY received_at DESC, id DESC LIMIT 1) FROM hosts WHERE id = ?`, a.ID).
		Scan(&a.Name, &a.HostID, &a.Kind, &scan)
	if errors.Is(err, sql.ErrNoRows) {
		return waiverErr(WaiverMissing, "no host or image %d", a.ID)
	}
	if err != nil {
		return err
	}
	var status string
	var errorCheck, revision sql.NullInt64
	var digest sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT c.status, c.error_check, p.revision, p.digest FROM scan_controls c LEFT JOIN scan_profiles p ON p.scan_row = c.scan_row AND p.profile = c.profile
		WHERE c.scan_row = ? AND c.profile = ? AND c.control_id = ?`, scan, w.Profile, w.Control).Scan(&status, &errorCheck, &revision, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		return waiverErr(WaiverConflict, "the latest result of %s has no control %.64q of profile %.64q", a.Name, w.Control, w.Profile)
	}
	if err != nil {
		return err
	}
	pack := strings.HasPrefix(w.Profile, engine.PackPrefix)
	switch {
	case status != "FAIL" && status != "MANUAL" && status != "WAIVED": // one the host waives may move to the server
		return waiverErr(WaiverConflict, "%s is %s in the latest result of %s: a waiver accepts a control that is FAIL or MANUAL", w.Control, status, a.Name)
	case !errorCheck.Valid || errorCheck.Int64 != 0:
		return waiverErr(WaiverConflict, "a check of %s could not be decided (ERROR) in the latest result of %s: a waiver does not cover that", w.Control, a.Name)
	case !revision.Valid || (pack && digest.String == ""):
		return waiverErr(WaiverConflict, "the latest result of %s does not say which revision (and, for a policy pack, digest) of %s it used", a.Name, w.Profile)
	case n.Revision != 0 && n.Revision != revision.Int64:
		return waiverErr(WaiverConflict, "the latest result of %s has revision %d of %s, not %d: look at the control again", a.Name, revision.Int64, w.Profile, n.Revision)
	case n.Digest != "" && n.Digest != digest.String:
		return waiverErr(WaiverConflict, "the latest result of %s has another digest of %s: look at the control again", a.Name, w.Profile)
	}
	w.Revision = revision.Int64
	if pack {
		w.Digest = digest.String
	}
	return nil
}

// waiverToEnd is a waiver that was not revoked yet.
func waiverToEnd(ctx context.Context, tx *sql.Tx, id int64) (*Waiver, error) {
	list, err := waiversWhere(ctx, tx, `w.id = ?`, id)
	switch {
	case err != nil:
		return nil, err
	case len(list) == 0:
		return nil, waiverErr(WaiverMissing, "no waiver %d", id)
	case list[0].RevokedAt != "":
		return nil, waiverErr(WaiverConflict, "waiver %d was revoked already", id)
	}
	return list[0], nil
}

// The actions of the audit rows of waivers. Their detail starts with "waiver <ID> ", and their digest is createdDigest or
// revokedDigest.
const (
	auditWaiverCreated = "waiver-created"
	auditWaiverRevoked = "waiver-revoked"
)

func waiverAuditDetail(w *Waiver, more string) string {
	by := w.CreatedBy
	if w.RevokedBy != nil {
		by = *w.RevokedBy
	}
	who := "" // the row has the token's ID; its name is of when it acted
	if by.Name != "" {
		who = " by " + by.Name
	}
	return fmt.Sprintf("waiver %d%s: %s of %s revision %d on host %d %s, %s", w.ID, who, w.Control, w.Profile, w.Revision, w.Asset.ID, w.Asset.Name, more)
}

// auditedWaiverSQL is the ID of the waiver an audit row (of the actions above) is about: CAST reads the digits after "waiver ".
const auditedWaiverSQL = `CAST(substr(detail, 8) AS INTEGER)`

// revokeWaiver ends a waiver as of at, and audits it. The row says who, when and why; what the waiver covered before stays.
func revokeWaiver(ctx context.Context, tx *sql.Tx, at string, by Actor, remote string, w *Waiver, reason string, replacedBy int64) error {
	w.RevokedAt, w.RevokedBy, w.RevokeReason, w.ReplacedBy = at, &by, reason, replacedBy
	if _, err := tx.ExecContext(ctx, `UPDATE waivers SET revoked_at = ?, revoked_by_kind = ?, revoked_by_id = ?, revoked_by_name = ?, revoke_reason = ?, replaced_by = ? WHERE id = ?`,
		at, by.Kind, by.ID, by.Name, reason, replacedBy, w.ID); err != nil {
		return err
	}
	return appendAuditKey(ctx, tx, at, by.ID, remote, auditWaiverRevoked, waiverAuditDetail(w, reason), w.revokedDigest(), "")
}

// revokeWaiversOf revokes every waiver of an asset that was not revoked, because the asset is not the one they were made for any
// more: it was deleted, or took another host ID. A waiver whose last day is over is revoked too: that changes nothing it covered.
func (s *Store) revokeWaiversOf(ctx context.Context, tx *sql.Tx, at string, by Actor, remote string, asset int64, reason string) error {
	if !s.waivers {
		return nil
	}
	list, err := waiversWhere(ctx, tx, `w.asset = ? AND w.revoked_at IS NULL`, asset)
	if err != nil {
		return err
	}
	for _, w := range list {
		if err := revokeWaiver(ctx, tx, at, by, remote, w, reason, 0); err != nil {
			return err
		}
	}
	return nil
}

// WaiverBatch is the batch ID of a waiver.
func (s *Store) WaiverBatch(ctx context.Context, id int64) (string, error) {
	list, err := waiversWhere(ctx, s.db, `w.id = ?`, id)
	if err != nil {
		return "", err
	}
	if len(list) == 0 {
		return "", waiverErr(WaiverMissing, "no waiver %d", id)
	}
	return list[0].Batch, nil
}

// RevokeWaivers revokes the waivers with these IDs, or those of a batch that are still in force (batch != ""), all of them or
// none, and returns them.
func (s *Store) RevokeWaivers(ctx context.Context, by Actor, remote string, ids []int64, batch, reason string) ([]*Waiver, error) {
	reason, err := checkWaiverText(reason)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	at := s.stamp()
	var list []*Waiver
	if batch != "" {
		if list, err = waiversWhere(ctx, tx, `w.batch = ? AND w.revoked_at IS NULL AND w.expires >= ?`, batch, dayOf(at)); err != nil {
			return nil, err
		}
		if len(list) == 0 {
			return nil, waiverErr(WaiverConflict, "no waiver of batch %.40q is in force", batch)
		}
	}
	for _, id := range ids {
		if slices.ContainsFunc(list, func(w *Waiver) bool { return w.ID == id }) {
			continue
		}
		w, err := waiverToEnd(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		if w.ended(at) {
			return nil, waiverErr(WaiverConflict, "waiver %d ended after %s", id, w.Expires)
		}
		list = append(list, w)
	}
	if len(list) == 0 {
		return nil, waiverErr(WaiverInvalid, "no waiver to revoke")
	}
	for _, w := range list {
		if err := revokeWaiver(ctx, tx, at, by, remote, w, reason, 0); err != nil {
			return nil, err
		}
	}
	return list, tx.Commit()
}

// States of a waiver.
const (
	WaiverActive  = "active"  // in force
	WaiverStale   = "stale"   // in force, but it covers nothing: the asset's latest result is not of the profile revision it was written for
	WaiverExpired = "expired" // its last day is over
	WaiverRevoked = "revoked"
)

// WaiverStates are the states a waiver can be listed with.
var WaiverStates = []string{WaiverActive, WaiverStale, WaiverExpired, WaiverRevoked}

// ListedWaiver is a waiver as the list shows it, with what is true of it now.
type ListedWaiver struct {
	Waiver
	State string `json:"state"`
	// HostStatus is what the asset's latest result says of the control, "" when it does not have it. Applies is true when the
	// control reads WAIVED because of this waiver now.
	HostStatus string `json:"hostStatus"`
	Applies    bool   `json:"applies"`
}

// WaiverFilter selects and pages the waivers.
type WaiverFilter struct {
	State  string // one of WaiverStates; "" for all
	Asset  int64
	Batch  string
	Limit  int // 0: all of them
	Offset int
}

// Waivers lists the waivers and how many match: those in force first, the one that ends first at the top, then those that
// ended, latest first.
func (s *Store) Waivers(ctx context.Context, f WaiverFilter) ([]ListedWaiver, int, error) {
	at := s.stamp()
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rs, err := s.db.QueryContext(ctx, `
		SELECT `+waiverFields+`,
		  EXISTS (SELECT 1 FROM waivers sww JOIN hosts swa ON `+waiverFitsAsset+` JOIN scan_profiles swp ON swp.scan_row = l.id AND `+waiverFitsProfile+` WHERE sww.id = w.id),
		  coalesce(c.status, ''), coalesce(`+waiverSQL("c", "w.asset", "?1")+` = w.id, 0)
		FROM waivers w LEFT JOIN (`+latestAnyScans+`) l ON l.host_row = w.asset
		LEFT JOIN scan_controls c ON c.scan_row = l.id AND c.profile = w.profile AND c.control_id = w.control_id
		WHERE (?2 = 0 OR w.asset = ?2) AND (?3 = '' OR w.batch = ?3)`, at, f.Asset, f.Batch)
	if err != nil {
		return nil, 0, err
	}
	defer rs.Close()
	all := []ListedWaiver{} // never nil: the JSON is [], not null
	for rs.Next() {
		var l ListedWaiver
		var fits bool
		w, err := readWaiver(rs, &fits, &l.HostStatus, &l.Applies)
		if err != nil {
			return nil, 0, err
		}
		l.Waiver = *w
		switch {
		case w.RevokedAt != "" && !w.ended(w.RevokedAt): // one revoked after its last day had ended already
			l.State = WaiverRevoked
		case w.ended(at):
			l.State = WaiverExpired
		case !fits:
			l.State = WaiverStale
		default:
			l.State = WaiverActive
		}
		if f.State == "" || l.State == f.State {
			all = append(all, l)
		}
	}
	if err := rs.Err(); err != nil {
		return nil, 0, err
	}
	over := func(l ListedWaiver) string { // when it ended; "" while it is in force
		switch l.State {
		case WaiverRevoked:
			return l.RevokedAt
		case WaiverExpired:
			return l.Expires + "T~" // after every time of its last day
		}
		return ""
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i], all[j]
		oa, ob := over(a), over(b)
		switch {
		case (oa == "") != (ob == ""):
			return oa == ""
		case oa != ob:
			return oa > ob
		case oa == "" && a.Expires != b.Expires:
			return a.Expires < b.Expires
		}
		return a.ID < b.ID
	})
	total := len(all)
	all = all[min(f.Offset, total):]
	if f.Limit > 0 {
		all = all[:min(f.Limit, len(all))]
	}
	return all, total, nil
}

// WaiverReport is what VerifyWaivers found.
type WaiverReport struct {
	Waivers int
	// Changed are the waivers that are not what the audit rows of their creation and revocation recorded: made, changed,
	// revoked or brought back outside vmsctl.
	Changed []int64
	// Missing are the waivers the audit table recorded that are gone.
	Missing []int64
	// Misplaced are the waivers in force whose asset is gone or does not have the name and host ID they recorded.
	Misplaced []int64
}

// OK reports whether every check passed.
func (r WaiverReport) OK() bool { return len(r.Changed)+len(r.Missing)+len(r.Misplaced) == 0 }

// waiverTypes is that every value of the waivers row w has the type its column was made with. The table is STRICT, so another
// type takes a rebuilt table; it would read as the same text and compare in another way.
const waiverTypes = `typeof(w.asset) = 'integer' AND typeof(w.revision) = 'integer' AND typeof(w.created_by_id) = 'integer' AND typeof(w.replaces) = 'integer'
	AND typeof(w.batch) = 'text' AND typeof(w.asset_name) = 'text' AND typeof(w.asset_host_id) = 'text' AND typeof(w.asset_kind) = 'text'
	AND typeof(w.profile) = 'text' AND typeof(w.control_id) = 'text' AND typeof(w.digest) = 'text' AND typeof(w.reason) = 'text' AND typeof(w.expires) = 'text'
	AND typeof(w.created_at) = 'text' AND typeof(w.created_by_kind) = 'text' AND typeof(w.created_by_name) = 'text'
	AND iif(w.revoked_at IS NULL, coalesce(w.revoked_by_kind, w.revoked_by_id, w.revoked_by_name, w.revoke_reason, w.replaced_by) IS NULL,
	  typeof(w.revoked_at) = 'text' AND typeof(w.revoked_by_kind) = 'text' AND typeof(w.revoked_by_id) = 'integer' AND typeof(w.revoked_by_name) = 'text'
	  AND typeof(w.revoke_reason) = 'text' AND typeof(w.replaced_by) = 'integer')`

// VerifyWaivers checks the waivers against the audit table (whose chain VerifyAudit checks): each is what was recorded when it
// was made and when it was revoked, every recorded one is still there, and each one in force is of an asset with the name and
// host ID it recorded. Making the dashboard show WAIVED by editing the database therefore needs a forged audit chain. ok is
// false for the database of an earlier release, which has no waivers.
func (s *Store) VerifyWaivers(ctx context.Context) (rep WaiverReport, ok bool, err error) {
	// One snapshot: a waiver made or revoked meanwhile is in both tables or in neither.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return rep, false, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = ?) OR EXISTS (SELECT 1 FROM audit WHERE action IN (?, ?))`,
		waiversVersion, auditWaiverCreated, auditWaiverRevoked).Scan(&ok); err != nil || !ok {
		return rep, false, err
	}
	recorded := map[string]int64{} // action and digest → the waiver the audit row is about
	ar, err := tx.QueryContext(ctx, `SELECT action, digest, `+auditedWaiverSQL+` FROM audit WHERE action IN (?, ?)`, auditWaiverCreated, auditWaiverRevoked)
	if err != nil {
		return rep, true, err
	}
	defer ar.Close()
	for ar.Next() {
		var action, digest string
		var id int64
		if err := ar.Scan(&action, &digest, &id); err != nil {
			return rep, true, err
		}
		recorded[action+" "+digest] = id
	}
	if err := ar.Err(); err != nil {
		return rep, true, err
	}
	rs, err := tx.QueryContext(ctx, `SELECT `+waiverFields+`, `+waiverTypes+`,
		EXISTS (SELECT 1 FROM hosts a WHERE a.id = w.asset AND a.name = w.asset_name AND a.host_id = w.asset_host_id) FROM waivers w ORDER BY w.id`)
	if err != nil {
		return rep, true, err
	}
	defer rs.Close()
	at := s.stamp()
	there, changed := map[int64]bool{}, map[int64]bool{}
	for rs.Next() {
		var typed, placed bool
		w, err := readWaiver(rs, &typed, &placed)
		if err != nil {
			return rep, true, err
		}
		rep.Waivers++
		there[w.ID] = true
		found := func(action, digest string) bool {
			id, ok := recorded[action+" "+digest]
			delete(recorded, action+" "+digest)
			return ok && id == w.ID
		}
		if !typed || !found(auditWaiverCreated, w.createdDigest()) || (w.RevokedAt != "" && !found(auditWaiverRevoked, w.revokedDigest())) {
			changed[w.ID] = true
		}
		if w.RevokedAt == "" && !w.ended(at) && !placed {
			rep.Misplaced = append(rep.Misplaced, w.ID)
		}
	}
	if err := rs.Err(); err != nil {
		return rep, true, err
	}
	missing := map[int64]bool{}
	for _, id := range recorded { // recorded, and no waiver says it
		if there[id] {
			changed[id] = true
		} else {
			missing[id] = true
		}
	}
	rep.Changed, rep.Missing = sortedIDs(changed), sortedIDs(missing)
	return rep, true, nil
}

func sortedIDs(set map[int64]bool) []int64 {
	out := make([]int64, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}
