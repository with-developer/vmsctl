package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
)

// Errors of DeleteProfileResults, besides ErrNotFound.
var (
	// ErrNoResults means the host has no result of the profile.
	ErrNoResults = errors.New("the host has no result of this profile")
	// ErrProfileInUse means the host's latest scan has the profile: the next one would bring it back, and the host's latest scan is always kept.
	ErrProfileInUse = errors.New("the host's latest scan was made with this profile: only the results of a profile it is not scanned with any more can be deleted")
)

// DeletedResults says what DeleteProfileResults did.
type DeletedResults struct {
	// Scans were deleted; Kept were not, as they have results of other profiles too: they do not count for this one any more.
	Scans, Kept int
	// Waivers of the profile's controls on the host were revoked.
	Waivers int
}

// auditProfileDeleted is the action of the audit row that DeleteProfileResults writes. What is gone is read there (see profileDeletions).
const auditProfileDeleted = "profile-deleted"

// DeleteProfileResults deletes what a host has reported of a profile that it is not scanned with any more (#762, ADR 0028), as DeleteHost does for
// the whole host: the scans that have this profile only, with everything derived from them. A document that has results of other profiles too is
// signed or may be, and cannot be taken apart: it stays as it came, and what was derived of this profile is deleted. The profile's waivers on the host are
// revoked. The deletion is audited, and none of the results is accepted again (checkNotDeleted).
func (s *Store) DeleteProfileResults(ctx context.Context, host int64, profile string) (*DeletedResults, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var name string
	var has, inUse bool
	err = tx.QueryRowContext(ctx, `SELECT name, EXISTS (SELECT 1 FROM profile_scans WHERE host_row = ?1 AND profile = ?2),
		EXISTS (SELECT 1 FROM profile_scans WHERE profile = ?2 AND scan_row = (SELECT id FROM scans WHERE host_row = ?1 ORDER BY received_at DESC, id DESC LIMIT 1))
		FROM hosts WHERE id = ?1`, host, profile).Scan(&name, &has, &inUse)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, ErrNotFound
	case err != nil:
		return nil, err
	case !has:
		return nil, ErrNoResults
	case inUse:
		return nil, ErrProfileInUse
	}
	until, err := lastStart(ctx, tx, host, profile)
	if err != nil {
		return nil, err
	}
	d := &DeletedResults{}
	if d.Scans, err = changedRows(tx.ExecContext(ctx, `DELETE FROM scans WHERE id IN (
		SELECT scan_row FROM profile_scans p WHERE host_row = ? AND profile = ?
		  AND NOT EXISTS (SELECT 1 FROM profile_scans o WHERE o.scan_row = p.scan_row AND o.profile != p.profile))`, host, profile)); err != nil {
		return nil, err
	}
	for _, table := range []string{"scan_controls", "scan_profiles"} {
		//nolint:gosec // the names above
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE profile = ?2 AND scan_row IN (SELECT scan_row FROM profile_scans WHERE host_row = ?1 AND profile = ?2)`, host, profile); err != nil {
			return nil, err
		}
	}
	if d.Kept, err = changedRows(tx.ExecContext(ctx, `DELETE FROM profile_scans WHERE host_row = ? AND profile = ?`, host, profile)); err != nil {
		return nil, err
	}
	at := s.stamp()
	if d.Waivers, err = s.revokeWaiversOf(ctx, tx, at, ActorCLI, "cli", host, profile, "the results of the profile were deleted"); err != nil {
		return nil, err
	}
	p := profileDeletion{host: host, profile: profile, until: until, scans: d.Scans, kept: d.Kept}
	if err := appendAudit(ctx, tx, at, 0, "cli", auditProfileDeleted, p.before()+name); err != nil {
		return nil, err
	}
	return d, commit(ctx, tx)
}

func changedRows(r sql.Result, err error) (int, error) {
	if err != nil {
		return 0, err
	}
	n, err := r.RowsAffected()
	return int(n), err
}

// lastStart is when the last of a host's scans with a profile started, by the clock of the host.
func lastStart(ctx context.Context, tx *sql.Tx, host int64, profile string) (time.Time, error) {
	rs, err := tx.QueryContext(ctx, `SELECT s.started_at FROM profile_scans p JOIN scans s ON s.id = p.scan_row WHERE p.host_row = ? AND p.profile = ?`, host, profile)
	if err != nil {
		return time.Time{}, err
	}
	defer rs.Close()
	var last time.Time
	for rs.Next() {
		var at string
		if err := rs.Scan(&at); err != nil {
			return last, err
		}
		t, err := time.Parse(time.RFC3339, at)
		if err != nil {
			return last, fmt.Errorf("a stored scan has an unreadable start time: %w", err)
		}
		if t.After(last) {
			last = t
		}
	}
	return last, rs.Err()
}

// profileDeletion is what the audit row of a deletion says: the results of a profile that a host had are gone, up to the scan that started at a time.
type profileDeletion struct {
	host        int64
	name        string // of the host: a number alone could be given to another one by who edits the database
	profile     string
	until       time.Time
	scans, kept int
	seq         int64 // the audit row
}

// quoteProfile escapes no more than the end of the text needs: appendAudit cuts a row at 512 bytes, and %q makes a name up to three times as long.
var quoteProfile = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// before is the detail of the audit row but for the name of the host, which is the rest of it: the host chooses its name, so nothing after it could be
// told from it.
func (p profileDeletion) before() string {
	return fmt.Sprintf(`host %d profile "%s" until %s deleted: %d scans, %d kept, of `, p.host, quoteProfile.Replace(p.profile), p.until.UTC().Format(time.RFC3339Nano), p.scans, p.kept)
}

func readProfileDeletion(seq int64, detail string) (profileDeletion, error) {
	p := profileDeletion{seq: seq}
	var until string
	_, err := fmt.Sscanf(detail, "host %d profile %q until %s deleted: %d scans, %d kept, of ", &p.host, &p.profile, &until, &p.scans, &p.kept)
	if err == nil {
		p.until, err = time.Parse(time.RFC3339, until)
	}
	if err == nil {
		var ok bool
		if p.name, ok = strings.CutPrefix(detail, p.before()); !ok {
			err = errors.New("it is not as the server writes it")
		}
	}
	if err != nil {
		return p, fmt.Errorf("audit row %d is of a deleted profile and cannot be read: %w", seq, err)
	}
	return p, nil
}

// profileDeletions are the last deletions of the results of each profile of a host, by the profile. A host's number is never given to another one.
func profileDeletions(ctx context.Context, q queryer, host int64) (map[string]profileDeletion, error) {
	prefix := fmt.Sprintf("host %d ", host)
	rs, err := q.QueryContext(ctx, `SELECT seq, detail FROM audit WHERE action = '`+auditProfileDeleted+`' AND detail >= ? AND detail < ?`, prefix, prefix+"\x7f")
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[string]profileDeletion{}
	for rs.Next() {
		var seq int64
		var detail string
		if err := rs.Scan(&seq, &detail); err != nil {
			return nil, err
		}
		p, err := readProfileDeletion(seq, detail)
		if err != nil {
			return nil, err
		}
		if p.seq > out[p.profile].seq {
			out[p.profile] = p
		}
	}
	return out, rs.Err()
}

// checkNotDeleted refuses a result that was deleted with its profile, or is older than those that were: the scan ID, which keeps a stored result
// from being stored twice, is gone with it. It is for the results of every host, signed or not, and for each of their profiles.
func checkNotDeleted(deleted map[string]profileDeletion, res *engine.Result) error {
	for _, profile := range profilesOf(res) {
		d, ok := deleted[profile]
		if !ok {
			continue
		}
		started, err := time.Parse(time.RFC3339, res.Scan.StartedAt)
		if err != nil {
			return fmt.Errorf("%w: the scan start time is not RFC 3339", ErrIdentity)
		}
		if !started.After(d.until) {
			return fmt.Errorf("%w: the results of profile %q of this host were deleted, and this one is not newer than they were (started %s)", ErrIdentity, profile, d.until.UTC().Format(time.RFC3339))
		}
	}
	return nil
}

// withoutDeleted is a result as the server's tables have it: without the controls of the profiles whose results the audit table says were
// deleted from this very host, by its number and its name, after the result was received (seq is the audit row of its ingest). The document has them still.
func withoutDeleted(res *engine.Result, deleted map[string]profileDeletion, seq int64) *engine.Result {
	if len(deleted) == 0 {
		return res
	}
	left := *res
	left.Controls = slices.DeleteFunc(slices.Clone(res.Controls), func(c engine.ControlResult) bool {
		return deleted[c.Profile].seq > seq && deleted[c.Profile].name == res.Host.Hostname
	})
	return &left
}
