package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
)

// maxSignedOverlap is how much earlier than the host's latest scan a signed one with other profiles may have started (#764). A host
// that scans with two profiles at the same time sends the results in the order in which the scans end, not in that of their start; a
// scan takes minutes. What started longer ago is refused as before: the server never had it, and nothing says why it comes now.
const maxSignedOverlap = time.Hour

// checkNotReplayed refuses a signed result, stored as scanRow in the transaction, that could be one captured earlier: the scan ID
// alone would be accepted again after the original was pruned. A host that signs does not go back in time (ADR 0010), in any of the
// profiles of the result: it has to have started after every stored scan that has one of them, so that a result that was the latest
// of its profile once, and is not any more, never becomes it again (ADR 0028). A scan without a control is of no profile that could
// tell, so such a result has to be newer than every scan, and every result newer than such a scan. As retention keeps the latest scan of
// the host and of each profile (since 1.7.0), there is always one left that a replayed result is not newer than; of a profile whose results
// were deleted the audit table says how new they were.
func checkNotReplayed(ctx context.Context, tx *sql.Tx, hostRow, scanRow int64, res *engine.Result, deleted map[string]profileDeletion) error {
	started, err := time.Parse(time.RFC3339, res.Scan.StartedAt)
	if err != nil {
		return fmt.Errorf("%w: the scan start time is not RFC 3339", ErrIdentity)
	}
	profiles := profilesOf(res)
	list, err := json.Marshal(profiles)
	if err != nil {
		return err
	}
	rs, err := tx.QueryContext(ctx, `
		SELECT s.started_at, EXISTS (SELECT 1 FROM scan_controls c WHERE c.scan_row = s.id AND c.profile IN (SELECT value FROM json_each(?3))),
		  NOT EXISTS (SELECT 1 FROM scan_controls c WHERE c.scan_row = s.id)
		FROM scans s WHERE s.host_row = ?1 AND s.id != ?2`, hostRow, scanRow, string(list))
	if err != nil {
		return err
	}
	defer rs.Close()
	// Compared as instants (stored values may carry different offsets); one that cannot be read refuses the result rather than
	// skipping the check.
	var latest, latestSame time.Time // of all the host's scans, and of those the result is compared with
	var with string
	for rs.Next() {
		var at string
		var same, none bool // the scan has a profile of the result, or no control at all
		if err := rs.Scan(&at, &same, &none); err != nil {
			return err
		}
		t, err := time.Parse(time.RFC3339, at)
		if err != nil {
			return fmt.Errorf("%w: a stored scan has an unreadable start time", ErrIdentity)
		}
		if t.After(latest) {
			latest = t
		}
		if (same || none || len(profiles) == 0) && t.After(latestSame) {
			latestSame = t
			with = " with the same profile"
			if none {
				with = ", which has no control of any profile"
			}
		}
	}
	if err := rs.Err(); err != nil {
		return err
	}
	if len(profiles) == 0 { // checkNotDeleted is about the profiles of a result
		with = ", as it has no control of any profile"
		for _, d := range deleted {
			if d.until.After(latestSame) {
				latestSame = d.until
			}
		}
	}
	switch {
	case !latestSame.IsZero() && !started.After(latestSame):
		return fmt.Errorf("%w: a signed result must be newer than the host's latest scan%s (started %s)", ErrIdentity, with, latestSame.UTC().Format(time.RFC3339))
	case started.Before(latest.Add(-maxSignedOverlap)):
		return fmt.Errorf("%w: a signed result must not start more than an hour before the host's latest scan (started %s)", ErrIdentity, latest.UTC().Format(time.RFC3339))
	}
	return nil
}

// profilesOf are the profiles that a result has a control of, each once.
func profilesOf(res *engine.Result) []string {
	out := []string{} // the JSON is [], not null
	seen := map[string]bool{}
	for i := range res.Controls {
		if p := res.Controls[i].Profile; !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}
