package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"time"
)

// The notifier's states for waivers: the last audit row whose waiver was reported (in the order of the audit table, which no clock
// changes), and the last waiver reported as expired, by its last day and ID.
const (
	waiverAuditState   = "waiver-audit"
	waiverExpiredState = "waiver-expired"
)

type waiverCursors struct {
	audit int64
	// expires and id are the last expired waiver that was reported. A waiver is made with a last day that is not over, so none is
	// ever added behind them.
	expires string
	id      int64
}

// waiverCursors reads where the notifier is. The first time, that is after everything there is: enabling the webhook does not
// report history. Both are read (and set) before a tick sends anything, so a webhook that is down does not move them.
func (n *Notifier) waiverCursors(ctx context.Context) (waiverCursors, error) {
	st := n.Store
	var c waiverCursors
	v, ok, err := st.state(ctx, waiverAuditState)
	if err != nil {
		return c, err
	}
	if ok {
		if c.audit, err = strconv.ParseInt(v, 10, 64); err != nil {
			return c, errors.New("the notification cursor of the waivers is damaged")
		}
	} else {
		if err := st.db.QueryRowContext(ctx, `SELECT coalesce(max(seq), 0) FROM audit`).Scan(&c.audit); err != nil {
			return c, err
		}
		if err := st.setState(ctx, waiverAuditState, strconv.FormatInt(c.audit, 10)); err != nil {
			return c, err
		}
	}
	if v, ok, err = st.state(ctx, waiverExpiredState); err != nil {
		return c, err
	}
	if !ok {
		v = cursor(st.now().UTC().AddDate(0, 0, -1).Format(time.DateOnly), math.MaxInt64)
		if err := st.setState(ctx, waiverExpiredState, v); err != nil {
			return c, err
		}
	}
	c.expires, c.id, err = parseCursor(v)
	return c, err
}

// tickWaivers reports the waivers made, revoked and expired since the last tick. Every action of a waiver is one event with an ID
// of its own, that is the same if it is sent again.
func (n *Notifier) tickWaivers(ctx context.Context, c waiverCursors) error {
	return errors.Join(n.tickAuditedWaivers(ctx, c.audit), n.tickExpiredWaivers(ctx, c))
}

func (n *Notifier) tickAuditedWaivers(ctx context.Context, from int64) error {
	st := n.Store
	var last int64 // everything up to here is looked at, whatever the rows are of
	if err := st.db.QueryRowContext(ctx, `SELECT coalesce(max(seq), 0) FROM audit`).Scan(&last); err != nil {
		return err
	}
	if last <= from {
		return nil
	}
	type action struct {
		seq, waiver int64
		name        string
	}
	rs, err := st.db.QueryContext(ctx, `SELECT seq, action, `+auditedWaiverSQL+` FROM audit WHERE seq > ? AND seq <= ? AND action IN (?, ?) ORDER BY seq`,
		from, last, auditWaiverCreated, auditWaiverRevoked)
	if err != nil {
		return err
	}
	defer rs.Close()
	var actions []action
	for rs.Next() {
		var a action
		if err := rs.Scan(&a.seq, &a.name, &a.waiver); err != nil {
			return err
		}
		actions = append(actions, a)
	}
	if err := rs.Err(); err != nil {
		return err
	}
	for _, a := range actions {
		list, err := waiversWhere(ctx, st.db, `w.id = ?`, a.waiver)
		if err != nil {
			return err
		}
		if len(list) == 0 { // removed outside vmsctl: for "vmsctl server verify" to say
			continue
		}
		w, name := *list[0], "created"
		if a.name == auditWaiverRevoked {
			name = "revoked"
			if w.RevokedAt == "" || w.ended(w.RevokedAt) { // it had expired, which is an event of its own
				continue
			}
		} else {
			w.RevokedAt, w.RevokedBy, w.RevokeReason, w.ReplacedBy = "", nil, "", 0 // as it was made: revoking it is the next event
		}
		if err := n.sendWaiver(ctx, name, &w, nil); err != nil {
			return err
		}
		// After each one: a server that stops in the middle of a batch does not send all of it again.
		if err := st.setState(ctx, waiverAuditState, strconv.FormatInt(a.seq, 10)); err != nil {
			return err
		}
	}
	return st.setState(ctx, waiverAuditState, strconv.FormatInt(last, 10))
}

func (n *Notifier) tickExpiredWaivers(ctx context.Context, c waiverCursors) error {
	st := n.Store
	today := dayOf(st.stamp())
	list, err := waiversWhere(ctx, st.db, `(w.expires, w.id) > (?, ?) AND w.expires < ? AND (w.revoked_at IS NULL OR substr(w.revoked_at, 1, 10) > w.expires)`, c.expires, c.id, today)
	if err != nil {
		return err
	}
	slices.SortFunc(list, func(a, b *Waiver) int { // in the order of the cursor
		return cmp.Or(cmp.Compare(a.Expires, b.Expires), cmp.Compare(a.ID, b.ID))
	})
	for _, w := range list {
		again, err := n.reopened(ctx, w)
		if err != nil {
			return err
		}
		if err := n.sendWaiver(ctx, "expired", w, again); err != nil {
			return err
		}
		if err := st.setState(ctx, waiverExpiredState, cursor(w.Expires, w.ID)); err != nil {
			return err
		}
	}
	return nil
}

// reopened is the asset of a waiver that ended, if the control reads FAIL or MANUAL there now because of that: not when the host
// fixed it, another waiver covers it, or this one would not have covered the latest result on its last day (a stale one).
func (n *Notifier) reopened(ctx context.Context, w *Waiver) ([]ReopenedAsset, error) {
	st := n.Store
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rs, err := st.db.QueryContext(ctx, `
		SELECT h.name, h.host_id, h.kind, `+verdictSQL("c", "h.id", "?4")+` AS verdict
		FROM hosts h JOIN (`+latestAnyScans+`) l ON l.host_row = h.id JOIN scan_controls c ON c.scan_row = l.id
		WHERE h.id = ?1 AND c.profile = ?2 AND c.control_id = ?3 AND verdict IN ('FAIL', 'MANUAL')
		  AND `+waiverSQL("c", "h.id", "?5")+` = ?6`, w.Asset.ID, w.Profile, w.Control, st.stamp(), w.Expires+"T23:59:59.999999999Z", w.ID)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []ReopenedAsset
	for rs.Next() {
		var a ReopenedAsset
		if err := rs.Scan(&a.Host, &a.HostID, &a.Kind, &a.Status); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rs.Err()
}

// sendWaiver posts one event. One the webhook refuses for good is logged and dropped, as for the other events.
func (n *Notifier) sendWaiver(ctx context.Context, action string, w *Waiver, again []ReopenedAsset) error {
	ev := Event{ID: fmt.Sprintf("waiver-%s-%d", action, w.ID), Event: "waiver", At: n.Store.stamp(), Host: w.Asset.Name, HostID: w.Asset.HostID,
		Action: action, Waiver: w, Reopened: again}
	n.setText(&ev, w.Asset.Kind, n.waiverText(action, w, again))
	err := n.Hook.Send(ctx, ev)
	if errors.Is(err, ErrRejected) {
		if n.Logger != nil {
			n.Logger.Error("webhook dropped an event", "event", ev.ID, "error", err)
		}
		return nil
	}
	return err
}

// waiverText is the one-line summary that chat services show. The reason is in the event's waiver only: the line has no text that
// somebody wrote.
func (n *Notifier) waiverText(action string, w *Waiver, again []ReopenedAsset) string {
	ko := n.Lang == "ko"
	control := fmt.Sprintf("%s (%s)", w.Control, w.Profile)
	switch action {
	case "created":
		if ko {
			return fmt.Sprintf("vmsctl: %s의 %s 항목을 %s까지 예외로 두었습니다", w.Asset.Name, control, w.Expires)
		}
		return fmt.Sprintf("vmsctl: %s is waived on %s until %s", control, w.Asset.Name, w.Expires)
	case "revoked":
		switch {
		case w.ReplacedBy != 0 && ko:
			return fmt.Sprintf("vmsctl: %s의 %s 항목 예외를 새 예외로 바꿨습니다", w.Asset.Name, control)
		case w.ReplacedBy != 0:
			return fmt.Sprintf("vmsctl: the waiver of %s on %s was replaced by another", control, w.Asset.Name)
		case ko:
			return fmt.Sprintf("vmsctl: %s의 %s 항목 예외를 취소했습니다", w.Asset.Name, control)
		}
		return fmt.Sprintf("vmsctl: the waiver of %s on %s was revoked", control, w.Asset.Name)
	}
	text := fmt.Sprintf("vmsctl: the waiver of %s on %s ended after %s", control, w.Asset.Name, w.Expires)
	if ko {
		text = fmt.Sprintf("vmsctl: %s의 %s 항목 예외가 %s에 끝났습니다", w.Asset.Name, control, w.Expires)
	}
	if len(again) > 0 {
		if ko {
			return text + fmt.Sprintf(" (다시 %s)", again[0].Status)
		}
		return text + fmt.Sprintf(": it reads %s again", again[0].Status)
	}
	return text
}
