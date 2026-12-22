package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/url"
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

// maxWaiversInEvent bounds the waivers an event lists; Total says how many there are, and GET /api/v1/waivers?batch= has them all.
const maxWaiversInEvent = 100

// tickWaivers reports the waivers made, revoked and expired since the last tick. What one action did to several waivers is one event:
// the waivers made together, those revoked together, and those of a batch that end on the same day. An event has an ID of its own, that
// is the same if it is sent again, and is delivered or not as a whole: the cursor moves past all of it at once.
func (n *Notifier) tickWaivers(ctx context.Context, c waiverCursors) error {
	return errors.Join(n.tickAuditedWaivers(ctx, c.audit), n.tickExpiredWaivers(ctx, c))
}

// waiverAction is a row of the audit table about a waiver.
type waiverAction struct {
	seq, waiver, by  int64
	name, at, remote string
}

// together reports whether two rows that follow each other are of one action. The rows of a transaction are never mixed with those of
// another, and share the time and who acted.
func (a waiverAction) together(b waiverAction) bool {
	return a.name == b.name && a.at == b.at && a.by == b.by && a.remote == b.remote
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
	actions, err := st.waiverActions(ctx, from, last)
	if err != nil {
		return err
	}
	for len(actions) > 0 {
		k := 1
		for k < len(actions) && actions[k].together(actions[0]) {
			k++
		}
		run := actions[:k]
		actions = actions[k:]
		if err := n.sendAction(ctx, run); err != nil {
			return err
		}
		// After each one: a server that stops here does not send it again.
		if err := st.setState(ctx, waiverAuditState, strconv.FormatInt(run[k-1].seq, 10)); err != nil {
			return err
		}
	}
	return st.setState(ctx, waiverAuditState, strconv.FormatInt(last, 10))
}

// waiverActions are the audit rows about waivers after from and up to last.
func (s *Store) waiverActions(ctx context.Context, from, last int64) ([]waiverAction, error) {
	rs, err := s.db.QueryContext(ctx, `SELECT seq, action, `+auditedWaiverSQL+`, at, credential_id, remote FROM audit WHERE seq > ? AND seq <= ? AND action IN (?, ?) ORDER BY seq`,
		from, last, auditWaiverCreated, auditWaiverRevoked)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var actions []waiverAction
	for rs.Next() {
		var a waiverAction
		if err := rs.Scan(&a.seq, &a.name, &a.waiver, &a.at, &a.by, &a.remote); err != nil {
			return nil, err
		}
		actions = append(actions, a)
	}
	return actions, rs.Err()
}

// sendAction sends the event of one action, if there is something to say of it.
func (n *Notifier) sendAction(ctx context.Context, run []waiverAction) error {
	ids := make([]int64, len(run))
	for i, a := range run {
		ids[i] = a.waiver
	}
	in, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	// One removed outside vmsctl is not there: for "vmsctl server verify" to say.
	list, err := waiversWhere(ctx, n.Store.db, `w.id IN (SELECT value FROM json_each(?))`, string(in))
	if err != nil {
		return err
	}
	name := "revoked"
	if run[0].name == auditWaiverCreated {
		name = "created"
		for _, w := range list { // as it was made: revoking it is another event
			w.RevokedAt, w.RevokedBy, w.RevokeReason, w.ReplacedBy = "", nil, "", 0
		}
	} else {
		list = slices.DeleteFunc(list, func(w *Waiver) bool { return w.RevokedAt == "" || w.ended(w.RevokedAt) }) // it had expired, which is an event of its own
	}
	return n.sendWaivers(ctx, name, run[0].at, list, nil)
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
	for len(list) > 0 {
		k := 1
		for k < len(list) && list[k].Batch == list[0].Batch && list[k].Expires == list[0].Expires { // the IDs of a batch follow each other
			k++
		}
		batch := list[:k]
		list = list[k:]
		again, err := n.reopened(ctx, batch[0])
		if err != nil {
			return err
		}
		done := cursor(batch[k-1].Expires, batch[k-1].ID)
		if err := n.sendWaivers(ctx, "expired", batch[0].Expires, batch, again); err != nil {
			return err
		}
		if err := st.setState(ctx, waiverExpiredState, done); err != nil {
			return err
		}
	}
	return nil
}

// reopened are the waivers of a batch that ended on the same day as one, from that one on, whose control reads FAIL or MANUAL there now because of that,
// with which: not when the host fixed it, another waiver covers it, or the waiver would not have covered the latest result on its last
// day (a stale one).
func (n *Notifier) reopened(ctx context.Context, one *Waiver) (map[int64]string, error) {
	st := n.Store
	//nolint:gosec // verdictSQL and waiverSQL of constants: nothing a request says is in the text
	rs, err := st.db.QueryContext(ctx, `
		SELECT w.id, `+verdictSQL("c", "w.asset", "?3")+` AS verdict
		FROM waivers w JOIN (`+latestAnyScans+`) l ON l.host_row = w.asset
		JOIN scan_controls c ON c.scan_row = l.id AND c.profile = w.profile AND c.control_id = w.control_id
		WHERE w.batch = ?1 AND w.expires = ?2 AND w.id >= ?5 AND verdict IN ('FAIL', 'MANUAL')
		  AND `+waiverSQL("c", "w.asset", "?4")+` = w.id`, one.Batch, one.Expires, st.stamp(), one.Expires+"T23:59:59.999999999Z", one.ID)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[int64]string{}
	for rs.Next() {
		var id int64
		var status string
		if err := rs.Scan(&id, &status); err != nil {
			return nil, err
		}
		out[id] = status
	}
	return out, rs.Err()
}

// sendWaivers posts one event about the waivers of list, of what happened to them at the time (or the day) at. One the webhook refuses
// for good is logged and dropped, as for the other events. The ID names the first of them, to which that happens once; which one is
// first does not change.
func (n *Notifier) sendWaivers(ctx context.Context, action, at string, list []*Waiver, again map[int64]string) error {
	if len(list) == 0 {
		return nil
	}
	ev := Event{ID: fmt.Sprintf("waiver-%s-%s-%d", action, at, list[0].ID), Event: "waiver", At: n.Store.stamp(), Action: action, Total: len(list), Reopened: len(again)}
	list = slices.Clone(list)
	slices.SortStableFunc(list, func(a, b *Waiver) int { // those that need a look first
		return -cmp.Compare(min(len(again[a.ID]), 1), min(len(again[b.ID]), 1))
	})
	var err error
	if ev.Waiver, ev.Waivers, err = splitWaivers(list, again); err != nil {
		return err
	}
	s := summarize(list)
	page := "hosts"
	if s.images == len(s.hosts) {
		page = "images"
	}
	switch {
	case len(s.hosts) == 1:
		ev.Host, ev.HostID = list[0].Asset.Name, list[0].Asset.HostID
		page = hostPage(list[0].Asset.Kind, ev.Host)
	case len(s.controls) == 1:
		page = "controls/" + url.PathEscape(list[0].Profile) + "/" + url.PathEscape(list[0].Control)
	}
	n.setText(&ev, page, n.waiverText(action, list, s, again))
	err = n.Hook.Send(ctx, ev)
	if errors.Is(err, ErrRejected) {
		if n.Logger != nil {
			n.Logger.Error("webhook dropped an event", "event", ev.ID, "error", err)
		}
		return nil
	}
	return err
}

// splitWaivers says each waiver once: what all of them have in common, and for the first maxWaiversInEvent the ID, the host or image,
// what differs, and the status the control reads again (again).
func splitWaivers(list []*Waiver, again map[int64]string) (common WaiverFields, entries []WaiverFields, err error) {
	all := make([]WaiverFields, len(list))
	for i, w := range list {
		b, err := json.Marshal(w)
		if err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal(b, &all[i]); err != nil {
			return nil, nil, err
		}
	}
	common = maps.Clone(all[0])
	delete(common, "id")
	delete(common, "asset")
	for _, f := range all[1:] {
		maps.DeleteFunc(common, func(name string, v json.RawMessage) bool { return !bytes.Equal(v, f[name]) })
	}
	for i, f := range all[:min(len(all), maxWaiversInEvent)] {
		maps.DeleteFunc(f, func(name string, _ json.RawMessage) bool { _, ok := common[name]; return ok })
		if st := again[list[i].ID]; st != "" {
			f["status"] = json.RawMessage(strconv.Quote(st))
		}
		entries = append(entries, f)
	}
	return common, entries, nil
}

// waiverSummary is what the line of an event says of its waivers.
type waiverSummary struct {
	controls []string // each once, with its profile
	ids      []string // of the controls
	hosts    []string // the names of the hosts and images, each once
	images   int      // how many of them are images
}

func summarize(list []*Waiver) waiverSummary {
	var s waiverSummary
	controls, hosts := map[string]bool{}, map[int64]bool{}
	for _, w := range list {
		if c := fmt.Sprintf("%s (%s)", w.Control, w.Profile); !controls[c] {
			controls[c] = true
			s.controls, s.ids = append(s.controls, c), append(s.ids, w.Control)
		}
		if !hosts[w.Asset.ID] {
			hosts[w.Asset.ID] = true
			s.hosts = append(s.hosts, w.Asset.Name)
			if w.Asset.Kind == kindImage {
				s.images++
			}
		}
	}
	return s
}

// what and where are the controls and the hosts for a line of text.
func (s waiverSummary) what(ko bool) string {
	switch {
	case len(s.controls) == 1 && ko:
		return s.controls[0] + " 항목"
	case len(s.controls) == 1:
		return s.controls[0]
	case ko:
		return fmt.Sprintf("점검 항목 %d개(%s)", len(s.controls), firstThree(s.ids))
	}
	return fmt.Sprintf("%d controls (%s)", len(s.controls), firstThree(s.ids))
}

func (s waiverSummary) where(ko bool) string {
	if len(s.hosts) == 1 {
		return s.hosts[0]
	}
	kind, kindKo := "hosts", "호스트 %d대"
	switch s.images {
	case 0:
	case len(s.hosts):
		kind, kindKo = "images", "이미지 %d개"
	default:
		kind, kindKo = "hosts and images", "호스트와 이미지 %d개"
	}
	if ko {
		return fmt.Sprintf(kindKo+"(%s)", len(s.hosts), firstThree(s.hosts))
	}
	return fmt.Sprintf("%d %s (%s)", len(s.hosts), kind, firstThree(s.hosts))
}

// waiverText is the one-line summary that chat services show. The reason is in the event's fields only: the line has no text that
// somebody wrote.
func (n *Notifier) waiverText(action string, list []*Waiver, s waiverSummary, again map[int64]string) string {
	ko := n.Lang == "ko"
	what, where := s.what(ko), s.where(ko)
	first, one := list[0], len(list) == 1
	replaced := !slices.ContainsFunc(list, func(w *Waiver) bool { return w.ReplacedBy == 0 })
	until := first.Expires // "" when they do not end on the same day
	if slices.ContainsFunc(list, func(w *Waiver) bool { return w.Expires != until }) {
		until = ""
	}
	if ko {
		switch {
		case action == "created" && until == "":
			return fmt.Sprintf("vmsctl: %s의 %s에 예외 %d건을 등록했습니다", where, what, len(list))
		case action == "created" && one:
			return fmt.Sprintf("vmsctl: %s의 %s을 %s까지 예외로 두었습니다", where, what, until)
		case action == "created":
			return fmt.Sprintf("vmsctl: %s의 %s에 %s까지 예외 %d건을 등록했습니다", where, what, until, len(list))
		case action == "revoked" && replaced:
			return fmt.Sprintf("vmsctl: %s의 %s %s 새 예외로 바꿨습니다", where, what, countKo(len(list), "를", "을"))
		case action == "revoked":
			return fmt.Sprintf("vmsctl: %s의 %s %s 취소했습니다", where, what, countKo(len(list), "를", "을"))
		}
		text := fmt.Sprintf("vmsctl: %s의 %s %s %s에 끝났습니다", where, what, countKo(len(list), "가", "이"), until)
		switch {
		case one && len(again) > 0:
			text += fmt.Sprintf(" (다시 %s)", again[first.ID])
		case len(again) > 0:
			text += fmt.Sprintf(" (%d건은 다시 FAIL 또는 MANUAL)", len(again))
		}
		return text
	}
	if one {
		switch {
		case action == "created":
			return fmt.Sprintf("vmsctl: %s is waived on %s until %s", what, where, until)
		case action == "revoked" && replaced:
			return fmt.Sprintf("vmsctl: the waiver of %s on %s was replaced by another", what, where)
		case action == "revoked":
			return fmt.Sprintf("vmsctl: the waiver of %s on %s was revoked", what, where)
		}
		text := fmt.Sprintf("vmsctl: the waiver of %s on %s ended after %s", what, where, until)
		if len(again) > 0 {
			text += fmt.Sprintf(": it reads %s again", again[first.ID])
		}
		return text
	}
	switch {
	case action == "created" && until == "":
		return fmt.Sprintf("vmsctl: %d waivers were made for %s on %s", len(list), what, where)
	case action == "created":
		return fmt.Sprintf("vmsctl: %d waivers were made for %s on %s, until %s", len(list), what, where, until)
	case action == "revoked" && replaced:
		return fmt.Sprintf("vmsctl: %d waivers of %s on %s were replaced by others", len(list), what, where)
	case action == "revoked":
		return fmt.Sprintf("vmsctl: %d waivers of %s on %s were revoked", len(list), what, where)
	}
	text := fmt.Sprintf("vmsctl: %d waivers of %s on %s ended after %s", len(list), what, where, until)
	if len(again) > 0 {
		text += fmt.Sprintf(": %d read FAIL or MANUAL again", len(again))
	}
	return text
}

// countKo is the waivers of a Korean line with the particle that follows: "예외" and one after a vowel, or "예외 <n>건" and one after a
// consonant.
func countKo(n int, vowel, consonant string) string {
	if n == 1 {
		return "예외" + vowel
	}
	return fmt.Sprintf("예외 %d건%s", n, consonant)
}
