package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// The write API of the server's waivers (ADR 0023 §3 and §5), for an admin token or the session of one. What a waiver may be is
// decided by AddWaivers and RevokeWaivers, as for the command line; here is only how a request says it.

// maxWaiverBody bounds the body of a request that makes waivers: maxWaiverBatch of them with a reason of ordinary length.
const maxWaiverBody = 4 << 20

func (s *Server) routesWaivers(mux *http.ServeMux) {
	const who, may = "an admin token or the session of one is required", "this token may not make or revoke waivers: use an admin token"
	mux.HandleFunc("POST /api/v1/waivers", s.writeAPI(ScopeAdmin, who, may, s.handleWaiversAdd))
	mux.HandleFunc("POST /api/v1/waivers/{id}/revoke", s.writeAPI(ScopeAdmin, who, may, s.handleWaiverRevoke))
}

// adminBody reads the JSON body of a request that an admin makes into v, after the limit of the token, and answers the request itself when
// it returns false. A field it does not know is refused: a misspelled "revision" that was ignored would skip a check. shorter says what to do
// about a body over the limit.
func (s *Server) adminBody(w http.ResponseWriter, r *http.Request, cred *Credential, limit int64, shorter string, v any, usage string) bool {
	if !s.limiter.allow(fmt.Sprintf("admin:%d", cred.ID), s.cfg.Rate) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "too many requests from this token")
		return false
	}
	if !jsonRequest(r) {
		writeError(w, http.StatusUnsupportedMediaType, "send application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil {
		if _, err = dec.Token(); errors.Is(err, io.EOF) { // nothing after the object
			return true
		}
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the request may not exceed %d bytes%s", limit, shorter))
		return false
	}
	writeError(w, http.StatusBadRequest, "send "+usage)
	return false
}

// waiverFailed answers a request that AddWaivers or RevokeWaivers refused.
func (s *Server) waiverFailed(w http.ResponseWriter, err error) {
	var refused *WaiverError
	if !errors.As(err, &refused) {
		s.fail(w, err)
		return
	}
	status := map[WaiverErrorKind]int{WaiverInvalid: http.StatusBadRequest, WaiverMissing: http.StatusNotFound, WaiverConflict: http.StatusConflict}[refused.Kind]
	writeError(w, status, refused.Error())
}

func (c *Credential) actor() Actor { return Actor{Kind: "token", ID: c.ID, Name: c.Name} }

// handleWaiversAdd makes the waivers of the request, all of them or none, as one batch.
func (s *Server) handleWaiversAdd(w http.ResponseWriter, r *http.Request, cred *Credential, remote string) {
	var body struct {
		Waivers []struct {
			Host     given[int64]  `json:"host"`
			Profile  string        `json:"profile"`
			Control  string        `json:"control"`
			Revision given[int64]  `json:"revision"`
			Digest   given[string] `json:"digest"`
			Reason   string        `json:"reason"`
			Expires  string        `json:"expires"`
			Replaces given[int64]  `json:"replaces"`
		} `json:"waivers"`
	}
	if !s.adminBody(w, r, cred, maxWaiverBody, ": make fewer waivers at once, or give a shorter reason", &body, `{"waivers": [{"host": 4, "profile": "kisa-2026", "control": "U-01", "revision": 3, "reason": "why", "expires": "2027-03-31"}]}, or "replaces": 12 in place of host, profile and control`) {
		return
	}
	list := make([]NewWaiver, 0, len(body.Waivers))
	for i, n := range body.Waivers {
		problem := ""
		switch {
		case n.Replaces.set && (n.Host.set || n.Profile != "" || n.Control != ""):
			problem = "a waiver with replaces is for the host, profile and control of the one it replaces: leave them out"
		case n.Replaces.set && n.Replaces.value < 1:
			problem = "replaces is a waiver ID"
		case !n.Replaces.set && (!n.Host.set || n.Profile == "" || n.Control == ""):
			problem = "host, profile and control say what is waived (or replaces, a waiver)"
		case n.Host.set && n.Host.value < 1:
			problem = "host is the ID of a host or an image"
		// What the page showed. One that is given is compared, so one that cannot be right must not read as not given.
		case n.Revision.set && n.Revision.value < 1:
			problem = "revision is a number from 1"
		case n.Digest.set && !digestRe.MatchString(n.Digest.value):
			problem = "digest is sha256:<64 hex digits>, or left out"
		}
		if problem != "" {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("waivers[%d]: %s", i, problem))
			return
		}
		list = append(list, NewWaiver{Asset: n.Host.value, Profile: n.Profile, Control: n.Control, Revision: n.Revision.value, Digest: n.Digest.value,
			Reason: n.Reason, Expires: n.Expires, Replaces: n.Replaces.value})
	}
	made, err := s.cfg.Store.AddWaivers(r.Context(), cred.actor(), remote, list)
	if err != nil {
		s.waiverFailed(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"batch": made[0].Batch, "waivers": made})
}

// given is a value of a request that may be left out. null is refused: a client that looked a value up and found nothing has not
// decided to leave it out, and a revision that is left out is not compared.
type given[T any] struct {
	set   bool
	value T
}

func (g *given[T]) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return errors.New("null is not a value: leave the field out")
	}
	g.set = true
	return json.Unmarshal(b, &g.value)
}

// handleWaiverRevoke revokes a waiver or, with wholeBatch, every waiver in force of the batch it was made in.
func (s *Server) handleWaiverRevoke(w http.ResponseWriter, r *http.Request, cred *Credential, remote string) {
	var body struct {
		Reason     string `json:"reason"`
		WholeBatch bool   `json:"wholeBatch"`
	}
	if !s.adminBody(w, r, cred, 8<<10, ": give a shorter reason", &body, `{"reason": "why"}, with "wholeBatch": true for every waiver made with it`) {
		return
	}
	id, ok := pathID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "not a waiver ID")
		return
	}
	ids, batch := []int64{id}, ""
	if body.WholeBatch {
		var err error
		if batch, err = s.cfg.Store.WaiverBatch(r.Context(), id); err != nil {
			s.waiverFailed(w, err)
			return
		}
		ids = nil // it may have ended by itself; the rest of its batch is still to be revoked
	}
	revoked, err := s.cfg.Store.RevokeWaivers(r.Context(), cred.actor(), remote, ids, batch, body.Reason)
	if err != nil {
		s.waiverFailed(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"waivers": revoked})
}
