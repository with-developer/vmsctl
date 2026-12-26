package server

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/output"
)

// apiHandler is a read handler that runs for a request with a valid read token.
type apiHandler func(w http.ResponseWriter, r *http.Request)

// readAPI wraps a handler with the checks of the read API: an address limit, a valid api token
// and a per-token limit. Nothing is written to the database for a refused request.
func (s *Server) readAPI(next apiHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		remote := s.remote(r)
		if !s.limiter.allow("rip:"+remote, s.cfg.Rate*10) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "too many requests from this address")
			return
		}
		cred, err := s.readCredential(r)
		if errors.Is(err, ErrUnauthorized) {
			s.cfg.Logger.Info("request refused", "reason", "no valid read credential", "remote", remote)
			w.Header().Set("WWW-Authenticate", `Bearer realm="vmsctl"`)
			writeError(w, http.StatusUnauthorized, "a valid read token or session is required")
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		if !s.limiter.allow(fmt.Sprintf("api:%d", cred.ID), s.cfg.Rate*10) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "too many requests from this token")
			return
		}
		next(w, r)
	}
}

// readCredential authenticates a read request: a read token in the Authorization header, or
// the session cookie of the dashboard, for GET only: what a session may change goes through writeCredential.
func (s *Server) readCredential(r *http.Request) (*Credential, error) {
	if tok := bearer(r); tok != "" {
		return s.cfg.Store.Authenticate(r.Context(), tok, ScopeAPI)
	}
	if ck, err := r.Cookie(SessionCookie); err == nil && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		return s.cfg.Store.AuthenticateSession(r.Context(), ck.Value)
	}
	return nil, ErrUnauthorized
}

func (s *Server) routesRead(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/logout", s.handleLogout)
	mux.HandleFunc("GET /api/v1/session", s.readAPI(s.handleSession))
	mux.HandleFunc("GET /api/v1/profiles", s.readAPI(s.handleProfiles))
	mux.HandleFunc("GET /api/v1/overview", s.readAPI(s.handleOverview))
	mux.HandleFunc("GET /api/v1/trend", s.readAPI(s.handleTrend))
	mux.HandleFunc("GET /api/v1/hosts", s.readAPI(s.handleHosts))
	mux.HandleFunc("GET /api/v1/labels", s.readAPI(s.handleLabels))
	mux.HandleFunc("GET /api/v1/matrix", s.readAPI(s.handleMatrix))
	mux.HandleFunc("GET /api/v1/controls", s.readAPI(s.handleControls))
	mux.HandleFunc("GET /api/v1/remediation", s.readAPI(s.handleRemediation))
	mux.HandleFunc("GET /api/v1/controls/{profile}/{id}", s.readAPI(s.handleControl))
	mux.HandleFunc("GET /api/v1/controls/{profile}/{id}/info", s.readAPI(s.handleControlInfo))
	mux.HandleFunc("GET /api/v1/checks", s.readAPI(s.handleChecks))
	mux.HandleFunc("GET /api/v1/hosts/{id}", s.readAPI(s.handleHost))
	mux.HandleFunc("GET /api/v1/hosts/{id}/agent", s.readAPI(s.handleHostAgent))
	mux.HandleFunc("GET /api/v1/scans/{id}", s.readAPI(s.handleScan))
	mux.HandleFunc("GET /api/v1/diff", s.readAPI(s.handleDiff))
	mux.HandleFunc("GET /api/v1/waivers", s.readAPI(s.handleWaivers))
}

// staleAfter reads ?staleDays= (1 to 365, 7 by default).
func staleAfter(r *http.Request) (time.Duration, error) {
	v := r.URL.Query().Get("staleDays")
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 365 {
		return 0, errors.New("staleDays is a number of days from 1 to 365")
	}
	return time.Duration(n) * 24 * time.Hour, nil
}

var profileParamRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// selectedProfile reads ?profile=: the profile the numbers of a page are of. Without it, the profile that most
// hosts scanned with (hosts that scanned with several profiles would be counted twice otherwise, ADR 0010).
func (s *Server) selectedProfile(r *http.Request) (string, error) {
	if v := r.URL.Query().Get("profile"); v != "" {
		if v == "all" {
			return "", nil // every profile added up: what the dashboard counted before there were several
		}
		if !profileParamRe.MatchString(v) {
			return "", errors.New("profile is a profile ID")
		}
		return v, nil
	}
	uses, err := s.cfg.Store.Profiles(r.Context())
	if err != nil || len(uses) == 0 {
		return "", err
	}
	return uses[0].ID, nil
}

// handleProfiles lists the profiles that hosts have results of with the number of hosts, and the one the pages show without
// a choice; and how many hosts and images there are, whatever they scanned with.
func (s *Server) handleProfiles(w http.ResponseWriter, r *http.Request) {
	uses, err := s.cfg.Store.Profiles(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	def := ""
	if len(uses) > 0 {
		def = uses[0].ID
	}
	fleet, err := s.cfg.Store.ProfileFleets(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	for i := range uses {
		uses[i].Fleet = fleet[uses[i].ID]
	}
	hosts, images, err := s.cfg.Store.Assets(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	titles := map[string]string{}
	if s.cfg.Content != nil {
		for i, u := range uses {
			if p := s.cfg.Content.Profiles[u.ID]; p != nil {
				titles[u.ID] = p.Title
				uses[i].Title, uses[i].TitleKo, uses[i].Controls, uses[i].StandardControls = p.Title, p.TitleKo, len(p.Controls), p.StandardControls
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": uses, "default": def, "titles": titles, "hosts": hosts, "images": images})
}

func pathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	after, err := staleAfter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	profile, err := s.selectedProfile(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	o, err := s.cfg.Store.Overview(r.Context(), after, profile, func(profile, id string) string {
		if c := s.builtinControl(profile, id); c != nil {
			return c.Area
		}
		return ""
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	for i := range o.TopFailing {
		c := &o.TopFailing[i]
		s.describe(c.Profile, c.ID, &c.Title, &c.TitleKo, &c.Severity)
	}
	for _, list := range [][]RegressedControl{o.RecentRegression, o.RecentFixes} {
		for i := range list {
			s.describe(list[i].Profile, list[i].ControlID, &list[i].Title, &list[i].TitleKo, &list[i].Severity)
		}
	}
	writeJSON(w, http.StatusOK, o)
}

// handleLabels lists the labels the host list can be filtered by (?kind=image: the image list).
func (s *Server) handleLabels(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	switch kind {
	case "":
		kind = kindHost
	case kindHost, kindImage:
	default:
		writeError(w, http.StatusBadRequest, `kind is "host" or "image"`)
		return
	}
	labels, err := s.cfg.Store.Labels(r.Context(), kind)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"labels": labels})
}

func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	after, err := staleAfter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	profile, err := s.selectedProfile(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	f := HostFilter{Query: q.Get("q"), Status: q.Get("status"), StaleAfter: after, Sort: q.Get("sort"), Profile: profile, Kind: q.Get("kind"), NewestScan: q.Get("profile") == ""}
	if f.Label = q.Get("label"); f.Label != "" {
		// the sizes a result may carry, in bytes as the store counts them (a key has no "=": it would not split)
		if k, v, ok := strings.Cut(f.Label, "="); !ok || k == "" || len(k) > maxLabelKey || len(v) > maxLabelValue {
			writeError(w, http.StatusBadRequest, `label is "key=value"`)
			return
		}
	}
	if f.Kind != "" && f.Kind != kindHost && f.Kind != kindImage {
		writeError(w, http.StatusBadRequest, `kind is "host" or "image"`)
		return
	}
	if f.Sort != "" && f.Sort != "name" && f.Sort != "score" && f.Sort != "last" && f.Sort != "recent" {
		writeError(w, http.StatusBadRequest, `sort is "name", "score", "last" or "recent"`)
		return
	}
	if f.Status != "" && f.Status != "failing" && f.Status != "stale" {
		writeError(w, http.StatusBadRequest, `status is "failing" or "stale"`)
		return
	}
	for name, dst := range map[string]*int{"limit": &f.Limit, "offset": &f.Offset} {
		if v := q.Get(name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				writeError(w, http.StatusBadRequest, name+" is a number")
				return
			}
			*dst = n
		}
	}
	format := q.Get("format")
	f.All = format == "csv" // the export is every host that matches
	switch v := q.Get("waivers"); {
	case v != "" && v != "true":
		writeError(w, http.StatusBadRequest, "waivers is true, or leave it out")
		return
	case v != "" && f.All:
		writeError(w, http.StatusBadRequest, "waivers is for the JSON answer: the sheet counts them in waived_on_server")
		return
	default:
		f.Waivers = v != ""
	}
	if f.Waivers { // a whole report's hosts in one answer: over a slow link that takes longer than the server's write timeout
		_ = http.NewResponseController(w).SetWriteDeadline(s.cfg.Now().Add(2 * time.Minute))
	}
	hosts, total, err := s.cfg.Store.Hosts(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	if format == "csv" {
		writeHostsCSV(w, hosts)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": hosts, "total": total})
}

// writeHostsCSV exports the list. A cell that a spreadsheet would run as a formula is made text.
func writeHostsCSV(w http.ResponseWriter, hosts []HostSummary) {
	var b bytes.Buffer
	b.WriteString("\xef\xbb\xbf") // so that Excel reads Korean host names as UTF-8
	cw := csv.NewWriter(&b)
	_ = cw.Write([]string{"host", "host_id", "last_scan", "stale", "score", "FAIL", "ERROR", "MANUAL", "WAIVED", "PASS", "NOT_APPLICABLE", "profile", "other_profile", "waived_on_server"})
	for _, h := range hosts {
		score := ""
		if h.Score != nil {
			score = strconv.FormatFloat(*h.Score, 'f', 3, 64)
		}
		row := []string{csvText(h.Name), csvText(h.HostID), h.LastScanAt, strconv.FormatBool(h.Stale), score}
		for _, st := range statusOrder {
			row = append(row, strconv.Itoa(h.Counts[st]))
		}
		row = append(row, csvText(h.Profile), strconv.FormatBool(h.OtherProfile), strconv.Itoa(h.WaivedOnServer))
		_ = cw.Write(row)
	}
	cw.Flush()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="vmsctl-hosts.csv"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b.Bytes())
}

func csvText(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (s *Server) handleHost(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "not a host ID")
		return
	}
	after, err := staleAfter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	profile, err := s.selectedProfile(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	d, err := s.cfg.Store.Host(r.Context(), id, after, profile)
	switch {
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "no such host")
	case err != nil:
		s.fail(w, err)
	default:
		for i := range d.Controls {
			c := &d.Controls[i]
			if b := s.describe(c.Profile, c.ID, &c.Title, &c.TitleKo, &c.Severity); b != nil {
				c.Area = b.Area
			}
		}
		writeJSON(w, http.StatusOK, d)
	}
}

// handleScan returns a stored result exactly as it was received. It is data from a host: the
// reader must treat every string in it as text.
func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "not a scan ID")
		return
	}
	format := r.URL.Query().Get("format")
	if format != "" && format != "csv" {
		writeError(w, http.StatusBadRequest, "format is csv, or leave it out for the JSON result")
		return
	}
	doc, err := s.cfg.Store.ScanDoc(r.Context(), id)
	switch {
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "no such scan")
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	if format == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(doc)
		return
	}
	// The CSV report of `vmsctl scan --format csv`, from the stored result, as a download for a spreadsheet.
	res, err := output.ReadResult(bytes.NewReader(doc))
	if err != nil {
		s.fail(w, fmt.Errorf("stored scan %d: %w", id, err))
		return
	}
	output.TrustTitles(res, s.cfg.Content) // a built-in control's titles and severity are the server's (ADR 0022)
	output.TrustFixes(res, s.cfg.Content)  // the fix of a built-in check is the server's (ADR 0018)
	var buf bytes.Buffer
	if err := output.Write(&buf, res, "csv", output.Options{}); err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, csvFileName(res, id)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// csvFileName names the download after the host and the day of the scan, so files of several scans tell themselves apart:
// vmsctl-web-01-2026-11-11-scan-15.csv. The host name is the host's own text: only letters, digits, dot, dash and underscore stay.
func csvFileName(res *engine.Result, id int64) string {
	var host strings.Builder
	for _, r := range res.Host.Hostname {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			host.WriteRune(r)
		default:
			host.WriteByte('-')
		}
		if host.Len() >= 60 {
			break
		}
	}
	name := "vmsctl"
	if host.Len() > 0 {
		name += "-" + strings.Trim(host.String(), ".-")
	}
	if len(res.Scan.StartedAt) >= 10 {
		name += "-" + res.Scan.StartedAt[:10]
	}
	return fmt.Sprintf("%s-scan-%d.csv", name, id)
}

// handleDiff compares two stored scans with the code of `vmsctl diff`.
func (s *Server) handleDiff(w http.ResponseWriter, r *http.Request) {
	ids := [2]int64{}
	for i, name := range []string{"old", "new"} {
		n, err := strconv.ParseInt(r.URL.Query().Get(name), 10, 64)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "old and new are scan IDs")
			return
		}
		ids[i] = n
	}
	type scan struct {
		name   string
		result *engine.Result
	}
	var scans [2]scan
	for i, id := range ids {
		doc, err := s.cfg.Store.ScanDoc(r.Context(), id)
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, fmt.Sprintf("no scan %d", id))
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		res, err := output.ReadResult(bytes.NewReader(doc))
		if err != nil {
			s.fail(w, fmt.Errorf("stored scan %d: %w", id, err))
			return
		}
		output.TrustTitles(res, s.cfg.Content) // a built-in control as the server's rules describe it (ADR 0022)
		scans[i] = scan{fmt.Sprintf("scan %d", id), res}
	}
	writeJSON(w, http.StatusOK, output.DiffResults(scans[0].name, scans[0].result, scans[1].name, scans[1].result))
}

// handleWaivers lists the waivers the server keeps, with the state of each now (ADR 0023): who accepted what is visible to everyone
// who reads the fleet. ?state= is one or more of WaiverStates and WaiverEnding (with commas between them), ?host= the number of a host or an image, ?batch= the waivers of one action.
// Unlike the pages of controls, it lists every profile's.
func (s *Server) handleWaivers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := WaiverFilter{Batch: q.Get("batch"), Limit: 100}
	if v := q.Get("state"); v != "" {
		f.States = strings.Split(v, ",")
		if known := append([]string{WaiverEnding}, WaiverStates...); slices.ContainsFunc(f.States, func(st string) bool { return !slices.Contains(known, st) }) {
			writeError(w, http.StatusBadRequest, "state is "+strings.Join(known, ", ")+", or several of them with commas")
			return
		}
	}
	if v := q.Get("host"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id < 1 {
			writeError(w, http.StatusBadRequest, "host is a host ID")
			return
		}
		f.Asset = id
	}
	for name, dst := range map[string]*int{"limit": &f.Limit, "offset": &f.Offset} {
		if v := q.Get(name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				writeError(w, http.StatusBadRequest, name+" is a number")
				return
			}
			*dst = n
		}
	}
	if f.Limit == 0 { // as for the hosts
		f.Limit = 100
	}
	f.Limit = min(f.Limit, 500)
	list, err := s.cfg.Store.Waivers(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	for i := range list.Waivers {
		l := &list.Waivers[i]
		s.describe(l.Profile, l.Control, &l.Title, &l.TitleKo, &l.Severity)
	}
	writeJSON(w, http.StatusOK, list)
}

// secureCookie reports whether the session cookie gets the Secure attribute: when the
// connection is TLS, or a TLS proxy in front says so (only if the server was told to trust it).
func (s *Server) secureCookie(r *http.Request) bool {
	return r.TLS != nil || (s.cfg.BehindProxy && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"))
}

// jsonRequest requires a JSON content type: a browser cannot send one cross-site without a
// preflight, so a page on another site cannot log a user in or out.
func jsonRequest(r *http.Request) bool {
	ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	return strings.EqualFold(strings.TrimSpace(ct), "application/json")
}

// handleLogin exchanges a read token for a session cookie.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	remote := s.remote(r)
	if !jsonRequest(r) {
		writeError(w, http.StatusUnsupportedMediaType, "send application/json")
		return
	}
	if !s.limiter.allow("login:"+remote, 10) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "too many login attempts from this address")
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "send {\"token\": \"hlt_api_...\"}")
		return
	}
	cred, err := s.cfg.Store.Authenticate(r.Context(), strings.TrimSpace(body.Token), ScopeAPI)
	if errors.Is(err, ErrUnauthorized) {
		s.cfg.Logger.Warn("login refused", "remote", remote)
		writeError(w, http.StatusUnauthorized, "that is not a valid read token")
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	value, err := s.cfg.Store.CreateSession(r.Context(), cred.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure follows the connection: a loopback http server cannot set it
		Name: SessionCookie, Value: value, Path: "/", MaxAge: int(sessionAbsolute.Seconds()),
		HttpOnly: true, Secure: s.secureCookie(r), SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": cred.Name, "scope": cred.Scope})
}

// handleLogout ends the session of the request's cookie.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !jsonRequest(r) {
		writeError(w, http.StatusUnsupportedMediaType, "send application/json")
		return
	}
	if ck, err := r.Cookie(SessionCookie); err == nil {
		if err := s.cfg.Store.DeleteSession(r.Context(), ck.Value); err != nil {
			s.fail(w, err)
			return
		}
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", MaxAge: -1, //nolint:gosec // Secure follows the connection, as at login
		HttpOnly: true, Secure: s.secureCookie(r), SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleSession tells the dashboard whether its cookie is still good, which token it acts with (behind a proxy, the proxy's) and what
// that may do.
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	cred, err := s.readCredential(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "a valid read token or session is required")
		return
	}
	// canScan, canWaive and canDelete tell the dashboard whether to offer "scan now", the server's waivers and deleting the results of a
	// profile; the server decides either way.
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "name": cred.Name, "scope": cred.Scope,
		"canScan": scopeCovers(cred.Scope, ScopeOperator), "canWaive": scopeCovers(cred.Scope, ScopeAdmin), "canDelete": scopeCovers(cred.Scope, ScopeAdmin)})
}

func (s *Server) handleMatrix(w http.ResponseWriter, r *http.Request) {
	after, err := staleAfter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	profile, err := s.selectedProfile(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	severity, area := r.URL.Query().Get("severity"), r.URL.Query().Get("area")
	if severity != "" && !engine.Severity(severity).Valid() {
		writeError(w, http.StatusBadRequest, "severity is high, medium or low")
		return
	}
	if area != "" && !engine.ValidArea(area) {
		writeError(w, http.StatusBadRequest, "area is "+strings.Join(engine.Areas(), ", ")+" (the areas of the built-in profiles)")
		return
	}
	m, err := s.cfg.Store.Matrix(r.Context(), after, profile)
	if err != nil {
		s.fail(w, err)
		return
	}
	for i := range m.Controls {
		c := &m.Controls[i]
		if b := s.describe(c.Profile, c.ID, &c.Title, &c.TitleKo, &c.Severity); b != nil {
			c.Area = b.Area
		}
	}
	if severity != "" || area != "" {
		m.keepColumns(func(c MatrixControl) bool {
			return (severity == "" || c.Severity == severity) && (area == "" || c.Area == area)
		})
	}
	switch format := r.URL.Query().Get("format"); format {
	case "":
		writeJSON(w, http.StatusOK, m)
	case "csv":
		writeMatrixCSV(w, m, r.URL.Query().Get("lang") == "ko")
	default:
		writeError(w, http.StatusBadRequest, "format is csv, or leave it out for the JSON result")
	}
}

// matrixStatus is the name of the one-letter status of the matrix (see MatrixHost).
var matrixStatus = map[byte]string{'F': "FAIL", 'E': "ERROR", 'M': "MANUAL", 'W': "WAIVED", 'P': "PASS", 'N': "NOT_APPLICABLE", '-': ""}

// writeMatrixCSV exports the matrix as a sheet: a row per host, a column per control, the status in each cell; the header of a
// column is the control's ID and title (Korean when asked and there is one). It starts with a byte order mark so that Excel reads
// Korean text as UTF-8, and makes every cell text that a spreadsheet would run as a formula.
func writeMatrixCSV(w http.ResponseWriter, m *Matrix, ko bool) {
	var b bytes.Buffer
	b.WriteString("\xef\xbb\xbf")
	cw := csv.NewWriter(&b)
	header := []string{"host", "stale"}
	for _, c := range m.Controls {
		title := c.Title
		if ko && c.TitleKo != "" {
			title = c.TitleKo
		}
		header = append(header, csvText(c.ID+" "+title))
	}
	_ = cw.Write(header)
	for _, h := range m.Hosts {
		row := []string{csvText(h.Name), strconv.FormatBool(h.Stale)}
		for i := 0; i < len(m.Controls); i++ {
			cell := ""
			if i < len(h.Statuses) {
				cell = matrixStatus[h.Statuses[i]]
			}
			row = append(row, cell)
		}
		_ = cw.Write(row)
	}
	cw.Flush()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="vmsctl-matrix.csv"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b.Bytes())
}

// handleRemediation exports the work of the remediation page as a sheet (?format=csv): a row for each control that fails on a host,
// the controls in the order to fix them (severity times the hosts that fail, as the overview's "fix first") and each control's hosts
// longest failing first, with since when, the control's checks that fail on that host and how to fix them, from the server's rules
// (ADR 0018, 0022), in English or Korean (?lang=ko). When no failing check of the host is one with the control's own parameters (a
// vmsctl.yaml that changes them), the fixes of all the control's checks; for a policy pack's control, whose checks the server does
// not know, none. ?severity= and ?area= keep the controls of a severity or an area, as on the page.
func (s *Server) handleRemediation(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("format") != "csv" {
		writeError(w, http.StatusBadRequest, "format is csv")
		return
	}
	profile, err := s.selectedProfile(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	severity, area := q.Get("severity"), q.Get("area")
	if severity != "" && !engine.Severity(severity).Valid() {
		writeError(w, http.StatusBadRequest, "severity is high, medium or low")
		return
	}
	if area != "" && !engine.ValidArea(area) {
		writeError(w, http.StatusBadRequest, "area is "+strings.Join(engine.Areas(), ", ")+" (the areas of the built-in profiles)")
		return
	}
	ko := q.Get("lang") == "ko"
	pairs, err := s.cfg.Store.FailingPairs(r.Context(), profile)
	if err != nil {
		s.fail(w, err)
		return
	}
	type control struct {
		profile, id, title, severity, area string
		pairs                              []FailingPair
		since                              map[int64]string   // host → since when it fails the control
		checks                             map[int64][]string // scan → the control's checks that fail in it
		refs                               []string
	}
	controls := map[string]*control{}
	var order []*control
	for _, p := range pairs {
		key := p.Profile + "\x00" + p.ControlID
		c := controls[key]
		if c == nil {
			c = &control{profile: p.Profile, id: p.ControlID, title: p.Title, severity: p.Severity}
			titleKo := ""
			if b := s.describe(p.Profile, p.ControlID, &c.title, &titleKo, &c.severity); b != nil {
				c.area = b.Area
			}
			if ko && titleKo != "" {
				c.title = titleKo
			}
			if s.cfg.Content != nil {
				c.refs = s.cfg.Content.ControlRefs(p.Profile, p.ControlID)
			}
			controls[key] = c
			order = append(order, c)
		}
		c.pairs = append(c.pairs, p)
	}
	order = slices.DeleteFunc(order, func(c *control) bool {
		return (severity != "" && c.severity != severity) || (area != "" && c.area != area)
	})
	for _, c := range order {
		scans, hosts := make([]int64, len(c.pairs)), make([]int64, len(c.pairs))
		for i, p := range c.pairs {
			scans[i], hosts[i] = p.ScanID, p.HostID
		}
		if c.since, err = s.cfg.Store.failingSince(r.Context(), c.profile, c.id, hosts); err != nil {
			s.fail(w, err)
			return
		}
		if c.refs != nil {
			if c.checks, err = s.cfg.Store.failingChecks(r.Context(), scans, c.refs); err != nil {
				s.fail(w, err)
				return
			}
		}
		// the longest failing first, as on the page
		sort.SliceStable(c.pairs, func(i, j int) bool {
			a, b := c.since[c.pairs[i].HostID], c.since[c.pairs[j].HostID]
			return a != "" && (b == "" || a < b)
		})
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if wa, wb := severityWeight(a.severity)*len(a.pairs), severityWeight(b.severity)*len(b.pairs); wa != wb {
			return wa > wb
		}
		if len(a.pairs) != len(b.pairs) {
			return len(a.pairs) > len(b.pairs)
		}
		return a.id < b.id
	})
	fixOf := func(ids []string) string {
		var fixes []string
		for _, id := range ids {
			if rule := s.cfg.Content.Checks[id]; rule != nil {
				fix := strings.TrimSpace(rule.Remediation)
				if ko && strings.TrimSpace(rule.RemediationKo) != "" {
					fix = strings.TrimSpace(rule.RemediationKo)
				}
				fixes = append(fixes, id+": "+fix)
			}
		}
		return strings.Join(fixes, "\n")
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="vmsctl-remediation.csv"`)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "\xef\xbb\xbf") // so that Excel reads Korean text as UTF-8
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"profile", "control", "title", "severity", "host", "failing_since", "failing_checks", "how_to_fix"})
	for _, c := range order {
		allFixes := ""
		if c.refs != nil {
			all := make([]string, len(c.refs))
			for i, ref := range c.refs {
				all[i] = engine.CheckIDOf(ref)
			}
			allFixes = fixOf(all)
		}
		for _, p := range c.pairs {
			failing := c.checks[p.ScanID]
			fix := allFixes
			if len(failing) > 0 {
				fix = fixOf(failing)
			}
			_ = cw.Write([]string{csvText(c.profile), csvText(c.id), csvText(c.title), c.severity, csvText(p.Host), c.since[p.HostID],
				strings.Join(failing, " "), csvText(fix)})
		}
	}
	cw.Flush()
}

func (s *Server) handleControls(w http.ResponseWriter, r *http.Request) {
	profile, err := s.selectedProfile(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	list, err := s.cfg.Store.Controls(r.Context(), profile)
	if err != nil {
		s.fail(w, err)
		return
	}
	for i := range list {
		c := &list[i]
		if b := s.describe(c.Profile, c.ID, &c.Title, &c.TitleKo, &c.Severity); b != nil {
			c.Area = b.Area
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"controls": list})
}

// CheckInfo is what a check looks at and how to fix it: our own rule text.
type CheckInfo struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	TitleKo     string `json:"titleKo,omitempty"`
	Description string `json:"description"`
	Rationale   string `json:"rationale"`
	Remediation string `json:"remediation"`
	// The same in Korean, where the rule has it (the dashboard shows it when its language is Korean).
	DescriptionKo string `json:"descriptionKo,omitempty"`
	RationaleKo   string `json:"rationaleKo,omitempty"`
	RemediationKo string `json:"remediationKo,omitempty"`
}

// ControlInfo is the profile's own description of a control, when the server has the profiles.
type ControlInfo struct {
	TitleKo  string      `json:"titleKo,omitempty"`
	Manual   string      `json:"manual,omitempty"`
	ManualKo string      `json:"manualKo,omitempty"`
	Checks   []CheckInfo `json:"checks"`
}

// controlInfo is the rules of a control from the server's profiles; nil without content, or for a profile the server does not
// have (a policy pack's).
func (s *Server) controlInfo(profile, id string) *ControlInfo {
	if s.cfg.Content == nil {
		return nil
	}
	p := s.cfg.Content.Profiles[profile]
	if p == nil {
		return nil
	}
	for _, c := range p.Controls {
		if c.ID != id {
			continue
		}
		info := &ControlInfo{TitleKo: c.TitleKo, Manual: strings.TrimSpace(c.Manual), ManualKo: strings.TrimSpace(c.ManualKo), Checks: []CheckInfo{}}
		for _, ref := range c.Checks {
			if ch := s.cfg.Content.Checks[ref]; ch != nil {
				info.Checks = append(info.Checks, checkInfo(ch))
			}
		}
		return info
	}
	// A built-in profile without that control (a result that made one up): rules with no checks, so that nothing a scan says is
	// shown for it. Only a profile the server does not have (a pack's) has no rules (ADR 0019, 0021).
	return &ControlInfo{Checks: []CheckInfo{}}
}

// handleControlInfo is what a control of a built-in profile checks and how to fix it, from the server's own rules (ADR 0018): the
// fix text the dashboard shows, which a host cannot change. 404 for a control the server does not know (a policy pack's).
func (s *Server) handleControlInfo(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Content == nil { // not "unknown control": the dashboard would show the hosts' text for every control
		writeError(w, http.StatusServiceUnavailable, "the server has no rules")
		return
	}
	profile, id := r.PathValue("profile"), r.PathValue("id")
	if info := s.controlInfo(profile, id); info != nil {
		writeJSON(w, http.StatusOK, info)
		return
	}
	writeError(w, http.StatusNotFound, "the server has no rules for this control")
}

// maxCheckIDs is how many checks one request of /api/v1/checks may name.
const maxCheckIDs = 50

// handleChecks gives the rules of built-in checks by ID (?ids=a.b,c.d): what each looks at and how to fix it (ADR 0019). The
// dashboard shows these for a built-in check that a policy pack's control maps, where the control's own rules are unknown to the
// server. A check the server has no rule for is left out; a malformed ID is refused.
func (s *Server) handleChecks(w http.ResponseWriter, r *http.Request) {
	out := []CheckInfo{}
	raw := r.URL.Query().Get("ids")
	if raw == "" {
		writeJSON(w, http.StatusOK, map[string]any{"checks": out})
		return
	}
	ids := strings.Split(raw, ",")
	if len(ids) > maxCheckIDs {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("at most %d checks", maxCheckIDs))
		return
	}
	for _, id := range ids {
		if !engine.ValidCheckID(id) {
			writeError(w, http.StatusBadRequest, "ids are check IDs, separated by commas")
			return
		}
	}
	if s.cfg.Content == nil {
		writeError(w, http.StatusServiceUnavailable, "the server has no rules")
		return
	}
	seen := map[string]bool{}
	for _, id := range ids {
		ch := s.cfg.Content.Checks[id]
		if ch == nil || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, checkInfo(ch))
	}
	writeJSON(w, http.StatusOK, map[string]any{"checks": out})
}

// checkInfo is the text of a built-in check's rule.
func checkInfo(ch *engine.Check) CheckInfo {
	return CheckInfo{
		ID: ch.ID, Title: ch.Title, TitleKo: ch.TitleKo,
		Description: strings.TrimSpace(ch.Description), Rationale: strings.TrimSpace(ch.Rationale), Remediation: strings.TrimSpace(ch.Remediation),
		DescriptionKo: strings.TrimSpace(ch.DescriptionKo), RationaleKo: strings.TrimSpace(ch.RationaleKo), RemediationKo: strings.TrimSpace(ch.RemediationKo),
	}
}

func (s *Server) handleControl(w http.ResponseWriter, r *http.Request) {
	after, err := staleAfter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	profile, id := r.PathValue("profile"), r.PathValue("id")
	if len(profile) > 64 || len(id) > 64 {
		writeError(w, http.StatusBadRequest, "not a control")
		return
	}
	var refs []string // nil: a pack's control, whose checks the server does not know
	if s.cfg.Content != nil {
		refs = s.cfg.Content.ControlRefs(profile, id)
	}
	d, err := s.cfg.Store.Control(r.Context(), profile, id, after, refs)
	switch {
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "no such control, or no host has a result for it")
	case err != nil:
		s.fail(w, err)
	default:
		if b := s.describe(profile, id, &d.Title, &d.TitleKo, &d.Severity); b != nil {
			d.Area = b.Area
		}
		writeJSON(w, http.StatusOK, map[string]any{"control": d, "info": s.controlInfo(profile, id)})
	}
}

// describe gives a row of a built-in control the titles and the severity of the server's rules (ADR 0022), and returns the control
// (nil for one the rules do not have). Results are indexed with them, but a row indexed before that keeps the host's own until its
// host scans again, and a host that stopped reporting never does.
func (s *Server) describe(profile, id string, title, titleKo, severity *string) *engine.Control {
	c := s.builtinControl(profile, id)
	if c != nil {
		*title, *titleKo, *severity = c.Title, c.TitleKo, string(c.Severity)
	}
	return c
}

// builtinControl is the control of a profile the server knows (nil for a pack's profile, or without content).
func (s *Server) builtinControl(profile, id string) *engine.Control {
	if s.cfg.Content == nil {
		return nil
	}
	return s.cfg.Content.Control(profile, id)
}

// handleTrend is the fleet's pass rate over the last days, one point a day (?days=30, at most 90).
func (s *Server) handleTrend(w http.ResponseWriter, r *http.Request) {
	days := 30
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxTrendDays {
			writeError(w, http.StatusBadRequest, "days is 1 to "+strconv.Itoa(maxTrendDays))
			return
		}
		days = n
	}
	profile, err := s.selectedProfile(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	points, err := s.trends.get(s.cfg.Now(), days, profile, func() ([]TrendPoint, error) { return s.cfg.Store.Trend(r.Context(), days, profile) })
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"points": points})
}

// trendTTL is how long a computed trend is served again: the overview asks for it on every load, and it moves one
// point a day.
const trendTTL = 30 * time.Second

// trendCache keeps the last trend of each (days, profile) for trendTTL.
type trendCache struct {
	mu sync.Mutex
	m  map[string]trendEntry
}

type trendEntry struct {
	at     time.Time
	points []TrendPoint
}

func (c *trendCache) get(now time.Time, days int, profile string, compute func() ([]TrendPoint, error)) ([]TrendPoint, error) {
	key := strconv.Itoa(days) + "|" + profile
	c.mu.Lock()
	if e, ok := c.m[key]; ok && now.Sub(e.at) < trendTTL && now.Sub(e.at) >= 0 {
		c.mu.Unlock()
		return e.points, nil
	}
	c.mu.Unlock()
	points, err := compute()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || len(c.m) > 64 { // days and profile are few; a flood of profile names does not grow it
		c.m = map[string]trendEntry{}
	}
	c.m[key] = trendEntry{at: now, points: points}
	return points, nil
}
