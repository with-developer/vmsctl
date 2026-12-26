package push

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Host is a host of the server's list, as the read API gives it.
type Host struct {
	ID         int64             `json:"id"`
	Name       string            `json:"name"`
	Kind       string            `json:"kind"`
	LastScanAt string            `json:"lastScanAt"`
	LatestScan int64             `json:"latestScan"`
	Stale      bool              `json:"stale"`
	Labels     map[string]string `json:"labels"`
	// Results are the host's latest result of each profile, which can be of different scans (ADR 0028). An older server gives none:
	// LatestScan is all there is.
	Results []HostResult `json:"results"`
	// ServerWaivers are the waivers of the server that cover a control of the latest results, of the same moment as the list, when
	// HostQuery.Waivers asked for them. It is nil from a server that does not know the question (before 1.2).
	ServerWaivers []ServerWaiver `json:"serverWaivers"`
}

// HostResult is a host's latest result of a profile: the scan, and when it was received.
type HostResult struct {
	Profile    string `json:"profile"`
	Scan       int64  `json:"scan"`
	ReceivedAt string `json:"receivedAt"`
	Stale      bool   `json:"stale"`
}

// ServerWaiver is a control that a waiver kept by the server covers (ADR 0023), as the server says it: nothing of it is checked.
type ServerWaiver struct {
	Profile string `json:"profile"`
	Control string `json:"control"`
	Waiver  struct {
		Source    string `json:"source"`
		ID        int64  `json:"id"`
		Reason    string `json:"reason"`
		Expires   string `json:"expires"`
		CreatedBy struct {
			Kind string `json:"kind"`
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"createdBy"`
	} `json:"waiver"`
}

// HostQuery selects hosts as the dashboard's list does.
type HostQuery struct {
	Label     string // "key=value"
	Kind      string // "host" or "image"
	StaleDays int    // a host that has not reported for this many days is Stale
	Waivers   bool   // each host with its ServerWaivers
	Profile   string // LatestScan, LastScanAt and Stale are of this profile ("all" for whatever the host sent last)
}

var errTooLarge = errors.New("the server's answer is larger")

// Reader reads the read API of a fleet server with one client, so that its connections are reused.
type Reader struct {
	opts   Options
	base   string
	client *http.Client
}

// NewReader checks the options (Token is a read token) and makes the client.
func NewReader(opts Options) (*Reader, error) {
	base, client, err := connect(opts, 2*time.Minute) // as long as the server gives the list with its waivers
	if err != nil {
		return nil, err
	}
	return &Reader{opts: opts, base: base, client: client}, nil
}

// Hosts lists every host of the server that matches q, page by page, up to maxHosts. It never returns part of the list for all of
// it: more than maxHosts, a list that changed while it was read, or a server that did not apply a filter, is an error.
func (r *Reader) Hosts(ctx context.Context, q HostQuery, maxHosts int) ([]Host, error) {
	labelKey, labelValue, _ := strings.Cut(q.Label, "=")
	var all []Host
	seen := map[int64]bool{}
	total := 0
	// With the waivers, a server gives a whole report's hosts in one answer, so that all of it is of one moment: 2,000 hosts with 80
	// waivers each, all with the longest reason, fit.
	limit, maxBytes := 500, int64(16<<20)
	if q.Waivers {
		limit, maxBytes = maxHosts, 256<<20
	}
	for offset := 0; ; {
		v := url.Values{"limit": {strconv.Itoa(limit)}, "offset": {strconv.Itoa(offset)}, "sort": {"name"}}
		if q.StaleDays > 0 {
			v.Set("staleDays", strconv.Itoa(q.StaleDays))
		}
		if q.Label != "" {
			v.Set("label", q.Label)
		}
		if q.Kind != "" {
			v.Set("kind", q.Kind)
		}
		if q.Waivers {
			v.Set("waivers", "true")
		}
		if q.Profile != "" {
			v.Set("profile", q.Profile)
		}
		data, err := r.body(ctx, r.base+"/api/v1/hosts?"+v.Encode(), maxBytes)
		if errors.Is(err, errTooLarge) {
			hint := "narrow the list (--label)"
			if q.Waivers {
				hint += ", or leave the server's waivers out (--no-server-waivers)"
			}
			err = fmt.Errorf("%w: %s", err, hint)
		}
		if err != nil {
			return nil, err
		}
		var page struct {
			Hosts []Host `json:"hosts"`
			Total int    `json:"total"`
		}
		if err := json.Unmarshal(data, &page); err != nil {
			return nil, fmt.Errorf("the server's answer is not understood: %w", err)
		}
		if page.Total > maxHosts {
			return nil, fmt.Errorf("the server has %d hosts that match, more than %d: narrow the list (--label)", page.Total, maxHosts)
		}
		if offset == 0 {
			total = page.Total
		} else if page.Total != total {
			return nil, errors.New("the server's list of hosts changed while it was read: try again")
		}
		for _, h := range page.Hosts {
			switch {
			case seen[h.ID]:
				return nil, errors.New("the server's list of hosts changed while it was read: try again")
			case q.Kind != "" && h.Kind != q.Kind, q.Label != "" && (h.Labels == nil || h.Labels[labelKey] != labelValue):
				return nil, errors.New("the server did not filter its hosts as asked: it is older than this vmsctl")
			}
			seen[h.ID] = true
			all = append(all, h)
		}
		offset += len(page.Hosts)
		if len(page.Hosts) == 0 || len(all) >= page.Total {
			if len(all) != page.Total {
				return nil, errors.New("the server's list of hosts changed while it was read: try again")
			}
			return all, nil
		}
	}
}

// Result fetches a stored result document as the server keeps it, at most maxBytes long. It is a host's data: the caller checks it
// as any result from elsewhere.
func (r *Reader) Result(ctx context.Context, scan int64, maxBytes int64) ([]byte, error) {
	return r.body(ctx, fmt.Sprintf("%s/api/v1/scans/%d", r.base, scan), maxBytes)
}

// body is the answer to a GET, at most maxBytes long; an answer other than 200 is an error carrying the server's message.
func (r *Reader) body(ctx context.Context, u string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+r.opts.Token)
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, serverError(resp.StatusCode, data)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w than %d MiB", errTooLarge, maxBytes>>20)
	}
	return data, nil
}
