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
	"time"
)

// Host is a host of the server's list, as the read API gives it.
type Host struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	LastScanAt   string `json:"lastScanAt"`
	LatestScan   int64  `json:"latestScan"`
	Stale        bool   `json:"stale"`
	OtherProfile bool   `json:"otherProfile"`
}

// HostQuery selects hosts as the dashboard's list does.
type HostQuery struct {
	Label     string // "key=value"
	Kind      string // "host" or "image"
	Profile   string // a host whose latest scan has not this profile is marked OtherProfile
	StaleDays int    // a host that has not reported for this many days is Stale
}

// maxListPage is the most hosts the server gives in one page of its list.
const maxListPage = 500

// Hosts lists every host of the server that matches q, page by page, up to max hosts; more than max is an error, so that a
// caller never takes part of the fleet for all of it.
func Hosts(ctx context.Context, opts Options, q HostQuery, maxHosts int) ([]Host, error) {
	base, client, err := connect(opts, 30*time.Second)
	if err != nil {
		return nil, err
	}
	var all []Host
	for offset := 0; ; offset += maxListPage {
		v := url.Values{"limit": {strconv.Itoa(maxListPage)}, "offset": {strconv.Itoa(offset)}, "sort": {"name"}}
		if q.StaleDays > 0 {
			v.Set("staleDays", strconv.Itoa(q.StaleDays))
		}
		for k, s := range map[string]string{"label": q.Label, "kind": q.Kind, "profile": q.Profile} {
			if s != "" {
				v.Set(k, s)
			}
		}
		var page struct {
			Hosts []Host `json:"hosts"`
			Total int    `json:"total"`
		}
		if err := getJSON(ctx, client, opts, base+"/api/v1/hosts?"+v.Encode(), 16<<20, &page); err != nil {
			return nil, err
		}
		if page.Total > maxHosts {
			return nil, fmt.Errorf("the server has %d hosts that match, more than %d: narrow the list (--label)", page.Total, maxHosts)
		}
		all = append(all, page.Hosts...)
		if len(page.Hosts) == 0 || len(all) >= page.Total {
			return all, nil
		}
	}
}

// Result fetches a stored result document as the server keeps it, at most maxBytes long. It is a host's data: the caller checks it
// as any result from elsewhere.
func Result(ctx context.Context, opts Options, scan int64, maxBytes int64) ([]byte, error) {
	base, client, err := connect(opts, 60*time.Second)
	if err != nil {
		return nil, err
	}
	resp, err := get(ctx, client, opts, fmt.Sprintf("%s/api/v1/scans/%d", base, scan))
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
		return nil, fmt.Errorf("scan %d is larger than %d MiB", scan, maxBytes>>20)
	}
	return data, nil
}

func get(ctx context.Context, client *http.Client, opts Options, u string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+opts.Token)
	return client.Do(req)
}

func getJSON(ctx context.Context, client *http.Client, opts Options, u string, maxBytes int64, into any) error {
	resp, err := get(ctx, client, opts, u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return serverError(resp.StatusCode, data)
	}
	if int64(len(data)) > maxBytes {
		return errors.New("the server's answer is too long")
	}
	if err := json.Unmarshal(data, into); err != nil {
		return fmt.Errorf("the server's answer is not understood: %w", err)
	}
	return nil
}
