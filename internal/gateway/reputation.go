package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	reputationSource  = "CrowdSec LAPI"
	observeReputation = "reputation_observed"
	maxFeedEntries    = 20000
	maxFeedResponse   = 8 << 20
)

var reputationOrigin = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,64}$`)

// ReputationOptions defines a deployment-level, observe-only integration.
type ReputationOptions struct {
	LAPI, Key    string
	Applications []string
	Poll, MaxAge time.Duration
}

type ReputationObservation struct {
	Source     string    `json:"source"`
	Origin     string    `json:"origin"`
	DecisionID int64     `json:"decision_id"`
	Expires    time.Time `json:"expires_at"`
}

type reputationFeed struct {
	opts                          ReputationOptions
	endpoint                      url.URL
	apps                          map[string]bool
	active                        atomic.Pointer[reputationSnapshot]
	lastSyncFailed                atomic.Bool
	failures, matches, suppressed atomic.Uint64
	sampleMu                      sync.Mutex
	samples                       tokenBucket
	done                          chan struct{}
}

type reputationSnapshot struct {
	synced     time.Time
	latestFull time.Time
	byID       map[int64]reputationDecision
	byIP       map[netip.Addr]ReputationObservation
}

type reputationDecision struct {
	ip          netip.Addr
	observation ReputationObservation
}

func newReputationFeed(o ReputationOptions, c Config) (*reputationFeed, error) {
	if o.LAPI == "" && o.Key == "" && len(o.Applications) == 0 {
		return nil, nil
	}
	u, err := url.Parse(o.LAPI)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.Opaque != "" || len(o.LAPI) > 2048 {
		return nil, errors.New("CrowdSec requires a Local API base URL without credentials, query or fragment")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback()) {
		return nil, errors.New("CrowdSec Local API requires HTTPS or explicit loopback HTTP")
	}
	if len(o.Key) < 16 || len(o.Key) > 4096 || strings.ContainsFunc(o.Key, func(r rune) bool { return r < '!' || r > '~' }) {
		return nil, errors.New("CrowdSec Local API requires a dedicated API key")
	}
	if o.Poll == 0 {
		o.Poll = 30 * time.Second
	}
	if o.MaxAge == 0 {
		o.MaxAge = 2 * time.Minute
	}
	if o.Poll < time.Second || o.Poll > 5*time.Minute || o.MaxAge < 2*o.Poll || o.MaxAge > 30*time.Minute {
		return nil, errors.New("CrowdSec interval must be 1s..5m and max age must be at least twice the interval and at most 30m")
	}
	if len(o.Applications) == 0 || len(o.Applications) > len(c.ApplicationList()) {
		return nil, errors.New("CrowdSec requires explicit application IDs")
	}
	apps := make(map[string]bool, len(o.Applications))
	ids := applicationIDs(c)
	for _, app := range o.Applications {
		if !slices.Contains(ids, app) || apps[app] {
			return nil, errors.New("CrowdSec application IDs must be unique and exist in the active policy")
		}
		apps[app] = true
	}
	endpoint := u.JoinPath("v1", "decisions", "stream")
	return &reputationFeed{opts: o, endpoint: *endpoint, apps: apps, done: make(chan struct{})}, nil
}

type crowdSecEntry struct {
	ID       int64  `json:"id"`
	Scope    string `json:"scope"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	Origin   string `json:"origin"`
	Duration string `json:"duration"`
}

func parseCrowdSecEntries(raw json.RawMessage, count *int, accept func(crowdSecEntry) error) error {
	if bytes.Equal(raw, []byte("null")) {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if start, err := decoder.Token(); err != nil || start != json.Delim('[') {
		return errors.New("invalid CrowdSec decision array")
	}
	for decoder.More() {
		*count = *count + 1
		if *count > maxFeedEntries {
			return errors.New("CrowdSec stream entry limit exceeded")
		}
		var entry crowdSecEntry
		if err := decoder.Decode(&entry); err != nil || entry.ID < 1 {
			return errors.New("invalid CrowdSec decision")
		}
		if err := accept(entry); err != nil {
			return err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return errors.New("incomplete CrowdSec decision array")
	}
	return nil
}

func parseReputationAddress(value string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(value)
	if err != nil {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.IsValid() || prefix.Bits() != prefix.Addr().BitLen() {
			return netip.Addr{}, false
		}
		ip = prefix.Addr()
	}
	return ip.Unmap(), ip.Zone() == ""
}

func (f *reputationFeed) pull(ctx context.Context, client *http.Client, full bool, now time.Time) (*reputationSnapshot, error) {
	u := f.endpoint
	u.RawQuery = url.Values{"startup": {strconv.FormatBool(full)}, "scopes": {"ip"}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("could not create CrowdSec request")
	}
	req.Header.Set("X-Api-Key", f.opts.Key)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("CrowdSec request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("CrowdSec returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedResponse+1))
	if err != nil || len(body) > maxFeedResponse {
		return nil, errors.New("CrowdSec reply unreadable or oversized")
	}
	var data struct {
		New     json.RawMessage `json:"new"`
		Deleted json.RawMessage `json:"deleted"`
	}
	if err := json.Unmarshal(body, &data); err != nil || len(data.New) == 0 || len(data.Deleted) == 0 {
		return nil, errors.New("invalid CrowdSec decision stream")
	}
	next := &reputationSnapshot{synced: now, latestFull: now, byID: make(map[int64]reputationDecision)}
	if !full {
		current := f.active.Load()
		next.latestFull = current.latestFull
		next.byID = maps.Clone(current.byID)
		maps.DeleteFunc(next.byID, func(_ int64, d reputationDecision) bool { return !now.Before(d.observation.Expires) })
	}
	count := 0
	err = parseCrowdSecEntries(data.New, &count, func(e crowdSecEntry) error {
		delete(next.byID, e.ID)
		if !strings.EqualFold(e.Scope, "ip") || !strings.EqualFold(e.Type, "ban") {
			return nil
		}
		ip, valid := parseReputationAddress(e.Value)
		duration, err := time.ParseDuration(e.Duration)
		if !valid || err != nil {
			return errors.New("invalid CrowdSec IP ban address or expiration")
		}
		if duration <= 0 || !ip.IsGlobalUnicast() {
			return nil
		}
		if !reputationOrigin.MatchString(e.Origin) {
			e.Origin = "unknown"
		}
		next.byID[e.ID] = reputationDecision{ip: ip, observation: ReputationObservation{Source: reputationSource, Origin: e.Origin, DecisionID: e.ID, Expires: now.Add(duration)}}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err = parseCrowdSecEntries(data.Deleted, &count, func(e crowdSecEntry) error {
		delete(next.byID, e.ID)
		return nil
	}); err != nil {
		return nil, err
	}
	if len(next.byID) > maxFeedEntries {
		return nil, errors.New("CrowdSec active decision limit exceeded")
	}
	next.byIP = make(map[netip.Addr]ReputationObservation, len(next.byID))
	for id, d := range next.byID {
		prior := next.byIP[d.ip]
		if d.observation.Expires.After(prior.Expires) || (d.observation.Expires.Equal(prior.Expires) && id > prior.DecisionID) {
			next.byIP[d.ip] = d.observation
		}
	}
	return next, nil
}

func (f *reputationFeed) run(ctx context.Context) {
	defer close(f.done)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.MaxConnsPerHost = 1
	transport.MaxResponseHeaderBytes = 16 << 10
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for ctx.Err() == nil {
		now := time.Now()
		last := f.active.Load()
		full := f.lastSyncFailed.Load() || last == nil || now.Sub(last.latestFull) >= 15*time.Minute || now.Sub(last.synced) >= f.opts.MaxAge
		next, err := f.pull(ctx, client, full, now)
		if err == nil {
			f.active.Store(next)
			f.lastSyncFailed.Store(false)
		} else if ctx.Err() == nil {
			f.failures.Add(1)
			f.lastSyncFailed.Store(true)
		}
		timer := time.NewTimer(f.opts.Poll)
		select {
		case <-timer.C:
		case <-ctx.Done():
		}
		timer.Stop()
	}
}

func (f *reputationFeed) observe(app string, ip netip.Addr, now time.Time) *ReputationObservation {
	if f == nil || !ip.IsValid() || !f.apps[app] {
		return nil
	}
	active := f.active.Load()
	if active == nil || now.Sub(active.synced) >= f.opts.MaxAge {
		return nil
	}
	decision, ok := active.byIP[ip.Unmap()]
	if !ok || !now.Before(decision.Expires) {
		return nil
	}
	f.matches.Add(1)
	return &decision
}

func (f *reputationFeed) sample(event *Event) {
	f.sampleMu.Lock()
	now := time.Now()
	f.samples.refill(now, 2, 4)
	allowed := f.samples.retry() == 0
	if allowed {
		f.samples.debitRequest()
	}
	f.sampleMu.Unlock()
	if allowed {
		event.Action = observeReputation
		event.Reason = "Client address matched a CrowdSec decision in observation mode"
	} else {
		f.suppressed.Add(1)
	}
}

type ReputationStatus struct {
	Enabled    bool       `json:"enabled"`
	Fresh      bool       `json:"fresh"`
	Retrying   bool       `json:"retrying"`
	LastSync   *time.Time `json:"last_sync,omitempty"`
	Matches    uint64     `json:"matches"`
	Suppressed uint64     `json:"suppressed_samples"`
	Failures   uint64     `json:"failures"`
}

func (g *Gateway) ReputationStatus() ReputationStatus {
	f := g.reputation
	if f == nil {
		return ReputationStatus{}
	}
	s := ReputationStatus{Enabled: true, Retrying: f.lastSyncFailed.Load(), Matches: f.matches.Load(), Suppressed: f.suppressed.Load(), Failures: f.failures.Load()}
	if active := f.active.Load(); active != nil {
		s.LastSync = &active.synced
		s.Fresh = time.Since(active.synced) < f.opts.MaxAge
	}
	return s
}
