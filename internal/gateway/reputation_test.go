package gateway

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/eventstore"
)

func TestCrowdSecObservationWithStaleRecovery(t *testing.T) {
	const key = "dedicated-reputation-fixture-key"
	var phase atomic.Int32
	var lastWasFull atomic.Bool
	var targetReached atomic.Bool
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetReached.Store(true)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer redirect.Close()
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/v1/decisions/stream" || r.Method != http.MethodGet ||
			len(q) != 2 || q.Get("scopes") != "ip" || r.Header.Get("X-Api-Key") != key ||
			r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected Local API request or forwarded client metadata")
		}
		lastWasFull.Store(q.Get("startup") == "true")
		switch phase.Load() {
		case 0:
			fmt.Fprint(w, `{"new":[{"id":1,"scope":"Ip","type":"ban","value":"192.0.2.10/32","origin":"cscli","duration":"1h"},{"id":2,"scope":"Ip","type":"ban","value":"192.0.2.10","origin":"CAPI","duration":"30m"},{"id":3,"scope":"Range","type":"ban","value":"192.0.2.0/24","duration":"2h"},{"id":4,"scope":"Ip","type":"captcha","value":"192.0.2.11","duration":"2h"},{"id":5,"scope":"Ip","type":"ban","value":"2001:db8::10","origin":"CAPI","duration":"2h"},{"id":6,"scope":"Ip","type":"ban","value":"192.0.2.12","duration":"1ns"}],"deleted":null}`)
		case 1:
			fmt.Fprint(w, `{"new":null,"deleted":[{"id":1}]}`)
		case 2:
			w.Header().Set("Location", redirect.URL)
			w.WriteHeader(http.StatusTemporaryRedirect)
		case 3:
			if !lastWasFull.Load() {
				t.Error("recovery must request a full snapshot")
			}
			fmt.Fprint(w, `{"new":[{"id":7,"scope":"ip","type":"ban","value":"192.0.2.14","origin":"cscli","duration":"1h"}],"deleted":[]}`)
		}
	}))
	defer lapi.Close()
	baseline, path := applicationFixture(t)
	baseline.Close(context.Background())
	g, err := NewWithOptions(path, Options{TrustedProxies: []string{"198.51.100.8/32"},
		Reputation: ReputationOptions{LAPI: lapi.URL, Key: key, Applications: []string{"shop"}, Poll: time.Second, MaxAge: 2 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close(context.Background())
	wait := func(ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(7 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("CrowdSec state did not converge: %+v", g.ReputationStatus())
	}
	wait(func() bool { return g.ReputationStatus().Fresh })
	if !lastWasFull.Load() {
		t.Fatal("startup did not fetch a full snapshot")
	}
	hit := func(host, remote, forwarded, target string, status int) {
		t.Helper()
		r := httptest.NewRequest("GET", target, nil)
		r.Host = host
		r.Header.Set("User-Agent", "Jiro reputation qualification")
		r.RemoteAddr = netip.AddrPortFrom(netip.MustParseAddr(remote), 12345).String()
		if forwarded != "" {
			r.Header.Set("X-Forwarded-For", forwarded)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("gateway status for %s was %d, want %d", host+target, w.Code, status)
		}
	}
	hit("shop.test", "192.0.2.11", "192.0.2.10", "/", 200)
	hit("shop.test", "192.0.2.12", "", "/", 200)
	hit("portal.test", "192.0.2.10", "", "/", 200)
	hit("shop.test", "198.51.100.8", "malformed", "/", 400)
	if g.ReputationStatus().Matches != 0 {
		t.Fatal("untrusted header, out-of-scope app or expired decision counted as a match")
	}
	hit("shop.test", "198.51.100.8", "192.0.2.10", "/", 200)
	hit("shop.test", "192.0.2.10", "", "/shop-only", 403)
	hit("shop.test", "2001:db8::10", "", "/", 200)
	page, err := g.QueryEvents(context.Background(), eventstore.Query{Application: "shop", Action: observeReputation})
	if err != nil || len(page.Items) != 2 || page.Items[1].Reputation == nil ||
		page.Items[1].Reputation.DecisionID != 1 || page.Items[1].Reputation.Origin != "cscli" || !page.Items[1].UpstreamAttempted {
		t.Fatalf("durable observations lost provenance: %+v %v", page, err)
	}
	page, err = g.QueryEvents(context.Background(), eventstore.Query{Application: "shop", Action: "blocked", Search: "/shop-only"})
	if err != nil || len(page.Items) != 1 || page.Items[0].Reputation == nil || page.Items[0].Reason == "" {
		t.Fatalf("existing security decision changed or lost its enrichment: %+v %v", page, err)
	}
	for range 12 {
		hit("shop.test", "192.0.2.10", "", "/", 200)
	}
	if status := g.ReputationStatus(); status.Matches != 15 || status.Suppressed == 0 {
		t.Fatalf("passing samples were not bounded: %+v", status)
	}
	phase.Store(1)
	address := netip.MustParseAddr("192.0.2.10")
	wait(func() bool { return g.reputation.active.Load().byIP[address].DecisionID == 2 })
	if lastWasFull.Load() {
		t.Fatal("routine sync did not use a delta")
	}
	phase.Store(2)
	wait(func() bool { return g.ReputationStatus().Retrying && !g.ReputationStatus().Fresh })
	matches := g.ReputationStatus().Matches
	hit("shop.test", "192.0.2.10", "", "/", 200)
	hit("shop.test", "192.0.2.10", "", "/shop-only", 403)
	if g.ReputationStatus().Matches != matches || !g.Health().Ready || targetReached.Load() {
		t.Fatal("stale feed affected readiness, annotated requests, or followed a redirect")
	}
	phase.Store(3)
	wait(func() bool {
		return g.ReputationStatus().Fresh && !g.ReputationStatus().Retrying &&
			g.reputation.active.Load().byIP[netip.MustParseAddr("192.0.2.14")].DecisionID == 7
	})
	hit("shop.test", "192.0.2.10", "", "/", 200)
	hit("shop.test", "192.0.2.14", "", "/", 200)
	if g.ReputationStatus().Matches != matches+1 {
		t.Fatal("recovery retained stale decisions or failed to publish the replacement")
	}
	if !strings.Contains(g.metricsText(), "openwaf_reputation_fresh 1") {
		t.Fatal("monitoring did not report the recovered feed")
	}
}

func TestCrowdSecPullRejectsIncompleteAndOversizedResponses(t *testing.T) {
	var reply atomic.Value
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, reply.Load())
	}))
	defer lapi.Close()
	c := Defaults()
	f, err := newReputationFeed(ReputationOptions{LAPI: lapi.URL, Key: "dedicated-reputation-fixture-key", Applications: []string{c.ApplicationID}}, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		`{"new":[]}`,
		`{"new":[{"id":2,"scope":"Ip","type":"ban","value":"192.0.2.0/24","duration":"1h"}],"deleted":[]}`,
		`{"new":[{"id":2,"scope":"Ip","type":"ban","value":"192.0.2.9","duration":"later"}],"deleted":[]}`,
		`{"new":[],"deleted":[` + strings.Repeat(`{"id":1},`, maxFeedEntries) + `{"id":1}]}`,
		`{"new":[],"deleted":[]}` + strings.Repeat(" ", maxFeedResponse),
	} {
		reply.Store(invalid)
		if _, err := f.pull(context.Background(), lapi.Client(), true, time.Now()); err == nil {
			t.Fatal("malformed or over-budget update was accepted")
		}
	}
}
