package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTrafficProposalBlocksSparseAndConstrainedSamples(t *testing.T) {
	snapshot := trafficObservationSnapshot{Totals: trafficCounts{TrackingRefused: 1}}
	got := proposeTrafficLimits(snapshot, observedRate{20, 30}, false, false)
	want := []string{
		"hostname_routing_required", "representative_evidence_required", "insufficient_coverage",
		"admission_constrained", "insufficient_burst_sample",
	}
	if got.Candidate != nil || !slices.Equal(got.Blockers, want) {
		t.Fatalf("bad evidence yielded a proposal: %+v", got)
	}
}

func TestTrafficProposalBuildsClientCandidateFromCapturedArrivals(t *testing.T) {
	g, _ := applicationFixture(t)
	app := g.active.Load().applications["shop"]
	started := time.Now().Add(-40 * time.Minute)
	app.startTrafficObservations(started, maxReplayAttempts)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	clients := []clientIdentity{
		{IP: "192.0.2.10", KnownIP: true},
		{IP: "192.0.2.20", KnownIP: true},
		{IP: "192.0.2.30", KnownIP: true},
	}
	for second := range 2400 {
		at := started.Add(time.Duration(second) * time.Second)
		for _, client := range []clientIdentity{clients[0], clients[1+second%2]} {
			app.observation.recordAttempt(at, client, request)
			app.observation.record(at, trafficAdmitted)
		}
	}
	token := strings.Repeat("b", 64)
	handler := NewAdmin(g, token)
	values := url.Values{
		"application": {"shop"}, "started_at": {started.UTC().Format(time.RFC3339Nano)},
		"policy_revision": {strconv.FormatUint(app.config.Revision, 10)}, "sustained_rps": {"10"},
		"burst": {"20"}, "representative": {"true"}, "client": {"true"},
	}
	run := func() trafficProposal {
		t.Helper()
		res := securityCall(handler, "GET", "/api/v1/traffic-proposal?"+values.Encode(), nil, token, nil)
		var proposal trafficProposal
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &proposal) != nil ||
			proposal.Candidate == nil || proposal.Client == nil {
			t.Fatalf("proposal API failed: %d %s", res.Code, res.Body)
		}
		return proposal
	}
	if got := run().Client; got.Candidate != nil || !slices.Equal(got.Blockers, []string{"shared_ip_review_required"}) {
		t.Fatalf("shared IP review bypassed: %+v", got)
	}
	values.Set("shared_ip_reviewed", "true")
	if got := run().Client; got.Candidate == nil || *got.Candidate != (observedRate{2, 2}) ||
		got.TraceAttempts != 4800 || got.DistinctClients != 3 || len(got.Blockers) != 0 {
		t.Fatalf("captured arrivals lost in proposal: %+v", got)
	}
}

func TestEstimateBurstDemandAccountsForBoundaryAndSustainedSpike(t *testing.T) {
	seconds := []trafficSample{
		{trafficCounts: trafficCounts{Attempted: 7}},
		{trafficCounts: trafficCounts{Attempted: 8}},
		{trafficCounts: trafficCounts{Attempted: 9}},
	}
	if extra := estimateBurstDemand(seconds, 5); extra != 19 {
		t.Fatalf("expected 24 attempts minus 5 guaranteed credits, got %d", extra)
	}
	if extra := estimateBurstDemand(seconds, 10); extra != 17 {
		t.Fatalf("adjacent buckets should require 17 credits, got %d", extra)
	}
}

func TestTrafficProposalUsesMeasuredCeilingsAndRejectsStaleEvidence(t *testing.T) {
	g, _ := applicationFixture(t)
	cfg := g.Config()
	revision := strconv.FormatUint(cfg.Revision, 10)
	app := g.active.Load().applications["shop"]
	started := time.Now().Add(-40 * time.Minute)
	app.observation = newTrafficObservation(started, app)
	for minute := range 39 {
		at := started.Add(time.Duration(minute)*time.Minute + time.Second)
		for range 600 {
			app.observation.record(at, trafficAttempted)
			app.observation.record(at, trafficAdmitted)
		}
	}
	for _, point := range []struct {
		at       time.Time
		attempts int
	}{{started.Add(40*time.Minute - 3*time.Second), 12}, {started.Add(40*time.Minute - 2*time.Second), 10}} {
		for range point.attempts {
			app.observation.record(point.at, trafficAttempted)
			app.observation.record(point.at, trafficAdmitted)
		}
	}
	bearer := strings.Repeat("z", 64)
	handler := NewAdmin(g, bearer)
	values := url.Values{
		"application": {"shop"}, "started_at": {started.UTC().Format(time.RFC3339Nano)},
		"policy_revision": {revision}, "sustained_rps": {"20"}, "burst": {"40"},
		"representative": {"true"}, "client": {"true"},
	}
	request := func(status int) trafficProposal {
		t.Helper()
		response := securityCall(handler, "GET", "/api/v1/traffic-proposal?"+values.Encode(), nil, bearer, nil)
		if response.Code != status {
			t.Fatalf("proposal status %d, want %d: %s", response.Code, status, response.Body)
		}
		var proposal trafficProposal
		if status == http.StatusOK && json.Unmarshal(response.Body.Bytes(), &proposal) != nil {
			t.Fatal("invalid proposal document")
		}
		return proposal
	}
	accepted := request(http.StatusOK)
	if accepted.Candidate == nil || *accepted.Candidate != (observedRate{12, 27}) ||
		accepted.DemandRate != 12 || accepted.BurstDemand != 22 || len(accepted.Blockers) != 0 {
		t.Fatalf("unexpected candidate: %+v", accepted)
	}
	if accepted.Client == nil || accepted.Client.Candidate != nil ||
		!slices.Equal(accepted.Client.Blockers, []string{"insufficient_client_trace"}) {
		t.Fatalf("client proposal used uncollected evidence: %+v", accepted.Client)
	}
	if g.Config().Revision != cfg.Revision || g.Config().Applications[0].TrafficControls != nil {
		t.Fatal("advice changed the active policy")
	}
	values.Set("sustained_rps", "11")
	values.Set("burst", "26")
	held := request(http.StatusOK)
	if held.Candidate != nil || !slices.Equal(held.Blockers, []string{"sustained_capacity_below_demand", "burst_capacity_below_demand"}) {
		t.Fatalf("proposal exceeded supplied ceilings: %+v", held)
	}
	values.Set("sustained_rps", "100001")
	request(http.StatusBadRequest)
	values.Set("sustained_rps", "20")
	values.Set("started_at", started.Add(-time.Second).UTC().Format(time.RFC3339Nano))
	request(http.StatusConflict)
	values.Set("started_at", started.UTC().Format(time.RFC3339Nano))
	cfg.Applications[0].Name = "Updated evidence scope"
	if _, err := g.Apply(cfg, false); err != nil {
		t.Fatal(err)
	}
	request(http.StatusConflict)
}
