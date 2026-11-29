package gateway

import (
	"encoding/json"
	"net/http"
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
		"representative": {"true"},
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
