package gateway

import (
	"slices"
	"testing"
	"time"
)

// Six bursts of 20 arrivals. Alias one represents a shared egress IP
// responsible for 12 requests in each burst.
func clientProposalTrace() trafficTraceSnapshot {
	var trace trafficTraceSnapshot
	for minute := range 6 {
		for i := range 20 {
			alias := uint16(1)
			if i >= 12 {
				alias = 2
			}
			if i >= 17 {
				alias = 3
			}
			trace.arrivals = append(trace.arrivals, trafficTraceArrival{offset: int64(time.Duration(minute) * time.Minute), alias: alias})
		}
	}
	return trace
}

func TestClientProposalPreservesDemandFromSharedIP(t *testing.T) {
	trace := clientProposalTrace()
	app := observedRate{PerSecond: 2, Burst: 30}
	result := proposeClientLimits(trace, observedRate{}, &app, true)
	if result.Candidate == nil || *result.Candidate != (observedRate{1, 15}) ||
		result.PeakMinute != 12 || result.BurstDemand != 12 || !result.Concentrated ||
		result.DistinctClients != 3 || len(result.Blockers) != 0 {
		t.Fatalf("shared IP demand was not preserved: %+v", result)
	}
	if got := estimateClientBurst([]int64{0, 0, 250000000, 500000000}, 2); got != 3 {
		t.Fatalf("unexpected exact-time burst demand %d", got)
	}
}

func TestClientProposalWithholdsAdviceOnUnsafeEvidence(t *testing.T) {
	app := observedRate{PerSecond: 2, Burst: 30}
	for _, test := range []struct {
		name        string
		change      func(*trafficTraceSnapshot)
		application *observedRate
		reviewed    bool
		blocker     string
	}{
		{"parent", func(*trafficTraceSnapshot) {}, nil, true, "application_candidate_required"},
		{"unreviewed_shared_ip", func(*trafficTraceSnapshot) {}, &app, false, "shared_ip_review_required"},
		{"missing_capture", func(trace *trafficTraceSnapshot) { trace.arrivals = nil }, &app, true, "insufficient_client_trace"},
		{"truncated", func(trace *trafficTraceSnapshot) { trace.Dropped = 1 }, &app, true, "client_trace_truncated"},
		{"ambiguous", func(trace *trafficTraceSnapshot) { trace.arrivals[3].alias = 0 }, &app, true, "incomplete_client_attribution"},
		{"sparse", func(trace *trafficTraceSnapshot) {
			for i := range trace.arrivals {
				if i < 100 {
					trace.arrivals[i].offset = 0
				}
			}
		}, &app, true, "insufficient_client_trace"},
		{"equal_pair", func(*trafficTraceSnapshot) {}, &observedRate{1, 15}, true, "no_distinct_client_limit"},
		{"combined_refusal", func(*trafficTraceSnapshot) {}, &observedRate{2, 18}, true, "candidate_refused_calibration"},
	} {
		t.Run(test.name, func(t *testing.T) {
			trace := clientProposalTrace()
			test.change(&trace)
			got := proposeClientLimits(trace, observedRate{}, test.application, test.reviewed)
			if got.Candidate != nil || !slices.Equal(got.Blockers, []string{test.blocker}) {
				t.Fatalf("expected %s, got %+v", test.blocker, got)
			}
		})
	}
}
