package gateway

import (
	"testing"
	"time"
)

func TestTrafficSummaryExcludesPartialIntervalsAndIncludesQuietOnes(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var snapshot trafficObservationSnapshot
	for i := range 21 {
		sample := trafficSample{From: start.Add(time.Duration(i) * time.Second)}
		switch i {
		case 18:
			sample.Attempted, sample.Admitted = 4, 4
		case 19:
			sample.Attempted, sample.Admitted = 10, 0
		case 20:
			sample.Attempted, sample.Admitted = 100, 100 // Current second.
		}
		snapshot.Seconds = append(snapshot.Seconds, sample)
	}
	stats := summarizeTraffic(snapshot).Intervals[0]
	if stats.Complete != 20 || stats.Active != 2 ||
		stats.Attempted.Mean != 0.7 || stats.Attempted.P95 != 4 ||
		stats.Attempted.BusyP95 != 10 || stats.Attempted.Peak != 10 ||
		!stats.Attempted.PeakFrom.Equal(snapshot.Seconds[19].From) ||
		stats.Admitted.Mean != 0.2 || stats.Admitted.P95 != 0 ||
		stats.Admitted.BusyP95 != 4 || stats.Admitted.Peak != 4 {
		t.Fatalf("incorrect complete-interval statistics: %+v", stats)
	}
}

func TestTrafficSummaryFindsRollingBurstAndAssociatedAdmissions(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var snapshot trafficObservationSnapshot
	for i, attempted := range []uint64{1, 0, 3, 3, 3, 3, 3, 100} {
		snapshot.Seconds = append(snapshot.Seconds, trafficSample{
			From:          start.Add(time.Duration(i) * time.Second),
			trafficCounts: trafficCounts{Attempted: attempted, Admitted: min(attempted, 1)},
		})
	}
	summary := summarizeTraffic(snapshot)
	if summary.Burst == nil || summary.Burst.DurationSeconds != 5 ||
		!summary.Burst.From.Equal(start.Add(2*time.Second)) ||
		summary.Burst.Attempted != 15 || summary.Burst.Admitted != 5 {
		t.Fatalf("incorrect rolling burst: %+v", summary.Burst)
	}
	snapshot.Seconds = snapshot.Seconds[:5]
	if summarizeTraffic(snapshot).Burst != nil {
		t.Fatal("published a burst from fewer than five complete seconds")
	}
}

func TestTrafficSummaryReportsCoverageAndRefusals(t *testing.T) {
	var snapshot trafficObservationSnapshot
	snapshot.Minutes = make([]trafficSample, 31)
	for i := range 10 {
		snapshot.Minutes[i].Attempted = 10
	}
	snapshot.Minutes[30].Attempted = 500 // Partial minute cannot qualify a sparse sample.
	snapshot.Totals = trafficCounts{RateRefused: 2, CapacityRefused: 3, TrackingRefused: 4}
	coverage := summarizeTraffic(snapshot).Coverage
	if coverage.Short || coverage.Sparse || coverage.Attempted != 100 ||
		coverage.ActiveMinutes != 10 || coverage.AdmissionRefusals != 9 {
		t.Fatalf("incorrect qualifying coverage: %+v", coverage)
	}
	snapshot.Minutes[0].Attempted = 0
	if coverage = summarizeTraffic(snapshot).Coverage; coverage.Short || !coverage.Sparse {
		t.Fatalf("expected a long but sparse sample: %+v", coverage)
	}
	snapshot.Minutes = snapshot.Minutes[:30]
	snapshot.Minutes[0].Attempted = 10
	if coverage = summarizeTraffic(snapshot).Coverage; !coverage.Short || coverage.Sparse {
		t.Fatalf("expected an active but short sample: %+v", coverage)
	}
}
