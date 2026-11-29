package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestTrafficObservationWindowsKeepAttemptAndResultTogether(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	observation := newTrafficObservation(start, nil)
	first := start.Add(900 * time.Millisecond)
	oldPending := start.Add(200 * time.Millisecond)
	second := start.Add(1100 * time.Millisecond)
	observation.record(oldPending, trafficAttempted)
	observation.record(first, trafficAttempted)
	observation.record(second, trafficAttempted)
	observation.record(second, trafficRateRefused)
	observation.record(first, trafficAdmitted)

	snapshot := observation.snapshot(func() time.Time { return second })
	if len(snapshot.Seconds) != 2 || snapshot.Seconds[0].Admitted != 1 ||
		snapshot.Seconds[1].RateRefused != 1 || snapshot.Minutes[0].Attempted != 3 ||
		snapshot.Hours[0].Admitted != 1 {
		t.Fatalf("cross-interval outcome misplaced: %+v", snapshot)
	}

	later := start.Add(48 * time.Hour)
	observation.record(later, trafficAttempted)
	observation.record(later, trafficTrackingRefused)
	// A stalled outcome may be too old for a retained interval, but its
	// completion still closes the corresponding attempt in the totals.
	observation.record(oldPending, trafficCapacityRefused)
	snapshot = observation.snapshot(func() time.Time { return later })
	if len(snapshot.Seconds) != 60 || len(snapshot.Minutes) != 60 || len(snapshot.Hours) != 24 ||
		snapshot.Seconds[0].Attempted != 0 || snapshot.Seconds[59].TrackingRefused != 1 ||
		snapshot.Hours[23].Attempted != 1 || snapshot.Totals.CapacityRefused != 1 {
		t.Fatalf("rollover did not preserve the latest slots and totals")
	}
}

func TestTrafficObservationRoutesCountsAndResetsOnActivationAndRestart(t *testing.T) {
	g, path := applicationFixture(t)
	token := strings.Repeat("a", 64)
	api := NewAdmin(g, token)
	read := func(handler http.Handler, id string) trafficObservationSnapshot {
		t.Helper()
		response := securityCall(handler, "GET", "/api/v1/traffic-observation?application="+id, nil, token, nil)
		var snapshot trafficObservationSnapshot
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &snapshot) != nil {
			t.Fatalf("observation API: %d %s", response.Code, response.Body)
		}
		return snapshot
	}
	config := g.Config()
	config.Applications[0].TrafficControls = &TrafficControls{RequestsPerSecond: 1, Burst: 1}
	if _, err := g.Apply(config, false); err != nil {
		t.Fatal(err)
	}
	if status := applicationRequest(g, "shop.test", "/shop-only", "").Code; status != 403 {
		t.Fatalf("expected an admitted request blocked by inspection, got %d", status)
	}
	if status := applicationRequest(g, "shop.test", "/", "").Code; status != 429 {
		t.Fatalf("expected a rate refusal, got %d", status)
	}
	if status := applicationRequest(g, "portal.test", "/", "").Code; status != 200 {
		t.Fatalf("other application: %d", status)
	}
	if status := applicationRequest(g, "unknown.test", "/", "").Code; status != 421 {
		t.Fatalf("expected an unrouted request, got %d", status)
	}
	shop, portal := read(api, "shop"), read(api, "portal")
	if shop.Totals != (trafficCounts{Attempted: 2, Admitted: 1, RateRefused: 1}) ||
		portal.Totals != (trafficCounts{Attempted: 1, Admitted: 1}) ||
		shop.InspectionMode != "enforcing" || shop.Rates.ApplicationRequests.Burst != 1 {
		t.Fatalf("incorrect per-app attribution: shop=%+v portal=%+v", shop.Totals, portal.Totals)
	}

	config = g.Config()
	config.Applications[0].Name = "Renamed shop"
	if _, err := g.Apply(config, true); err != nil || read(api, "shop").Totals != shop.Totals {
		t.Fatalf("validation changed observation: %v", err)
	}
	if _, err := g.Apply(config, false); err != nil {
		t.Fatal(err)
	}
	reset := read(api, "shop")
	if reset.PolicyRevision <= shop.PolicyRevision || reset.Totals != (trafficCounts{}) ||
		!reset.StartedAt.After(shop.StartedAt) {
		t.Fatalf("policy activation did not reset observation: %+v", reset)
	}
	if status := applicationRequest(g, "portal.test", "/", "").Code; status != 200 {
		t.Fatalf("pre-restart request: %d", status)
	}
	g.Close(context.Background())
	restarted, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close(context.Background())
	afterRestart := read(NewAdmin(restarted, token), "portal")
	if afterRestart.PolicyRevision != reset.PolicyRevision || afterRestart.Totals != (trafficCounts{}) ||
		!afterRestart.StartedAt.After(reset.StartedAt) {
		t.Fatalf("restart did not create a fresh observation: %+v", afterRestart)
	}
}

func BenchmarkTrafficObservationRecord(b *testing.B) {
	started := time.Now()
	observation := newTrafficObservation(started, nil)
	b.ReportAllocs()
	for b.Loop() {
		observation.record(started, trafficAttempted)
		observation.record(started, trafficAdmitted)
	}
}
