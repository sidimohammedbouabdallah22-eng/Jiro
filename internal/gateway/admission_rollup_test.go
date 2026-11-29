package gateway

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"testing"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/eventstore"
)

func TestAdmissionRollupDoesNotMisattributeMixedReasons(t *testing.T) {
	g, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {})
	for i, reason := range []string{"Client concurrency share exhausted", "Application admission share exhausted"} {
		g.recordOverload(Event{ID: []string{"reason-one", "reason-two"}[i], Time: time.Now(), PolicyRevision: 1,
			ApplicationID: "primary", IP: "192.0.2.1", Method: "GET", Path: "/", Action: "overloaded", Status: 503, Reason: reason}, 0)
	}
	if err := g.flushOverloads(context.Background()); err != nil {
		t.Fatal(err)
	}
	events := g.Events()
	if len(events) != 1 || events[0].Occurrences != 2 || events[0].Status != 503 || events[0].Reason != "Aggregated capacity rejections with different reasons" {
		t.Fatal("rollup attributed mixed refusals to first cause", events)
	}
}

func TestRateRollupRetainsDistinctSimultaneousCauses(t *testing.T) {
	g, _ := applicationFixture(t)
	ctx := context.Background()
	for i, cause := range []rateRefusal{
		applicationRequests, clientRequests, applicationRequests,
		applicationRequests | clientRequests, clientBodyBytes, clientTrackingCapacity,
	} {
		g.recordOverload(Event{
			ID: fmt.Sprintf("rate-sample-%d", i), Time: time.Now(),
			PolicyRevision: 1, ApplicationID: "shop", Action: "rate_limited", Status: 429,
		}, cause)
	}
	if err := g.FlushEvents(ctx); err != nil {
		t.Fatal(err)
	}
	page, err := g.QueryEvents(ctx, eventstore.Query{Action: "rate_limited"})
	if err != nil || len(page.Items) == 0 {
		t.Fatalf("durable rate summary: %+v %v", page, err)
	}
	want := map[string]uint64{
		"application_requests": 2, "client_requests": 1,
		"application_requests+client_requests": 1, "client_body_bytes": 1,
		"client_tracking_capacity": 1,
	}
	actual := map[string]uint64{}
	var occurrences uint64
	for _, summary := range page.Items {
		occurrences += summary.Occurrences
		for key, count := range summary.RateLimitBreakdown {
			actual[key] += count
		}
	}
	if occurrences != 6 || !maps.Equal(actual, want) {
		t.Fatalf("count=%d breakdown=%v, want 6 and %v", occurrences, actual, want)
	}
}
