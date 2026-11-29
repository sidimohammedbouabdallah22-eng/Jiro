package gateway

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTrafficBreakdownStaysBoundedAndRetainsHeavyGroups(t *testing.T) {
	b := newTrafficBreakdown(nil)
	for i := range 200 {
		for range 3 {
			b.record(clientIdentity{IP: "192.0.2.1", KnownIP: true}, b.route("GET", "/"))
		}
		b.record(clientIdentity{IP: fmt.Sprintf("2001:db8::%x", i), KnownIP: true}, b.route("GET", fmt.Sprintf("/catalog/%d", i)))
	}
	if len(b.clients.counts) > observationKeys || len(b.routes.counts) > observationKeys {
		t.Fatal("observation exceeded retained group limit")
	}
	snapshot := b.snapshot()
	snapshot.rank()
	if !snapshot.Clients.Approximate || !snapshot.Routes.Approximate || !snapshot.ConcentratedClient {
		t.Fatalf("missing approximation or concentration signals: %+v", snapshot)
	}
	for _, group := range []trafficGroups{snapshot.Clients, snapshot.Routes} {
		if group.Total != 800 || len(group.Items) > observationTop || group.Items[0].Attempts <= 400 || group.Items[0].Attempts > 600 {
			t.Fatalf("incorrect sample bounds: %+v", group)
		}
	}
	if snapshot.Clients.Items[0].Label != "192.0.2.1" || snapshot.Routes.Items[0].Label != "GET /" {
		t.Fatalf("incorrect dominant groups: %+v", snapshot)
	}
}

func TestTrafficBreakdownReportsForwardingGapsAndKeepsPrivatePathsOpaque(t *testing.T) {
	app := &runtime{traffic: TrafficControls{ClientBodyReservation: &BodyReservation{Method: "POST", Path: "/upload"}}}
	b := newTrafficBreakdown(app)
	trust, err := newProxyTrust([]string{"127.0.0.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	for _, sample := range []struct{ peer, forwarded string }{
		{"192.0.2.10:1234", ""}, {"127.0.0.1:1234", "192.0.2.20"},
		{"127.0.0.1:1234", ""}, {"127.0.0.1:1234", "invalid"}, {"unknown", ""},
	} {
		r := httptest.NewRequest("POST", "/upload", nil)
		r.RemoteAddr = sample.peer
		if sample.forwarded != "" {
			r.Header.Set("X-Forwarded-For", sample.forwarded)
		}
		b.record(trust.resolve(r), b.route(r.Method, r.URL.Path))
	}
	for _, target := range []string{"/private-fixture-secret?one=alpha", "/private-fixture-secret?two=beta"} {
		r := httptest.NewRequest("GET", target, nil)
		b.record(clientIdentity{KnownIP: true, IP: "192.0.2.10"}, b.route(r.Method, r.URL.Path))
	}
	b.record(clientIdentity{}, b.route("GET", "/"+strings.Repeat("a", observationMaxPath)))
	snapshot := b.snapshot()
	snapshot.rank()
	if snapshot.Attribution != (attributionCounts{Direct: 3, Forwarded: 1, MissingForwarding: 1, InvalidForwarding: 1, UnknownPeer: 2}) ||
		snapshot.Clients.Total != 4 || snapshot.Routes.Total != 7 ||
		snapshot.Routes.Items[0] != (trafficGroup{Label: "POST /upload", Attempts: 5}) ||
		!strings.HasPrefix(snapshot.Routes.Items[1].Label, "GET Route ") || snapshot.Routes.Items[1].Attempts != 2 {
		t.Fatalf("incorrect route or attribution sample: %+v", snapshot)
	}
	jsonData, err := json.Marshal(snapshot)
	if err != nil || strings.Contains(string(jsonData), "private-fixture-secret") || strings.Contains(string(jsonData), "127.0.0.1") {
		t.Fatalf("unexpected client or path disclosure: %s", jsonData)
	}
	if b.route("GET", "/same") == newTrafficBreakdown(nil).route("GET", "/same") {
		t.Fatal("opaque route identity survived resetting the observation key")
	}
}

func BenchmarkTrafficBreakdownRecord(b *testing.B) {
	at := time.Now()
	observation := newTrafficObservation(at, nil)
	r := httptest.NewRequest("GET", "/catalog/item/42", nil)
	identity := clientIdentity{KnownIP: true, IP: "192.0.2.10"}
	b.ReportAllocs()
	for b.Loop() {
		observation.recordAttempt(at, identity, r)
		observation.record(at, trafficAdmitted)
	}
}
