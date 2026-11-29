package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTrafficTraceIsOptInBoundedAndReplayReady(t *testing.T) {
	g, _ := applicationFixture(t)
	token := strings.Repeat("t", 64)
	handler := NewAdmin(g, token)
	read := func(query string, status int) trafficTraceSnapshot {
		t.Helper()
		response := securityCall(handler, "GET", "/api/v1/traffic-trace?application=shop"+query, nil, token, nil)
		if response.Code != status {
			t.Fatalf("trace status=%d want=%d: %s", response.Code, status, response.Body)
		}
		var trace trafficTraceSnapshot
		if status == http.StatusOK && json.Unmarshal(response.Body.Bytes(), &trace) != nil {
			t.Fatal("capture did not return a trace")
		}
		return trace
	}
	read("", http.StatusNotFound)
	// Set the startup option before activating a fresh policy in this fixture.
	g.trafficTraceRows = 2
	cfg, err := g.Apply(g.Config(), false)
	if err != nil {
		t.Fatal(err)
	}
	app := g.active.Load().applications["shop"]
	request := httptest.NewRequest(http.MethodGet, "/private-fixture-parameter", nil)
	identity := clientIdentity{IP: "192.0.2.17", KnownIP: true}
	second := clientIdentity{IP: "192.0.2.21", KnownIP: true}
	app.observation.recordAttempt(app.observation.started.Add(13*time.Nanosecond), identity, request)
	app.observation.recordAttempt(app.observation.started.Add(3*time.Nanosecond), second, request)
	app.observation.recordAttempt(app.observation.started.Add(29*time.Nanosecond), identity, request)
	trace := read("", http.StatusOK)
	if trace.PolicyRevision != cfg.Revision || trace.Captured != 2 || trace.Dropped != 1 ||
		!slices.Equal(trace.Offsets, []int64{0, 10}) || !slices.Equal(trace.ClientAliases, []uint16{2, 1}) {
		t.Fatalf("unexpected capture: %+v", trace)
	}
	next := read("&after=1", http.StatusOK)
	if !slices.Equal(next.Offsets, []int64{0}) || !slices.Equal(next.ClientAliases, []uint16{2}) {
		t.Fatalf("capture cursor did not produce rebased offsets: %+v", next)
	}
	read("&after=3", http.StatusConflict)
	read("&after=-1", http.StatusBadRequest)
	if _, err := g.Apply(cfg, false); err != nil {
		t.Fatal(err)
	}
	reset := read("", http.StatusOK)
	if reset.Captured != 0 || reset.Dropped != 0 || reset.PolicyRevision <= trace.PolicyRevision || !reset.StartedAt.After(trace.StartedAt) {
		t.Fatalf("trace survived policy activation: %+v", reset)
	}
	nextApp := g.active.Load().applications["shop"]
	nextApp.observation.recordAttempt(time.Now(), clientIdentity{IP: "192.0.2.1", KnownIP: true, TrustedPeer: true}, request)
	nextApp.observation.recordAttempt(time.Now(), second, request)
	if got := read("", http.StatusOK); !slices.Equal(got.ClientAliases, []uint16{0, 1}) {
		t.Fatalf("ambiguous request or new alias was misclassified: %+v", got)
	}
}
