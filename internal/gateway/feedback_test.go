package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalFeedbackReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	const token = "test-only-feedback-administrator-token"
	open := func(enabled bool) *Gateway {
		g, err := NewWithOptions(path, Options{Feedback: enabled, ReleaseVersion: "2.0.0-preview.test"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { g.Close(context.Background()) })
		return g
	}
	request := func(g *Gateway, method, path, body string, authenticated bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if authenticated {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		NewAdmin(g, token).ServeHTTP(w, r)
		return w
	}
	const reportPath = "/api/v1/feedback?days=7"
	g := open(false)
	if w := request(g, http.MethodGet, reportPath, "", true); w.Code != 503 {
		t.Fatalf("disabled report code = %d", w.Code)
	}
	g.Close(context.Background())

	g = open(true)
	if w := request(g, http.MethodGet, reportPath, "", false); w.Code != 401 {
		t.Fatalf("unauthenticated report code = %d", w.Code)
	}
	if principalAllows(principal{Role: "viewer"}, http.MethodGet, "/api/v1/feedback") ||
		principalAllows(principal{Role: "operator"}, http.MethodPost, "/api/v1/feedback/confirm") ||
		principalAllows(principal{Automation: "test", Scopes: []string{"monitoring:read"}}, http.MethodGet, "/api/v1/feedback") {
		t.Fatal("feedback restricted to deployment administrators")
	}
	g.record(Event{Action: "pass", Status: 200, Duration: 33, Host: "private.example", IP: "192.0.2.20", Path: "/private-reference"})
	if w := request(g, http.MethodPost, "/api/v1/feedback/confirm", `{"rule_id":941100}`, true); w.Code != 200 {
		t.Fatalf("confirm code = %d: %s", w.Code, w.Body)
	}
	g.Close(context.Background())

	g = open(true)
	w := request(g, http.MethodGet, reportPath, "", true)
	if w.Code != 200 || w.Body.Len() >= feedbackLimit {
		t.Fatalf("invalid report: %d", w.Code)
	}
	for _, value := range []string{"private.example", "192.0.2.20", "private-reference"} {
		if strings.Contains(w.Body.String(), value) {
			t.Fatal("report contained request data")
		}
	}
	var report struct {
		Requests uint64         `json:"requests"`
		P95      *float64       `json:"latency_p95_upper_bound_ms"`
		Rules    map[int]uint64 `json:"confirmed_false_positives_by_rule"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Requests != 1 || report.P95 == nil || *report.P95 != 50 || report.Rules[941100] != 1 {
		t.Fatalf("unexpected report after restart: %s", w.Body)
	}
}

func TestFeedbackWindowPrunesOldDays(t *testing.T) {
	f := &feedbackCollector{}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	for age := 40; age >= 0; age-- {
		f.day(now.AddDate(0, 0, -age)).Requests = 1
	}
	if len(f.days) != 30 || f.report(now, 7)["requests"] != uint64(7) || f.report(now, 30)["requests"] != uint64(30) {
		t.Fatal("incorrect rolling window")
	}
}
