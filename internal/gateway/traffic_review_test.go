package gateway

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestTrafficReviewApprovalScopeAuditAndRollback(t *testing.T) {
	g, _ := applicationFixture(t)
	before := g.Config()
	before.Applications[0].TrafficControls = &TrafficControls{
		ClientRequestsPerSecond: 3, ClientBurst: 3, MaxConcurrent: 5,
		ClientBodyKiBPerSecond: 100, ClientBodyBurstKiB: 1024,
	}
	before, err := g.Apply(before, false)
	if err != nil {
		t.Fatal(err)
	}
	root := strings.Repeat("r", 64)
	admin := NewAdmin(g, root)
	const password = "local fixture review password"
	if _, err = g.accounts.Save(1, "admin", "administrator", false, password, "fixture", "Set up operator test"); err != nil {
		t.Fatal(err)
	}
	created := securityCall(admin, "POST", "/api/v1/accounts", map[string]any{
		"revision": g.accounts.List().Revision, "username": "reviewer", "role": "operator",
		"password": password, "reason": "Assigned review",
		"access": map[string]any{"application_ids": []string{"shop"}},
	}, root, nil)
	if created.Code != http.StatusOK {
		t.Fatal(created.Code, created.Body)
	}
	login := securityCall(admin, "POST", "/api/v1/login", map[string]string{
		"username": "reviewer", "password": password,
	}, "", nil)
	if login.Code != http.StatusOK {
		t.Fatal(login.Code, login.Body)
	}
	cookie := login.Result().Cookies()[0]
	shop := g.active.Load().applications["shop"]
	request := trafficReplayRequest{
		PolicyRevision: before.Revision, StartedAt: shop.observation.started.UTC(),
		Candidate: observedRate{3, 8}, SeparateSample: true, Offsets: []replayOffset{0, 0, 0},
	}
	replay := func() trafficReplayResult {
		t.Helper()
		response := securityCall(admin, "POST", "/api/v1/traffic-replay?application=shop", request, "", cookie)
		var report trafficReplayResult
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &report) != nil {
			t.Fatal(response.Code, response.Body)
		}
		return report
	}
	if replay().ReviewReceipt != "" {
		t.Fatal("application-only replay produced an approval receipt with active client limits")
	}
	request.CandidateClient = &observedRate{2, 2}
	request.ClientAliases = []uint16{1, 1, 1}
	report := replay()
	if report.ReviewReceipt == "" || report.NewlyRefused != 1 {
		t.Fatal("expected a reviewable replay with one disclosed refusal")
	}
	const path = "/api/v1/traffic-review/apply"
	const reason = "Reviewed shared-IP workload"
	change := map[string]any{"receipt": report.ReviewReceipt, "reason": reason, "approved": false}
	expect := func(status int, bearer string, session *http.Cookie) *http.Response {
		t.Helper()
		res := securityCall(admin, "POST", path, change, bearer, session)
		if res.Code != status {
			t.Fatalf("review status %d, want %d: %s", res.Code, status, res.Body)
		}
		return res.Result()
	}
	expect(http.StatusBadRequest, "", cookie).Body.Close()
	change["approved"] = true
	expect(http.StatusForbidden, root, nil).Body.Close()
	change["receipt"] = "!" + report.ReviewReceipt[1:]
	expect(http.StatusBadRequest, "", cookie).Body.Close()
	change["receipt"] = report.ReviewReceipt
	response := expect(http.StatusOK, "", cookie)
	var visible Config
	err = json.NewDecoder(response.Body).Decode(&visible)
	response.Body.Close()
	if err != nil || len(visible.Applications) != 1 || visible.Applications[0].ApplicationID != "shop" {
		t.Fatalf("scoped response leaked data: %+v %v", visible.Applications, err)
	}
	expect(http.StatusConflict, "", cookie).Body.Close()
	active := g.Config()
	want := before.clone()
	want.Revision = active.Revision
	want.Applications[0].TrafficControls.RequestsPerSecond, want.Applications[0].TrafficControls.Burst = 3, 8
	want.Applications[0].TrafficControls.ClientRequestsPerSecond, want.Applications[0].TrafficControls.ClientBurst = 2, 2
	if active.Revision <= before.Revision || policyDigest(active) != policyDigest(want) {
		t.Fatal("approval changed settings outside the reviewed rate fields")
	}
	snapshot, err := g.Snapshot(active.Revision)
	if err != nil || snapshot.Actor != "account reviewer" || snapshot.Parent != before.Revision ||
		!strings.Contains(snapshot.Reason, reason) || !strings.Contains(snapshot.Reason, "1 newly refused") {
		t.Fatalf("history lost review provenance: %+v %v", snapshot.Revision, err)
	}
	journal, err := g.audit.Query(0, 100)
	success := false
	for _, event := range journal {
		success = success || (event.Operation == "traffic.review.apply" && event.Actor == "account reviewer" && event.Outcome == "success")
	}
	if err != nil || !success {
		t.Fatal("review audit entry missing", err)
	}
	rollback := securityCall(admin, "POST", "/api/v1/config/rollback", map[string]any{
		"revision": active.Revision, "target_revision": before.Revision, "reason": "Restore previous reviewed rates",
	}, root, nil)
	restored := g.Config()
	if rollback.Code != http.StatusOK || restored.Revision <= active.Revision ||
		!reflect.DeepEqual(restored.Applications, before.Applications) {
		t.Fatalf("normal policy rollback failed: %d %s", rollback.Code, rollback.Body)
	}
}
