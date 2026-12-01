package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/engineinfo"
)

func TestApprovedPolicyStageSurvivesRestartAndRollsBack(t *testing.T) {
	g, path := applicationFixture(t)
	root := strings.Repeat("b", 64)
	const password = "local fixture approval password"
	for _, name := range []string{"reviewer", "deployer"} {
		if _, err := g.accounts.Save(g.accounts.List().Revision, name, "administrator", false, password, "fixture", "Approval fixture"); err != nil {
			t.Fatal(err)
		}
	}
	admin := NewAdmin(g, root)
	login := func(name string) *http.Cookie {
		t.Helper()
		res := securityCall(admin, http.MethodPost, "/api/v1/login", map[string]string{"username": name, "password": password}, "", nil)
		if res.Code != http.StatusOK {
			t.Fatal(res.Code, res.Body.String())
		}
		return res.Result().Cookies()[0]
	}
	call := func(method, path string, data any, bearer string, cookie *http.Cookie, want int) []byte {
		t.Helper()
		res := securityCall(admin, method, path, data, bearer, cookie)
		if res.Code != want {
			t.Fatalf("%s %s status=%d, expected %d: %s", method, path, res.Code, want, res.Body)
		}
		return res.Body.Bytes()
	}
	stagePath := "/api/v1/config/stage"
	base := g.Config()
	draft := base.clone()
	draft.Applications[0].Policy.CustomRules = ""
	digest, err := replayCRSDigest()
	if err != nil {
		t.Fatal(err)
	}
	binding := policyReplayBinding{
		Baseline: replayPolicy{base.Revision, policyDigest(base)}, Candidate: replayPolicy{base.Revision, policyDigest(draft)},
		Engine: engineinfo.Version(), Version: crs.Version, CRS: digest, Corpus: strings.Repeat("1", 64),
	}
	reviewer := login("reviewer")
	submission := map[string]any{"config": draft, "binding": binding, "report_sha256": strings.Repeat("2", 64),
		"approval_reason": "Reviewed the legitimate storefront route", "approved": false}
	call(http.MethodPost, stagePath, submission, "", reviewer, http.StatusBadRequest)
	submission["approved"] = true
	call(http.MethodPost, stagePath, submission, root, nil, http.StatusForbidden)
	var view policyStageView
	if err := json.Unmarshal(call(http.MethodPost, stagePath, submission, "", reviewer, http.StatusCreated), &view); err != nil || view.Stage == nil || !view.Ready {
		t.Fatalf("approval was not staged: %+v %v", view, err)
	}
	stage := *view.Stage
	call(http.MethodPost, stagePath, submission, "", reviewer, http.StatusConflict)
	if g.Config().Revision != base.Revision || applicationRequest(g, "shop.test", "/shop-only", "").Code != 403 {
		t.Fatal("approval changed live traffic")
	}

	g.Close(context.Background())
	g, err = New(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close(context.Background()) })
	admin = NewAdmin(g, root)
	deployer := login("deployer")
	if err := json.Unmarshal(call(http.MethodGet, stagePath, nil, "", deployer, http.StatusOK), &view); err != nil ||
		view.Stage == nil || view.Stage.ID != stage.ID || !view.Ready {
		t.Fatalf("stage did not survive restart: %+v %v", view, err)
	}
	activation := map[string]any{"stage_id": stage.ID, "activate": false, "reason": "Cut over after fixture review"}
	call(http.MethodPost, stagePath+"/activate", activation, "", deployer, http.StatusBadRequest)
	activation["activate"] = true
	tampered := stage
	tampered.ReportSHA256 = strings.Repeat("3", 64)
	if err := persistDocument(g.policyStagePath(), tampered, publishPolicy); err != nil {
		t.Fatal(err)
	}
	call(http.MethodPost, stagePath+"/activate", activation, "", deployer, http.StatusConflict)
	if err := persistDocument(g.policyStagePath(), stage, publishPolicy); err != nil {
		t.Fatal(err)
	}
	call(http.MethodPost, stagePath+"/activate", activation, "", deployer, http.StatusOK)
	committed := g.Config()
	want := draft.clone()
	want.Revision = committed.Revision
	if committed.Revision <= base.Revision || policyDigest(committed) != policyDigest(want) ||
		applicationRequest(g, "shop.test", "/shop-only", "").Code != 200 {
		t.Fatal("activation did not apply the exact reviewed draft")
	}
	call(http.MethodPost, stagePath+"/activate", activation, "", deployer, http.StatusConflict)
	snapshot, err := g.Snapshot(committed.Revision)
	if err != nil || snapshot.Parent != base.Revision || snapshot.Actor != "account deployer" ||
		!strings.Contains(snapshot.Reason, stage.ID) || !strings.Contains(snapshot.Reason, "reviewer") {
		t.Fatalf("approval provenance missing from history: %+v %v", snapshot, err)
	}
	call(http.MethodPost, "/api/v1/config/rollback", map[string]any{"revision": committed.Revision,
		"target_revision": base.Revision, "reason": "Restore the preceding policy"}, "", deployer, http.StatusOK)
	if g.Config().Revision <= committed.Revision || applicationRequest(g, "shop.test", "/shop-only", "").Code != 403 {
		t.Fatal("rollback did not restore the previous policy")
	}
	call(http.MethodPost, stagePath+"/activate", activation, "", deployer, http.StatusConflict)

	restored := g.Config()
	draft.Revision = restored.Revision
	binding.Baseline = replayPolicy{restored.Revision, policyDigest(restored)}
	binding.Candidate = replayPolicy{restored.Revision, policyDigest(draft)}
	submission["config"], submission["binding"], submission["expected_stage_id"] = draft, binding, stage.ID
	reviewer = login("reviewer")
	if err := json.Unmarshal(call(http.MethodPost, stagePath, submission, "", reviewer, http.StatusCreated), &view); err != nil || !view.Ready {
		t.Fatalf("could not approve a replacement stage: %+v %v", view, err)
	}
	if _, err := g.accounts.Save(g.accounts.List().Revision, "reviewer", "administrator", true, "", "fixture", "Revoke reviewer"); err != nil {
		t.Fatal(err)
	}
	activation["stage_id"] = view.Stage.ID
	call(http.MethodPost, stagePath+"/activate", activation, "", deployer, http.StatusConflict)
	if policyDigest(g.Config()) != policyDigest(restored) {
		t.Fatal("revoked approver's stage changed the live policy")
	}
}
