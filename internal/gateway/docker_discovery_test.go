package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/adminaudit"
)

func TestDockerDiscoveryRequiresReviewedActivation(t *testing.T) {
	ctx := context.Background()
	baseline, path := applicationFixture(t)
	baseline.Close(ctx)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("discovered fixture"))
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)
	hostPort, _ := strconv.ParseUint(u.Port(), 10, 16)
	g, err := NewWithOptions(path, Options{DockerDiscovery: DockerDiscoveryOptions{Project: "fixture", ListenerPorts: [2]uint16{8080, 8081}}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close(ctx)
	token := strings.Repeat("b", 64)
	admin := NewAdmin(g, token)
	active := g.Config()
	const endpoint = "/api/v1/applications/docker/preview"
	now := time.Now()
	snapshot := DockerDiscoverySnapshot{Version: 1, Project: "fixture", CapturedAt: now, Services: []DockerDiscoveryService{
		{Service: "catalog", ContainerID: strings.Repeat("f", 64), ApplicationID: "docker-catalog", Hostname: "catalog.fixture.test", ContainerPort: 80, PublishedPort: uint16(hostPort)},
	}}
	body := func(s DockerDiscoverySnapshot) map[string]any {
		data, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"revision": active.Revision, "snapshot": string(data)}
	}
	if r := securityCall(admin, "POST", endpoint, body(snapshot), token, nil); r.Code != 403 {
		t.Fatalf("bootstrap preview returned %d", r.Code)
	}
	const password = "docker fixture reviewer password"
	if _, err := g.accounts.Save(g.accounts.List().Revision, "reviewer", "administrator", false, password, "fixture", "Discovery test"); err != nil {
		t.Fatal(err)
	}
	login := securityCall(admin, "POST", "/api/v1/login", map[string]string{"username": "reviewer", "password": password}, "", nil)
	if login.Code != 200 {
		t.Fatal(login.Code, login.Body)
	}
	cookie := login.Result().Cookies()[0]
	call := func(path string, input any, expected int) []byte {
		t.Helper()
		r := securityCall(admin, "POST", path, input, "", cookie)
		if r.Code != expected {
			t.Fatalf("%s returned %d, want %d: %s", path, r.Code, expected, r.Body)
		}
		return r.Body.Bytes()
	}
	stale := snapshot
	stale.CapturedAt = now.Add(-time.Hour)
	call(endpoint, body(stale), 400)
	stale = snapshot
	stale.Project = "another-project"
	call(endpoint, body(stale), 400)
	stale = snapshot
	stale.Services = append([]DockerDiscoveryService(nil), snapshot.Services...)
	stale.Services[0].PublishedPort = 8081
	call(endpoint, body(stale), 400)
	stale.Services[0].PublishedPort, stale.Services[0].Hostname = uint16(hostPort), "shop.test"
	call(endpoint, body(stale), 400)
	var preview struct {
		Draft Config `json:"draft"`
		Proof uint64 `json:"docker_draft_record"`
		Hash  string `json:"snapshot_sha256"`
	}
	if err := json.Unmarshal(call(endpoint, body(snapshot), 200), &preview); err != nil || preview.Proof == 0 || !policySHA256(preview.Hash) {
		t.Fatalf("invalid discovery preview: %v %+v", err, preview)
	}
	last := preview.Draft.Applications[len(preview.Draft.Applications)-1]
	if last.Policy.Mode != "detection" || last.Upstream != backend.URL ||
		!slicesEqualApps(active, preview.Draft) || applicationRequest(g, "catalog.fixture.test", "/", "").Code != http.StatusMisdirectedRequest {
		t.Fatal("preview changed active routes or produced an invalid detection draft")
	}
	compat, err := CurrentPolicyPackCompatibility()
	if err != nil {
		t.Fatal(err)
	}
	binding := policyReplayBinding{Baseline: replayPolicy{active.Revision, policyDigest(active)}, Candidate: replayPolicy{preview.Draft.Revision, policyDigest(preview.Draft)},
		Engine: compat.Engine, Version: compat.CRSVersion, CRS: compat.CRSSHA256, Corpus: strings.Repeat("1", 64)}
	expired, err := g.RecordAudit(adminaudit.Record{Operation: dockerDiscoveryOperation, Actor: "account reviewer", Outcome: "success",
		Revision: active.Revision, Correlation: preview.Hash, Resource: dockerDiscoveryTarget("fixture", binding.Candidate.SHA256) + "/1"})
	if err != nil {
		t.Fatal(err)
	}
	submission := map[string]any{"config": preview.Draft, "binding": binding, "report_sha256": strings.Repeat("2", 64),
		"approved": true, "approval_reason": "Reviewed the Docker proposal", "docker_draft_record": expired.Sequence}
	call("/api/v1/config/stage", submission, 409)
	submission["docker_draft_record"] = preview.Proof
	var staged policyStageView
	if err := json.Unmarshal(call("/api/v1/config/stage", submission, 201), &staged); err != nil || staged.Stage == nil {
		t.Fatal("failed to stage discovery", err)
	}
	if g.Config().Revision != active.Revision || applicationRequest(g, "catalog.fixture.test", "/", "").Code != http.StatusMisdirectedRequest {
		t.Fatal("staging changed active routes")
	}
	call("/api/v1/config/stage/activate", map[string]any{"stage_id": staged.Stage.ID, "activate": true, "reason": "Publish the reviewed route"}, 200)
	if r := applicationRequest(g, "catalog.fixture.test", "/", ""); r.Code != 200 || r.Body.String() != "discovered fixture" {
		t.Fatalf("new route failed: %d %s", r.Code, r.Body)
	}
	if r := applicationRequest(g, "shop.test", "/", ""); r.Code != 200 || r.Body.String() != "shop" {
		t.Fatalf("original route changed: %d %s", r.Code, r.Body)
	}
	call(endpoint, body(snapshot), 409)
	call("/api/v1/config/rollback", map[string]any{"revision": g.Config().Revision, "target_revision": active.Revision, "reason": "Remove the fixture route"}, 200)
	if applicationRequest(g, "catalog.fixture.test", "/", "").Code != http.StatusMisdirectedRequest {
		t.Fatal("rollback did not remove discovered route")
	}
}

func slicesEqualApps(active, candidate Config) bool {
	if len(candidate.Applications) != len(active.Applications)+1 {
		return false
	}
	candidate.Applications = candidate.Applications[:len(active.Applications)]
	return policyDigest(active) == policyDigest(candidate)
}
