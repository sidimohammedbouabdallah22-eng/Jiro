package gateway

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/adminaudit"
)

func deniedOriginRequest(h http.Handler) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/api/v1/config/apply", strings.NewReader(`{}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://untrusted.invalid")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestDeniedAuditFloodHasBoundedDurableWorkAndVisibleRefusals(t *testing.T) {
	g, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "backend") })
	h := NewAdmin(g, strings.Repeat("a", 64))
	for i := 0; i < 500; i++ {
		if w := deniedOriginRequest(h); w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	status := g.AuditStatus()
	if status.Records != adminaudit.UntrustedIntentsPerMinute || status.UntrustedRejected != 500-adminaudit.UntrustedIntentsPerMinute || status.PendingIntents != 0 || status.ReservedBytes != 0 || !status.Healthy {
		t.Fatal(status)
	}
	w := monitoringRequest(h, "/api/v1/metrics", strings.Repeat("a", 64))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "openwaf_audit_untrusted_rejected_total 380") {
		t.Fatal("audit suppression was not observable")
	}
}

func TestViewerSessionCannotBypassPublicAuthenticationAuditBudget(t *testing.T) {
	g, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "backend") })
	const password = "a long viewer fixture password"
	if _, err := g.accounts.Save(g.accounts.List().Revision, "admin", "administrator", false, password, "fixture", "quota fixture"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.accounts.Save(g.accounts.List().Revision, "viewer", "viewer", false, password, "fixture", "quota fixture"); err != nil {
		t.Fatal(err)
	}
	h := NewAdmin(g, strings.Repeat("a", 64))
	login := credentialRequest(h, "127.0.0.1:1000", "viewer", password, "")
	if login.Code != 200 {
		t.Fatal(login.Code)
	}
	cookie := login.Result().Cookies()[0]
	for i := 0; i < adminaudit.UntrustedIntentsPerMinute+1; i++ {
		w := securityCall(h, "POST", "/api/v1/login/oidc", map[string]any{}, "", cookie)
		want := 409 // OIDC is not configured in this fixture.
		if i >= adminaudit.UntrustedIntentsPerMinute-1 {
			want = 429
		}
		if w.Code != want {
			t.Fatalf("public auth attempt %d used viewer authority: got=%d want=%d", i, w.Code, want)
		}
	}
	if status := g.AuditStatus(); status.Records != 2*adminaudit.UntrustedIntentsPerMinute || status.UntrustedRejected != 2 || status.ReservedBytes != 0 {
		t.Fatal(status)
	}
}

func TestUntrustedAuditHeadroomSurvivesRestartAndAllowsAuditedRecovery(t *testing.T) {
	g, path := fixture(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "backend") })
	g.audit.Close()
	fillAuditFixtureTo(t, path+".audit.jsonl", adminaudit.MaxBytes-adminaudit.UntrustedReserveBytes-2*adminaudit.MaxRecordBytes)
	var err error
	g.audit, err = adminaudit.Open(path + ".audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("r", 64)
	h := NewAdmin(g, token)
	for i := 0; i < 500; i++ {
		if w := deniedOriginRequest(h); w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	status := g.AuditStatus()
	if adminaudit.MaxBytes-status.Bytes-status.ReservedBytes < adminaudit.UntrustedReserveBytes || !status.Healthy || !status.CapacityWarning {
		t.Fatal("recovery headroom lost", status)
	}
	metadata := status.Metadata
	first, err := g.audit.After(0, 1)
	if err != nil || len(first) != 1 {
		t.Fatal(err)
	}
	g.audit.Close()
	g.audit, err = adminaudit.Open(path + ".audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if g.AuditStatus().Metadata != metadata {
		t.Fatal("restart changed retained chain")
	}
	h = NewAdmin(g, token)
	if w := credentialRequest(h, "192.0.2.1:1000", "", "", "wrong"); w.Code != 503 || len(w.Result().Cookies()) != 0 {
		t.Fatal("restart reset untrusted capacity protection", w.Code)
	}
	if g.AuditStatus().Metadata != metadata {
		t.Fatal("refused login wrote or poisoned journal")
	}
	if w := credentialRequest(h, "192.0.2.1:1000", "", "", token); w.Code != 200 {
		t.Fatal("verified recovery login refused", w.Code, w.Body)
	}
	c := g.Config()
	c.Name = "Audited recovery policy"
	if w := securityCall(h, "POST", "/api/v1/config/apply", map[string]any{"config": c, "reason": "recovery fixture"}, token, nil); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if g.Config().Name != c.Name || g.AuditStatus().Records != metadata.Records+6 || g.AuditStatus().PendingIntents != 0 || g.AuditStatus().ReservedBytes != 0 {
		t.Fatal("recovery change lost its login/request/core audit pairs", g.AuditStatus())
	}
	retained, err := g.audit.After(0, 1)
	if err != nil || retained[0] != first[0] {
		t.Fatal("recovery changed source record identity")
	}
	if _, err := adminaudit.Inspect(path + ".audit.jsonl"); err != nil {
		t.Fatal(err)
	}
	health := g.Health()
	if !health.Ready || health.Healthy || health.Checks["administration_audit_capacity"] {
		t.Fatal("capacity warning was not surfaced independently of traffic readiness")
	}
	if w := request(g, "GET", "/", "", ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
}
