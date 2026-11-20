package gateway

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/adminaudit"
)

func credentialRequest(h http.Handler, peer, username, password, token string) *httptest.ResponseRecorder {
	data, _ := json.Marshal(map[string]string{"username": username, "password": password, "token": token})
	r := httptest.NewRequest("POST", "/api/v1/login", strings.NewReader(string(data)))
	r.RemoteAddr = peer
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestCredentialFailuresDoNotLockUnrelatedAccountBehindSamePeer(t *testing.T) {
	g, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "backend") })
	const password = "a long isolated fixture password"
	for _, name := range []string{"alice", "bob"} {
		if _, err := g.accounts.Save(g.accounts.List().Revision, name, "administrator", false, password, "fixture", "isolation fixture"); err != nil {
			t.Fatal(err)
		}
	}
	h := NewAdmin(g, strings.Repeat("b", 64))
	for i := 0; i < 10; i++ {
		if w := credentialRequest(h, "127.0.0.1:1000", "bob", "wrong", ""); w.Code != 401 {
			t.Fatalf("failed credential %d: %d", i, w.Code)
		}
	}
	if w := credentialRequest(h, "127.0.0.1:2000", "alice", password, ""); w.Code != 200 {
		t.Fatalf("unrelated account sharing an SSH/NAT peer was denied: %d", w.Code)
	}
	if w := credentialRequest(h, "192.0.2.2:2000", "bob", password, ""); w.Code != 429 {
		t.Fatal("target-account throttle bypassed by changing source", w.Code)
	}
}

func TestValidBootstrapLoginSurvivesCredentialFailureThrottle(t *testing.T) {
	g, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "backend") })
	token := strings.Repeat("r", 64)
	h := NewAdmin(g, token)
	for i := 0; i < 10; i++ {
		if w := credentialRequest(h, "127.0.0.1:1000", "", "", "wrong"); w.Code != 401 {
			t.Fatal(w.Code)
		}
	}
	if w := credentialRequest(h, "127.0.0.1:1000", "", "", token); w.Code != 200 {
		t.Fatal("verified bootstrap recovery was caught in failure throttle", w.Code)
	}
	before := g.AuditStatus().Records
	g.audit.Close()
	if w := credentialRequest(h, "127.0.0.1:1000", "", "", token); w.Code != 503 || len(w.Result().Cookies()) != 0 {
		t.Fatal("bootstrap login bypassed durable audit requirement", w.Code)
	}
	if g.AuditStatus().Records != before {
		t.Fatal("closed journal changed")
	}
}

func TestVerifiedBootstrapSurvivesUntrustedAuditCeilingWithoutExemptingInvalidTokens(t *testing.T) {
	g, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "backend") })
	token := strings.Repeat("r", 64)
	h := NewAdmin(g, token)
	for i := 0; i < adminaudit.UntrustedIntentsPerMinute; i++ {
		peer := fmt.Sprintf("192.0.2.%d:1000", 1+i/50)
		if w := credentialRequest(h, peer, "", "", "wrong"); w.Code != 401 {
			t.Fatalf("failure %d before audit ceiling: %d", i, w.Code)
		}
	}
	if w := credentialRequest(h, "192.0.2.99:1000", "", "", "wrong"); w.Code != 429 {
		t.Fatal("new source evaded audit ceiling", w.Code)
	}
	if w := credentialRequest(h, "192.0.2.99:1000", "", "", token); w.Code != 200 {
		t.Fatal("verified recovery credential was blocked by audit ceiling", w.Code)
	}
}

// Build a canonical hash chain with one file sync, rather than generating tens
// of thousands of fsynced HTTP operations. Production capacity remains 32 MiB.
func fillAuditFixture(t *testing.T, path string) {
	fillAuditFixtureTo(t, path, adminaudit.MaxBytes)
}

func fillAuditFixtureTo(t *testing.T, path string, limit int64) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	writer := bufio.NewWriterSize(file, 64<<10)
	var used int64
	previous := ""
	for sequence := uint64(1); ; sequence++ {
		id := fmt.Sprintf("%032x", sequence)
		r := adminaudit.Record{Sequence: sequence, ID: id, Correlation: id, Time: time.Unix(1795160000, 0).UTC(),
			Operation: "fixture.capacity", Actor: "fixture", Outcome: "success", Resource: strings.Repeat("x", 128), Previous: previous}
		unsigned, _ := json.Marshal(r)
		sum := sha256.Sum256(unsigned)
		r.Hash = hex.EncodeToString(sum[:])
		data, _ := json.Marshal(r)
		data = append(data, '\n')
		if int64(len(data)) > limit-used {
			break
		}
		if _, err := writer.Write(data); err != nil {
			t.Fatal(err)
		}
		used += int64(len(data))
		previous = r.Hash
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Sync(); err != nil {
		t.Fatal(err)
	}
}

func TestAuditHardLimitRemainsFailClosedWithBoundedDenials(t *testing.T) {
	g, path := fixture(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "backend") })
	if err := g.audit.Close(); err != nil {
		t.Fatal(err)
	}
	fillAuditFixture(t, path+".audit.jsonl")
	journal, err := adminaudit.Open(path + ".audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	g.audit = journal
	token := strings.Repeat("a", 64)
	h := NewAdmin(g, token)
	beforeDenials := g.AuditStatus().Metadata
	for i := 0; i < 4; i++ {
		r := httptest.NewRequest("POST", "/api/v1/unknown", strings.NewReader(`{}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://untrusted.invalid")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal("invalid-origin request bypassed early validation", w.Code)
		}
	}
	if g.AuditStatus().Metadata != beforeDenials || g.AuditStatus().UntrustedRejected != 4 || g.AuditStatus().Healthy {
		t.Fatal("untrusted denials consumed hard-limit journal or capacity was hidden")
	}
	if w := credentialRequest(h, "127.0.0.1:1000", "", "", token); w.Code != 503 {
		t.Fatal("exhausted-journal login behavior changed without recovery design", w.Code)
	}
	c := g.Config()
	before := c.Revision
	c.Name = "must not activate"
	if w := securityCall(h, "POST", "/api/v1/config/apply", map[string]any{"config": c, "reason": "exhaustion fixture"}, token, nil); w.Code != 503 || g.Config().Revision != before {
		t.Fatal("unaudited policy change accepted", w.Code)
	}
	if w := monitoringRequest(h, "/api/v1/health", token); w.Code != 200 {
		t.Fatal("authenticated diagnosis was unavailable", w.Code)
	}
	if w := request(g, "GET", "/", "", ""); w.Code != 200 {
		t.Fatal("audit exhaustion stopped application traffic", w.Code)
	}
	if _, err := adminaudit.Inspect(path + ".audit.jsonl"); err != nil {
		t.Fatal("exhaustion corrupted the retained chain", err)
	}
	t.Logf("exhaustion reproduced at %d/%d bytes; login and writes=503; authenticated inspection and traffic=200", g.AuditStatus().Bytes, adminaudit.MaxBytes)
}
