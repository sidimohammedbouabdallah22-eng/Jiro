package gateway

import (
	"net/http"
	"strings"
	"testing"

	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/accounts"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/engineinfo"
)

func TestPolicyReviewChecksBindingWithoutPublishing(t *testing.T) {
	g, _ := applicationFixture(t)
	token := strings.Repeat("b", 64)
	admin := NewAdmin(g, token)
	active := g.Config()
	candidate := active.clone()
	candidate.Applications[0].Policy.InboundThreshold++
	digest, err := replayCRSDigest()
	if err != nil {
		t.Fatal(err)
	}
	binding := policyReplayBinding{
		Baseline: replayPolicy{active.Revision, policyDigest(active)}, Candidate: replayPolicy{candidate.Revision, policyDigest(candidate)},
		Engine: engineinfo.Version(), Version: crs.Version, CRS: digest, Corpus: strings.Repeat("1", 64),
	}
	const path = "/api/v1/config/review"
	for _, tc := range []struct {
		name       string
		credential string
		status     int
		change     func(*policyReplayBinding)
	}{
		{"unauthenticated", "", http.StatusUnauthorized, nil},
		{"matching binding", token, http.StatusOK, nil},
		{"baseline changed", token, http.StatusConflict, func(b *policyReplayBinding) { b.Baseline.Revision++ }},
		{"candidate changed", token, http.StatusConflict, func(b *policyReplayBinding) { b.Candidate.SHA256 = strings.Repeat("0", 64) }},
		{"CRS changed", token, http.StatusConflict, func(b *policyReplayBinding) { b.CRS = strings.Repeat("0", 64) }},
		{"invalid corpus digest", token, http.StatusBadRequest, func(b *policyReplayBinding) { b.Corpus = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := binding
			if tc.change != nil {
				tc.change(&current)
			}
			body := map[string]any{"config": candidate, "binding": current}
			got := securityCall(admin, http.MethodPost, path, body, tc.credential, nil)
			if got.Code != tc.status {
				t.Fatalf("status=%d, expected %d: %s", got.Code, tc.status, got.Body)
			}
			if policyDigest(g.Config()) != binding.Baseline.SHA256 {
				t.Fatal("review changed active policy")
			}
		})
	}
	for _, identity := range []principal{
		{Role: "viewer"},
		{Role: "operator", Access: &accounts.ApplicationAccess{IDs: []string{"shop"}}},
		{Role: "automation", Automation: "fixture", Scopes: []string{"policy:write"}},
	} {
		if principalAllows(identity, http.MethodPost, path) {
			t.Fatal("deployment review was permitted without deployment-wide interactive policy access")
		}
	}
}
