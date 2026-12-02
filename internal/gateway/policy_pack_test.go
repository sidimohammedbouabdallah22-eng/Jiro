package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicyPackPreviewAuthenticatesAndScopesDraft(t *testing.T) {
	g, policyPath := applicationFixture(t)
	active := g.Config()
	trusted, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(trusted)
	if err != nil {
		t.Fatal(err)
	}
	trust := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})
	compat, err := CurrentPolicyPackCompatibility()
	if err != nil {
		t.Fatal(err)
	}
	manifest := policyPackManifest{
		Format: 1, ID: "preview", Version: 1, Application: "shop", Summary: "Protect the fixture preview",
		Requires: compat, Permissions: []string{packPathDeny},
		PathDenies: []policyPackPath{{Name: "preview", Match: "exact", Path: "/staff-preview", Method: "*"}},
	}
	dir := t.TempDir()
	keyFile, manifestFile := filepath.Join(dir, "fixture.pem"), filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	sign := func(m policyPackManifest) []byte {
		t.Helper()
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(manifestFile, raw, 0600); err != nil {
			t.Fatal(err)
		}
		pack, err := SignPolicyPack(manifestFile, keyFile)
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := json.Marshal(pack)
		if err != nil {
			t.Fatal(err)
		}
		return envelope
	}
	raw := sign(manifest)
	pack, err := verifyPolicyPack(raw, trust)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := draftPolicyPack(active, pack, "portal"); err == nil {
		t.Fatal("pack was accepted for a different application")
	}
	draft, err := draftPolicyPack(active, pack, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if policyDigest(active) == policyDigest(draft) || len(active.Applications[0].Policy.PathAccessRules) != 0 ||
		draft.Applications[0].effectivePathAccess()[0].ID != "pack_preview_preview" ||
		len(draft.Applications[1].PolicyPacks) != 0 {
		t.Fatal("pack modified the baseline or changed the wrong application")
	}
	if _, err := draftPolicyPack(draft, pack, "shop"); err == nil {
		t.Fatal("pack replaced an existing rule ID")
	}
	conflict := active.clone()
	conflict.Applications[0].Policy.PathAccessRules = []PathAccessRule{
		{ID: "existing", Match: "prefix", Path: "/", Method: "*", Action: "allow_log"},
	}
	if _, err := draftPolicyPack(conflict, pack, "shop"); err == nil {
		t.Fatal("pack accepted a shadowed rule")
	}
	var envelope PolicyPackEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Signature[0] ^= 1
	tampered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyPolicyPack(tampered, trust); err == nil {
		t.Fatal("modified signature was accepted")
	}
	manifest.Requires.CRSSHA256 = strings.Repeat("1", 64)
	if _, err := verifyPolicyPack(sign(manifest), trust); err == nil {
		t.Fatal("signed pack with incompatible CRS was accepted")
	}

	token := strings.Repeat("b", 64)
	admin := NewAdmin(g, token)
	request := map[string]any{"revision": active.Revision, "application": "shop", "pack": string(raw), "trusted_key": string(trust)}
	const route = "/api/v1/config/pack/preview"
	if res := securityCall(admin, "POST", route, request, "", nil); res.Code != http.StatusUnauthorized {
		t.Fatal(res.Code)
	}
	if res := securityCall(admin, "POST", route, request, token, nil); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body.String())
	}
	if policyDigest(g.Config()) != policyDigest(active) || applicationRequest(g, "shop.test", "/staff-preview", "").Code != 200 {
		t.Fatal("preview changed live routing")
	}
	request["revision"] = active.Revision + 1
	if res := securityCall(admin, "POST", route, request, token, nil); res.Code != http.StatusConflict {
		t.Fatal("stale preview", res.Code)
	}

	const password = "fixture pack reviewer password"
	if _, err := g.accounts.Save(g.accounts.List().Revision, "reviewer", "administrator", false, password, "fixture", "Pack test"); err != nil {
		t.Fatal(err)
	}
	login := securityCall(admin, "POST", "/api/v1/login", map[string]string{"username": "reviewer", "password": password}, "", nil)
	if login.Code != 200 {
		t.Fatal(login.Code, login.Body)
	}
	cookie := login.Result().Cookies()[0]
	type preview struct {
		Draft     Config `json:"draft"`
		Operation string `json:"operation"`
		Proof     uint64 `json:"pack_draft_record"`
	}
	call := func(route string, body any, status int) []byte {
		t.Helper()
		res := securityCall(admin, "POST", route, body, "", cookie)
		if res.Code != status {
			t.Fatalf("%s status %d, expected %d: %s", route, res.Code, status, res.Body)
		}
		return res.Body.Bytes()
	}
	makePreview := func(route string, body any, operation string) preview {
		t.Helper()
		var result preview
		if err := json.Unmarshal(call(route, body, 200), &result); err != nil || result.Proof == 0 || result.Operation != operation {
			t.Fatalf("wrong preview: %s %v", result.Operation, err)
		}
		return result
	}
	var staged policyStageView
	activate := func(p preview, newRulePath string) Config {
		t.Helper()
		prior := g.Config()
		binding := policyReplayBinding{Baseline: replayPolicy{prior.Revision, policyDigest(prior)},
			Candidate: replayPolicy{p.Draft.Revision, policyDigest(p.Draft)},
			Engine:    compat.Engine, Version: compat.CRSVersion, CRS: compat.CRSSHA256, Corpus: strings.Repeat("1", 64)}
		submission := map[string]any{"config": p.Draft, "binding": binding, "report_sha256": strings.Repeat("2", 64),
			"approved": true, "approval_reason": "Reviewed this policy pack change"}
		if staged.Stage != nil {
			submission["expected_stage_id"] = staged.Stage.ID
		}
		call("/api/v1/config/stage", submission, 409)
		submission["pack_draft_record"] = p.Proof
		if err := json.Unmarshal(call("/api/v1/config/stage", submission, 201), &staged); err != nil || staged.Stage == nil {
			t.Fatal("stage creation failed", err)
		}
		if g.Config().Revision != prior.Revision {
			t.Fatal("staging mutated the active revision")
		}
		call("/api/v1/config/stage/activate", map[string]any{"stage_id": staged.Stage.ID, "activate": true,
			"reason": "Activate the reviewed pack change"}, 200)
		if newRulePath != "" && applicationRequest(g, "shop.test", newRulePath, "").Code != 403 {
			t.Fatal("enabled pack did not protect its route")
		}
		return g.Config()
	}
	request["revision"] = active.Revision
	first := makePreview(route, request, "install")
	call("/api/v1/config/apply", map[string]any{"config": first.Draft, "reason": "Bypass the approved workflow"}, 400)
	v1 := activate(first, "/staff-preview")
	if applicationRequest(g, "portal.test", "/staff-preview", "").Code != 200 {
		t.Fatal("installed pack affected a different application")
	}
	manifest.Requires = compat
	manifest.Version = 2
	manifest.PathDenies[0].Path = "/staff-preview-next"
	request["pack"], request["revision"] = string(sign(manifest)), v1.Revision
	updatedPack, err := verifyPolicyPack([]byte(request["pack"].(string)), trust)
	if err != nil {
		t.Fatal(err)
	}
	updatedPack.SignerSHA256 = strings.Repeat("1", 64)
	if _, err := draftPolicyPack(v1, updatedPack, "shop"); err == nil {
		t.Fatal("upgrade accepted a new signer")
	}
	second := makePreview(route, request, "upgrade")
	v2 := activate(second, "/staff-preview-next")
	if applicationRequest(g, "shop.test", "/staff-preview", "").Code != 200 {
		t.Fatal("upgrade retained the old pack rule")
	}
	disabled := makePreview("/api/v1/config/pack/disable",
		map[string]any{"revision": v2.Revision, "application": "shop", "id": "preview"}, "disable")
	after := activate(disabled, "")
	if after.Applications[0].PolicyPacks[0].Enabled || applicationRequest(g, "shop.test", "/staff-preview-next", "").Code != 200 {
		t.Fatal("disable removed inventory or retained the pack rule")
	}
	request["revision"] = after.Revision
	reenabled := activate(makePreview(route, request, "enable"), "/staff-preview-next")
	call("/api/v1/config/rollback", map[string]any{"revision": reenabled.Revision, "target_revision": v2.Revision, "reason": "Restore the previous pack"}, 200)
	restored := g.Config()
	if !restored.Applications[0].PolicyPacks[0].Enabled ||
		restored.Applications[0].PolicyPacks[0].Manifest.Version != 2 ||
		applicationRequest(g, "shop.test", "/staff-preview-next", "").Code != 403 {
		t.Fatal("rollback did not restore pack inventory and behavior")
	}
	g.Close(context.Background())
	g, err = New(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close(context.Background()) })
	if !g.Config().Applications[0].PolicyPacks[0].Enabled ||
		applicationRequest(g, "shop.test", "/staff-preview-next", "").Code != 403 {
		t.Fatal("restart did not retain the committed pack")
	}
	if _, err := g.Rollback(g.Config().Revision, active.Revision, "fixture", "Restore baseline"); err != nil {
		t.Fatal(err)
	}
	state, err := CheckState(policyPath, true)
	if err != nil || !state.PolicyPacks || hasInstalledPolicyPacks(state.Config) {
		t.Fatalf("offline check did not require pack support for committed history: %+v %v", state.PolicyPacks, err)
	}
}
