package gateway

import (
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
	g, _ := applicationFixture(t)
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
		draft.Applications[0].Policy.PathAccessRules[0].ID != "pack_preview_preview" ||
		len(draft.Applications[1].Policy.PathAccessRules) != 0 {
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
}
