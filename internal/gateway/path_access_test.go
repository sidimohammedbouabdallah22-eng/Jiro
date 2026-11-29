package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/eventstore"
)

func TestPathAccessPolicyEventAndRollback(t *testing.T) {
	g, _ := applicationFixture(t)
	c := g.Config()
	c.Applications[0].Policy.PathAccessRules = []PathAccessRule{
		{ID: "office-get", Match: "prefix", Path: "/shop-only", Method: "GET", SourceCIDR: "192.0.2.0/24", Action: pathAllowLog},
		{ID: "require-office", Match: "prefix", Path: "/shop-only", Method: "*", Action: pathDenyLog},
		{ID: "review-exact", Match: "exact", Path: "/review", Method: "*", Action: pathDenyLog},
	}
	active, err := g.ApplyWithMetadata(c, false, "test-admin", "Add isolated path access rules")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, host, path, method, source, forwarded string
		status                                      int
	}{
		{"allowed descendant", "shop.test", "/shop-only/reports", "GET", "192.0.2.7:4321", "", 200},
		{"allowed then inspected and blocked", "shop.test", "/shop-only", "GET", "192.0.2.7:4321", "", 403},
		{"other source denied", "shop.test", "/shop-only", "GET", "198.51.100.7:4321", "192.0.2.7", 403},
		{"other method denied", "shop.test", "/shop-only", "POST", "192.0.2.7:4321", "", 403},
		{"prefix sibling passes", "shop.test", "/shop-only-reports", "GET", "198.51.100.7:4321", "", 200},
		{"exact endpoint denied", "shop.test", "/review", "GET", "198.51.100.7:4321", "", 403},
		{"exact descendant passes", "shop.test", "/review/archive", "GET", "198.51.100.7:4321", "", 200},
		{"independent hostname", "portal.test", "/review", "GET", "198.51.100.7:4321", "", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, nil)
			r.Host, r.RemoteAddr = tc.host, tc.source
			if tc.forwarded != "" {
				r.Header.Set("X-Forwarded-For", tc.forwarded)
			}
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", w.Code, tc.status, w.Body.String())
			}
		})
	}
	if err := g.FlushEvents(context.Background()); err != nil {
		t.Fatal(err)
	}
	page, err := g.QueryEvents(context.Background(), eventstore.Query{Action: "access_allowed"})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("path allow events = %+v, %v", page, err)
	}
	if e := page.Items[0]; e.AccessRuleID != "office-get" || e.AccessRuleAction != pathAllowLog || !e.UpstreamAttempted {
		t.Fatalf("invalid allow event: %+v", e)
	}
	page, err = g.QueryEvents(context.Background(), eventstore.Query{Action: "blocked"})
	if err != nil || len(page.Items) != 4 {
		t.Fatalf("blocked events = %+v, %v", page, err)
	}
	inspectionBlocks := 0
	for _, e := range page.Items {
		if e.UpstreamAttempted || e.Status != 403 || e.StatusSource != "gateway" || e.PolicyRevision != active.Revision {
			t.Fatalf("invalid blocked event: %+v", e)
		}
		switch e.AccessRuleAction {
		case pathAllowLog:
			inspectionBlocks++
			if e.AccessRuleID != "office-get" || len(e.Matches) == 0 || e.Matches[0].ID != 10001 {
				t.Fatalf("inspection did not retain both decisions: %+v", e)
			}
		case pathDenyLog:
			if len(e.Matches) != 0 || e.AccessRuleID == "" {
				t.Fatalf("invalid path denial: %+v", e)
			}
		default:
			t.Fatalf("missing path decision: %+v", e)
		}
	}
	if inspectionBlocks != 1 {
		t.Fatalf("inspection blocks = %d, want 1", inspectionBlocks)
	}

	persisted, err := load(g.path)
	if err != nil || len(persisted.Applications[0].Policy.PathAccessRules) != 3 {
		t.Fatalf("path rules did not survive decoding: %+v, %v", persisted, err)
	}
	// Editing a returned config cannot mutate the installed policy.
	persisted = g.Config()
	persisted.Applications[0].Policy.PathAccessRules[0].ID = "changed"
	if got := g.Config().Applications[0].Policy.PathAccessRules[0].ID; got != "office-get" {
		t.Fatalf("installed policy mutated: %q", got)
	}
	restored, err := g.Rollback(active.Revision, 1, "test-admin", "Restore original fixture policy")
	if err != nil || len(restored.Applications[0].Policy.PathAccessRules) > 0 {
		t.Fatalf("rollback: %+v, %v", restored, err)
	}
	if w := applicationRequest(g, "shop.test", "/review", ""); w.Code != http.StatusOK {
		t.Fatalf("rollback still restricts the route: %d", w.Code)
	}
}

func TestPathAccessIndependentOfInspectionMode(t *testing.T) {
	g, _ := applicationFixture(t)
	for _, mode := range []string{"detection", "disabled"} {
		c := g.Config()
		c.Applications[1].Policy.Mode = mode
		c.Applications[1].Policy.PathAccessRules = []PathAccessRule{
			{ID: "private-review", Match: "exact", Path: "/review", Method: "*", Action: pathDenyLog},
		}
		if _, err := g.Apply(c, false); err != nil {
			t.Fatal(err)
		}
		if w := applicationRequest(g, "portal.test", "/review", ""); w.Code != http.StatusForbidden {
			t.Fatalf("mode %s: got %d", mode, w.Code)
		}
	}
}

func TestPathAccessValidationAndClientTrust(t *testing.T) {
	c := Defaults()
	rule := PathAccessRule{ID: "allow-review", Match: "prefix", Path: "/review", Method: "*", SourceCIDR: "2001:db8::/32", Action: pathAllowLog}
	c.PathAccessRules = []PathAccessRule{rule}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Config
	if err := json.Unmarshal(data, &decoded); err != nil || len(decoded.PathAccessRules) != 1 || decoded.PathAccessRules[0] != rule {
		t.Fatalf("legacy policy round-trip: %+v, %v", decoded, err)
	}
	for _, change := range []func(*PathAccessRule){
		func(r *PathAccessRule) { r.ID = "" },
		func(r *PathAccessRule) { r.Path = "/review/" },
		func(r *PathAccessRule) { r.Method = "get" },
		func(r *PathAccessRule) { r.Action = "permit" },
		func(r *PathAccessRule) { r.SourceCIDR = "192.0.2.7/24" },
	} {
		invalid := rule
		change(&invalid)
		if err := validatePathAccessRules([]PathAccessRule{invalid}); err == nil {
			t.Errorf("accepted invalid rule %+v", invalid)
		}
	}
	if err := validatePathAccessRules([]PathAccessRule{rule, rule}); err == nil {
		t.Error("accepted duplicate rule ID")
	}
	r := httptest.NewRequest("GET", "/review", nil)
	rules := compilePathAccessRules(c.PathAccessRules)
	identity := clientIdentity{IP: "2001:db8::2", KnownIP: true, TrustedPeer: true}
	if got, _, _ := matchPathAccess(rules, r, identity); got.ID != "" {
		t.Fatal("proxy peer IP matched a client source rule without forwarding")
	}
	identity.Forwarded = true
	if got, _, _ := matchPathAccess(rules, r, identity); got.ID != rule.ID {
		t.Fatal("verified forwarded client did not match")
	}
	r.URL.Path = "/review//reports"
	if _, got, _ := matchPathAccess(rules, r, identity); got != http.StatusBadRequest {
		t.Fatalf("noncanonical request returned decision %d", got)
	}
	if _, got, _ := matchPathAccess(nil, r, identity); got != 0 {
		t.Fatalf("application without rules changed path behavior: %d", got)
	}
}
