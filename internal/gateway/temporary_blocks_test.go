package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/eventstore"
)

func TestTemporaryBlockSharedAddressAndRelease(t *testing.T) {
	g, _ := applicationFixture(t)
	const token = "temporary-block-administrator"
	admin := NewAdmin(g, token)
	const shared = "192.0.2.30"
	hit := func(app, path, ip, user string, status int) {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		r.Host, r.RemoteAddr = app+".test", ip+":4321"
		r.AddCookie(&http.Cookie{Name: "fixture_session", Value: user})
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s (%s): got %d, want %d: %s", app, path, user, w.Code, status, w.Body.String())
		}
	}
	hit("shop", "/shop-only", shared, "seed", 403)
	if err := g.FlushEvents(context.Background()); err != nil {
		t.Fatal(err)
	}
	page, err := g.QueryEvents(context.Background(), eventstore.Query{Application: "shop", Limit: 1})
	if err != nil || len(page.Items) != 1 || !page.Items[0].ClientIPVerified {
		t.Fatalf("missing verified event: %+v, %v", page, err)
	}
	trigger := page.Items[0]
	request := map[string]any{"application_id": "shop", "trigger_sequence": trigger.Sequence, "minutes": 5,
		"reason": "Review a fixture match", "confirm_shared_ip": false}
	call := func(method, resource string, body any, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := securityCall(admin, method, "/api/v1/temporary-blocks"+resource, body, token, nil)
		if w.Code != status {
			t.Fatalf("%s %s: got %d, want %d: %s", method, resource, w.Code, status, w.Body.String())
		}
		return w
	}
	call("POST", "/create", request, 400)
	request["confirm_shared_ip"] = true
	request["application_id"] = "portal"
	call("POST", "/create", request, 404)
	request["application_id"] = "shop"
	create := func() temporaryBlock {
		var block temporaryBlock
		w := call("POST", "/create", request, 201)
		if err := json.Unmarshal(w.Body.Bytes(), &block); err != nil || block.ID == "" || block.IP != shared ||
			block.TriggerID != trigger.ID || !time.Now().Before(block.ExpiresAt) || block.ApplicationID != "shop" {
			t.Fatalf("wrong block: %+v, %v", block, err)
		}
		return block
	}
	block := create()
	call("POST", "/create", request, 409)
	for _, user := range []string{"first", "second"} {
		hit("shop", "/reports", shared, user, 403)
	}
	hit("shop", "/reports", "192.0.2.31", "first", 200)
	hit("portal", "/reports", shared, "second", 200)
	if err := g.FlushEvents(context.Background()); err != nil {
		t.Fatal(err)
	}
	page, err = g.QueryEvents(context.Background(), eventstore.Query{Search: block.ID, Application: "shop"})
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("missing durable block events: %+v, %v", page, err)
	}
	for _, event := range page.Items {
		if event.UpstreamAttempted || event.TemporaryBlockTrigger != trigger.ID || event.Status != 403 {
			t.Fatalf("invalid block event %+v", event)
		}
	}
	release := map[string]any{"id": block.ID, "application_id": "portal", "reason": "Complete fixture review"}
	call("POST", "/release", release, 404)
	release["application_id"] = "shop"
	call("POST", "/release", release, 200)
	hit("shop", "/reports", shared, "first", 200)
	other := create()
	if other.ID == block.ID {
		t.Fatal("block identity was reused")
	}
	call("POST", "/release", release, 404)
	hit("shop", "/reports", shared, "second", 403)
	c := g.Config()
	c.Applications[0].Name = "Renamed shop"
	if _, err := g.Apply(c, false); err != nil {
		t.Fatal(err)
	}
	hit("shop", "/reports", shared, "first", 200)
	call("POST", "/create", request, 409)
	if actual := strings.TrimSpace(call("GET", "", nil, 200).Body.String()); actual != "[]" {
		t.Fatalf("blocks survived activation: %s", actual)
	}
	journal := securityCall(admin, "GET", "/api/v1/audit?limit=100", nil, token, nil).Body.String()
	for _, operation := range []string{"temporary_block.create", "temporary_block.release"} {
		if !strings.Contains(journal, `"operation":"`+operation+`"`) {
			t.Fatalf("missing audit operation %s", operation)
		}
	}
}

func TestTemporaryBlockExpiryAndRole(t *testing.T) {
	ip := netip.MustParseAddr("2001:db8::4")
	deadline := time.Now()
	table := temporaryBlockTable{items: map[netip.Addr]temporaryBlock{ip: {ID: "example", ExpiresAt: deadline}}}
	if table.match(ip, deadline.Add(-time.Nanosecond)).ID != "example" || table.match(ip, deadline).ID != "" {
		t.Fatal("expiry boundary is incorrect")
	}
	for _, role := range []string{"viewer", "operator", "automation"} {
		if principalAllows(principal{Role: role, Automation: "scoped", Scopes: []string{"policy:write"}},
			"POST", "/api/v1/temporary-blocks/create") || roleAllows(role, "POST", "/api/v1/temporary-blocks/release") {
			t.Fatalf("role %s can mutate temporary blocks", role)
		}
	}
}
