package operations

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/eventcollector"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/eventstore"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/gateway"
)

func TestNotificationOutageAndQueueRecovery(t *testing.T) {
	ctx := context.Background()
	ingestToken := strings.Repeat("i", 48)
	destinationToken := strings.Repeat("d", 48)
	type delivery struct {
		ID  string
		Key string
	}
	var failing atomic.Bool
	failing.Store(true)
	failures := make(chan string, 16)
	deliveries := make(chan delivery, 16)
	var redirected atomic.Bool
	var firstAttempt atomic.Bool
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Store(true)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer trap.Close()
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+destinationToken {
			t.Error("destination received wrong credentials")
		}
		var m map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		var id string
		_ = json.Unmarshal(m["id"], &id)
		if digest, err := hex.DecodeString(id); err != nil || len(digest) != 32 {
			t.Errorf("expected an opaque notice ID, got %q", id)
		}
		if len(m) != 4 || string(m["action"]) != `"blocked"` || string(m["schema_version"]) != "1" || string(m["occurrences"]) != "1" {
			t.Errorf("unexpected notification fields: %v", m)
		}
		if failing.Load() {
			select {
			case failures <- id:
			default:
			}
			if firstAttempt.CompareAndSwap(false, true) {
				w.Header().Set("Location", trap.URL)
				w.WriteHeader(http.StatusTemporaryRedirect)
			} else {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			return
		}
		deliveries <- delivery{id, r.Header.Get("Idempotency-Key")}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer destination.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	root := t.TempDir()
	paths := Paths{Policy: filepath.Join(root, "policy.json"), Events: filepath.Join(root, "events.db"), Collector: filepath.Join(root, "collector.db")}
	policy := gateway.Defaults()
	policy.Upstream = upstream.URL
	policy.PathAccessRules = []gateway.PathAccessRule{{ID: "fixture", Match: "exact", Path: "/fixture-private", Method: "*", Action: "deny_log"}}
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Policy, raw, 0600); err != nil {
		t.Fatal(err)
	}
	opts := eventcollector.Options{Path: paths.Collector, Token: ingestToken}
	legacy, err := eventcollector.Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	opts.Notifications = eventcollector.NotificationOptions{URL: destination.URL, Token: destinationToken, MaxPending: 2}
	open := func(o eventcollector.Options) *eventcollector.Collector {
		t.Helper()
		c, err := eventcollector.Open(o)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	collector := open(opts)
	receiver := httptest.NewServer(collector)
	defer receiver.Close()
	g, err := gateway.NewWithOptions(paths.Policy, gateway.Options{EventStore: eventstore.Options{Path: paths.Events,
		Export: eventstore.ExportOptions{URL: receiver.URL + "/v1/events", Token: ingestToken}}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close(ctx)
	traffic := func(path string, expected int) {
		t.Helper()
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test"+path, nil))
		if w.Code != expected {
			t.Fatalf("%s returned %d, want %d", path, w.Code, expected)
		}
	}
	for range 6 {
		traffic("/fixture-private", 403)
	}
	readStatus := func(c *eventcollector.Collector, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/v1/notifications/status", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		return w
	}
	wait := func(c *eventcollector.Collector, predicate func(eventcollector.NotificationStatus) bool) eventcollector.NotificationStatus {
		t.Helper()
		var last eventcollector.NotificationStatus
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			w := readStatus(c, ingestToken)
			if w.Code == 200 && json.Unmarshal(w.Body.Bytes(), &last) == nil && predicate(last) {
				return last
			}
		}
		t.Fatalf("notification status did not converge: %+v", last)
		return last
	}
	if w := readStatus(collector, destinationToken); w.Code != http.StatusUnauthorized {
		t.Fatal("destination token can read inbound collector status")
	}
	full := wait(collector, func(s eventcollector.NotificationStatus) bool {
		return s.Pending == 2 && s.Skipped == 4 && strings.Contains(s.LastError, "HTTP 503")
	})
	if full.Delivered != 0 || redirected.Load() {
		t.Fatalf("failed endpoint was acknowledged or credentials followed a redirect: %+v", full)
	}
	var retryID string
	select {
	case retryID = <-failures:
	default:
		t.Fatal("no attempted delivery recorded")
	}
	for range 40 {
		traffic("/public", 200)
	}
	for deadline := time.Now().Add(5 * time.Second); g.StorageStatus().Export.Acked < 6 && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	if status := g.StorageStatus().Export; status.Acked != 6 || status.Failures != 0 {
		t.Fatalf("notification outage impaired acknowledged export: %+v", status)
	}

	g.Close(ctx)
	receiver.Close()
	if err := collector.Close(); err != nil {
		t.Fatal(err)
	}
	redirectedOpts := opts
	redirectedOpts.Notifications.URL = trap.URL
	if unexpected, err := eventcollector.Open(redirectedOpts); err == nil {
		unexpected.Close()
		t.Fatal("pending notices were allowed to change destination")
	}
	paused := opts
	paused.Notifications = eventcollector.NotificationOptions{}
	c := open(paused)
	wait(c, func(s eventcollector.NotificationStatus) bool { return s.Paused && s.Pending == 2 && s.Skipped == 4 })
	c.Close()
	archive := filepath.Join(root, "checkpoint")
	manifest, err := Backup(ctx, BackupOptions{Paths: paths, Destination: archive})
	if err != nil {
		t.Fatal(err)
	}
	if manifest.State.Collector.Schema != 2 || manifest.State.Collector.NotificationDigest == "" {
		t.Fatal("collector backup did not record the notification state")
	}
	old := CurrentCapabilities()
	old.CollectorMax = 1
	if err := supports(manifest.State, old); err == nil {
		t.Fatal("upgrade check accepted a collector reader without schema 2 support")
	}
	restored := filepath.Join(root, "restored")
	if _, err := Restore(ctx, archive, restored); err != nil {
		t.Fatal(err)
	}
	opts.Path = pathsUnder(restored, manifest.Paths).Collector
	failing.Store(false)
	c = open(opts)
	wait(c, func(s eventcollector.NotificationStatus) bool {
		return s.Pending == 0 && s.Delivered == 2 && s.Skipped == 4
	})
	first, second := <-deliveries, <-deliveries
	if first.ID != retryID || first.Key != first.ID || second.Key != second.ID || first.ID == second.ID {
		t.Fatalf("restored notices had unstable or duplicate idempotency keys: %v %v", first, second)
	}
	totals, err := c.Totals(ctx)
	if err != nil || totals.Records != 6 || totals.Occurrences != 6 {
		t.Fatalf("collector lost original events under saturation: %+v %v", totals, err)
	}
}
