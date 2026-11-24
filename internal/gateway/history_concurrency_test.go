package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pauseHistoryAtAncestor(t *testing.T, g *Gateway) (<-chan struct{}, chan<- struct{}) {
	t.Helper()
	started := make(chan struct{})
	release := make(chan struct{})
	g.historyRead = func(path string) ([]byte, error) {
		data, e := readHistoryBytes(path)
		if filepath.Base(path) == "00000000000000000001.json" {
			close(started)
			<-release
		}
		return data, e
	}
	return started, release
}
func TestHistoryConcurrentApplyRetainsPinnedView(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		t.Run(fmt.Sprint(rollback), func(t *testing.T) {
			g, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("healthy")) })
			c := g.Config()
			c.Name = "Second"
			c, e := g.Apply(c, false)
			if e != nil {
				t.Fatal(e)
			}
			started, release := pauseHistoryAtAncestor(t, g)
			done := make(chan error, 1)
			var history []Revision
			go func() {
				if rollback {
					_, e := g.Rollback(c.Revision, 1, "test", "Concurrent rollback")
					done <- e
				} else {
					var e error
					history, e = g.History()
					done <- e
				}
			}()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("scan did not reach ancestor")
			}
			if !g.update.TryLock() {
				close(release)
				<-done
				t.Fatal("ancestor scan retained mutation lock")
			}
			g.update.Unlock()
			if _, e := g.History(); !errors.Is(e, errHistoryBusy) {
				close(release)
				<-done
				t.Fatal("parallel full scan was not bounded", e)
			}
			if _, e := g.Snapshot(1); !errors.Is(e, errHistoryBusy) {
				close(release)
				<-done
				t.Fatal("parallel snapshot scan admitted", e)
			}
			next := g.Config()
			next.Name = "Concurrent third"
			next, e = g.Apply(next, false)
			if e != nil {
				close(release)
				<-done
				t.Fatal(e)
			}
			close(release)
			e = <-done
			if rollback {
				if e == nil || !strings.Contains(e.Error(), "configuration changed") {
					t.Fatal("stale rollback overwrote concurrent change", e)
				}
			} else if e != nil || len(history) != 2 || history[0].Revision != c.Revision {
				t.Fatal("read was not pinned", history, e)
			}
			if g.Config().Revision != next.Revision || g.Config().Name != "Concurrent third" {
				t.Fatal("concurrent policy lost")
			}
		})
	}
}
func TestHistoryVerificationDetectsUncertaintyDuringRead(t *testing.T) {
	g, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("healthy")) })
	c := g.Config()
	c.Name = "Second"
	if _, e := g.Apply(c, false); e != nil {
		t.Fatal(e)
	}
	started, release := pauseHistoryAtAncestor(t, g)
	done := make(chan error, 1)
	go func() { _, e := g.History(); done <- e }()
	<-started
	g.writePolicy = uncertainWriter
	c = g.Config()
	c.Name = "Uncertain third"
	_, e := g.Apply(c, false)
	if !errors.Is(e, ErrPolicyPublicationUncertain) {
		close(release)
		<-done
		t.Fatal(e)
	}
	close(release)
	if e = <-done; !errors.Is(e, ErrPolicyPublicationUncertain) {
		t.Fatal("read hid concurrent uncertainty", e)
	}
}
func TestHistoryStreamingStillVerifiesEveryAncestor(t *testing.T) {
	for _, failure := range []string{"corrupt-ancestor", "missing-ancestor", "oversized", "rewritten-active", "bad-parent", "symlink"} {
		t.Run(failure, func(t *testing.T) {
			g := historyScaleFixture(t, 3)
			path := g.snapshotPath(1)
			switch failure {
			case "missing-ancestor":
				os.Remove(path)
			case "oversized":
				os.WriteFile(path, []byte(strings.Repeat("x", (256<<10)+1)), 0600)
			case "corrupt-ancestor":
				os.WriteFile(path, []byte("corrupt"), 0600)
			case "symlink":
				target := filepath.Join(t.TempDir(), "outside.json")
				os.Rename(path, target)
				if e := os.Symlink(target, path); e != nil {
					t.Skip("symlink unavailable")
				}
			case "bad-parent", "rewritten-active":
				path = g.snapshotPath(3)
				data, _ := os.ReadFile(path)
				var s PolicySnapshot
				json.Unmarshal(data, &s)
				if failure == "bad-parent" {
					s.Parent = 3
				} else {
					s.Config.Name = "Rewritten"
					s.SHA256 = policyDigest(s.Config)
				}
				data, _ = json.Marshal(s)
				os.WriteFile(path, data, 0600)
			}
			if _, e := g.History(); e == nil {
				t.Fatal("corrupt history accepted")
			}
			if _, e := g.Snapshot(3); e == nil {
				t.Fatal("selected snapshot bypassed ancestor verification")
			}
		})
	}
}
func TestHistoryBusyHTTPAndUncertaintyPrecedence(t *testing.T) {
	g, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("healthy")) })
	admin := NewAdmin(g, strings.Repeat("t", 64))
	g.historyScan.Lock()
	defer g.historyScan.Unlock()
	for _, path := range []string{"/api/v1/config/history", "/api/v1/config/history/1"} {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer "+strings.Repeat("t", 64))
		w := httptest.NewRecorder()
		admin.ServeHTTP(w, r)
		if w.Code != 409 {
			t.Fatal("busy history response", path, w.Code)
		}
	}
	g.policyUncertain.Store(true)
	w := httptest.NewRecorder()
	policyProblem(w, fmt.Errorf("%w: open /configuration changed/in progress", ErrPolicyPublicationUncertain))
	if w.Code != 503 {
		t.Fatal("incidental error text overrode typed uncertainty", w.Code)
	}
	if _, e := g.History(); !errors.Is(e, ErrPolicyPublicationUncertain) {
		t.Fatal("busy reader hid known uncertainty", e)
	}
}
