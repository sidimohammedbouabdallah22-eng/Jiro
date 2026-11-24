package gateway

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func uncertainWriter(path string, c Config) error {
	return persistWithPublish(path, c, func(from, to string) error {
		return publishPolicyWith(from, to, os.Rename, func(string) error { return errors.New("injected parent sync failure") })
	})
}
func TestPolicyDirectorySyncFailureKeepsOldRuntimeAndFencesChanges(t *testing.T) {
	g, path := fixture(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("healthy")) })
	original := g.Config()
	before, _ := os.ReadFile(path + ".accounts.json")
	g.writePolicy = uncertainWriter
	c := original
	c.Mode = "disabled"
	if _, e := g.Apply(c, false); !errors.Is(e, ErrPolicyPublicationUncertain) {
		t.Fatal("uncertain write was not explicit", e)
	}
	if g.Config().Revision != original.Revision || g.Config().Mode != original.Mode {
		t.Fatal("unconfirmed runtime was activated")
	}
	disk, e := load(path)
	if e != nil || disk.Revision != original.Revision+1 || disk.Mode != "disabled" {
		t.Fatal("visible file not observed", disk, e)
	}
	health := g.Health()
	if !health.Ready || health.Healthy || health.Checks["policy_publication_confirmed"] {
		t.Fatal("uncertainty hidden or inspection withdrawn", health)
	}
	if w := request(g, "GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", "", ""); w.Code != 403 {
		t.Fatal("previous runtime stopped inspecting", w.Code)
	}
	for _, validate := range []bool{false, true} {
		if _, e = g.Apply(original, validate); !errors.Is(e, ErrPolicyPublicationUncertain) {
			t.Fatal("mutation/validation accepted after uncertainty", e)
		}
	}
	if _, e = g.Rollback(original.Revision, original.Revision, "test", "Retry"); !errors.Is(e, ErrPolicyPublicationUncertain) {
		t.Fatal("rollback accepted", e)
	}
	if _, e = g.History(); !errors.Is(e, ErrPolicyPublicationUncertain) {
		t.Fatal("history claimed confirmed", e)
	}
	if _, e = g.Snapshot(disk.Revision); !errors.Is(e, ErrPolicyPublicationUncertain) {
		t.Fatal("snapshot claimed confirmed", e)
	}
	admin := NewAdmin(g, strings.Repeat("t", 64))
	for _, route := range []string{"/api/v1/config/history", "/api/v1/config/history/2"} {
		r := httptest.NewRequest("GET", route, nil)
		r.Header.Set("Authorization", "Bearer "+strings.Repeat("t", 64))
		w := httptest.NewRecorder()
		admin.ServeHTTP(w, r)
		if w.Code != 503 {
			t.Fatal("history did not explain restart requirement", route, w.Code)
		}
	}
	records, e := g.audit.Query(0, 10)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, r := range records {
		if r.Operation == "policy.activate" && r.Outcome == "uncertain" {
			found = true
		}
	}
	if !found || g.audit.Status().PendingIntents != 0 {
		t.Fatal("uncertain outcome missing or reservation leaked")
	}
	after, _ := os.ReadFile(path + ".accounts.json")
	if !bytes.Equal(before, after) {
		t.Fatal("publication changed accounts")
	}
	g.Close(context.Background())
	restarted, e := New(path)
	if e != nil {
		t.Fatal(e)
	}
	defer restarted.Close(context.Background())
	if restarted.Config().Revision != disk.Revision || !restarted.Health().Checks["policy_publication_confirmed"] {
		t.Fatal("restart did not reconcile visible revision")
	}
	history, e := restarted.History()
	if e != nil || len(history) != 2 {
		t.Fatal("restart lost complete chain", history, e)
	}
	next := restarted.Config()
	next.Mode = "enforcing"
	if _, e = restarted.Apply(next, false); e != nil {
		t.Fatal("verified restart could not advance", e)
	}
}

func TestPolicySnapshotDirectorySyncFailureNeverCommitsActive(t *testing.T) {
	g, path := fixture(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("healthy")) })
	original := g.Config()
	before, _ := os.ReadFile(path)
	real := g.syncPolicyDir
	g.syncPolicyDir = func(string) error { return errors.New("injected history directory sync failure") }
	c := original
	c.Mode = "disabled"
	if _, e := g.Apply(c, false); e == nil || errors.Is(e, ErrPolicyPublicationUncertain) {
		t.Fatal("snapshot failure misclassified", e)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) || g.Config().Revision != original.Revision || g.policyUncertain.Load() {
		t.Fatal("pre-commit failure changed live state")
	}
	if _, e := g.Snapshot(original.Revision + 1); e == nil {
		t.Fatal("orphan exposed")
	}
	g.syncPolicyDir = real
	next, e := g.Apply(c, false)
	if e != nil || next.Revision != original.Revision+2 {
		t.Fatal("orphan reused or retry refused", next, e)
	}
}

func TestPolicyPublishOrdersRenameBeforeParentSync(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "policy.json")
	c := Defaults()
	calls := []string{}
	err := persistWithPublish(path, c, func(from, to string) error {
		return publishPolicyWith(from, to, func(a, b string) error { calls = append(calls, "rename"); return os.Rename(a, b) }, func(dir string) error {
			calls = append(calls, "parent-sync")
			if dir != root {
				t.Fatal("wrong parent")
			}
			if _, e := load(path); e != nil {
				t.Fatal("sync preceded visible policy", e)
			}
			return nil
		})
	})
	if err != nil || strings.Join(calls, ",") != "rename,parent-sync" {
		t.Fatal("publication ordering", calls, err)
	}
}

func TestPolicyDurabilityCrashHelper(t *testing.T) {
	if os.Getenv("JIRO_POLICY_CRASH_CHILD") != "1" {
		return
	}
	path := os.Getenv("JIRO_POLICY_CRASH_PATH")
	phase := os.Getenv("JIRO_POLICY_CRASH_PHASE")
	g, e := New(path)
	if e != nil {
		t.Fatal(e)
	}
	if phase == "snapshot-synced" {
		g.syncPolicyDir = func(p string) error {
			if e := syncPolicyDirectory(p); e != nil {
				return e
			}
			os.Exit(79)
			return nil
		}
	} else {
		g.writePolicy = func(p string, c Config) error {
			return persistWithPublish(p, c, func(from, to string) error {
				if phase == "before-rename" {
					os.Exit(79)
				}
				if e := os.Rename(from, to); e != nil {
					return e
				}
				if phase == "after-rename" {
					os.Exit(79)
				}
				if e := syncPolicyDirectory(filepath.Dir(to)); e != nil {
					return e
				}
				os.Exit(79)
				return nil
			})
		}
	}
	c := g.Config()
	c.Name = "Crash candidate"
	if _, e = g.Apply(c, false); e != nil {
		t.Fatal(e)
	}
	t.Fatal("phase not reached")
}
func TestPolicyPublicationProcessExitReconcilesCommittedChain(t *testing.T) {
	for _, phase := range []string{"snapshot-synced", "before-rename", "after-rename", "parent-synced"} {
		t.Run(phase, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "policy.json")
			g, e := New(path)
			if e != nil {
				t.Fatal(e)
			}
			g.Close(context.Background())
			command := exec.Command(os.Args[0], "-test.run=^TestPolicyDurabilityCrashHelper$")
			command.Env = append(os.Environ(), "JIRO_POLICY_CRASH_CHILD=1", "JIRO_POLICY_CRASH_PATH="+path, "JIRO_POLICY_CRASH_PHASE="+phase)
			data, e := command.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(e, &exit) || exit.ExitCode() != 79 {
				t.Fatalf("child phase: %s %v", data, e)
			}
			if admin := os.Getenv("OPENWAF_PUBLICATION_ADMIN"); admin != "" {
				if info, e := os.Stat(path + ".events.db-journal"); e == nil && info.Size() > 0 {
					data, e := exec.Command(admin, "backup", "-config", path, "-out", filepath.Join(t.TempDir(), "unrecovered")).CombinedOutput()
					if e == nil || !bytes.Contains(data, []byte("sidecar")) {
						t.Fatalf("unrecovered store was not refused: %s %v", data, e)
					}
				}
			}
			// Recovery must replay the crashed database before a cold checkpoint.
			recovered, e := New(path)
			if e != nil {
				t.Fatal(e)
			}
			recovered.Close(context.Background())
			if admin := os.Getenv("OPENWAF_PUBLICATION_ADMIN"); admin != "" {
				checkpoint := filepath.Join(t.TempDir(), "checkpoint")
				invoke := func(args ...string) {
					t.Helper()
					data, e := exec.Command(admin, args...).CombinedOutput()
					if e != nil {
						t.Fatalf("post-exit recovery CLI failed: %s %v", data, e)
					}
				}
				invoke("backup", "-config", path, "-out", checkpoint)
				invoke("verify", "-backup", checkpoint)
				invoke("restore", "-backup", checkpoint, "-out", filepath.Join(t.TempDir(), "restored"))
				if candidate := os.Getenv("OPENWAF_PUBLICATION_CANDIDATE"); candidate != "" {
					invoke("upgrade-check", "-backup", checkpoint, "-candidate", candidate)
				}
			}
			restarted, e := New(path)
			if e != nil {
				t.Fatal(e)
			}
			defer restarted.Close(context.Background())
			expected := uint64(1)
			if phase == "after-rename" || phase == "parent-synced" {
				expected = 2
			}
			if restarted.Config().Revision != expected {
				t.Fatal("wrong restart commit", restarted.Config().Revision, expected)
			}
			history, e := restarted.History()
			if e != nil || len(history) != int(expected) {
				t.Fatal("invalid committed chain", history, e)
			}
			if expected == 1 {
				if _, e = restarted.Snapshot(2); e == nil {
					t.Fatal("orphan returned as committed")
				}
			}
			config := restarted.Config()
			config.Name = "After crash recovery"
			next, e := restarted.Apply(config, false)
			if e != nil || next.Revision != 3 {
				t.Fatal("retry did not reserve crash revision", next, e)
			}
			records, e := restarted.audit.Query(0, 20)
			if e != nil {
				t.Fatal(e)
			}
			for _, r := range records {
				if r.Operation == "policy.activate" && r.Revision == 2 && r.Outcome == "success" {
					t.Fatal("killed operation falsely acknowledged")
				}
			}
		})
	}
}

func TestPolicyNewDirectorySyncStopsAtExistingParent(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "a", "b")
	calls := []string{}
	if e := ensurePolicyDirectory(target, func(p string) error { calls = append(calls, p); return nil }); e != nil {
		t.Fatal(e)
	}
	expected := []string{target, filepath.Dir(target), root}
	if strings.Join(calls, "|") != strings.Join(expected, "|") {
		t.Fatal("wrong directory durability boundary", calls)
	}
	calls = nil
	if e := ensurePolicyDirectory(target, func(p string) error { calls = append(calls, p); return nil }); e != nil || len(calls) != 0 {
		t.Fatal("existing traversal-only ancestors unnecessarily opened", calls, e)
	}
}
func TestPolicyRenameFailureDoesNotClaimVisiblePublication(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "policy.json")
	original := Defaults()
	if e := persist(path, original); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(path)
	synced := false
	next := original
	next.Revision++
	e := persistWithPublish(path, next, func(a, b string) error {
		return publishPolicyWith(a, b, func(string, string) error { return errors.New("injected rename refusal") }, func(string) error { synced = true; return nil })
	})
	after, _ := os.ReadFile(path)
	if e == nil || errors.Is(e, ErrPolicyPublicationUncertain) || synced || !bytes.Equal(before, after) {
		t.Fatal("ordinary rename failure misclassified", e, synced)
	}
}
