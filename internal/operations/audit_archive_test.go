package operations

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gofrs/flock"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/accounts"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/adminaudit"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/eventcollector"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/eventstore"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/gateway"
)

func logicalArchiveIO() archiveIO {
	d := realArchiveIO()
	if runtime.GOOS != "linux" {
		d.syncDir = func(string) error { return nil }
		d.owner = func(f *os.File, info os.FileInfo) error { return nil }
		d.leaseOwner = func(*os.File, os.FileInfo) error { return nil }
	}
	return d
}
func archiveFixture(t *testing.T) (string, string, string) {
	t.Helper()
	root := t.TempDir()
	p := filepath.Join(root, "policy.json")
	if e := os.WriteFile(p, []byte(`{"fixture":true}`), 0600); e != nil {
		t.Fatal(e)
	}
	path := p + ".audit.jsonl"
	j, e := adminaudit.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 35; i++ {
		if _, e = j.Append(adminaudit.Record{Operation: "test.activity", Actor: "operator", Outcome: "success"}); e != nil {
			t.Fatal(e)
		}
	}
	if e = j.Close(); e != nil {
		t.Fatal(e)
	}
	return p, path, filepath.Join(root, "archive")
}
func archiveReceiver(t *testing.T) (*eventcollector.Collector, *httptest.Server, eventstore.ExportOptions) {
	t.Helper()
	token := strings.Repeat("r", 64)
	c, e := eventcollector.Open(eventcollector.Options{Path: filepath.Join(t.TempDir(), "receiver.db"), Token: token, MaxBytes: 256 << 20})
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewServer(c)
	t.Cleanup(func() { server.Close(); c.Close() })
	return c, server, eventstore.ExportOptions{URL: server.URL + "/v1/events", Token: token, RetryMin: time.Millisecond, RetryMax: 5 * time.Millisecond}
}
func TestAuditArchivePreservesBytesAndResumesGrowingSuccessor(t *testing.T) {
	p, path, out := archiveFixture(t)
	c, _, options := archiveReceiver(t)
	ctx := context.Background()
	original, _ := os.ReadFile(path)
	report, e := archiveAudit(ctx, p, path, out, options, logicalArchiveIO())
	if e != nil || !report.Durable || !report.ActiveReplaced {
		t.Fatalf("archive: %+v %v", report, e)
	}
	old, _ := os.ReadFile(filepath.Join(out, "journal.jsonl"))
	if !bytes.Equal(original, old) {
		t.Fatal("archival changed old bytes")
	}
	first, _ := auditFirst(path)
	if first.Resource != report.Manifest.Metadata.LastHash || first.Correlation != report.Manifest.ID {
		t.Fatal("lost predecessor link")
	}
	j, e := adminaudit.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	if j.Status().CapacityWarning {
		t.Fatal("new journal still warns")
	}
	j.Append(adminaudit.Record{Operation: "account.revoke", Actor: "operator", Outcome: "success"})
	j.Close()
	after, _ := os.ReadFile(path)
	report, e = archiveAudit(ctx, p, path, out, options, logicalArchiveIO())
	if e != nil || !report.AlreadyActive || !report.Durable {
		t.Fatalf("retry: %+v %v", report, e)
	}
	final, _ := os.ReadFile(path)
	if !bytes.Equal(after, final) {
		t.Fatal("retry discarded new mutations")
	}
	totals, e := c.SourceTotals(ctx, report.Manifest.SourceID)
	if e != nil || totals.Records != 35 {
		t.Fatal("wrong receipt totals", totals, e)
	}
	for i := 0; i < 2; i++ {
		status, e := ReplayAudit(ctx, filepath.Join(out, "journal.jsonl"), options)
		if e != nil || status.Acknowledged != 35 {
			t.Fatal("retained replay", status, e)
		}
	}
	totals, e = c.SourceTotals(ctx, report.Manifest.SourceID)
	if e != nil || totals.Records != 35 {
		t.Fatal("replay inflated receipts", totals, e)
	}
}
func sameArchiveTestDirectory(first, second string) bool {
	a, errA := os.Stat(first)
	b, errB := os.Stat(second)
	return errA == nil && errB == nil && os.SameFile(a, b)
}

func TestAuditArchiveFailuresLeaveOriginalAndRequireFreshAcknowledgement(t *testing.T) {
	for _, failure := range []string{"receiver-outage", "partial-ack", "source-live", "policy-live", "wrong-destination", "directory-sync", "archive-parent-sync", "ownership", "publish-visible-error", "replace-failed", "replace-visible-error", "active-sync"} {
		t.Run(failure, func(t *testing.T) {
			p, path, out := archiveFixture(t)
			_, _, options := archiveReceiver(t)
			original, _ := os.ReadFile(path)
			disk := logicalArchiveIO()
			ctx := context.Background()
			var stop func()
			switch failure {
			case "receiver-outage", "partial-ack":
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if failure == "receiver-outage" {
						w.WriteHeader(503)
					} else {
						w.Header().Set("Content-Type", "application/json")
						w.Write([]byte(`{"schema_version":1}`))
					}
				}))
				defer s.Close()
				options.URL = s.URL + "/v1/events"
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 80*time.Millisecond)
				defer cancel()
			case "source-live":
				j, e := adminaudit.Open(path)
				if e != nil {
					t.Fatal(e)
				}
				stop = func() { j.Close() }
			case "policy-live":
				l := flock.New(p + ".lock")
				ok, e := l.TryLock()
				if e != nil || !ok {
					t.Fatal(e)
				}
				stop = func() { l.Close() }
			case "wrong-destination":
				j, _ := adminaudit.Open(path)
				sum := sha256.Sum256([]byte("http://127.0.0.1:1/v1/events"))
				j.Append(adminaudit.Record{Operation: "audit.export.bound", Actor: "service", Outcome: "success", Resource: hex.EncodeToString(sum[:])})
				j.Close()
				original, _ = os.ReadFile(path)
			case "directory-sync":
				disk.syncDir = func(string) error { return errors.New("injected sync failure") }
			case "ownership":
				disk.owner = func(*os.File, os.FileInfo) error { return errors.New("injected owner failure") }
			case "publish-visible-error":
				disk.publish = func(a, b string) error {
					if e := publishDirectory(a, b); e != nil {
						return e
					}
					return errors.New("injected error after archive visibility")
				}
			case "archive-parent-sync":
				originalSync := disk.syncDir
				disk.syncDir = func(pth string) error {
					if sameArchiveTestDirectory(pth, filepath.Dir(out)) {
						if _, e := os.Stat(out); e == nil {
							return errors.New("injected archive parent sync failure")
						}
					}
					return originalSync(pth)
				}
			case "replace-failed":
				disk.replace = func(string, string) error { return errors.New("injected rename failure") }
			case "replace-visible-error":
				disk.replace = func(a, b string) error {
					if e := os.Rename(a, b); e != nil {
						return e
					}
					return errors.New("injected error after visible rename")
				}
			case "active-sync":
				originalSync := disk.syncDir
				disk.syncDir = func(pth string) error {
					if sameArchiveTestDirectory(pth, filepath.Dir(path)) {
						if _, e := os.Stat(out); e == nil {
							first, _ := auditFirst(path)
							if first.Operation == "audit.archive.continued" {
								return errors.New("injected active directory sync failure")
							}
						}
					}
					return originalSync(pth)
				}
			}
			report, e := archiveAudit(ctx, p, path, out, options, disk)
			if stop != nil {
				stop()
			}
			if e == nil {
				t.Fatal("failure accepted")
			}
			if failure == "active-sync" || failure == "replace-visible-error" {
				if !errors.Is(e, ErrArchiveUncertain) {
					t.Fatalf("visible publication returned ordinary error: %v", e)
				}
				if report.Durable {
					t.Fatal("uncertain publication claimed durable")
				}
				// Retry must preserve any records already appended after visibility.
				j, e := adminaudit.Open(path)
				if e != nil {
					t.Fatal(e)
				}
				j.Append(adminaudit.Record{Operation: "credential.revoke", Actor: "operator", Outcome: "success"})
				j.Close()
				beforeRetry, _ := os.ReadFile(path)
				report, e = archiveAudit(context.Background(), p, path, out, options, logicalArchiveIO())
				if e != nil || !report.AlreadyActive {
					t.Fatalf("uncertain retry: %+v %v", report, e)
				}
				after, _ := os.ReadFile(path)
				if !bytes.Equal(beforeRetry, after) {
					t.Fatal("retry rewound active suffix")
				}
			} else {
				after, _ := os.ReadFile(path)
				if !bytes.Equal(original, after) {
					t.Fatal("failed preparation changed active journal")
				}
			}
		})
	}
}
func TestAuditArchiveRejectsStaleOrTamperedPreparation(t *testing.T) {
	for _, change := range []string{"active-appended", "archive-corrupt", "successor-corrupt", "manifest-source", "manifest-extra", "symlink-member", "foreign-policy", "foreign-receiver"} {
		t.Run(change, func(t *testing.T) {
			p, path, out := archiveFixture(t)
			_, _, options := archiveReceiver(t)
			disk := logicalArchiveIO()
			disk.phase = func(phase string) error {
				if phase == "archive-published" {
					return errors.New("stop before activation")
				}
				return nil
			}
			if _, e := archiveAudit(context.Background(), p, path, out, options, disk); e == nil {
				t.Fatal("injected stop failed")
			}
			switch change {
			case "active-appended":
				j, _ := adminaudit.Open(path)
				j.Append(adminaudit.Record{Operation: "new.revoke", Actor: "operator", Outcome: "success"})
				j.Close()
			case "archive-corrupt", "successor-corrupt":
				name := "journal.jsonl"
				if change == "successor-corrupt" {
					name = "successor.jsonl"
				}
				os.WriteFile(filepath.Join(out, name), []byte("corrupt"), 0600)
			case "manifest-source", "manifest-extra":
				file := filepath.Join(out, "manifest.json")
				data, _ := os.ReadFile(file)
				var m map[string]any
				json.Unmarshal(data, &m)
				if change == "manifest-source" {
					m["source_id"] = strings.Repeat("0", 32)
				} else {
					m["extra"] = true
				}
				data, _ = json.Marshal(m)
				os.WriteFile(file, data, 0600)
			case "symlink-member":
				file := filepath.Join(out, "journal.jsonl")
				target := filepath.Join(filepath.Dir(out), "external.jsonl")
				if e := os.Rename(file, target); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(target, file); e != nil {
					t.Skip("symlink unavailable")
				}
			case "foreign-policy":
				other := filepath.Join(filepath.Dir(out), "other.json")
				os.WriteFile(other, []byte("{}"), 0600)
				p = other
			case "foreign-receiver":
				options.URL = "http://127.0.0.1:2/v1/events"
			}
			before, _ := os.ReadFile(path)
			if _, e := archiveAudit(context.Background(), p, path, out, options, logicalArchiveIO()); e == nil {
				t.Fatal("unsafe preparation accepted")
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Fatal("rejected retry mutated active journal")
			}
		})
	}
}

// Construct canonical historical bytes with one fsync, avoiding tens of thousands
// of setup fsyncs. The real reader, replayer, receiver and rotation verify them.
func fillAuditCapacity(t *testing.T, path string) adminaudit.Metadata {
	t.Helper()
	file, e := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0600)
	if e != nil {
		t.Fatal(e)
	}
	writer := bufio.NewWriterSize(file, 128<<10)
	meta := adminaudit.Metadata{}
	for {
		r := adminaudit.Record{Sequence: meta.Records + 1, ID: fmt.Sprintf("%032x", meta.Records+1), Correlation: fmt.Sprintf("%064x", meta.Records+1), Time: time.Unix(1800000000, 0).UTC(), Operation: strings.Repeat("o", 64), Actor: strings.Repeat("a", 100), Outcome: "success", Resource: strings.Repeat("r", 128), Previous: meta.LastHash}
		data, _ := json.Marshal(r)
		sum := sha256.Sum256(data)
		r.Hash = hex.EncodeToString(sum[:])
		data, _ = json.Marshal(r)
		data = append(data, '\n')
		if meta.Bytes+int64(len(data)) > adminaudit.MaxBytes {
			break
		}
		if _, e = writer.Write(data); e != nil {
			t.Fatal(e)
		}
		meta.Records++
		meta.Bytes += int64(len(data))
		meta.LastHash = r.Hash
	}
	if e = writer.Flush(); e != nil {
		t.Fatal(e)
	}
	if e = file.Sync(); e != nil {
		t.Fatal(e)
	}
	file.Close()
	return meta
}
func TestAuditArchiveFullCapacityKeepsMFARevocationsAndRestorableEvidence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	p := simpleState(t, false)
	store, e := accounts.Open(p.Policy + ".accounts.json")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = store.Save(1, "admin", "administrator", false, "a long archival recovery password", "test", "Fixture"); e != nil {
		t.Fatal(e)
	}
	if _, e = store.SetMFA("admin", store.List().Accounts[0].Version, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "287082", time.Unix(59, 0), "test", "Fixture"); e != nil {
		t.Fatal(e)
	}
	if _, e = store.SetMFAPolicy(store.List().Revision, true); e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	_, token, e := store.CreateToken(store.List().Revision, "admin", "retired", []string{"monitoring:read"}, now.Add(time.Hour), now, "test", "Fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = store.RevokeToken(store.List().Revision, store.List().Tokens[0].ID); e != nil {
		t.Fatal(e)
	}
	if _, e = store.Save(store.List().Revision, "retired", "viewer", true, "a long disabled account password", "test", "Disabled"); e != nil {
		t.Fatal(e)
	}
	accountBytes, _ := os.ReadFile(p.Policy + ".accounts.json")
	policyBytes, _ := os.ReadFile(p.Policy)
	path := p.Policy + ".audit.jsonl"
	before := fillAuditCapacity(t, path)
	j, e := adminaudit.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	if !j.Status().CapacityWarning {
		t.Fatal("near-full journal did not warn")
	}
	if _, e = j.Append(adminaudit.Record{Operation: "account.change", Actor: "operator", Outcome: "intent"}); !errors.Is(e, adminaudit.ErrCapacity) {
		t.Fatal("full audit admitted privileged intent", e)
	}
	j.Close()
	c, _, options := archiveReceiver(t)
	out := filepath.Join(t.TempDir(), "full-archive")
	report, e := archiveAudit(ctx, p.Policy, path, out, options, logicalArchiveIO())
	if e != nil || !report.Durable {
		t.Fatalf("full recovery failed: %+v %v", report, e)
	}
	if report.Manifest.Metadata != before {
		t.Fatal("old records changed")
	}
	totals, e := c.SourceTotals(ctx, report.Manifest.SourceID)
	if e != nil || totals.Records != before.Records {
		t.Fatal("full journal receipt mismatch", totals, e)
	}
	afterAccounts, _ := os.ReadFile(p.Policy + ".accounts.json")
	afterPolicy, _ := os.ReadFile(p.Policy)
	if !bytes.Equal(accountBytes, afterAccounts) || !bytes.Equal(policyBytes, afterPolicy) {
		t.Fatal("archive rewrote authorization/policy")
	}
	reloaded, e := accounts.Open(p.Policy + ".accounts.json")
	if e != nil {
		t.Fatal(e)
	}
	if _, ok := reloaded.VerifyToken(token, now); ok {
		t.Fatal("revoked token revived")
	}
	if !reloaded.List().RequireAdminMFA || !reloaded.List().Accounts[0].MFAEnabled || !reloaded.List().Accounts[1].Disabled {
		t.Fatal("MFA or disable state lost")
	}
	if _, e = reloaded.Authenticate("admin", "a long archival recovery password", "287082", time.Unix(59, 0)); e == nil {
		t.Fatal("accepted OTP watermark was rewound")
	}
	g, e := gateway.New(p.Policy)
	if e != nil {
		t.Fatal(e)
	}
	g.Close(ctx)
	checkpoint := filepath.Join(t.TempDir(), "checkpoint")
	manifest, e := Backup(ctx, BackupOptions{Paths: p, Destination: checkpoint})
	if e != nil {
		t.Fatal(e)
	}

	if candidate := os.Getenv("OPENWAF_RECOVERY_CANDIDATE"); candidate != "" {
		check, e := UpgradeCheck(ctx, checkpoint, candidate)
		if e != nil || !check.Compatible {
			t.Fatalf("candidate cannot preserve linked journal checkpoint: %+v %v", check, e)
		}
	}
	restored := filepath.Join(t.TempDir(), "restored")
	if _, e = Restore(ctx, checkpoint, restored); e != nil {
		t.Fatal(e)
	}
	restoredPaths := pathsUnder(restored, manifest.Paths)
	oldfirst, _ := auditFirst(path)
	newfirst, _ := auditFirst(restoredPaths.Audit)
	if oldfirst != newfirst {
		t.Fatal("active backup lost archive linkage")
	}
	if _, e = VerifyAuditArchive(ctx, out); e != nil {
		t.Fatal("separate retained archive lost integrity", e)
	}
	t.Logf("archived %d records / %d bytes; receipts exact; MFA/revocation/disable/watermark preserved", before.Records, before.Bytes)
}

func TestAuditArchiveCrashHelper(t *testing.T) {
	if os.Getenv("JIRO_ARCHIVE_CRASH_CHILD") != "1" {
		return
	}
	d := logicalArchiveIO()
	d.phase = func(phase string) error {
		if phase == os.Getenv("JIRO_ARCHIVE_CRASH_PHASE") {
			os.Exit(73)
		}
		return nil
	}
	_, e := archiveAudit(context.Background(), os.Getenv("JIRO_ARCHIVE_POLICY"), os.Getenv("JIRO_ARCHIVE_POLICY")+".audit.jsonl", os.Getenv("JIRO_ARCHIVE_OUT"), eventstore.ExportOptions{URL: os.Getenv("JIRO_ARCHIVE_URL"), Token: strings.Repeat("r", 64)}, d)
	if e != nil {
		t.Fatal(e)
	}
	t.Fatal("crash phase was not reached")
}
func TestKilledAuditArchiveRecoversWithoutDiscardingSuccessor(t *testing.T) {
	for _, phase := range []string{"archive-published", "before-replace", "after-replace", "active-durable"} {
		t.Run(phase, func(t *testing.T) {
			p, path, out := archiveFixture(t)
			c, _, options := archiveReceiver(t)
			original, _ := os.ReadFile(path)
			executable, e := os.Executable()
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, executable, "-test.run=^TestAuditArchiveCrashHelper$")
			command.Env = append(os.Environ(), "JIRO_ARCHIVE_CRASH_CHILD=1", "JIRO_ARCHIVE_CRASH_PHASE="+phase, "JIRO_ARCHIVE_POLICY="+p, "JIRO_ARCHIVE_OUT="+out, "JIRO_ARCHIVE_URL="+options.URL)
			output, e := command.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(e, &exit) || exit.ExitCode() != 73 {
				t.Fatalf("helper not killed at boundary: %s %v", output, e)
			}
			beforeRetry, _ := os.ReadFile(path)
			already := phase == "after-replace" || phase == "active-durable"
			if already {
				j, e := adminaudit.Open(path)
				if e != nil {
					t.Fatal(e)
				}
				j.Append(adminaudit.Record{Operation: "post.crash.revocation", Actor: "operator", Outcome: "success"})
				j.Close()
				beforeRetry, _ = os.ReadFile(path)
			} else if !bytes.Equal(beforeRetry, original) {
				t.Fatal("pre-publication crash changed active")
			}
			report, e := archiveAudit(ctx, p, path, out, options, logicalArchiveIO())
			if e != nil || !report.Durable || report.AlreadyActive != already {
				t.Fatalf("crash recovery: %+v %v", report, e)
			}
			if already {
				after, _ := os.ReadFile(path)
				if !bytes.Equal(after, beforeRetry) {
					t.Fatal("crash retry discarded successor suffix")
				}
			}
			totals, e := c.SourceTotals(ctx, report.Manifest.SourceID)
			if e != nil || totals.Records != 35 {
				t.Fatal("crash replay receipts differ", totals, e)
			}
		})
	}
}

func TestAuditArchivePreservesBindingAcrossGenerations(t *testing.T) {
	p, path, out := archiveFixture(t)
	c, _, options := archiveReceiver(t)
	ctx := context.Background()
	j, e := adminaudit.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	exporter, e := adminaudit.NewExporter(j, options)
	if e != nil {
		t.Fatal(e)
	}
	if e = exporter.Wait(ctx); e != nil {
		t.Fatal(e)
	}
	exporter.Close()
	j.Close()
	report, e := archiveAudit(ctx, p, path, out, options, logicalArchiveIO())
	if e != nil {
		t.Fatal(e)
	}
	m, e := adminaudit.Inspect(path)
	if e != nil || m.Records != 2 || m.ExportDestinationSHA256 != report.Manifest.Metadata.ExportDestinationSHA256 {
		t.Fatal("binding lost", m, e)
	}
	j, e = adminaudit.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	exporter, e = adminaudit.NewExporter(j, options)
	if e != nil {
		t.Fatal(e)
	}
	if e = exporter.Wait(ctx); e != nil {
		t.Fatal(e)
	}
	secondSource := exporter.Status().SourceID
	exporter.Close()
	j.Close()
	if secondSource == report.Manifest.SourceID {
		t.Fatal("successor reused old source identity")
	}
	totals, e := c.SourceTotals(ctx, secondSource)
	if e != nil || totals.Records != 2 {
		t.Fatal("successor delivery", totals, e)
	}
	second, e := archiveAudit(ctx, p, path, out+"-second", options, logicalArchiveIO())
	if e != nil {
		t.Fatal(e)
	}
	first, _ := auditFirst(filepath.Join(second.Archive, "journal.jsonl"))
	if first.Correlation != report.Manifest.ID || first.Resource != report.Manifest.Metadata.LastHash {
		t.Fatal("second archive severed predecessor chain")
	}
	if _, e = VerifyAuditArchive(ctx, out); e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyAuditArchive(ctx, out+"-second"); e != nil {
		t.Fatal(e)
	}
}

func TestAuditArchiveCancellationAndPublishedRetry(t *testing.T) {
	for _, boundary := range []string{"archive-published", "before-replace"} {
		t.Run(boundary, func(t *testing.T) {
			p, path, out := archiveFixture(t)
			_, _, options := archiveReceiver(t)
			before, _ := os.ReadFile(path)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			disk := logicalArchiveIO()
			disk.phase = func(phase string) error {
				if phase == boundary {
					cancel()
					return ctx.Err()
				}
				return nil
			}
			if _, e := archiveAudit(ctx, p, path, out, options, disk); !errors.Is(e, context.Canceled) {
				t.Fatalf("cancellation: %v", e)
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Fatal("cancelled command changed active")
			}
			result, e := archiveAudit(context.Background(), p, path, out, options, logicalArchiveIO())
			if e != nil || !result.Durable {
				t.Fatal("prepared retry", e)
			}
		})
	}
}

func TestAuditArchivePublicPlatformGuard(t *testing.T) {
	if runtime.GOOS == "linux" {
		return
	}
	if _, e := ArchiveAudit(context.Background(), "unused", "unused", "unused", eventstore.ExportOptions{}); e == nil || !strings.Contains(e.Error(), "Linux only") {
		t.Fatal("unsupported durability did not fail closed", e)
	}
}

func TestAuditArchiveActualCLI(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("rotation CLI requires qualified Linux directory sync")
	}
	admin := os.Getenv("JIRO_ARCHIVE_ADMIN")
	if admin == "" {
		t.Skip("set JIRO_ARCHIVE_ADMIN to freshly built CLI")
	}
	p, path, out := archiveFixture(t)
	_, _, options := archiveReceiver(t)
	credential := filepath.Join(filepath.Dir(p), "receiver-token")
	os.WriteFile(credential, []byte(options.Token), 0600)
	invoke := func(args ...string) []byte {
		t.Helper()
		command := exec.Command(admin, args...)
		command.Env = append(os.Environ(), "OPENWAF_AUDIT_EXPORT_TOKEN=")
		data, e := command.CombinedOutput()
		if e != nil {
			t.Fatalf("archive CLI: %s %v", data, e)
		}
		if bytes.Contains(data, []byte(options.Token)) {
			t.Fatal("CLI exposed credential")
		}
		var reply struct{ OK bool }
		if e = json.Unmarshal(data, &reply); e != nil || !reply.OK {
			t.Fatal("CLI returned invalid report", e)
		}
		return data
	}
	args := []string{"audit-archive", "-config", p, "-out", out, "-export-url", options.URL, "-export-token-file", credential}
	invoke(args...)
	j, e := adminaudit.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	j.Append(adminaudit.Record{Operation: "cli.revocation", Actor: "operator", Outcome: "success"})
	j.Close()
	before, _ := os.ReadFile(path)
	invoke(args...)
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("CLI retry rewound records")
	}
	invoke("audit-archive-verify", "-backup", out)
}
