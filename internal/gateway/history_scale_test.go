package gateway

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Synthetic canonical history isolates verification from Coraza compilation and
// fsync setup cost. Comments provide 32 KiB valid policies without custom actions.
func historyScaleFixture(tb testing.TB, count int) *Gateway {
	tb.Helper()
	g := &Gateway{historyDir: tb.TempDir()}
	c := Defaults()
	c.CustomRules = "#" + strings.Repeat("x", (32<<10)-2) + "\n"
	for i := 1; i <= count; i++ {
		c.Revision = uint64(i)
		s := PolicySnapshot{Revision: Revision{Revision: uint64(i), Parent: uint64(i - 1), CreatedAt: time.Unix(1800000000, 0).UTC(), Actor: "scale fixture", Reason: "Verification workload", SHA256: policyDigest(c)}, Config: c.clone()}
		data, e := json.Marshal(s)
		if e != nil {
			tb.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(g.historyDir, fmt.Sprintf("%020d.json", i)), data, 0600); e != nil {
			tb.Fatal(e)
		}
	}
	g.active.Store(&runtime{config: c})
	return g
}
func BenchmarkPolicyHistoryScale(b *testing.B) {
	for _, count := range []int{1, 100, 1000} {
		b.Run(fmt.Sprintf("%d", count), func(b *testing.B) {
			g := historyScaleFixture(b, count)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				h, e := g.History()
				if e != nil || len(h) != count {
					b.Fatal(e)
				}
			}
		})
	}
}
func BenchmarkPolicySnapshotScale(b *testing.B) {
	for _, count := range []int{1, 100, 1000} {
		b.Run(fmt.Sprintf("%d", count), func(b *testing.B) {
			g := historyScaleFixture(b, count)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				s, e := g.Snapshot(uint64(count))
				if e != nil || s.Revision.Revision != uint64(count) {
					b.Fatal(e)
				}
			}
		})
	}
}

func TestHistoryReadsDoNotWaitForMutationLock(t *testing.T) {
	for _, snapshot := range []bool{false, true} {
		t.Run(fmt.Sprint(snapshot), func(t *testing.T) {
			g := historyScaleFixture(t, 2)
			done := make(chan error, 1)
			g.update.Lock()
			go func() {
				if snapshot {
					_, e := g.Snapshot(1)
					done <- e
				} else {
					_, e := g.History()
					done <- e
				}
			}()
			select {
			case e := <-done:
				g.update.Unlock()
				if e != nil {
					t.Fatal(e)
				}
			case <-time.After(time.Second):
				g.update.Unlock()
				<-done
				t.Fatal("history verification waited on mutation lock")
			}
		})
	}
}
