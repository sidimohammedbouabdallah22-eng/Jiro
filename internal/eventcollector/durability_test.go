package eventcollector

import (
	"context"
	"path/filepath"
	"testing"
)

// DELETE/FULL can lose the last acknowledged commit across power loss on
// some filesystems. Verify the effective connection setting, not SQL text.
func TestRollbackDurabilityRequiresExtra(t *testing.T) {
	s, err := Open(Options{Path: filepath.Join(t.TempDir(), "collector.db"), Token: testToken})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var mode string
	var synchronous int
	if err := s.db.QueryRowContext(context.Background(), "PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRowContext(context.Background(), "PRAGMA synchronous").Scan(&synchronous); err != nil {
		t.Fatal(err)
	}
	if mode != "delete" || synchronous != 3 {
		t.Fatalf("rollback durability policy: journal=%s synchronous=%d; require delete/EXTRA", mode, synchronous)
	}
}
