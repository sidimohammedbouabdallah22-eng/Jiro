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

// Closing all idle connections forces database/sql to open a physical replacement.
func TestConnectionReplacementRetainsSafetySettings(t *testing.T) {
	s, err := Open(Options{Path: filepath.Join(t.TempDir(), "collector.db"), Token: testToken, MaxBytes: 8 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	s.db.SetMaxIdleConns(0)
	for cycle := 0; cycle < 3; cycle++ {
		conn, err := s.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var mode string
		var locking string
		if err := conn.QueryRowContext(ctx, "PRAGMA locking_mode").Scan(&locking); err != nil {
			t.Fatal(err)
		}
		if locking != "exclusive" {
			t.Errorf("replacement locking mode: %s; want exclusive", locking)
		}
		if err := conn.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
			t.Fatal(err)
		}
		if mode != "delete" {
			t.Errorf("replacement journal mode: %s", mode)
		}
		for pragma, expected := range map[string]int{"synchronous": 3, "busy_timeout": 100, "cache_size": -2048, "max_page_count": 2048} {
			var actual int
			if err := conn.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&actual); err != nil {
				t.Fatal(err)
			}
			if actual != expected {
				t.Errorf("replacement cycle %d %s=%d; want %d", cycle, pragma, actual, expected)
			}
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if s.db.Stats().MaxIdleClosed < 3 {
		t.Fatal("physical connections were not replaced")
	}
	s.db.SetMaxIdleConns(1)
}
