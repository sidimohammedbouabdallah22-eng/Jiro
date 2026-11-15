package eventstore

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// DELETE/FULL can lose the last acknowledged commit across power loss on
// some filesystems. Verify the effective connection setting, not SQL text.
func TestRollbackDurabilityRequiresExtra(t *testing.T) {
	s := openTest(t, Options{Path: filepath.Join(t.TempDir(), "events.db")})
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
	s := openTest(t, Options{Path: filepath.Join(t.TempDir(), "events.db"), MaxBytes: 8 << 20})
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
		for pragma, expected := range map[string]int{"synchronous": 3, "busy_timeout": 100, "cache_size": -2048, "max_page_count": 2048, "temp_store": 2} {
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

func TestExclusiveOwnerRequiresAPIInspectionAndLeavesColdDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	s := openTest(t, Options{Path: path})
	appendTest(t, s, "exclusive-owner-event")
	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var count int
	if err = other.QueryRowContext(ctx, "SELECT count(*) FROM events").Scan(&count); err == nil {
		t.Fatal("uncoordinated reader bypassed database ownership")
	}
	other.Close()
	if err = s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path + "-journal"); !os.IsNotExist(err) {
		t.Fatalf("graceful close left a recovery sidecar: %v", err)
	}
	other, err = sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err = other.QueryRow("SELECT count(*) FROM events").Scan(&count); err != nil || count != 1 {
		t.Fatalf("cold inspection failed: count=%d error=%v", count, err)
	}
}

func TestPreexistingColdJournalIsRetiredByCleanOwnerClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	seed := openTest(t, Options{Path: path})
	appendTest(t, seed, "retained")
	if err := seed.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	// An exclusive owner can leave an invalidated journal on abrupt exit.
	// SQLite ignores its zero header on reopen; maintenance must still receive
	// a clean database after the next owner's orderly close.
	if err := os.WriteFile(path+"-journal", make([]byte, 37448), 0600); err != nil {
		t.Fatal(err)
	}
	s := openTest(t, Options{Path: path})
	rows, err := s.Query(context.Background(), Query{Limit: 10})
	if err != nil || len(rows) != 1 || rows[0].ID != "retained" {
		t.Fatalf("cold-journal reopen changed records: %+v %v", rows, err)
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path + "-journal"); err == nil && info.Size() != 0 {
		t.Fatal("clean owner left the preexisting cold journal blocking maintenance")
	} else if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
