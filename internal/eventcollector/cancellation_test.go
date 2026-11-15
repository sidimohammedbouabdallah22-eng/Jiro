package eventcollector

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestCancelledCommitReleasesExclusiveOwnerBeforeCloseReturns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "collector.db")
	c, err := Open(Options{Path: path, Token: testToken})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Install through the owner, then interrupt SQL inside a real transaction.
	_, err = c.db.Exec(`CREATE TRIGGER stalled_receipt BEFORE INSERT ON collected_events BEGIN SELECT sum(x) FROM (WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM n WHERE x<1000000000) SELECT x FROM n); END;`)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err = c.commit(ctx, batchFor("cancelled")); err == nil {
		t.Fatal("cancelled receipt was acknowledged")
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	var count int
	if err = other.QueryRow("SELECT count(*) FROM collected_events").Scan(&count); err != nil || count != 0 {
		t.Fatalf("cancelled receipt persisted or ownership leaked: count=%d error=%v", count, err)
	}
	if _, err = other.Exec("DROP TRIGGER stalled_receipt"); err != nil {
		t.Fatal("closed collector still owns its cancelled transaction", err)
	}
}
