package eventstore

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestBudgetAccountingAvoidsPayloadScanAfterLegacyReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	s := openTest(t, Options{Path: path})
	appendTest(t, s, "retained-before-index")
	// Model a schema-2 database written by an earlier package.
	if _, err := s.db.Exec("DROP INDEX IF EXISTS events_size"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, Options{Path: path})
	rows, err := s.db.Query("EXPLAIN QUERY PLAN SELECT count(*),coalesce(sum(size),0) FROM events")
	if err != nil {
		t.Fatal(err)
	}
	covered := false
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		covered = covered || strings.Contains(detail, "USING COVERING INDEX events_size")
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !covered {
		t.Fatal("retention accounting scans payload-bearing table pages")
	}
	records, err := s.Query(context.Background(), Query{Limit: 10})
	if err != nil || len(records) != 1 || records[0].ID != "retained-before-index" {
		t.Fatalf("index creation changed retained records: %+v %v", records, err)
	}
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 2 {
		t.Fatalf("index creation changed schema compatibility: %d %v", version, err)
	}
	if status := s.Status(); status.Stored != 1 || status.CommittedRecords != 1 || status.WriteFailed != 0 {
		t.Fatalf("index creation changed accounting: %+v", status)
	}
}
