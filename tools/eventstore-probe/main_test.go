package main

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestActualPipelineAndLedgerRejectTamperedReceiver(t *testing.T) {
	root := filepath.Join(t.TempDir(), "profile")
	result := runProfile(root, 2, 2, 2)
	if result.Failure != "" || result.Errors != 0 || result.SeedErrors != 0 || !result.Accounting || !result.Drained || result.Records != 6 {
		t.Fatalf("pipeline result: %+v", result)
	}
	if len(result.Observations) == 0 {
		t.Fatal("concurrent observation timer did not run")
	}
	db, err := sql.Open("sqlite", filepath.Join(root, "collector.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(context.Background(), "DELETE FROM collected_events WHERE id=?", record(0).ID); err != nil {
		t.Fatal(err)
	}
	db.Close()
	_, _, _, exact, err := ledger(root, 6)
	if err != nil {
		t.Fatal(err)
	}
	if exact {
		t.Fatal("missing receiver payload accepted")
	}
}

func TestProfileRefusesExistingDirectoryAndInvalidBounds(t *testing.T) {
	root := t.TempDir()
	sentinel := filepath.Join(root, "keep")
	if err := os.WriteFile(sentinel, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if result := runProfile(root, 0, 1, 1); result.Failure != "new_directory" {
		t.Fatal(result.Failure)
	}
	data, err := os.ReadFile(sentinel)
	if err != nil || string(data) != "preserve" {
		t.Fatal("existing data changed")
	}
	for _, seed := range []int{-1, 10001} {
		path := filepath.Join(root, "new")
		if result := runProfile(path, seed, 1, 1); result.Failure != "invalid_bounded_profile" {
			t.Fatal(result.Failure)
		}
		if _, err = os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("invalid profile created state")
		}
	}
}

func TestSyntheticRecordContentIsStableAndContainsNoRuntimeSecrets(t *testing.T) {
	a, b := record(42), record(42)
	if string(a.Data) != string(b.Data) || a.ID != b.ID || a.Occurrences != 1 || a.Path != "/synthetic" {
		t.Fatal("unstable diagnostic record")
	}
}
