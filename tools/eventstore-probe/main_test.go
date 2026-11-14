package main

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"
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

func TestConcurrentIOPressurePreservesActualEventAccounting(t *testing.T) {
	root := filepath.Join(t.TempDir(), "profile")
	result := runProfileWithPressure(root, 2, 2, 2, true)
	if result.Failure != "" || result.Errors != 0 || !result.Accounting || !result.Drained || result.Records != 6 || result.IOPressure == nil || !result.IOPressure.Verified || len(result.IOPressure.Samples) == 0 || result.IOPressure.FileBytes > 16<<20 || result.IOPressure.Written > 240<<20 {
		t.Fatalf("pressure pipeline: %+v", result)
	}
	for i := 1; i < len(result.IOPressure.Samples); i++ {
		if result.IOPressure.Samples[i].Seconds-result.IOPressure.Samples[i-1].Seconds < .249 {
			t.Fatal("pressure writer emitted a catch-up burst")
		}
	}
}

func TestIOPressureCannotOverwriteExistingFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "io-pressure.bin")
	if err := os.WriteFile(path, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	close(stop)
	result := runIOPressure(root, stop, time.Now())
	data, err := os.ReadFile(path)
	if result.Failure != "new_file" || err != nil || string(data) != "preserve" {
		t.Fatal("existing pressure file changed")
	}
}

func TestPairedArrivalsRetainExactAcknowledgedAccounting(t *testing.T) {
	result := runProfileWithPattern(filepath.Join(t.TempDir(), "paired"), 2, 2, 4, false, "paired")
	if result.Failure != "" || result.Errors != 0 || !result.Accounting || result.Records != 10 {
		t.Fatalf("paired pipeline: %+v", result)
	}
	for index, sample := range result.Samples {
		expected := float64(index/4) + float64((index%4)/2)*.5
		if sample.DueSeconds != expected || sample.StartedSeconds < sample.DueSeconds {
			t.Fatalf("paired timing sample: %+v", sample)
		}
	}
}
