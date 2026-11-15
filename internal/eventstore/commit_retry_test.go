package eventstore

import (
	"context"
	"database/sql"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type transientBusy struct{}

func (transientBusy) Error() string { return "injected SQLITE_BUSY at commit" }
func (transientBusy) Code() int     { return 5 }

func TestTransientCommitRetriesWithoutEarlyAcknowledgement(t *testing.T) {
	s := openTest(t, Options{Path: filepath.Join(t.TempDir(), "events.db")})
	var allow atomic.Bool
	entered := make(chan struct{})
	once := sync.Once{}
	s.writeMu.Lock()
	s.commit = func(tx *sql.Tx) error {
		if !allow.Load() {
			once.Do(func() { close(entered) })
			return transientBusy{}
		}
		return tx.Commit()
	}
	s.writeMu.Unlock()
	done := make(chan error, 1)
	go func() {
		done <- s.Append(context.Background(), Record{ID: "retry", Time: time.Now(), Action: "blocked", Data: []byte(`{"id":"retry"}`)})
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("writer did not reach commit")
	}
	deadline := time.Now().Add(time.Second)
	for s.Status().WriteRetries == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if status := s.Status(); status.WriteRetries == 0 || status.CommittedRecords != 0 {
		t.Fatalf("failed commit changed accounting: %+v", status)
	}
	select {
	case err := <-done:
		t.Fatalf("request acknowledged before durable commit: %v", err)
	default:
	}
	allow.Store(true)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("writer did not recover within existing acknowledgement budget")
	}
	rows, err := s.Query(context.Background(), Query{Limit: 10})
	if err != nil || len(rows) != 1 || rows[0].ID != "retry" {
		t.Fatalf("retry lost or duplicated event: %+v %v", rows, err)
	}
	if status := s.Status(); status.CommittedRecords != 1 || status.IngestTimeouts != 0 || status.WriteFailed != 0 {
		t.Fatalf("retry changed accounting: %+v", status)
	}
}
