package adminaudit

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
)

func TestUntrustedAuditRateReservesAdmittedOutcomes(t *testing.T) {
	j, err := Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	var intents []Record
	for i := 0; i < UntrustedIntentsPerMinute; i++ {
		intent, err := j.Append(Record{Operation: "session.login", Actor: "unauthenticated", Outcome: "intent"})
		if err != nil {
			t.Fatal(err)
		}
		intents = append(intents, intent)
	}
	before := j.Status().Metadata
	if _, err := j.Append(Record{Operation: "session.login", Actor: "unauthenticated", Outcome: "intent"}); !errors.Is(err, ErrUntrustedRate) {
		t.Fatal(err)
	}
	if j.Status().Metadata != before || j.Status().ReservedBytes != int64(len(intents)*MaxRecordBytes) {
		t.Fatal("rejected intent changed committed/reserved bytes")
	}
	var workers sync.WaitGroup
	for _, intent := range intents {
		workers.Add(1)
		go func(intent Record) {
			defer workers.Done()
			_, err := j.Append(Record{Operation: intent.Operation, Actor: "unauthenticated", Outcome: "failed", Correlation: intent.Correlation})
			if err != nil {
				t.Error(err)
			}
		}(intent)
	}
	workers.Wait()
	status := j.Status()
	if !status.Healthy || status.PendingIntents != 0 || status.ReservedBytes != 0 || status.Records != 2*UntrustedIntentsPerMinute || status.UntrustedRejected != 1 {
		t.Fatal(status)
	}
}

func TestAuditRecoveryHeadroomAndOutcomeCapacity(t *testing.T) {
	j, err := Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	// Arithmetic seam; gateway integration checks use a real full-size chain.
	j.metadata.Bytes = MaxBytes - UntrustedReserveBytes - 1
	before := j.metadata
	if _, err := j.Append(Record{Operation: "session.login", Actor: "unauthenticated", Outcome: "intent"}); !errors.Is(err, ErrUntrustedCapacity) {
		t.Fatal(err)
	}
	if j.metadata != before || !j.Status().Healthy || !j.Status().CapacityWarning {
		t.Fatal("admission rejection poisoned journal or consumed headroom")
	}
	intent, err := j.Append(Record{Operation: "policy.activate", Actor: "bootstrap", Outcome: "intent"})
	if err != nil {
		t.Fatal(err)
	}
	// Other writes must not consume this admitted outcome's reservation.
	j.metadata.Bytes = MaxBytes - j.reserved
	if _, err := j.Append(Record{Operation: "other", Actor: "bootstrap", Outcome: "intent"}); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	if _, err := j.Append(Record{Operation: "wrong", Outcome: "success", Correlation: intent.Correlation}); err == nil {
		t.Fatal("mismatched outcome consumed reservation")
	}
	if _, err := j.Append(Record{Operation: intent.Operation, Outcome: "success", Correlation: intent.Correlation}); err != nil {
		t.Fatal(err)
	}
	if j.reserved != 0 || len(j.pending) != 0 || j.failed {
		t.Fatal("reservation leaked or admission rejection marked IO failure")
	}
}

func TestAuditOutcomeIOFailureRemainsFailClosed(t *testing.T) {
	j, err := Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	intent, err := j.Append(Record{Operation: "policy.activate", Actor: "operator", Outcome: "intent"})
	if err != nil {
		t.Fatal(err)
	}
	j.file.Close()
	if _, err := j.Append(Record{Operation: intent.Operation, Outcome: "success", Correlation: intent.Correlation}); err == nil || j.Status().Healthy {
		t.Fatal("IO failure was hidden")
	}
	if j.Status().PendingIntents != 1 || j.Status().ReservedBytes != MaxRecordBytes {
		t.Fatal("uncertain outcome lost reconciliation evidence")
	}
}
