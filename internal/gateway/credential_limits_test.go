package gateway

import (
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestCredentialFailureAccountAndSourceBudgets(t *testing.T) {
	now := time.Unix(1000, 0)
	var f credentialFailures
	for i := 0; i < credentialAccountFailures; i++ {
		f.record("peer", "bob", now)
	}
	if !f.limited("other-peer", "bob", now) || f.limited("peer", "alice", now) {
		t.Fatal("account failures leak to unrelated account or evade across sources")
	}
	for i := credentialAccountFailures; i < credentialSourceFailures; i++ {
		f.record("peer", fmt.Sprint(i), now)
	}
	if !f.limited("peer", "fresh-account", now) || f.limited("other-peer", "alice", now) {
		t.Fatal("source failures leak to unrelated source or evade by rotating account")
	}
}

func TestCredentialAccountWindowSurvivesProcessWindowReset(t *testing.T) {
	now := time.Unix(1000, 0)
	var f credentialFailures
	f.record("seed", "seed", now)
	for i := 0; i < credentialAccountFailures; i++ {
		f.record("peer", "bob", now.Add(59*time.Second))
	}
	if !f.limited("peer", "bob", now.Add(61*time.Second)) {
		t.Fatal("process-window reset erased an active account bucket")
	}
	if f.limited("peer", "bob", now.Add(119*time.Second)) {
		t.Fatal("account window did not expire at its own deadline")
	}
}

func TestCredentialFailureStateBoundedAndExpired(t *testing.T) {
	now := time.Unix(1000, 0)
	var f credentialFailures
	for i := 0; i < 10000; i++ {
		f.record(fmt.Sprint(i), fmt.Sprint(i), now)
	}
	if len(f.sources) > maxCredentialBuckets || len(f.accounts) > maxCredentialBuckets || !f.limited("new", "new", now) {
		t.Fatal("rotating identities evaded process ceiling or grew state")
	}
	if f.limited("new", "new", now.Add(time.Minute)) || len(f.sources) != 0 || len(f.accounts) != 0 {
		t.Fatal("expired failure state did not recover")
	}
}

func TestCredentialFullMapDoesNotEvictActiveBuckets(t *testing.T) {
	now := time.Unix(1000, 0)
	var f credentialFailures
	f.refresh(now)
	for i := 0; i < maxCredentialBuckets; i++ {
		f.accounts[sha256.Sum256([]byte(fmt.Sprint(i)))] = credentialWindow{start: now, failures: credentialAccountFailures}
	}
	if !f.limited("peer", "new", now) {
		t.Fatal("full account state accepted an untracked subject")
	}
	f.record("peer", "new", now)
	if len(f.accounts) != maxCredentialBuckets || !f.limited("peer", "0", now) {
		t.Fatal("inserting a new identity erased an active account limit")
	}
}

func TestCredentialSourceUsesSocketPeerAndNormalizesMappedIP(t *testing.T) {
	r := httptest.NewRequest("POST", "/", nil)
	r.RemoteAddr = "[::ffff:127.0.0.1]:1234"
	r.Header.Set("X-Forwarded-For", "192.0.2.9")
	if credentialSource(r) != "127.0.0.1" {
		t.Fatal("untrusted forwarding header or address spelling changed source")
	}
	r.RemoteAddr = "invalid-socket"
	if credentialSource(r) != "invalid-peer" {
		t.Fatal("invalid peer created arbitrary source state")
	}
}

func TestCredentialFailureRecordingConcurrent(t *testing.T) {
	var a Admin
	var workers sync.WaitGroup
	for i := 0; i < 32; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			r := httptest.NewRequest("POST", "/", nil)
			for j := 0; j < 10; j++ {
				a.failedCredential(r, "target")
			}
		}()
	}
	workers.Wait()
	r := httptest.NewRequest("POST", "/", nil)
	if !a.credentialLimited(r, "target") || a.credentialFailures.process.failures != credentialProcessFailures {
		t.Fatal("concurrent failures lost accounting or exceeded saturation bound")
	}
}
