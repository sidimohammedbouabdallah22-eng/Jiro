package gateway

import (
	"crypto/sha256"
	"net"
	"net/http"
	"time"
)

const credentialAccountFailures = 10
const credentialSourceFailures = 60
const credentialProcessFailures = 300
const maxCredentialBuckets = 1024

type credentialWindow struct {
	start    time.Time
	failures int
}

type credentialFailures struct {
	process  credentialWindow
	accounts map[[32]byte]credentialWindow
	sources  map[[32]byte]credentialWindow
}

func (b *credentialWindow) expired(now time.Time) bool {
	return b.start.IsZero() || !now.Before(b.start.Add(time.Minute))
}

// Called under Admin.mu. Active buckets are never evicted to make room: doing
// so would let rotating names/sources erase another identity's failure budget.
func (f *credentialFailures) refresh(now time.Time) {
	if !f.process.expired(now) {
		return
	}
	f.process = credentialWindow{start: now}
	if f.accounts == nil {
		f.accounts = make(map[[32]byte]credentialWindow)
		f.sources = make(map[[32]byte]credentialWindow)
	}
	for _, buckets := range []map[[32]byte]credentialWindow{f.accounts, f.sources} {
		for key, bucket := range buckets {
			if bucket.expired(now) {
				delete(buckets, key)
			}
		}
	}
}

func bucketLimited(buckets map[[32]byte]credentialWindow, key [32]byte, limit int, now time.Time) bool {
	bucket, exists := buckets[key]
	if !exists {
		return len(buckets) >= maxCredentialBuckets
	}
	return !bucket.expired(now) && bucket.failures >= limit
}

func (f *credentialFailures) limited(source, username string, now time.Time) bool {
	f.refresh(now)
	return f.process.failures >= credentialProcessFailures ||
		bucketLimited(f.sources, sha256.Sum256([]byte(source)), credentialSourceFailures, now) ||
		(username != "" && bucketLimited(f.accounts, sha256.Sum256([]byte(username)), credentialAccountFailures, now))
}

func (f *credentialFailures) record(source, username string, now time.Time) {
	f.refresh(now)
	if f.process.failures >= credentialProcessFailures {
		return
	}
	f.process.failures++
	add := func(buckets map[[32]byte]credentialWindow, key [32]byte) {
		bucket, exists := buckets[key]
		if !exists && len(buckets) >= maxCredentialBuckets {
			f.process.failures = credentialProcessFailures
			return
		}
		if bucket.expired(now) {
			bucket = credentialWindow{start: now}
		}
		bucket.failures++
		buckets[key] = bucket
	}
	add(f.sources, sha256.Sum256([]byte(source)))
	if username != "" {
		add(f.accounts, sha256.Sum256([]byte(username)))
	}
}

func credentialSource(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return "invalid-peer"
}

func (a *Admin) credentialLimited(r *http.Request, username string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.credentialFailures.limited(credentialSource(r), username, time.Now())
}

func (a *Admin) failedCredential(r *http.Request, username string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.credentialFailures.record(credentialSource(r), username, time.Now())
}
