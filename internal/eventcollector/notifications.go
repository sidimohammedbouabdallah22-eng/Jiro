package eventcollector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/eventstore"
)

type NotificationOptions struct {
	URL, Token string
	MaxPending int
}

const maxNotificationRows = 10000

func (o NotificationOptions) validate(ingestToken string) error {
	if o == (NotificationOptions{}) {
		return nil
	}
	if o.URL == "" || o.MaxPending < 1 || o.MaxPending > maxNotificationRows ||
		len(o.Token) < 32 || o.Token == ingestToken ||
		strings.ContainsFunc(o.Token, func(r rune) bool { return r < '!' || r > '~' }) {
		return errors.New("notifications require a URL, a separate destination token and a queue limit of 1..10000")
	}
	return (eventstore.ExportOptions{URL: o.URL, Token: o.Token}).Validate()
}

type notifier struct {
	db     *sql.DB
	limit  int
	opts   NotificationOptions
	wake   chan struct{}
	done   chan struct{}
	cancel context.CancelFunc

	mu        sync.Mutex
	lastError string
}

type NotificationStatus struct {
	Configured bool   `json:"configured"`
	Paused     bool   `json:"paused"`
	MaxPending int    `json:"max_pending"`
	Pending    int    `json:"pending"`
	Delivered  uint64 `json:"delivered"`
	Skipped    uint64 `json:"skipped_queue_full"`
	LastError  string `json:"last_error,omitempty"`
}

func openNotifier(ctx context.Context, db *sql.DB, version int, opts NotificationOptions) (*notifier, error) {
	if version < 2 && opts.URL == "" {
		return nil, nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	digest := sha256.Sum256([]byte(opts.URL))
	destination := hex.EncodeToString(digest[:])
	if version < 2 {
		if _, err := tx.ExecContext(ctx, `
CREATE TABLE notification_outbox (
    seq INTEGER PRIMARY KEY,
    id TEXT NOT NULL UNIQUE CHECK(length(id)=64),
    occurrences INTEGER NOT NULL CHECK(occurrences BETWEEN 1 AND 4611686018427387904)
);
CREATE TABLE notification_settings (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    destination TEXT NOT NULL CHECK(length(destination)=64),
    max_pending INTEGER NOT NULL CHECK(max_pending BETWEEN 1 AND 10000),
    delivered INTEGER NOT NULL CHECK(delivered>=0),
    skipped INTEGER NOT NULL CHECK(skipped>=0)
);
PRAGMA user_version=2;`); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO notification_settings VALUES(1,?,?,0,0)", destination, opts.MaxPending); err != nil {
			return nil, err
		}
	}
	var known string
	var pending, limit int
	if err := tx.QueryRowContext(ctx, "SELECT destination,max_pending,(SELECT count(*) FROM notification_outbox) FROM notification_settings WHERE singleton=1").Scan(&known, &limit, &pending); err != nil {
		return nil, err
	}
	if limit < 1 || limit > maxNotificationRows || pending > limit {
		return nil, errors.New("invalid persisted notification queue bounds")
	}
	if opts.URL != "" {
		if pending > opts.MaxPending {
			return nil, errors.New("notification backlog exceeds the requested queue limit")
		}
		if pending > 0 && destination != known {
			return nil, errors.New("notification destination cannot change while notices are pending")
		}
		if destination != known || limit != opts.MaxPending {
			if _, err := tx.ExecContext(ctx, "UPDATE notification_settings SET destination=?,max_pending=? WHERE singleton=1", destination, opts.MaxPending); err != nil {
				return nil, err
			}
		}
		limit = opts.MaxPending
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	n := &notifier{db: db, limit: limit, opts: opts, wake: make(chan struct{}, 1)}
	if opts.URL != "" {
		runCtx, cancel := context.WithCancel(context.Background())
		n.cancel, n.done = cancel, make(chan struct{})
		go n.run(runCtx)
	}
	return n, nil
}

func (c *Collector) serveNotificationStatus(w http.ResponseWriter, r *http.Request) {
	var s NotificationStatus
	if n := c.notifier; n != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		s = NotificationStatus{Configured: true, Paused: n.cancel == nil, MaxPending: n.limit}
		if err := c.db.QueryRowContext(ctx, "SELECT delivered,skipped,(SELECT count(*) FROM notification_outbox) FROM notification_settings WHERE singleton=1").Scan(&s.Delivered, &s.Skipped, &s.Pending); err != nil {
			http.Error(w, "Notification status unavailable", http.StatusServiceUnavailable)
			return
		}
		n.mu.Lock()
		s.LastError = n.lastError
		n.mu.Unlock()
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(s)
}

type notice struct {
	SchemaVersion int    `json:"schema_version"`
	ID            string `json:"id"`
	Action        string `json:"action"`
	Occurrences   uint64 `json:"occurrences"`
}

func (n *notifier) deliver(ctx context.Context, client *http.Client, message notice) (time.Duration, error) {
	data, err := json.Marshal(message)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.opts.URL, bytes.NewReader(data))
	if err != nil {
		return 0, errors.New("cannot create notification request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", message.ID)
	req.Header.Set("Authorization", "Bearer "+n.opts.Token)
	resp, err := client.Do(req)
	if err != nil {
		return 0, errors.New("notification request failed (network, TLS or timeout)")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return 0, nil
	}
	seconds, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
	return time.Duration(min(max(seconds, 0), 300)) * time.Second, fmt.Errorf("notification destination returned HTTP %d", resp.StatusCode)
}

func (n *notifier) run(ctx context.Context) {
	defer close(n.done)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.MaxConnsPerHost = 1
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	backoff := time.Second
	for ctx.Err() == nil {
		var seq int64
		message := notice{SchemaVersion: 1, Action: "blocked"}
		err := n.db.QueryRowContext(ctx, "SELECT seq,id,occurrences FROM notification_outbox ORDER BY seq LIMIT 1").Scan(&seq, &message.ID, &message.Occurrences)
		if errors.Is(err, sql.ErrNoRows) {
			select {
			case <-ctx.Done():
			case <-n.wake:
			}
			continue
		}
		var retryAfter time.Duration
		if err != nil {
			err = errors.New("notification queue read failed")
		} else if retryAfter, err = n.deliver(ctx, client, message); err == nil {
			if err = n.confirm(ctx, seq); err != nil {
				err = errors.New("notification acknowledgement could not be saved")
			}
		}
		n.mu.Lock()
		if err == nil {
			n.lastError = ""
		} else if ctx.Err() == nil {
			n.lastError = err.Error()
		}
		n.mu.Unlock()
		if err == nil {
			backoff = time.Second
			continue
		}
		timer := time.NewTimer(max(backoff, retryAfter))
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
		backoff = min(backoff*2, time.Minute)
	}
}

func (n *notifier) confirm(ctx context.Context, seq int64) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// Hold the physical connection until rollback has finished on cancellation.
	conn, err := n.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM notification_outbox WHERE seq=?", seq); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE notification_settings SET delivered=delivered+1 WHERE singleton=1"); err != nil {
		return err
	}
	return tx.Commit()
}
