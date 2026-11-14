// eventstore-probe exercises unchanged persistence packages in an isolated lab.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/eventcollector"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/eventstore"
)

type measurement struct {
	Milliseconds   float64 `json:"milliseconds"`
	StartedSeconds float64 `json:"started_seconds"`
	DueSeconds     float64 `json:"due_seconds"`
	Error          bool    `json:"error"`
}
type observation struct {
	Seconds  float64 `json:"seconds"`
	IO       string  `json:"process_io,omitempty"`
	Pressure string  `json:"io_pressure,omitempty"`
}
type profile struct {
	ArrivalPattern         string          `json:"arrival_pattern"`
	SeedCommitMax          float64         `json:"seed_commit_max_ms"`
	CommitMaximumIncreased bool            `json:"commit_max_increased_after_seeding"`
	IOPressure             *pressureResult `json:"io_pressure,omitempty"`
	Seed                   int             `json:"seed_records"`
	Attempts               int             `json:"measurement_attempts"`
	Samples                []measurement   `json:"samples"`
	Observations           []observation   `json:"observations"`
	P95                    float64         `json:"ack_p95_ms"`
	Maximum                float64         `json:"ack_max_ms"`
	Errors                 int             `json:"append_errors"`
	SeedErrors             int             `json:"seed_errors"`
	IngestTimeouts         uint64          `json:"ingest_timeouts"`
	CommitMax              float64         `json:"commit_max_ms"`
	ExportFailures         uint64          `json:"export_failures"`
	Records                int             `json:"receiver_records"`
	Retained               int             `json:"retained_records"`
	Accounting             bool            `json:"accounting_exact"`
	Drained                bool            `json:"drained"`
	SQLite                 string          `json:"sqlite_version"`
	Failure                string          `json:"failure,omitempty"`
}

func record(index int) eventstore.Record {
	id := fmt.Sprintf("synthetic-%08d", index)
	data, _ := json.Marshal(map[string]any{"id": id, "occurrences": 1, "application_id": "synthetic", "status": 429, "payload": strings.Repeat("a", 768)})
	return eventstore.Record{ID: id, Time: time.Now(), Action: "rate_limited", IP: "192.0.2.1", Path: "/synthetic", Occurrences: 1, Data: data}
}

func ledger(root string, total int) (retained, received int, version string, exact bool, err error) {
	open := func(name string) (*sql.DB, error) { return sql.Open("sqlite", filepath.Join(root, name)) }
	receiver, e := open("collector.db")
	if e != nil {
		err = e
		return
	}
	defer receiver.Close()
	var integrity string
	if err = receiver.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		exact = false
		return
	}
	_ = receiver.QueryRow("SELECT sqlite_version()").Scan(&version)
	rows, e := receiver.Query("SELECT id,data FROM collected_events")
	if e != nil {
		err = e
		return
	}
	actual := map[string][]byte{}
	for rows.Next() {
		var id string
		var data []byte
		if err = rows.Scan(&id, &data); err != nil {
			rows.Close()
			return
		}
		actual[id] = data
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return
	}
	received = len(actual)
	exact = received == total
	for i := 0; i < total; i++ {
		r := record(i)
		if !bytes.Equal(actual[r.ID], r.Data) {
			exact = false
		}
	}
	sender, e := open("events.db")
	if e != nil {
		err = e
		return
	}
	defer sender.Close()
	if err = sender.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		exact = false
		return
	}
	rows, e = sender.Query("SELECT id,data FROM events")
	if e != nil {
		err = e
		return
	}
	for rows.Next() {
		var id string
		var data []byte
		if err = rows.Scan(&id, &data); err != nil {
			rows.Close()
			return
		}
		retained++
		if !bytes.Equal(actual[id], data) {
			exact = false
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return
	}
	var pending int
	err = sender.QueryRow("SELECT count(*) FROM export_outbox").Scan(&pending)
	var committed, occurrences, enqueued, enqueuedOccurrences, acked, ackedOccurrences int
	if err == nil {
		err = sender.QueryRow("SELECT records,occurrences,enqueued,enqueued_occurrences,acked,acked_occurrences FROM event_totals").Scan(&committed, &occurrences, &enqueued, &enqueuedOccurrences, &acked, &ackedOccurrences)
	}
	var receiverCount, receiverOccurrences int
	if err == nil {
		err = receiver.QueryRow("SELECT records,occurrences FROM collector_totals").Scan(&receiverCount, &receiverOccurrences)
	}
	exact = exact && err == nil && pending == 0 && retained == min(total, 10000) && committed == total && occurrences == total && enqueued == total && enqueuedOccurrences == total && acked == total && ackedOccurrences == total && receiverCount == total && receiverOccurrences == total
	return
}

func runProfile(root string, seed, seconds, rate int) profile {
	return runProfileWithPressure(root, seed, seconds, rate, false)
}

func runProfileWithPressure(root string, seed, seconds, rate int, pressure bool) profile {
	return runProfileWithPattern(root, seed, seconds, rate, pressure, "paced")
}

func runProfileWithPattern(root string, seed, seconds, rate int, pressure bool, pattern string) (result profile) {
	result.ArrivalPattern = pattern
	result.Seed = seed
	result.Samples = []measurement{}
	result.Observations = []observation{}
	fail := func(stage string, err error) {
		if err != nil {
			result.Failure = stage
		}
	}
	if seed < 0 || seed > 10000 || seconds < 1 || seconds > 60 || rate < 1 || rate > 16 || (pattern != "paced" && pattern != "paired") || (pattern == "paired" && rate%2 != 0) {
		result.Failure = "invalid_bounded_profile"
		return
	}
	if err := os.Mkdir(root, 0700); err != nil {
		fail("new_directory", err)
		return
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		fail("randomness", err)
		return
	}
	token := hex.EncodeToString(tokenBytes)
	receiver, err := eventcollector.Open(eventcollector.Options{Path: filepath.Join(root, "collector.db"), Token: token, MaxBytes: 128 << 20})
	if err != nil {
		fail("collector_open", err)
		return
	}
	defer receiver.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fail("listener", err)
		return
	}
	server := &http.Server{Handler: receiver, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	store, err := eventstore.Open(eventstore.Options{Path: filepath.Join(root, "events.db"), MaxBytes: 128 << 20, MaxRows: 10000, QueueSize: 256, CommitTimeout: 5 * time.Second,
		Export: eventstore.ExportOptions{URL: "http://" + listener.Addr().String() + "/v1/events", Token: token, MaxRows: 10000}})
	if err != nil {
		fail("store_open", err)
		return
	}
	closed := false
	defer func() {
		if !closed {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			_ = store.Close(ctx)
			cancel()
		}
	}()
	// Concurrent seed writers use the normal acknowledged group-commit path.
	var group sync.WaitGroup
	var mutex sync.Mutex
	for worker := 0; worker < 32; worker++ {
		group.Add(1)
		go func(worker int) {
			defer group.Done()
			for i := worker; i < seed; i += 32 {
				if err := store.Append(context.Background(), record(i)); err != nil {
					mutex.Lock()
					result.SeedErrors++
					mutex.Unlock()
				}
			}
		}(worker)
	}
	group.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	err = store.Flush(ctx)
	if err == nil {
		err = store.WaitExport(ctx)
	}
	cancel()
	if err != nil || result.SeedErrors > 0 {
		result.Failure = "seed_or_seed_drain"
		return
	}
	result.SeedCommitMax = store.Status().MaxCommitMilliseconds
	start := time.Now()
	stop := make(chan struct{})
	var monitor sync.WaitGroup
	monitor.Add(1)
	go func() {
		defer monitor.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				ioData, _ := os.ReadFile("/proc/self/io")
				pressure, _ := os.ReadFile("/proc/pressure/io")
				result.Observations = append(result.Observations, observation{Seconds: time.Since(start).Seconds(), IO: string(ioData), Pressure: string(pressure)})
			}
		}
	}()
	pressureDone := make(chan pressureResult, 1)
	if pressure {
		go func() { pressureDone <- runIOPressure(root, stop, start) }()
	}
	samples := make([]measurement, seconds*rate)
	var writers sync.WaitGroup
	for worker := 0; worker < rate; worker++ {
		writers.Add(1)
		go func(worker int) {
			defer writers.Done()
			for round := 0; round < seconds; round++ {
				index := round*rate + worker
				due := start.Add(time.Duration(index) * time.Second / time.Duration(rate))
				if pattern == "paired" {
					due = start.Add(time.Duration(round)*time.Second + time.Duration(worker/2)*2*time.Second/time.Duration(rate))
				}
				if delay := time.Until(due); delay > 0 {
					time.Sleep(delay)
				}
				begin := time.Now()
				appendErr := store.Append(context.Background(), record(seed+index))
				samples[index] = measurement{Milliseconds: float64(time.Since(begin).Microseconds()) / 1000, StartedSeconds: begin.Sub(start).Seconds(), DueSeconds: due.Sub(start).Seconds(), Error: appendErr != nil}
			}
		}(worker)
	}
	writers.Wait()
	result.Samples = samples
	result.Attempts = len(samples)
	for _, sample := range samples {
		if sample.Error {
			result.Errors++
		}
	}
	close(stop)
	monitor.Wait()
	if pressure {
		measured := <-pressureDone
		result.IOPressure = &measured
		if measured.Failure != "" || !measured.Verified || len(measured.Samples) == 0 {
			result.Failure = "io_pressure"
		}
	}
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	err = store.Flush(ctx)
	if err == nil {
		err = store.WaitExport(ctx)
	}
	cancel()
	result.Drained = err == nil
	status := store.Status()
	result.IngestTimeouts = status.IngestTimeouts
	result.CommitMax = status.MaxCommitMilliseconds
	// The final maximum includes flush/export drain, not just timed appends.
	result.CommitMaximumIncreased = result.CommitMax > result.SeedCommitMax
	result.ExportFailures = status.Export.Failures
	values := make([]float64, len(result.Samples))
	for i, s := range result.Samples {
		values[i] = s.Milliseconds
	}
	sort.Float64s(values)
	result.Maximum = values[len(values)-1]
	result.P95 = values[int(float64(len(values)-1)*.95)]
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	err = store.Close(ctx)
	cancel()
	closed = true
	if err != nil {
		fail("store_close", err)
		return
	}
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	err = server.Shutdown(ctx)
	cancel()
	if err != nil {
		fail("server_close", err)
		return
	}
	if err = receiver.Close(); err != nil {
		fail("collector_close", err)
		return
	}
	result.Retained, result.Records, result.SQLite, result.Accounting, err = ledger(root, seed+result.Attempts)
	fail("ledger", err)
	return
}

func main() {
	root := flag.String("root", "", "New private diagnostic directory")
	seconds := flag.Int("seconds", 20, "Measurement seconds per profile, 1..60")
	rate := flag.Int("rate", 8, "Acknowledged records per second, 1..16")
	pressure := flag.Bool("io-pressure", false, "Offer bounded 4 MiB/s fsync traffic during measured append work")
	pattern := flag.String("arrival-pattern", "paced", "paced or simultaneous pairs, with the same bounded average rate")
	flag.Parse()
	if !filepath.IsAbs(*root) || *seconds < 1 || *seconds > 60 || *rate < 1 || *rate > 16 || (*pattern != "paced" && *pattern != "paired") || (*pattern == "paired" && *rate%2 != 0) {
		fmt.Fprintln(os.Stderr, "bounded absolute diagnostic root/profile required")
		os.Exit(2)
	}
	if _, err := os.Lstat(*root); !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "diagnostic root must be new")
		os.Exit(2)
	}
	if err := os.Mkdir(*root, 0700); err != nil {
		fmt.Fprintln(os.Stderr, "diagnostic root unavailable")
		os.Exit(2)
	}
	result := struct {
		Schema    int       `json:"schema"`
		Scope     string    `json:"scope"`
		Qualified bool      `json:"qualification_performed"`
		Go        string    `json:"go_version"`
		Profiles  []profile `json:"profiles"`
	}{Schema: 1, Scope: "isolated-synthetic-eventstore-export-diagnostic", Go: runtime.Version()}
	for _, seed := range []int{3500, 10000} {
		result.Profiles = append(result.Profiles, runProfileWithPattern(filepath.Join(*root, fmt.Sprint(seed)), seed, *seconds, *rate, *pressure, *pattern))
	}
	data, _ := json.MarshalIndent(result, "", "  ")
	if err := os.WriteFile(filepath.Join(*root, "result.json"), append(data, '\n'), 0600); err != nil {
		fmt.Fprintln(os.Stderr, "diagnostic result write failed")
		os.Exit(1)
	}
	compact, _ := json.Marshal(result)
	fmt.Println(string(compact))
}
