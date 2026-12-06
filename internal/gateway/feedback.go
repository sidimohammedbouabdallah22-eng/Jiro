package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	goruntime "runtime"
	"slices"
	"strconv"
	"sync"
	"time"

	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/engineinfo"
)

const feedbackLimit = 1 << 20

var feedbackLatencyBounds = [10]float64{5, 10, 25, 50, 100, 250, 500, 1000, 2000, 5000}

type feedbackDay struct {
	Day            int64          `json:"utc_day"`
	Requests       uint64         `json:"requests"`
	Blocked        uint64         `json:"blocked"`
	Detected       uint64         `json:"detected"`
	Errors         uint64         `json:"gateway_errors"`
	Timeouts       uint64         `json:"http_timeouts"`
	Latency        [11]uint64     `json:"latency_counts"`
	HeapPeak       uint64         `json:"sampled_go_heap_peak_bytes"`
	RSSPeak        uint64         `json:"sampled_process_rss_peak_bytes,omitempty"`
	CPUPeak        float64        `json:"sampled_peak_cpu_cores,omitempty"`
	QueueDrops     uint64         `json:"event_queue_drops"`
	IngestTimeouts uint64         `json:"event_ingest_timeouts"`
	ExportFailures uint64         `json:"event_export_failures"`
	FalsePositives map[int]uint64 `json:"confirmed_false_positives_by_rule,omitempty"`
}

type feedbackCollector struct {
	path, release                               string
	mu                                          sync.Mutex
	days                                        []feedbackDay
	pending                                     feedbackDay // protected by Gateway.mu
	lastDrops, lastTimeouts, lastExportFailures uint64
	lastCPU                                     float64
	lastSample                                  time.Time
	stop, done                                  chan struct{}
	failed                                      bool
}

func openFeedback(path, release string) (*feedbackCollector, error) {
	f := &feedbackCollector{path: path, release: release, stop: make(chan struct{}), done: make(chan struct{})}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > feedbackLimit {
		return nil, errors.New("invalid feedback file")
	}
	decoder := json.NewDecoder(io.LimitReader(file, feedbackLimit))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&f.days); err != nil {
		return nil, err
	}
	if decoder.Decode(new(any)) != io.EOF || len(f.days) > 30 {
		return nil, errors.New("invalid feedback history")
	}
	for i, day := range f.days {
		if (i > 0 && day.Day <= f.days[i-1].Day) || len(day.FalsePositives) > 128 {
			return nil, errors.New("invalid feedback day")
		}
		for rule := range day.FalsePositives {
			if !validFeedbackRule(rule) {
				return nil, errors.New("invalid feedback rule")
			}
		}
	}
	return f, nil
}

func (d *feedbackDay) observe(e Event) {
	d.Requests++
	switch e.Action {
	case "blocked":
		d.Blocked++
	case "detected":
		d.Detected++
	case "error":
		d.Errors++
	}
	if e.Status == 408 || e.Status == 504 {
		d.Timeouts++
	}
	if e.Duration > 0 {
		i := 0
		for i < len(feedbackLatencyBounds) && e.Duration > feedbackLatencyBounds[i] {
			i++
		}
		d.Latency[i]++
	}
}

func (f *feedbackCollector) day(now time.Time) *feedbackDay {
	key := now.Unix() / 86400
	f.days = slices.DeleteFunc(f.days, func(day feedbackDay) bool { return day.Day < key-29 || day.Day > key })
	if len(f.days) == 0 || f.days[len(f.days)-1].Day != key {
		f.days = append(f.days, feedbackDay{Day: key})
	}
	return &f.days[len(f.days)-1]
}

func (f *feedbackCollector) sample(g *Gateway, now time.Time) {
	g.mu.Lock()
	delta := f.pending
	f.pending = feedbackDay{}
	g.mu.Unlock()
	storage := g.StorageStatus()
	var memory goruntime.MemStats
	goruntime.ReadMemStats(&memory)
	cpu, rss := feedbackProcessUsage()
	if !f.lastSample.IsZero() && cpu >= f.lastCPU && now.Sub(f.lastSample) >= 10*time.Second {
		delta.CPUPeak = math.Round((cpu-f.lastCPU)/now.Sub(f.lastSample).Seconds()*100) / 100
	}
	f.lastCPU, f.lastSample = cpu, now
	f.mu.Lock()
	defer f.mu.Unlock()
	d := f.day(now)
	d.Requests += delta.Requests
	d.Blocked += delta.Blocked
	d.Detected += delta.Detected
	d.Errors += delta.Errors
	d.Timeouts += delta.Timeouts
	for i, count := range delta.Latency {
		d.Latency[i] += count
	}
	d.HeapPeak = max(d.HeapPeak, memory.HeapAlloc)
	d.RSSPeak = max(d.RSSPeak, rss)
	d.CPUPeak = max(d.CPUPeak, delta.CPUPeak)
	d.QueueDrops += storage.QueueDropped - min(storage.QueueDropped, f.lastDrops)
	d.IngestTimeouts += storage.IngestTimeouts - min(storage.IngestTimeouts, f.lastTimeouts)
	d.ExportFailures += storage.Export.Failures - min(storage.Export.Failures, f.lastExportFailures)
	f.lastDrops, f.lastTimeouts, f.lastExportFailures = storage.QueueDropped, storage.IngestTimeouts, storage.Export.Failures
	if err := persistDocument(f.path, f.days, publishPolicy); err != nil {
		if !f.failed {
			log.Print("Jiro feedback collection could not save local state")
		}
		f.failed = true
	} else {
		f.failed = false
	}
}

func (f *feedbackCollector) run(g *Gateway) {
	defer close(f.done)
	f.sample(g, time.Now())
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case now := <-ticker.C:
			f.sample(g, now)
		case <-f.stop:
			f.sample(g, time.Now())
			return
		}
	}
}

func validFeedbackRule(rule int) bool { return rule >= 1 && rule <= 999999999 }

func (f *feedbackCollector) confirm(now time.Time, rule int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := f.day(now)
	if d.FalsePositives == nil {
		d.FalsePositives = make(map[int]uint64)
	}
	if d.FalsePositives[rule] == 0 && len(d.FalsePositives) >= 128 {
		return errors.New("daily rule feedback limit reached")
	}
	d.FalsePositives[rule]++
	if err := persistDocument(f.path, f.days, publishPolicy); err != nil {
		d.FalsePositives[rule]--
		if d.FalsePositives[rule] == 0 {
			delete(d.FalsePositives, rule)
		}
		return errors.New("could not save feedback")
	}
	return nil
}

func (f *feedbackCollector) report(now time.Time, days int) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := now.Unix() / 86400
	var total feedbackDay
	rules := make(map[int]uint64)
	observed := 0
	for _, day := range f.days {
		if day.Day < key-int64(days)+1 || day.Day > key {
			continue
		}
		observed++
		total.Requests += day.Requests
		total.Blocked += day.Blocked
		total.Detected += day.Detected
		total.Errors += day.Errors
		total.Timeouts += day.Timeouts
		total.HeapPeak = max(total.HeapPeak, day.HeapPeak)
		total.RSSPeak = max(total.RSSPeak, day.RSSPeak)
		total.CPUPeak = max(total.CPUPeak, day.CPUPeak)
		total.QueueDrops += day.QueueDrops
		total.IngestTimeouts += day.IngestTimeouts
		total.ExportFailures += day.ExportFailures
		for i, n := range day.Latency {
			total.Latency[i] += n
		}
		for rule, n := range day.FalsePositives {
			rules[rule] += n
		}
	}
	return map[string]any{"schema": 1, "window_days": days, "days_with_observations": observed,
		"jiro_release": f.release, "coraza_version": engineinfo.Version(), "crs_version": crs.Version,
		"requests": total.Requests, "blocked": total.Blocked, "detected": total.Detected, "gateway_errors": total.Errors,
		"http_timeouts": total.Timeouts, "latency_bounds_ms": feedbackLatencyBounds, "latency_counts": total.Latency,
		"latency_p95_upper_bound_ms": feedbackP95(total.Latency), "sampled_go_heap_peak_bytes": total.HeapPeak,
		"sampled_process_rss_peak_bytes": total.RSSPeak, "sampled_peak_cpu_cores": total.CPUPeak,
		"event_queue_drops": total.QueueDrops, "event_ingest_timeouts": total.IngestTimeouts,
		"event_export_failures": total.ExportFailures, "confirmed_false_positives_by_rule": rules, "local_storage_healthy": !f.failed}
}

func feedbackP95(counts [11]uint64) *float64 {
	var count uint64
	for _, n := range counts {
		count += n
	}
	if count == 0 {
		return nil
	}
	threshold := uint64(math.Ceil(float64(count) * .95))
	var reached uint64
	for i, bound := range feedbackLatencyBounds {
		reached += counts[i]
		if reached >= threshold {
			return &bound
		}
	}
	return nil
}

func (a *Admin) feedbackReport(w http.ResponseWriter, r *http.Request) {
	f := a.gateway.feedback
	if f == nil {
		problem(w, http.StatusServiceUnavailable, "Local feedback is disabled or unavailable")
		return
	}
	days, err := strconv.Atoi(r.URL.Query().Get("days"))
	if err != nil || (days != 7 && days != 30) {
		problem(w, http.StatusBadRequest, "Feedback window must be 7 or 30 days")
		return
	}
	reply(w, http.StatusOK, f.report(time.Now(), days))
}

func (a *Admin) confirmFeedback(w http.ResponseWriter, r *http.Request) {
	f := a.gateway.feedback
	if f == nil {
		problem(w, http.StatusServiceUnavailable, "Local feedback is disabled or unavailable")
		return
	}
	var request struct {
		Rule int `json:"rule_id"`
	}
	if err := decodeLimited(w, r, &request, 256); err != nil || !validFeedbackRule(request.Rule) {
		problem(w, http.StatusBadRequest, "Provide a numeric rule ID")
		return
	}
	err := a.securityMutation(r, "feedback.false_positive", strconv.Itoa(request.Rule), func() error {
		return f.confirm(time.Now(), request.Rule)
	})
	if err != nil {
		problem(w, http.StatusConflict, "Could not record the false positive")
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}
