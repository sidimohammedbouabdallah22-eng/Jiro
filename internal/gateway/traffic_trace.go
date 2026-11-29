package gateway

import (
	"net/http"
	"slices"
	"strconv"
	"time"
)

type trafficTraceSnapshot struct {
	PolicyRevision uint64    `json:"policy_revision"`
	StartedAt      time.Time `json:"started_at"`
	Captured       int       `json:"captured"`
	Dropped        uint64    `json:"dropped"`
	Offsets        []int64   `json:"offsets_ns"`
}

func (o *trafficObservation) traceSnapshot(after int, revision uint64) (trafficTraceSnapshot, int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if cap(o.trace) == 0 {
		return trafficTraceSnapshot{}, http.StatusNotFound
	}
	if after > len(o.trace) {
		return trafficTraceSnapshot{}, http.StatusConflict
	}
	return trafficTraceSnapshot{
		PolicyRevision: revision, StartedAt: o.started.UTC(), Captured: len(o.trace),
		Dropped: o.totals.Attempted - uint64(len(o.trace)),
		Offsets: append([]int64{}, o.trace[after:]...),
	}, http.StatusOK
}

func (a *Admin) trafficTrace(w http.ResponseWriter, r *http.Request) {
	_, app := a.trafficObservationApplication(w, r)
	if app == nil {
		return
	}
	var after int
	if raw := r.URL.Query().Get("after"); raw != "" {
		var err error
		after, err = strconv.Atoi(raw)
		if err != nil || after < 0 {
			problem(w, http.StatusBadRequest, "Trace cursor must be nonnegative")
			return
		}
	}
	trace, status := app.observation.traceSnapshot(after, app.config.Revision)
	if status != http.StatusOK {
		problem(w, status, "Trace capture disabled or cursor outside captured rows")
		return
	}
	slices.Sort(trace.Offsets)
	if len(trace.Offsets) > 0 {
		first := trace.Offsets[0]
		for i := range trace.Offsets {
			trace.Offsets[i] -= first
		}
	}
	reply(w, http.StatusOK, trace)
}
