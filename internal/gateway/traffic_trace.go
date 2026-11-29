package gateway

import (
	"cmp"
	"net/http"
	"slices"
	"strconv"
	"time"
)

type trafficTraceArrival struct {
	offset int64
	alias  uint16
}

func compareTraceOffset(a, b trafficTraceArrival) int {
	return cmp.Compare(a.offset, b.offset)
}

type trafficTraceSnapshot struct {
	PolicyRevision uint64    `json:"policy_revision"`
	StartedAt      time.Time `json:"started_at"`
	Captured       int       `json:"captured"`
	Dropped        uint64    `json:"dropped"`
	Offsets        []int64   `json:"offsets_ns"`
	ClientAliases  []uint16  `json:"client_aliases"`
	arrivals       []trafficTraceArrival
}

// Called under the observation lock. Ambiguous forwarding gets alias zero.
func (o *trafficObservation) recordTraceArrival(at time.Time, identity clientIdentity) {
	var alias uint16
	if identity.KnownIP && !identity.Invalid && (identity.Forwarded || !identity.TrustedPeer) {
		key := o.breakdown.fingerprint("client", identity.IP)
		alias = o.traceClients[key]
		if alias == 0 {
			alias = uint16(len(o.traceClients) + 1)
			o.traceClients[key] = alias
		}
	}
	o.trace = append(o.trace, trafficTraceArrival{offset: max(0, at.Sub(o.started).Nanoseconds()), alias: alias})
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
		Dropped:  o.totals.Attempted - uint64(len(o.trace)),
		arrivals: append([]trafficTraceArrival{}, o.trace[after:]...),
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
	slices.SortStableFunc(trace.arrivals, compareTraceOffset)
	trace.Offsets = make([]int64, 0, len(trace.arrivals))
	trace.ClientAliases = make([]uint16, 0, len(trace.arrivals))
	for _, arrival := range trace.arrivals {
		trace.Offsets = append(trace.Offsets, arrival.offset-trace.arrivals[0].offset)
		trace.ClientAliases = append(trace.ClientAliases, arrival.alias)
	}
	reply(w, http.StatusOK, trace)
}
