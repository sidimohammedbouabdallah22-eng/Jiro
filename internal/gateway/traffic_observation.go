package gateway

import (
	"net/http"
	"slices"
	"sync"
	"time"
)

type trafficOutcome uint8

const (
	trafficAttempted trafficOutcome = iota
	trafficAdmitted
	trafficRateRefused
	trafficTrackingRefused
	trafficCapacityRefused
)

type trafficCounts struct {
	Attempted       uint64 `json:"attempted"`
	Admitted        uint64 `json:"admitted"`
	RateRefused     uint64 `json:"rate_refused"`
	TrackingRefused uint64 `json:"tracking_refused"`
	CapacityRefused uint64 `json:"capacity_refused"`
}

func (c *trafficCounts) count(outcome trafficOutcome) {
	switch outcome {
	case trafficAttempted:
		c.Attempted++
	case trafficAdmitted:
		c.Admitted++
	case trafficRateRefused:
		c.RateRefused++
	case trafficTrackingRefused:
		c.TrackingRefused++
	case trafficCapacityRefused:
		c.CapacityRefused++
	}
}

type trafficInterval struct {
	epoch  int64
	counts trafficCounts
}

type trafficWindow struct {
	width time.Duration
	slots []trafficInterval
}

type trafficObservation struct {
	mu           sync.Mutex
	started      time.Time
	totals       trafficCounts
	windows      [3]trafficWindow
	breakdown    *trafficBreakdown
	trace        []trafficTraceArrival
	traceClients map[[16]byte]uint16
}

type trafficSample struct {
	From time.Time `json:"from"`
	trafficCounts
}

type observedRate struct {
	PerSecond int `json:"per_second"`
	Burst     int `json:"burst"`
}

type observedRates struct {
	ApplicationRequests observedRate `json:"application_requests"`
	ClientRequests      observedRate `json:"client_requests"`
	ClientBodyKiB       observedRate `json:"client_body_kib"`
}

type trafficObservationSnapshot struct {
	ApplicationID  string                   `json:"application_id"`
	PolicyRevision uint64                   `json:"policy_revision"`
	InspectionMode string                   `json:"inspection_mode"`
	Rates          observedRates            `json:"rates"`
	StartedAt      time.Time                `json:"started_at"`
	ObservedAt     time.Time                `json:"observed_at"`
	Totals         trafficCounts            `json:"totals"`
	Seconds        []trafficSample          `json:"seconds"`
	Minutes        []trafficSample          `json:"minutes"`
	Hours          []trafficSample          `json:"hours"`
	Summary        trafficSummary           `json:"summary"`
	Breakdown      trafficBreakdownSnapshot `json:"breakdown"`
}

func newTrafficObservation(started time.Time, app *runtime) *trafficObservation {
	return &trafficObservation{started: started, breakdown: newTrafficBreakdown(app), windows: [3]trafficWindow{
		{time.Second, make([]trafficInterval, 60)},
		{time.Minute, make([]trafficInterval, 60)},
		{time.Hour, make([]trafficInterval, 24)},
	}}
}

func (deployment *runtime) startTrafficObservations(at time.Time, traceRows int) {
	initialize := func(app *runtime) {
		app.observation = newTrafficObservation(at, app)
		if traceRows > 0 {
			app.observation.trace = make([]trafficTraceArrival, 0, traceRows)
			app.observation.traceClients = make(map[[16]byte]uint16)
		}
	}
	if deployment.config.SchemaVersion == 1 {
		initialize(deployment)
		return
	}
	for _, application := range deployment.applications {
		initialize(application)
	}
}

// An outcome belongs to the interval of its attempt, even when an admission
// wait straddles a boundary. An old outcome cannot overwrite a reused slot.
func (o *trafficObservation) record(at time.Time, outcome trafficOutcome) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.count(at, outcome)
}

func (o *trafficObservation) recordAttempt(at time.Time, identity clientIdentity, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.count(at, trafficAttempted)
	if len(o.trace) < cap(o.trace) {
		o.recordTraceArrival(at, identity)
	}
	o.breakdown.record(identity, o.breakdown.route(r.Method, r.URL.Path))
}

func (o *trafficObservation) count(at time.Time, outcome trafficOutcome) {
	elapsed := max(0, at.Sub(o.started))
	o.totals.count(outcome)
	for _, window := range o.windows {
		epoch := int64(elapsed / window.width)
		slot := &window.slots[epoch%int64(len(window.slots))]
		if slot.epoch > epoch {
			continue
		}
		if slot.epoch < epoch {
			*slot = trafficInterval{epoch: epoch}
		}
		slot.counts.count(outcome)
	}
}

func (o *trafficObservation) snapshot(clock func() time.Time) trafficObservationSnapshot {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := clock()
	elapsed := max(0, now.Sub(o.started))
	var series [3][]trafficSample
	for i, window := range o.windows {
		current := int64(elapsed / window.width)
		first := max(0, current-int64(len(window.slots))+1)
		series[i] = make([]trafficSample, 0, current-first+1)
		for epoch := first; epoch <= current; epoch++ {
			slot := window.slots[epoch%int64(len(window.slots))]
			sample := trafficSample{From: o.started.Add(time.Duration(epoch) * window.width).UTC()}
			if slot.epoch == epoch {
				sample.trafficCounts = slot.counts
			}
			series[i] = append(series[i], sample)
		}
	}
	return trafficObservationSnapshot{
		StartedAt: o.started.UTC(), ObservedAt: now.UTC(), Totals: o.totals,
		Seconds: series[0], Minutes: series[1], Hours: series[2],
		Breakdown: o.breakdown.snapshot(),
	}
}

func (a *Admin) trafficObservationApplication(w http.ResponseWriter, r *http.Request) (*runtime, *runtime) {
	query := r.URL.Query()["application"]
	if len(query) != 1 || !identifier.MatchString(query[0]) {
		problem(w, http.StatusBadRequest, "Select exactly one application")
		return nil, nil
	}
	id := query[0]
	p, _ := a.identity(r)
	if p.Access != nil && !slices.Contains(p.Access.IDs, id) {
		problem(w, http.StatusForbidden, "Select an assigned application")
		return nil, nil
	}
	deployment := a.gateway.active.Load()
	app := deployment.applications[id]
	if deployment.config.SchemaVersion == 1 && deployment.config.ApplicationID == id {
		app = deployment
	}
	if app == nil {
		problem(w, http.StatusNotFound, "Application does not exist")
		return nil, nil
	}
	return deployment, app
}

func (app *runtime) trafficSnapshot() trafficObservationSnapshot {
	snapshot := app.observation.snapshot(time.Now)
	snapshot.ApplicationID = app.config.ApplicationID
	snapshot.PolicyRevision = app.config.Revision
	snapshot.InspectionMode = app.config.Mode
	c := app.traffic
	snapshot.Rates = observedRates{
		ApplicationRequests: observedRate{c.RequestsPerSecond, c.Burst},
		ClientRequests:      observedRate{c.ClientRequestsPerSecond, c.ClientBurst},
		ClientBodyKiB:       observedRate{c.ClientBodyKiBPerSecond, c.ClientBodyBurstKiB},
	}
	return snapshot
}

func (a *Admin) trafficObservation(w http.ResponseWriter, r *http.Request) {
	_, app := a.trafficObservationApplication(w, r)
	if app == nil {
		return
	}
	snapshot := app.trafficSnapshot()
	snapshot.Summary = summarizeTraffic(snapshot)
	snapshot.Breakdown.rank()
	reply(w, http.StatusOK, snapshot)
}
