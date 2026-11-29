package gateway

import (
	"net/http"
	"strconv"
	"time"
)

const (
	// Leave demand headroom above the observed peak and burst by 20%.
	proposalHeadroomDenominator = 5
	proposalMinCompleteSeconds  = 30
)

type trafficProposal struct {
	PolicyRevision uint64                 `json:"policy_revision"`
	StartedAt      time.Time              `json:"started_at"`
	ObservedAt     time.Time              `json:"observed_at"`
	Current        observedRate           `json:"current"`
	Capacity       observedRate           `json:"capacity"`
	PeakMinute     uint64                 `json:"peak_minute_attempts"`
	BurstDemand    uint64                 `json:"observed_burst_demand"`
	DemandRate     uint64                 `json:"demand_rate"`
	DemandBurst    uint64                 `json:"demand_burst"`
	Candidate      *observedRate          `json:"candidate,omitempty"`
	Blockers       []string               `json:"blockers"`
	Client         *trafficClientProposal `json:"client,omitempty"`
}

func withDemandHeadroom(demand uint64) uint64 {
	return demand + (demand+proposalHeadroomDenominator-1)/proposalHeadroomDenominator
}

func proposeTrafficLimits(snapshot trafficObservationSnapshot, capacity observedRate, supported, representative bool) trafficProposal {
	proposal := trafficProposal{
		PolicyRevision: snapshot.PolicyRevision, StartedAt: snapshot.StartedAt, ObservedAt: snapshot.ObservedAt,
		Current: snapshot.Rates.ApplicationRequests, Capacity: capacity, Blockers: []string{},
	}
	summary := summarizeTraffic(snapshot)
	if !supported {
		proposal.Blockers = append(proposal.Blockers, "hostname_routing_required")
	}
	if !representative {
		proposal.Blockers = append(proposal.Blockers, "representative_evidence_required")
	}
	if summary.Coverage.Short || summary.Coverage.Sparse {
		proposal.Blockers = append(proposal.Blockers, "insufficient_coverage")
	}
	if summary.Coverage.AdmissionRefusals > 0 {
		proposal.Blockers = append(proposal.Blockers, "admission_constrained")
	}
	seconds := completeTrafficSamples(snapshot.Seconds)
	if len(seconds) < proposalMinCompleteSeconds || summary.Intervals[0].Active == 0 {
		proposal.Blockers = append(proposal.Blockers, "insufficient_burst_sample")
	}
	if len(proposal.Blockers) > 0 {
		return proposal
	}

	proposal.PeakMinute = summary.Intervals[1].Attempted.Peak
	// A 20% margin on requests per minute is equivalent to dividing by 50.
	proposal.DemandRate = (proposal.PeakMinute + 49) / 50
	proposal.BurstDemand = estimateBurstDemand(seconds, proposal.DemandRate)
	proposal.DemandBurst = withDemandHeadroom(proposal.BurstDemand)
	if proposal.DemandRate > uint64(capacity.PerSecond) {
		proposal.Blockers = append(proposal.Blockers, "sustained_capacity_below_demand")
	}
	if proposal.DemandBurst > uint64(capacity.Burst) {
		proposal.Blockers = append(proposal.Blockers, "burst_capacity_below_demand")
	}
	if proposal.DemandBurst > proposal.DemandRate*600 {
		proposal.Blockers = append(proposal.Blockers, "burst_outside_policy_bounds")
	}
	if len(proposal.Blockers) == 0 {
		proposal.Candidate = &observedRate{PerSecond: int(proposal.DemandRate), Burst: int(proposal.DemandBurst)}
	}
	return proposal
}

// The sample gives counts per second, so requests in adjacent buckets may
// straddle their common boundary with effectively no time to refill. For a
// span from i through j, only max(0,j-i-1) full seconds are guaranteed.
func estimateBurstDemand(seconds []trafficSample, rate uint64) uint64 {
	var peak uint64
	for i := range seconds {
		var attempts uint64
		for j := i; j < len(seconds); j++ {
			attempts += seconds[j].Attempted
			refill := uint64(max(0, j-i-1)) * rate
			if attempts > refill {
				peak = max(peak, attempts-refill)
			}
		}
	}
	return peak
}

func (a *Admin) trafficProposal(w http.ResponseWriter, r *http.Request) {
	deployment, app := a.trafficObservationApplication(w, r)
	if app == nil {
		return
	}
	query := r.URL.Query()
	rate, rateErr := strconv.Atoi(query.Get("sustained_rps"))
	burst, burstErr := strconv.Atoi(query.Get("burst"))
	confirmed, confirmedErr := strconv.ParseBool(query.Get("representative"))
	if rateErr != nil || burstErr != nil || confirmedErr != nil || rate < 1 || rate > 100000 || burst < 1 || burst > 100000 {
		problem(w, http.StatusBadRequest, "Supply measured sustained requests/sec and burst ceilings in 1–100000, and confirm evidence scope")
		return
	}
	revision, revErr := strconv.ParseUint(query.Get("policy_revision"), 10, 64)
	started, startErr := time.Parse(time.RFC3339Nano, query.Get("started_at"))
	if revErr != nil || startErr != nil {
		problem(w, http.StatusBadRequest, "Supply the observation revision and start time")
		return
	}
	snapshot := app.trafficSnapshot()
	if revision != snapshot.PolicyRevision || !started.Equal(snapshot.StartedAt) || a.gateway.active.Load() != deployment {
		problem(w, http.StatusConflict, "Traffic observation changed. Reopen the calculator with evidence for the current revision")
		return
	}
	proposal := proposeTrafficLimits(snapshot, observedRate{rate, burst}, deployment.config.SchemaVersion == 2, confirmed)
	if query.Get("client") == "true" {
		trace, _ := app.observation.traceSnapshot(0, app.config.Revision)
		client := proposeClientLimits(trace, snapshot.Rates.ClientRequests, proposal.Candidate, query.Get("shared_ip_reviewed") == "true")
		proposal.Client = &client
	}
	reply(w, http.StatusOK, proposal)
}
