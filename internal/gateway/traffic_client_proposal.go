package gateway

import (
	"math"
	"slices"
	"strconv"
	"time"
)

const clientProposalMinutes = 5

type trafficClientProposal struct {
	Current         observedRate  `json:"current"`
	Candidate       *observedRate `json:"candidate,omitempty"`
	TraceAttempts   int           `json:"trace_attempts"`
	DistinctClients int           `json:"distinct_clients"`
	Concentrated    bool          `json:"concentrated"`
	PeakMinute      uint64        `json:"peak_minute_attempts"`
	BurstDemand     uint64        `json:"observed_burst_demand"`
	DemandRate      uint64        `json:"demand_rate"`
	DemandBurst     uint64        `json:"demand_burst"`
	Blockers        []string      `json:"blockers"`
}

func proposeClientLimits(trace trafficTraceSnapshot, current observedRate, application *observedRate, sharedIPReviewed bool) trafficClientProposal {
	proposal := trafficClientProposal{Current: current, TraceAttempts: len(trace.arrivals), Blockers: []string{}}
	if application == nil {
		proposal.Blockers = append(proposal.Blockers, "application_candidate_required")
		return proposal
	}
	if trace.Dropped > 0 {
		proposal.Blockers = append(proposal.Blockers, "client_trace_truncated")
		return proposal
	}
	if len(trace.arrivals) < observationMinAttempts {
		proposal.Blockers = append(proposal.Blockers, "insufficient_client_trace")
		return proposal
	}
	slices.SortFunc(trace.arrivals, compareTraceOffset)
	first := trace.arrivals[0].offset
	last := trace.arrivals[len(trace.arrivals)-1].offset
	if last-first < int64(clientProposalMinutes*time.Minute) || last-first > int64(maxReplayDuration) {
		proposal.Blockers = append(proposal.Blockers, "insufficient_client_trace")
		return proposal
	}
	clients := make(map[uint16][]int64)
	activeMinutes := 0
	var previousMinute int64 = -1
	var busiest int
	for _, arrival := range trace.arrivals {
		if arrival.alias == 0 {
			proposal.Blockers = append(proposal.Blockers, "incomplete_client_attribution")
			return proposal
		}
		minute := (arrival.offset - first) / int64(time.Minute)
		if minute != previousMinute {
			activeMinutes++
			previousMinute = minute
		}
		client := append(clients[arrival.alias], arrival.offset-first)
		clients[arrival.alias] = client
		busiest = max(busiest, len(client))
	}
	proposal.DistinctClients = len(clients)
	if activeMinutes < clientProposalMinutes {
		proposal.Blockers = append(proposal.Blockers, "insufficient_client_trace")
		return proposal
	}
	proposal.Concentrated = busiest >= len(trace.arrivals)-len(trace.arrivals)/2
	if proposal.Concentrated && !sharedIPReviewed {
		proposal.Blockers = append(proposal.Blockers, "shared_ip_review_required")
		return proposal
	}
	for _, arrivals := range clients {
		firstInMinute := 0
		for i, at := range arrivals {
			for at-arrivals[firstInMinute] >= int64(time.Minute) {
				firstInMinute++
			}
			proposal.PeakMinute = max(proposal.PeakMinute, uint64(i-firstInMinute+1))
		}
	}
	proposal.DemandRate = (proposal.PeakMinute + 49) / 50
	for _, arrivals := range clients {
		proposal.BurstDemand = max(proposal.BurstDemand, estimateClientBurst(arrivals, proposal.DemandRate))
	}
	proposal.DemandBurst = withDemandHeadroom(proposal.BurstDemand)
	if proposal.DemandRate > uint64(application.PerSecond) || proposal.DemandBurst > uint64(application.Burst) ||
		(proposal.DemandRate == uint64(application.PerSecond) && proposal.DemandBurst == uint64(application.Burst)) {
		proposal.Blockers = append(proposal.Blockers, "no_distinct_client_limit")
		return proposal
	}
	if proposal.DemandBurst > proposal.DemandRate*600 {
		proposal.Blockers = append(proposal.Blockers, "burst_outside_policy_bounds")
		return proposal
	}
	candidate := observedRate{PerSecond: int(proposal.DemandRate), Burst: int(proposal.DemandBurst)}
	controls := TrafficControls{RequestsPerSecond: application.PerSecond, Burst: application.Burst,
		ClientRequestsPerSecond: candidate.PerSecond, ClientBurst: candidate.Burst}
	budget := &resourceBudget{limits: ResourceLimits{}.defaults()}
	for _, arrival := range trace.arrivals {
		if cause := replayRequest(budget, strconv.Itoa(int(arrival.alias)), controls, time.Unix(0, arrival.offset-first)); cause != 0 {
			proposal.Blockers = append(proposal.Blockers, "candidate_refused_calibration")
			return proposal
		}
	}
	proposal.Candidate = &candidate
	return proposal
}

// Over each span i..j, the bucket must cover j-i+1 requests less refill
// between their times. Track the smallest left endpoint in one pass.
func estimateClientBurst(arrivals []int64, rate uint64) uint64 {
	var peak float64
	minLeft := math.Inf(1)
	first := arrivals[0]
	for i, at := range arrivals {
		position := float64(i) - time.Duration(at-first).Seconds()*float64(rate)
		minLeft = min(minLeft, position)
		peak = max(peak, position-minLeft+1)
	}
	return uint64(math.Ceil(peak))
}
