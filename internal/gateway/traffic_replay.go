package gateway

import (
	"cmp"
	"net/http"
	"slices"
	"strconv"
	"time"
)

const maxReplayAttempts = 8000
const maxReplayDuration = 24 * time.Hour

type replayOffset int64

func (o *replayOffset) UnmarshalJSON(data []byte) error {
	ns, err := strconv.ParseInt(string(data), 10, 64)
	*o = replayOffset(ns)
	return err
}

type trafficReplayRequest struct {
	PolicyRevision  uint64         `json:"policy_revision"`
	StartedAt       time.Time      `json:"started_at"`
	Candidate       observedRate   `json:"candidate"`
	CandidateClient *observedRate  `json:"candidate_client,omitempty"`
	SeparateSample  bool           `json:"separate_sample"`
	Offsets         []replayOffset `json:"offsets_ns"`
	ClientAliases   []uint16       `json:"client_aliases,omitempty"`
}

type trafficReplayResult struct {
	ApplicationID    string               `json:"application_id"`
	PolicyRevision   uint64               `json:"policy_revision"`
	StartedAt        time.Time            `json:"started_at"`
	DurationNS       replayOffset         `json:"duration_ns"`
	Attempts         int                  `json:"attempts"`
	Current          observedRate         `json:"current"`
	Candidate        observedRate         `json:"candidate"`
	CurrentRefused   []int                `json:"current_refused_rows"`
	CandidateRefused []int                `json:"candidate_refused_rows"`
	NewlyRefused     int                  `json:"newly_refused"`
	NoLongerRefused  int                  `json:"no_longer_refused"`
	CurrentClient    *observedRate        `json:"current_client,omitempty"`
	CandidateClient  *observedRate        `json:"candidate_client,omitempty"`
	CurrentCauses    map[string][]int     `json:"current_refusal_causes"`
	CandidateCauses  map[string][]int     `json:"candidate_refusal_causes"`
	ClientImpact     []replayClientImpact `json:"client_impact,omitempty"`
	ReviewReceipt    string               `json:"review_receipt,omitempty"`
}

type replayClientImpact struct {
	Alias            uint16 `json:"alias"`
	Attempts         int    `json:"attempts"`
	CandidateRefused int    `json:"candidate_refused"`
	NewlyRefused     int    `json:"newly_refused"`
}

func replayTrafficLimits(offsets []replayOffset, aliases []uint16, current, candidate TrafficControls) trafficReplayResult {
	result := trafficReplayResult{
		Current:    observedRate{current.RequestsPerSecond, current.Burst},
		Candidate:  observedRate{candidate.RequestsPerSecond, candidate.Burst},
		DurationNS: offsets[len(offsets)-1], Attempts: len(offsets),
		CurrentRefused: []int{}, CandidateRefused: []int{},
		CurrentCauses: map[string][]int{}, CandidateCauses: map[string][]int{},
	}
	combined := len(aliases) > 0
	if combined {
		result.CurrentClient = &observedRate{current.ClientRequestsPerSecond, current.ClientBurst}
		result.CandidateClient = &observedRate{candidate.ClientRequestsPerSecond, candidate.ClientBurst}
	}
	active := &resourceBudget{limits: ResourceLimits{}.defaults()}
	shadow := &resourceBudget{limits: ResourceLimits{}.defaults()}
	impact := make(map[uint16]replayClientImpact)
	origin := time.Unix(0, 0)
	for i, offset := range offsets {
		at := origin.Add(time.Duration(offset))
		var alias uint16
		var client string
		if combined {
			alias = aliases[i]
			client = strconv.Itoa(int(alias))
		}
		currentCause := replayRequest(active, client, current, at)
		candidateCause := replayRequest(shadow, client, candidate, at)
		currentRefused := currentCause != 0
		candidateRefused := candidateCause != 0
		if currentRefused {
			result.CurrentRefused = append(result.CurrentRefused, i+1)
			key := currentCause.eventKey()
			result.CurrentCauses[key] = append(result.CurrentCauses[key], i+1)
		}
		if candidateRefused {
			result.CandidateRefused = append(result.CandidateRefused, i+1)
			key := candidateCause.eventKey()
			result.CandidateCauses[key] = append(result.CandidateCauses[key], i+1)
		}
		if candidateRefused && !currentRefused {
			result.NewlyRefused++
		}
		if currentRefused && !candidateRefused {
			result.NoLongerRefused++
		}
		if combined {
			group := impact[alias]
			group.Alias = alias
			group.Attempts++
			if candidateRefused {
				group.CandidateRefused++
				if !currentRefused {
					group.NewlyRefused++
				}
			}
			impact[alias] = group
		}
	}
	for _, group := range impact {
		result.ClientImpact = append(result.ClientImpact, group)
	}
	slices.SortFunc(result.ClientImpact, func(a, b replayClientImpact) int {
		if a.CandidateRefused != b.CandidateRefused {
			return cmp.Compare(b.CandidateRefused, a.CandidateRefused)
		}
		if a.Attempts != b.Attempts {
			return cmp.Compare(b.Attempts, a.Attempts)
		}
		return cmp.Compare(a.Alias, b.Alias)
	})
	result.ClientImpact = result.ClientImpact[:min(observationTop, len(result.ClientImpact))]
	return result
}

// No live concurrency, body or inspection state participates in this model.
func replayRequest(budget *resourceBudget, alias string, controls TrafficControls, at time.Time) rateRefusal {
	result := budget.admit("replay", alias, 0, controls, 1, at)
	if result.release != nil {
		result.release()
	}
	return result.rateRefusal
}

func (a *Admin) trafficReplay(w http.ResponseWriter, r *http.Request) {
	deployment, app := a.trafficObservationApplication(w, r)
	if app == nil {
		return
	}
	select {
	case a.trafficReplaySlots <- struct{}{}:
		defer func() { <-a.trafficReplaySlots }()
	default:
		problem(w, http.StatusServiceUnavailable, "Traffic replay capacity exhausted")
		return
	}
	var request trafficReplayRequest
	if err := decodeLimited(w, r, &request, 192<<10); err != nil {
		problem(w, http.StatusBadRequest, "Supply a replay document of at most 192 KiB with integer nanosecond offsets")
		return
	}
	if deployment.config.SchemaVersion != 2 || request.PolicyRevision != app.config.Revision ||
		!request.StartedAt.Equal(app.observation.started) || a.gateway.active.Load() != deployment {
		problem(w, http.StatusConflict, "Use a candidate for the current hostname-routed observation and policy revision")
		return
	}
	candidate := request.Candidate
	config := TrafficControls{RequestsPerSecond: candidate.PerSecond, Burst: candidate.Burst}
	current := TrafficControls{RequestsPerSecond: app.traffic.RequestsPerSecond, Burst: app.traffic.Burst}
	aliases := request.ClientAliases
	if len(aliases) > 0 {
		current.ClientRequestsPerSecond, current.ClientBurst = app.traffic.ClientRequestsPerSecond, app.traffic.ClientBurst
		config.ClientRequestsPerSecond, config.ClientBurst = current.ClientRequestsPerSecond, current.ClientBurst
	}
	if request.CandidateClient != nil {
		if len(aliases) == 0 {
			problem(w, http.StatusBadRequest, "A client candidate requires client aliases")
			return
		}
		config.ClientRequestsPerSecond, config.ClientBurst = request.CandidateClient.PerSecond, request.CandidateClient.Burst
	}
	if candidate.PerSecond == 0 || config.validate() != nil || !request.SeparateSample {
		problem(w, http.StatusBadRequest, "Supply a valid candidate application limit and confirm a separate representative trace")
		return
	}
	offsets := request.Offsets
	if len(offsets) == 0 || len(offsets) > maxReplayAttempts || offsets[0] != 0 ||
		offsets[len(offsets)-1] > replayOffset(maxReplayDuration) {
		problem(w, http.StatusBadRequest, "Use 1–8000 timestamps starting at zero and spanning at most 24 hours")
		return
	}
	for i := 1; i < len(offsets); i++ {
		if offsets[i] < offsets[i-1] {
			problem(w, http.StatusBadRequest, "Replay timestamps must be in arrival order")
			return
		}
	}
	if len(aliases) > 0 && len(aliases) != len(offsets) {
		problem(w, http.StatusBadRequest, "Supply one client alias per arrival")
		return
	}
	for _, alias := range aliases {
		if alias < 1 || alias > maxReplayAttempts {
			problem(w, http.StatusBadRequest, "Combined replay needs attributed client aliases in 1–8000")
			return
		}
	}
	result := replayTrafficLimits(offsets, aliases, current, config)
	if a.gateway.active.Load() != deployment {
		problem(w, http.StatusConflict, "Policy changed during replay. Review a candidate for the current revision")
		return
	}
	result.ApplicationID = app.config.ApplicationID
	result.PolicyRevision = app.config.Revision
	result.StartedAt = app.observation.started.UTC()
	if result.CandidateClient != nil || app.traffic.ClientRequestsPerSecond == 0 {
		result.ReviewReceipt = a.trafficReviewForReplay(r, request, result)
	}
	reply(w, http.StatusOK, result)
}
