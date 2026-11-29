package gateway

import (
	"net/http"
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
	PolicyRevision uint64         `json:"policy_revision"`
	StartedAt      time.Time      `json:"started_at"`
	Candidate      observedRate   `json:"candidate"`
	SeparateSample bool           `json:"separate_sample"`
	Offsets        []replayOffset `json:"offsets_ns"`
}

type trafficReplayResult struct {
	ApplicationID    string       `json:"application_id"`
	PolicyRevision   uint64       `json:"policy_revision"`
	StartedAt        time.Time    `json:"started_at"`
	DurationNS       replayOffset `json:"duration_ns"`
	Attempts         int          `json:"attempts"`
	Current          observedRate `json:"current"`
	Candidate        observedRate `json:"candidate"`
	CurrentRefused   []int        `json:"current_refused_rows"`
	CandidateRefused []int        `json:"candidate_refused_rows"`
	NewlyRefused     int          `json:"newly_refused"`
	NoLongerRefused  int          `json:"no_longer_refused"`
}

func replayApplicationLimits(offsets []replayOffset, current, candidate observedRate) trafficReplayResult {
	result := trafficReplayResult{
		Current: current, Candidate: candidate, DurationNS: offsets[len(offsets)-1], Attempts: len(offsets),
		CurrentRefused: []int{}, CandidateRefused: []int{},
	}
	var active, shadow tokenBucket
	origin := time.Unix(0, 0)
	for i, offset := range offsets {
		at := origin.Add(time.Duration(offset))
		active.refill(at, current.PerSecond, current.Burst)
		shadow.refill(at, candidate.PerSecond, candidate.Burst)
		currentRefused := active.retry() > 0
		candidateRefused := shadow.retry() > 0
		if currentRefused {
			result.CurrentRefused = append(result.CurrentRefused, i+1)
		} else {
			active.debitRequest()
		}
		if candidateRefused {
			result.CandidateRefused = append(result.CandidateRefused, i+1)
		} else {
			shadow.debitRequest()
		}
		if candidateRefused && !currentRefused {
			result.NewlyRefused++
		}
		if currentRefused && !candidateRefused {
			result.NoLongerRefused++
		}
	}
	return result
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
	if err := decode(w, r, &request); err != nil {
		problem(w, http.StatusBadRequest, "Supply a replay document of at most 128 KiB with integer nanosecond offsets")
		return
	}
	if deployment.config.SchemaVersion != 2 || request.PolicyRevision != app.config.Revision ||
		!request.StartedAt.Equal(app.observation.started) || a.gateway.active.Load() != deployment {
		problem(w, http.StatusConflict, "Use a candidate for the current hostname-routed observation and policy revision")
		return
	}
	candidate := request.Candidate
	config := TrafficControls{RequestsPerSecond: candidate.PerSecond, Burst: candidate.Burst}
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
	current := observedRate{PerSecond: app.traffic.RequestsPerSecond, Burst: app.traffic.Burst}
	result := replayApplicationLimits(offsets, current, candidate)
	if a.gateway.active.Load() != deployment {
		problem(w, http.StatusConflict, "Policy changed during replay. Review a candidate for the current revision")
		return
	}
	result.ApplicationID = app.config.ApplicationID
	result.PolicyRevision = app.config.Revision
	result.StartedAt = app.observation.started.UTC()
	reply(w, http.StatusOK, result)
}
