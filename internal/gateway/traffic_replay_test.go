package gateway

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTrafficReplayMatchesApplicationAdmission(t *testing.T) {
	offsets := []replayOffset{0, 0, 0, 200000000, 499999999, 500000000, 500000000, 1000000000, 60000000000, 60000000000}
	current, candidate := observedRate{1, 1}, observedRate{2, 2}
	result := replayApplicationLimits(offsets, current, candidate)
	for _, test := range []struct {
		rate observedRate
		rows []int
	}{{current, result.CurrentRefused}, {candidate, result.CandidateRefused}, {observedRate{}, []int{}}} {
		budget := &resourceBudget{limits: ResourceLimits{}.defaults()}
		controls := TrafficControls{RequestsPerSecond: test.rate.PerSecond, Burst: test.rate.Burst}
		var actual []int
		for i, offset := range offsets {
			outcome := budget.admit("shop", "192.0.2.1", 4, controls, 1, time.Unix(0, int64(offset)))
			switch outcome.status {
			case http.StatusTooManyRequests:
				actual = append(actual, i+1)
			case 0:
				outcome.release()
			default:
				t.Fatal("unexpected admission outcome", outcome)
			}
		}
		if !slices.Equal(actual, test.rows) {
			t.Fatalf("rate %+v replay=%v live=%v", test.rate, test.rows, actual)
		}
	}
	disabled := replayApplicationLimits(offsets, observedRate{}, candidate)
	if len(disabled.CurrentRefused) != 0 || disabled.NewlyRefused != len(disabled.CandidateRefused) {
		t.Fatal("incorrect comparison against a disabled current limit", disabled)
	}
}

func TestTrafficReplayAPIIsBoundedAndLeavesLiveStateAlone(t *testing.T) {
	g, _ := applicationFixture(t)
	cfg := g.Config()
	cfg.Applications[0].TrafficControls = &TrafficControls{RequestsPerSecond: 1, Burst: 1}
	applied, err := g.Apply(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	app := g.active.Load().applications["shop"]
	request := trafficReplayRequest{
		PolicyRevision: applied.Revision, StartedAt: app.observation.started.UTC(),
		Candidate: observedRate{2, 2}, SeparateSample: true, Offsets: []replayOffset{0, 0, 0, 500000000},
	}
	token := strings.Repeat("b", 64)
	handler := NewAdmin(g, token)
	run := func(input any, status int) []byte {
		t.Helper()
		result := securityCall(handler, "POST", "/api/v1/traffic-replay?application=shop", input, token, nil)
		if result.Code != status {
			t.Fatalf("replay status %d, want %d: %s", result.Code, status, result.Body)
		}
		return result.Body.Bytes()
	}
	response := run(request, http.StatusOK)
	var result trafficReplayResult
	if err := json.Unmarshal(response, &result); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(result.CurrentRefused, []int{2, 3, 4}) || !slices.Equal(result.CandidateRefused, []int{3}) ||
		result.NewlyRefused != 0 || result.NoLongerRefused != 2 || result.Attempts != 4 || result.ApplicationID != "shop" {
		t.Fatalf("unexpected comparison: %+v", result)
	}
	if g.Config().Revision != applied.Revision || app.observation.snapshot(time.Now).Totals != (trafficCounts{}) {
		t.Fatal("shadow replay modified live policy or counters")
	}
	for _, invalid := range [][]replayOffset{{}, {1}, {0, 10, 9}, {0, -1}, {0, replayOffset(maxReplayDuration) + 1}, make([]replayOffset, maxReplayAttempts+1)} {
		bad := request
		bad.Offsets = invalid
		run(bad, http.StatusBadRequest)
	}
	oversized := request
	oversized.Offsets = make([]replayOffset, 20000)
	for i := 1; i < len(oversized.Offsets); i++ {
		oversized.Offsets[i] = replayOffset(maxReplayDuration)
	}
	run(oversized, http.StatusBadRequest)
	bad := request
	bad.SeparateSample = false
	run(bad, http.StatusBadRequest)
	bad = request
	bad.Candidate = observedRate{1, 601}
	run(bad, http.StatusBadRequest)
	run(map[string]any{"offsets_ns": []any{0, nil}}, http.StatusBadRequest)
	bad = request
	bad.StartedAt = bad.StartedAt.Add(-time.Second)
	run(bad, http.StatusConflict)
}
