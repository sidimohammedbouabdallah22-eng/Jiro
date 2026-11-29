package gateway

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTrafficReplayMatchesApplicationAdmission(t *testing.T) {
	offsets := []replayOffset{0, 0, 0, 200000000, 499999999, 500000000, 500000000, 1000000000, 60000000000, 60000000000}
	current, candidate := observedRate{1, 1}, observedRate{2, 2}
	currentControls := TrafficControls{RequestsPerSecond: current.PerSecond, Burst: current.Burst}
	candidateControls := TrafficControls{RequestsPerSecond: candidate.PerSecond, Burst: candidate.Burst}
	result := replayTrafficLimits(offsets, nil, currentControls, candidateControls)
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
	disabled := replayTrafficLimits(offsets, nil, TrafficControls{}, candidateControls)
	if len(disabled.CurrentRefused) != 0 || disabled.NewlyRefused != len(disabled.CandidateRefused) {
		t.Fatal("incorrect comparison against a disabled current limit", disabled)
	}
}

func TestCombinedReplayMatchesLiveAdmissionAndSharedIP(t *testing.T) {
	offsets := []replayOffset{0, 0, 0, 500000000, 1000000000, 1000000000}
	aliases := []uint16{1, 1, 2, 1, 2, 1}
	current := TrafficControls{RequestsPerSecond: 1, Burst: 1, ClientRequestsPerSecond: 1, ClientBurst: 1}
	candidate := TrafficControls{RequestsPerSecond: 2, Burst: 2, ClientRequestsPerSecond: 1, ClientBurst: 1}
	report := replayTrafficLimits(offsets, aliases, current, candidate)
	for _, test := range []struct {
		config  TrafficControls
		refused []int
		causes  map[string][]int
	}{{current, report.CurrentRefused, report.CurrentCauses}, {candidate, report.CandidateRefused, report.CandidateCauses}} {
		budget := &resourceBudget{limits: ResourceLimits{}.defaults()}
		var refused []int
		causes := map[string][]int{}
		for i, offset := range offsets {
			outcome := budget.admit("shop", strconv.Itoa(int(aliases[i])), 4, test.config, 1, time.Unix(0, int64(offset)))
			if outcome.status == 429 {
				refused = append(refused, i+1)
				key := outcome.rateRefusal.eventKey()
				causes[key] = append(causes[key], i+1)
			} else if outcome.status == 0 {
				outcome.release()
			} else {
				t.Fatal(outcome)
			}
		}
		if !slices.Equal(refused, test.refused) || !reflect.DeepEqual(causes, test.causes) {
			t.Fatalf("combined replay differed from live admission: %v %v", refused, causes)
		}
	}
	if !slices.Equal(report.CurrentCauses["application_requests+client_requests"], []int{2, 4}) ||
		!slices.Equal(report.CandidateCauses["client_requests"], []int{2, 4}) ||
		report.ClientImpact[0].Alias != 1 || report.ClientImpact[0].CandidateRefused != 2 {
		t.Fatalf("shared-IP cause misattributed: %+v", report)
	}
}

func TestCombinedReplayModelsClientTrackingExpiry(t *testing.T) {
	offsets := make([]replayOffset, maxClientBuckets+2)
	aliases := make([]uint16, len(offsets))
	for i := range aliases {
		aliases[i] = uint16(i + 1)
	}
	offsets[len(offsets)-1] = replayOffset(11 * time.Minute)
	candidate := TrafficControls{RequestsPerSecond: 10000, Burst: 10000, ClientRequestsPerSecond: 1, ClientBurst: 1}
	report := replayTrafficLimits(offsets, aliases, TrafficControls{}, candidate)
	if !slices.Equal(report.CandidateCauses["client_tracking_capacity"], []int{maxClientBuckets + 1}) ||
		report.NewlyRefused != 1 {
		t.Fatalf("client tracking expiry diverged: %v", report.CandidateCauses)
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
	bad = request
	bad.ClientAliases = []uint16{1, 0, 2, 1}
	run(bad, http.StatusBadRequest)
	bad.ClientAliases = []uint16{1, 2}
	run(bad, http.StatusBadRequest)
	bad.ClientAliases = nil
	bad.CandidateClient = &observedRate{1, 1}
	run(bad, http.StatusBadRequest)
	bad.ClientAliases = []uint16{1, 1, 2, 1}
	if err := json.Unmarshal(run(bad, http.StatusOK), &result); err != nil ||
		!slices.Equal(result.CandidateCauses["client_requests"], []int{2, 4}) {
		t.Fatalf("combined replay endpoint: %+v, %v", result, err)
	}
}
