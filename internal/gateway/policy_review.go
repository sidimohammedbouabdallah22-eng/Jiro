package gateway

import (
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/engineinfo"
)

type policyReplayBinding struct {
	Baseline  replayPolicy `json:"baseline_policy"`
	Candidate replayPolicy `json:"candidate_policy"`
	Engine    string       `json:"engine"`
	Version   string       `json:"crs_version"`
	CRS       string       `json:"crs_sha256"`
	Corpus    string       `json:"corpus_sha256"`
}

func (a *Admin) reviewPolicy(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Config  Config              `json:"config"`
		Binding policyReplayBinding `json:"binding"`
	}
	if err := decode(w, r, &request); err != nil {
		problem(w, http.StatusBadRequest, "Invalid policy review request")
		return
	}
	active := a.gateway.Config()
	if status, err := checkPolicyReplayBinding(active, request.Config, request.Binding); err != nil {
		problem(w, status, err.Error())
		return
	}
	if a.gateway.Config().Revision != active.Revision {
		problem(w, http.StatusConflict, "Active policy changed during review. Reload it and rerun replay.")
		return
	}
	reply(w, http.StatusOK, request.Binding)
}

func checkPolicyReplayBinding(active, candidate Config, binding policyReplayBinding) (int, error) {
	if !policySHA256(binding.Corpus) {
		return http.StatusBadRequest, errors.New("expected a replay report corpus SHA-256")
	}
	if active.Revision != candidate.Revision ||
		binding.Baseline != (replayPolicy{active.Revision, policyDigest(active)}) {
		return http.StatusConflict, errors.New("Replay baseline differs from the active policy. Reload it and rerun replay.")
	}
	if err := candidate.Validate(); err != nil {
		return http.StatusBadRequest, err
	}
	if binding.Candidate != (replayPolicy{candidate.Revision, policyDigest(candidate)}) {
		return http.StatusConflict, errors.New("Replay candidate differs from this draft. Export the draft and rerun replay.")
	}
	digest, err := replayCRSDigest()
	if err != nil {
		return http.StatusServiceUnavailable, errors.New("current CRS digest is unavailable")
	}
	if binding.Engine != engineinfo.Version() || binding.Version != crs.Version || binding.CRS != digest {
		return http.StatusConflict, errors.New("Replay used a different engine or CRS. Rerun it with this build.")
	}
	return http.StatusOK, nil
}

func policySHA256(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
