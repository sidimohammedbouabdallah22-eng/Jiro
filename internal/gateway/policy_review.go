package gateway

import (
	"encoding/hex"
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
	binding := request.Binding
	corpus, err := hex.DecodeString(binding.Corpus)
	if err != nil || len(corpus) != 32 || strings.ToLower(binding.Corpus) != binding.Corpus {
		problem(w, http.StatusBadRequest, "Expected a replay report corpus SHA-256")
		return
	}
	active := a.gateway.Config()
	if active.Revision != request.Config.Revision ||
		binding.Baseline != (replayPolicy{active.Revision, policyDigest(active)}) {
		problem(w, http.StatusConflict, "Replay baseline differs from the active policy. Reload it and rerun replay.")
		return
	}
	if err := request.Config.Validate(); err != nil {
		problem(w, http.StatusBadRequest, err.Error())
		return
	}
	if binding.Candidate != (replayPolicy{request.Config.Revision, policyDigest(request.Config)}) {
		problem(w, http.StatusConflict, "Replay candidate differs from this draft. Export the draft and rerun replay.")
		return
	}
	digest, err := replayCRSDigest()
	if err != nil {
		problem(w, http.StatusServiceUnavailable, "Current CRS digest is unavailable")
		return
	}
	if binding.Engine != engineinfo.Version() || binding.Version != crs.Version || binding.CRS != digest {
		problem(w, http.StatusConflict, "Replay used a different engine or CRS. Rerun it with this build.")
		return
	}
	if a.gateway.Config().Revision != active.Revision {
		problem(w, http.StatusConflict, "Active policy changed during review. Reload it and rerun replay.")
		return
	}
	reply(w, http.StatusOK, binding)
}
