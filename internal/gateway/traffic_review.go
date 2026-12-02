package gateway

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

type trafficReviewReceipt struct {
	Application      string        `json:"application"`
	Revision         uint64        `json:"revision"`
	StartedAt        time.Time     `json:"started_at"`
	Actor            string        `json:"actor"`
	AccountVersion   uint64        `json:"account_version"`
	ApplicationRate  observedRate  `json:"application_rate"`
	ClientRate       *observedRate `json:"client_rate,omitempty"`
	TraceSHA256      string        `json:"trace_sha256"`
	Attempts         int           `json:"attempts"`
	NewlyRefused     int           `json:"newly_refused"`
	CandidateRefused int           `json:"candidate_refused"`
}

func (a *Admin) signTrafficReview(review trafficReviewReceipt) string {
	data, _ := json.Marshal(review)
	h := hmac.New(sha256.New, a.trafficReviewKey[:])
	h.Write(data)
	encoding := base64.RawURLEncoding
	return encoding.EncodeToString(data) + "." + encoding.EncodeToString(h.Sum(nil))
}

func (a *Admin) verifyTrafficReview(value string) (trafficReviewReceipt, bool) {
	var receipt trafficReviewReceipt
	payload, signature, found := strings.Cut(value, ".")
	if !found || len(value) > 4096 {
		return receipt, false
	}
	encoding := base64.RawURLEncoding
	data, err := encoding.DecodeString(payload)
	mac, macErr := encoding.DecodeString(signature)
	if err != nil || macErr != nil {
		return receipt, false
	}
	h := hmac.New(sha256.New, a.trafficReviewKey[:])
	h.Write(data)
	if !hmac.Equal(mac, h.Sum(nil)) || json.Unmarshal(data, &receipt) != nil {
		return trafficReviewReceipt{}, false
	}
	return receipt, true
}

func (a *Admin) trafficReviewForReplay(r *http.Request, request trafficReplayRequest, result trafficReplayResult) string {
	p, _ := a.identity(r)
	data, _ := json.Marshal(request)
	digest := sha256.Sum256(data)
	return a.signTrafficReview(trafficReviewReceipt{
		Application: result.ApplicationID, Revision: result.PolicyRevision, StartedAt: result.StartedAt,
		Actor: a.actor(r), AccountVersion: p.Version, ApplicationRate: result.Candidate, ClientRate: result.CandidateClient,
		TraceSHA256: hex.EncodeToString(digest[:]), Attempts: result.Attempts, NewlyRefused: result.NewlyRefused,
		CandidateRefused: len(result.CandidateRefused),
	})
}

func (a *Admin) applyTrafficReview(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Receipt  string `json:"receipt"`
		Reason   string `json:"reason"`
		Approved bool   `json:"approved"`
	}
	if err := decodeLimited(w, r, &request, 8<<10); err != nil || strings.TrimSpace(request.Reason) == "" || !request.Approved {
		problem(w, http.StatusBadRequest, "Provide a reviewed replay receipt, explicit approval and a change reason")
		return
	}
	review, valid := a.verifyTrafficReview(request.Receipt)
	if !valid {
		problem(w, http.StatusBadRequest, "Replay receipt is invalid. Run shadow replay again")
		return
	}
	auditReason := fmt.Sprintf("Rate review for %s (trace %s, %d attempts, %d refused, %d newly refused): %s",
		review.Application, review.TraceSHA256, review.Attempts, review.CandidateRefused, review.NewlyRefused, strings.TrimSpace(request.Reason))
	if len(auditReason) > 500 {
		problem(w, http.StatusBadRequest, "Shorten the change reason to fit policy history")
		return
	}
	g := a.gateway
	if !g.update.TryLock() {
		problem(w, http.StatusConflict, "Another policy operation is in progress")
		return
	}
	defer g.update.Unlock()
	p, authorized := a.liveIdentity(r)
	if !authorized || !principalAllows(p, r.Method, r.URL.Path) ||
		p.Version != review.AccountVersion || a.actor(r) != review.Actor ||
		(p.Access != nil && !slices.Contains(p.Access.IDs, review.Application)) {
		problem(w, http.StatusForbidden, "Replay receipt does not match your current account or application access")
		return
	}
	active := g.active.Load()
	app := active.applications[review.Application]
	if app == nil || review.Revision != active.config.Revision || !review.StartedAt.Equal(app.observation.started) {
		problem(w, http.StatusConflict, "Policy or observation changed. Review a new replay before applying")
		return
	}
	controls := app.traffic
	currentApp := observedRate{controls.RequestsPerSecond, controls.Burst}
	currentClient := observedRate{controls.ClientRequestsPerSecond, controls.ClientBurst}
	if review.ApplicationRate == currentApp && (review.ClientRate == nil || *review.ClientRate == currentClient) {
		problem(w, http.StatusConflict, "Reviewed limits are already active")
		return
	}
	controls.RequestsPerSecond, controls.Burst = review.ApplicationRate.PerSecond, review.ApplicationRate.Burst
	if review.ClientRate != nil {
		controls.ClientRequestsPerSecond, controls.ClientBurst = review.ClientRate.PerSecond, review.ClientRate.Burst
	}
	updated := active.config.clone()
	for i := range updated.Applications {
		if updated.Applications[i].ApplicationID == review.Application {
			updated.Applications[i].TrafficControls = &controls
			break
		}
	}
	committed, err := g.applyLocked(updated, false, review.Actor, auditReason, 0, false)
	if err != nil {
		policyProblem(w, err)
		return
	}
	reply(w, http.StatusOK, a.visibleConfig(r, committed))
}
