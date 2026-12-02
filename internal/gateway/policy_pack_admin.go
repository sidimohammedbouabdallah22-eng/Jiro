package gateway

import (
	"net/http"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/adminaudit"
)

func (a *Admin) previewPolicyPack(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Revision    uint64 `json:"revision"`
		Application string `json:"application"`
		Pack        string `json:"pack"`
		TrustedKey  string `json:"trusted_key"`
	}
	if err := decodeLimited(w, r, &request, 48<<10); err != nil {
		problem(w, http.StatusBadRequest, "Invalid policy pack preview request")
		return
	}
	active := a.gateway.Config()
	if active.Revision != request.Revision {
		problem(w, http.StatusConflict, "Active policy changed. Reload it before previewing the pack.")
		return
	}
	pack, err := verifyPolicyPack([]byte(request.Pack), []byte(request.TrustedKey))
	if err != nil {
		problem(w, http.StatusBadRequest, err.Error())
		return
	}
	draft, operation, err := changePolicyPack(active, pack, request.Application)
	if err != nil {
		problem(w, http.StatusBadRequest, err.Error())
		return
	}
	if a.gateway.Config().Revision != active.Revision {
		problem(w, http.StatusConflict, "Active policy changed. Reload it before previewing the pack.")
		return
	}
	if _, err := a.gateway.RecordAudit(adminaudit.Record{Operation: "policy.pack.verified", Actor: a.actor(r),
		Outcome: "success", Revision: active.Revision, Resource: pack.PackSHA256}); err != nil {
		auditAdmissionProblem(w, err)
		return
	}
	a.replyPolicyPackDraft(w, r, draft, operation, &pack)
}

func (a *Admin) previewPolicyPackDisable(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Revision    uint64 `json:"revision"`
		Application string `json:"application"`
		ID          string `json:"id"`
	}
	if err := decodeLimited(w, r, &request, 2<<10); err != nil {
		problem(w, http.StatusBadRequest, "Invalid policy pack disable request")
		return
	}
	active := a.gateway.Config()
	if active.Revision != request.Revision {
		problem(w, http.StatusConflict, "Active policy changed. Reload it before previewing the pack.")
		return
	}
	draft, err := disablePolicyPack(active, request.Application, request.ID)
	if err != nil {
		problem(w, http.StatusBadRequest, err.Error())
		return
	}
	a.replyPolicyPackDraft(w, r, draft, "disable", nil)
}

func (a *Admin) replyPolicyPackDraft(w http.ResponseWriter, r *http.Request, draft Config, operation string, pack *VerifiedPolicyPack) {
	record, err := a.gateway.RecordAudit(adminaudit.Record{Operation: "policy.pack." + operation + ".draft",
		Actor: a.actor(r), Outcome: "success", Revision: draft.Revision, Resource: policyDigest(draft)})
	if err != nil {
		auditAdmissionProblem(w, err)
		return
	}
	reply(w, http.StatusOK, struct {
		Pack      *VerifiedPolicyPack `json:"pack,omitempty"`
		Draft     Config              `json:"draft"`
		Operation string              `json:"operation"`
		Proof     uint64              `json:"pack_draft_record"`
	}{pack, draft, operation, record.Sequence})
}

func (g *Gateway) hasPolicyPackDraftRecord(sequence uint64, candidate replayPolicy) bool {
	if sequence == 0 || g.audit == nil {
		return false
	}
	records, err := g.audit.After(sequence-1, 1)
	if err != nil || len(records) != 1 {
		return false
	}
	record := records[0]
	switch record.Operation {
	case "policy.pack.install.draft", "policy.pack.upgrade.draft", "policy.pack.enable.draft", "policy.pack.disable.draft":
		return record.Outcome == "success" && record.Revision == candidate.Revision && record.Resource == candidate.SHA256
	default:
		return false
	}
}
