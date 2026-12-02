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
	draft, err := draftPolicyPack(active, pack, request.Application)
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
	reply(w, http.StatusOK, struct {
		Pack  VerifiedPolicyPack `json:"pack"`
		Draft Config             `json:"draft"`
	}{pack, draft})
}
