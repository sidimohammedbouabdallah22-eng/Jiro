package gateway

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/adminaudit"
)

type policyStageSubmission struct {
	Config            Config              `json:"config"`
	Binding           policyReplayBinding `json:"binding"`
	ReportSHA256      string              `json:"report_sha256"`
	Reason            string              `json:"approval_reason"`
	PackDraftRecord   uint64              `json:"pack_draft_record,omitempty"`
	DockerDraftRecord uint64              `json:"docker_draft_record,omitempty"`
}

type approvedPolicyStage struct {
	policyStageSubmission
	ID              string    `json:"id"`
	Sequence        uint64    `json:"approval_sequence"`
	Approver        string    `json:"approver"`
	ApproverVersion uint64    `json:"approver_version"`
	ApprovedAt      time.Time `json:"approved_at"`
}

type policyStageView struct {
	Stage   *approvedPolicyStage `json:"stage"`
	Ready   bool                 `json:"ready"`
	Message string               `json:"message,omitempty"`
}

const stageApprovalOperation = "policy.stage.approved"

func (s approvedPolicyStage) evidenceDigest() string {
	// The binding separately commits the normalized candidate policy.
	data, _ := json.Marshal(struct {
		Binding           policyReplayBinding
		Report            string
		Reason            string
		Approver          string
		Version           uint64
		PackDraftRecord   uint64 `json:",omitempty"`
		DockerDraftRecord uint64 `json:",omitempty"`
	}{s.Binding, s.ReportSHA256, s.Reason, s.Approver, s.ApproverVersion, s.PackDraftRecord, s.DockerDraftRecord})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func (g *Gateway) policyStagePath() string { return g.path + ".staged.json" }

func (g *Gateway) readPolicyStage() (*approvedPolicyStage, error) {
	data, err := readReplayFile(g.policyStagePath(), maxDeploymentBytes*4)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var stage approvedPolicyStage
	if err := decodeReplayJSON(data, &stage); err != nil || stage.Sequence == 0 || stage.ID == "" {
		return nil, errors.New("invalid staged policy document")
	}
	return &stage, nil
}

func (g *Gateway) checkPolicyStage(stage *approvedPolicyStage) (int, error) {
	if g.audit == nil {
		return http.StatusServiceUnavailable, errors.New("administration audit is unavailable")
	}
	records, err := g.audit.After(stage.Sequence-1, 1)
	if err != nil || len(records) != 1 {
		return http.StatusConflict, errors.New("The staged approval is unavailable in this administration journal.")
	}
	record := records[0]
	if record.ID != stage.ID || record.Operation != stageApprovalOperation || record.Outcome != "success" ||
		record.Revision != stage.Binding.Baseline.Revision || record.Actor != "account "+stage.Approver ||
		record.Resource != stage.evidenceDigest() || !record.Time.Equal(stage.ApprovedAt) {
		return http.StatusConflict, errors.New("The staged draft does not match its recorded approval.")
	}
	if approver, ok := g.accounts.Current(stage.Approver, stage.ApproverVersion); !ok || approver.Role != "administrator" {
		return http.StatusConflict, errors.New("The approving administrator account changed. Review and approve the draft again.")
	}
	if stage.PackDraftRecord != 0 && !g.hasPolicyPackDraftRecord(stage.PackDraftRecord, stage.Binding.Candidate) {
		return http.StatusConflict, errors.New("The verified pack draft is unavailable. Preview and approve the pack change again.")
	}
	active := g.Config()
	if stage.DockerDraftRecord != 0 && !g.validDockerDraft(stage.DockerDraftRecord, active, stage.Config, stage.Binding.Candidate) {
		return http.StatusConflict, errors.New("Docker discovery evidence expired or changed. Import and stage a fresh snapshot.")
	}
	return checkPolicyReplayBinding(active, stage.Config, stage.Binding)
}

func (a *Admin) policyStageAdministrator(w http.ResponseWriter, r *http.Request) (principal, bool) {
	p, valid := a.liveIdentity(r)
	if !valid || p.Bootstrap || p.Role != "administrator" || p.Access != nil || p.Automation != "" || p.EnrollmentRequired {
		problem(w, http.StatusForbidden, "Sign in with a named administrator account to manage staged policies")
		return p, false
	}
	return p, true
}

func (a *Admin) getPolicyStage(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.policyStageAdministrator(w, r); !ok {
		return
	}
	stage, err := a.gateway.readPolicyStage()
	if err != nil {
		problem(w, http.StatusServiceUnavailable, "Could not read the staged policy")
		return
	}
	view := policyStageView{Stage: stage}
	if stage != nil {
		_, err := a.gateway.checkPolicyStage(stage)
		view.Ready = err == nil
		if err != nil {
			view.Message = err.Error()
		}
	}
	reply(w, http.StatusOK, view)
}

func (a *Admin) stagePolicy(w http.ResponseWriter, r *http.Request) {
	var request struct {
		policyStageSubmission
		Approved   bool   `json:"approved"`
		ExpectedID string `json:"expected_stage_id"`
	}
	if err := decode(w, r, &request); err != nil {
		problem(w, http.StatusBadRequest, "Invalid policy approval request")
		return
	}
	request.Reason = strings.TrimSpace(request.Reason)
	if !request.Approved || request.Reason == "" || len(request.Reason) > 150 || !policySHA256(request.ReportSHA256) {
		problem(w, http.StatusBadRequest, "Provide explicit approval, a report SHA-256 and a reason of at most 150 bytes")
		return
	}
	g := a.gateway
	if !g.update.TryLock() {
		problem(w, http.StatusConflict, "Another policy operation is in progress")
		return
	}
	defer g.update.Unlock()
	p, ok := a.policyStageAdministrator(w, r)
	if !ok {
		return
	}
	previous, err := g.readPolicyStage()
	if err != nil {
		problem(w, http.StatusServiceUnavailable, "Could not read the staged policy")
		return
	}
	previousID := ""
	if previous != nil {
		previousID = previous.ID
	}
	if request.ExpectedID != previousID {
		problem(w, http.StatusConflict, "The staged policy changed. Reload it before approving a replacement.")
		return
	}
	active := g.Config()
	if status, err := checkPolicyReplayBinding(active, request.Config, request.Binding); err != nil {
		problem(w, status, err.Error())
		return
	}
	if request.Binding.Baseline.SHA256 == request.Binding.Candidate.SHA256 {
		problem(w, http.StatusBadRequest, "The draft has no policy changes")
		return
	}
	if changed := policyPackRegistryChanged(active, request.Config); changed != (request.PackDraftRecord != 0) ||
		changed && !g.hasPolicyPackDraftRecord(request.PackDraftRecord, request.Binding.Candidate) {
		problem(w, http.StatusConflict, "Policy pack changes require the verified preview of this exact draft")
		return
	}
	if request.DockerDraftRecord != 0 && !g.validDockerDraft(request.DockerDraftRecord, active, request.Config, request.Binding.Candidate) {
		problem(w, http.StatusConflict, "Docker discovery evidence expired or changed. Import a fresh snapshot for this draft.")
		return
	}
	actor := "account " + p.Username
	candidate, err := g.applyLocked(request.Config, true, actor, request.Reason, 0, false)
	if err != nil {
		policyProblem(w, err)
		return
	}
	stage := approvedPolicyStage{policyStageSubmission: request.policyStageSubmission, Approver: p.Username, ApproverVersion: p.Version}
	stage.Config = candidate
	approval, err := g.RecordAudit(adminaudit.Record{Operation: stageApprovalOperation, Actor: actor,
		Outcome: "success", Revision: candidate.Revision, Resource: stage.evidenceDigest()})
	if err != nil {
		auditAdmissionProblem(w, err)
		return
	}
	stage.ID, stage.Sequence, stage.ApprovedAt = approval.ID, approval.Sequence, approval.Time
	if err := persistDocument(g.policyStagePath(), stage, publishPolicy); err != nil {
		problem(w, http.StatusServiceUnavailable, "Could not confirm the staged policy was saved. Reload the stage before retrying.")
		return
	}
	reply(w, http.StatusCreated, policyStageView{Stage: &stage, Ready: true})
}

func (a *Admin) activatePolicyStage(w http.ResponseWriter, r *http.Request) {
	var request struct {
		ID       string `json:"stage_id"`
		Activate bool   `json:"activate"`
		Reason   string `json:"reason"`
	}
	if err := decodeLimited(w, r, &request, 2<<10); err != nil {
		problem(w, http.StatusBadRequest, "Invalid staged activation request")
		return
	}
	request.Reason = strings.TrimSpace(request.Reason)
	if request.ID == "" || !request.Activate || request.Reason == "" || len(request.Reason) > 150 {
		problem(w, http.StatusBadRequest, "Provide the stage ID, explicit activation and a reason of at most 150 bytes")
		return
	}
	g := a.gateway
	if !g.update.TryLock() {
		problem(w, http.StatusConflict, "Another policy operation is in progress")
		return
	}
	defer g.update.Unlock()
	p, ok := a.policyStageAdministrator(w, r)
	if !ok {
		return
	}
	stage, err := g.readPolicyStage()
	if err != nil {
		problem(w, http.StatusServiceUnavailable, "Could not read the staged policy")
		return
	}
	if stage == nil || stage.ID != request.ID {
		problem(w, http.StatusConflict, "The staged policy changed. Reload it before activation.")
		return
	}
	if status, err := g.checkPolicyStage(stage); err != nil {
		problem(w, status, err.Error())
		return
	}
	reason := fmt.Sprintf("Stage %s approved by %s · %s · Activation reason %s", stage.ID, stage.Approver, stage.Reason, request.Reason)
	committed, err := g.applyLocked(stage.Config, false, "account "+p.Username, reason, 0, stage.PackDraftRecord != 0)
	if err != nil {
		policyProblem(w, err)
		return
	}
	reply(w, http.StatusOK, committed)
}
