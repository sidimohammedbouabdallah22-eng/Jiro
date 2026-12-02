package gateway

import (
	"context"
	"errors"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/adminaudit"
	"log"
	"net/http"
	"strings"
)

func (g *Gateway) RecordAudit(record adminaudit.Record) (adminaudit.Record, error) {
	if g.audit == nil {
		return record, errors.New("administration auditing is disabled")
	}
	return g.audit.Append(record)
}

func (g *Gateway) AuditExportStatus() adminaudit.ExportStatus {
	if g.auditExporter == nil {
		return adminaudit.ExportStatus{Healthy: true}
	}
	return g.auditExporter.Status()
}
func (g *Gateway) WaitAuditExport(ctx context.Context) error {
	if g.auditExporter == nil {
		return nil
	}
	return g.auditExporter.Wait(ctx)
}
func (g *Gateway) AuditStatus() adminaudit.Status {
	if g.audit == nil {
		return adminaudit.Status{}
	}
	return g.audit.Status()
}

func auditAdmissionProblem(w http.ResponseWriter, err error) {
	if errors.Is(err, adminaudit.ErrUntrustedRate) {
		w.Header().Set("Retry-After", "60")
		problem(w, 429, "Untrusted administration audit rate exhausted")
		return
	}
	problem(w, 503, "Administration audit unavailable or capacity exhausted; change refused")
}

// Denied requests cannot change privileged state. Their single bounded record
// competes only for untrusted audit admission; refusals remain observable in
// journal status/metrics without spending the protected recovery reserve.
func (a *Admin) denyRequest(w http.ResponseWriter, r *http.Request, status int, message string) {
	actor := "unauthenticated"
	if a.authorized(r) {
		actor = a.actor(r)
	}
	_, _ = a.gateway.RecordAudit(adminaudit.Record{Operation: "request.denied", Actor: actor, Outcome: "denied", Status: status, Revision: a.gateway.Config().Revision})
	problem(w, status, message)
}

func (a *Admin) auditRequest(w http.ResponseWriter, r *http.Request, actor string) (http.ResponseWriter, func(), bool) {
	g := a.gateway
	intent, err := g.RecordAudit(adminaudit.Record{Operation: auditOperation(r), Actor: actor, Outcome: "intent", Revision: g.Config().Revision})
	if err != nil {
		auditAdmissionProblem(w, err)
		return w, nil, false
	}
	response := &auditResponse{ResponseWriter: w}
	finish := func() {
		outcome := "failed"
		if response.status >= 200 && response.status < 300 {
			outcome = "success"
			if r.URL.Path == "/api/v1/login" || r.URL.Path == "/api/v1/login/passkey/finish" {
				actor = "administrator"
				if response.actor != "" {
					actor = response.actor
				}
			}
		}
		if _, err := g.RecordAudit(adminaudit.Record{Correlation: intent.Correlation, Operation: intent.Operation, Actor: actor, Outcome: outcome, Status: response.status, Revision: g.Config().Revision}); err != nil {
			log.Print("Administration audit outcome commit failed; inspect audit health")
		}
	}
	return response, finish, true
}

type auditResponse struct {
	actor string
	http.ResponseWriter
	status int
}

func (w *auditResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
		w.ResponseWriter.WriteHeader(status)
	}
}
func (w *auditResponse) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}
func auditOperation(r *http.Request) string {
	switch r.URL.Path {
	case "/api/v1/login":
		return "session.login"
	case "/api/v1/login/oidc":
		return "session.oidc.begin"
	case "/api/v1/login/passkey/begin":
		return "session.passkey.begin"
	case "/api/v1/login/passkey/finish":
		return "session.passkey.login"
	case "/api/v1/me/passkeys/begin", "/api/v1/me/passkeys/finish", "/api/v1/me/passkeys/revoke":
		return "passkey.change.request"
	case "/api/v1/accounts/passkeys-reset":
		return "passkey.recover.request"
	case "/api/v1/accounts/oidc":
		return "account.oidc.request"
	case "/api/v1/security-policy":
		return "security.mfa-policy.request"
	case "/api/v1/logout":
		return "session.logout"
	case "/api/v1/config", "/api/v1/config/apply":
		return "policy.apply.request"
	case "/api/v1/config/validate":
		return "policy.validate"
	case "/api/v1/config/review":
		return "policy.review.replay_binding"
	case "/api/v1/config/pack/preview":
		return "policy.pack.preview"
	case "/api/v1/config/pack/disable":
		return "policy.pack.disable.preview"
	case "/api/v1/config/stage":
		return "policy.stage.request"
	case "/api/v1/config/stage/activate":
		return "policy.stage.activate.request"
	case "/api/v1/traffic-replay":
		return "traffic.shadow_replay"
	case "/api/v1/traffic-review/apply":
		return "traffic.review.apply"
	case "/api/v1/temporary-blocks/create":
		return "temporary_block.create.request"
	case "/api/v1/temporary-blocks/release":
		return "temporary_block.release.request"
	case "/api/v1/config/rollback":
		return "policy.rollback.request"
	case "/api/v1/certificates/reload":
		return "certificate.reload.request"
	case "/api/v1/certificates/renewal":
		return "certificate.renew.request"
	case "/api/v1/applications":
		return "application.create.request"
	case "/api/v1/applications/validate":
		return "application.validate"
	case "/api/v1/applications/docker/preview":
		return "application.docker.preview"
	case "/api/v1/accounts":
		return "account.save.request"
	case "/api/v1/me/password":
		return "account.password.request"
	case "/api/v1/tokens":
		return "automation.create.request"
	case "/api/v1/me/mfa/setup", "/api/v1/me/mfa/enable", "/api/v1/me/mfa/disable":
		return "account.mfa.request"
	case "/api/v1/accounts/mfa-reset":
		return "account.mfa.recover.request"
	default:
		if strings.HasPrefix(r.URL.Path, "/api/v1/tokens/") {
			return "automation.revoke.request"
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/applications/") {
			return "application.delete.request"
		}
		return "api.mutation"
	}
}
