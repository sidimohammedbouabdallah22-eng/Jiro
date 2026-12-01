package gateway

import (
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/adminaudit"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/certificates"
)

type certificateRenewalStatus struct {
	Enabled bool   `json:"enabled"`
	State   string `json:"state"`
	Checked string `json:"checked_at,omitempty"`
}

type certificateRenewal struct {
	socket  string
	mu      sync.Mutex
	state   string
	checked time.Time
}

func (a *Admin) certificateRenewalStatus(w http.ResponseWriter, _ *http.Request) {
	reply(w, http.StatusOK, a.renewalStatus())
}

func (a *Admin) renewalStatus() certificateRenewalStatus {
	renewal := &a.renewal
	renewal.mu.Lock()
	status := certificateRenewalStatus{
		Enabled: renewal.socket != "" && a.gateway.certificates.Load() != nil,
		State:   renewal.state,
	}
	if !renewal.checked.IsZero() {
		status.Checked = renewal.checked.UTC().Format(time.RFC3339)
	}
	renewal.mu.Unlock()
	return status
}

func (a *Admin) requestCertificateRenewal(w http.ResponseWriter, r *http.Request) {
	var request struct{}
	if err := decode(w, r, &request); err != nil {
		problem(w, http.StatusBadRequest, "Expected an empty JSON object")
		return
	}
	manager := a.gateway.certificates.Load()
	renewal := &a.renewal
	if renewal.socket == "" || manager == nil {
		problem(w, http.StatusConflict, "Certbot renewal is not configured for this listener")
		return
	}
	renewal.mu.Lock()
	if renewal.state == "checking" || time.Since(renewal.checked) < 30*time.Second {
		renewal.mu.Unlock()
		problem(w, http.StatusTooManyRequests, "A certificate check is running or has just finished")
		return
	}
	renewal.state = "checking"
	renewal.mu.Unlock()
	go a.finishCertificateRenewal(manager, a.actor(r))
	reply(w, http.StatusAccepted, certificateRenewalStatus{Enabled: true, State: "checking"})
}

func (a *Admin) finishCertificateRenewal(manager *certificates.Manager, actor string) {
	renewal := &a.renewal
	state := checkRenewalSocket(renewal.socket, manager)
	outcome := "success"
	if state != "renewed" && state != "not_due" && state != "activated" {
		outcome = "failed"
	}
	if _, err := a.gateway.RecordAudit(adminaudit.Record{
		Operation: "certificate.renew." + state, Actor: actor, Outcome: outcome,
		Resource: manager.Status().Fingerprint,
	}); err != nil {
		state = "audit_failed"
	}
	renewal.mu.Lock()
	renewal.state = state
	renewal.checked = time.Now()
	renewal.mu.Unlock()
}

func checkRenewalSocket(socket string, manager *certificates.Manager) string {
	conn, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return "unavailable"
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(110 * time.Second)); err != nil {
		return "unavailable"
	}
	response, err := io.ReadAll(io.LimitReader(conn, 128))
	if err != nil {
		return "failed"
	}
	state, fingerprint, ok := strings.Cut(strings.TrimSpace(string(response)), " ")
	sum, err := hex.DecodeString(fingerprint)
	if !ok || err != nil || len(sum) != 32 || (state != "renewed" && state != "not_due") {
		return "failed"
	}
	previous := manager.Status().Fingerprint
	if manager.Reload() != nil || manager.Status().Fingerprint != fingerprint {
		return "activation_failed"
	}
	if state == "not_due" && previous != fingerprint {
		return "activated"
	}
	return state
}
