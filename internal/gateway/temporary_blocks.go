package gateway

import (
	"crypto/rand"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/eventstore"
)

const maxTemporaryBlocks = 32
const temporaryBlockEvidenceAge = time.Hour

type temporaryBlock struct {
	ID            string    `json:"id"`
	ApplicationID string    `json:"application_id"`
	IP            string    `json:"ip"`
	TriggerID     string    `json:"trigger_id"`
	Sequence      int64     `json:"trigger_sequence"`
	Revision      uint64    `json:"policy_revision"`
	Reason        string    `json:"reason"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type temporaryBlockTable struct {
	mu    sync.RWMutex
	items map[netip.Addr]temporaryBlock
}

func (t *temporaryBlockTable) match(ip netip.Addr, now time.Time) temporaryBlock {
	if !ip.IsValid() {
		return temporaryBlock{}
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	block := t.items[ip]
	if now.Before(block.ExpiresAt) {
		return block
	}
	return temporaryBlock{}
}

func (deployment *runtime) blockApplication(id string) *runtime {
	if deployment.applications != nil {
		return deployment.applications[id]
	}
	if deployment.config.ApplicationID == id {
		return deployment
	}
	return nil
}

func (a *Admin) listTemporaryBlocks(w http.ResponseWriter, _ *http.Request) {
	deployment := a.gateway.active.Load()
	items := []temporaryBlock{}
	collect := func(app *runtime) {
		app.blocks.mu.RLock()
		defer app.blocks.mu.RUnlock()
		now := time.Now()
		for _, block := range app.blocks.items {
			if now.Before(block.ExpiresAt) {
				items = append(items, block)
			}
		}
	}
	if deployment.applications == nil {
		collect(deployment)
	} else {
		for _, app := range deployment.applications {
			collect(app)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ExpiresAt.Before(items[j].ExpiresAt) })
	reply(w, 200, items)
}

func validBlockReason(reason string) bool {
	return strings.TrimSpace(reason) != "" && len(reason) <= 60 && !strings.ContainsAny(reason, "\r\n\x00")
}

func (a *Admin) createTemporaryBlock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ApplicationID string `json:"application_id"`
		Sequence      int64  `json:"trigger_sequence"`
		Minutes       int    `json:"minutes"`
		Reason        string `json:"reason"`
		SharedIP      bool   `json:"confirm_shared_ip"`
	}
	if decodeLimited(w, r, &req, 2048) != nil || !identifier.MatchString(req.ApplicationID) ||
		req.Sequence < 1 || req.Sequence == math.MaxInt64 || req.Minutes < 1 || req.Minutes > 30 ||
		!req.SharedIP || !validBlockReason(req.Reason) {
		problem(w, 400, "Select a retained event, a duration from 1 to 30 minutes, and a reason up to 60 bytes. Confirm the shared-IP impact.")
		return
	}
	g := a.gateway
	id := rand.Text()
	if g.eventStore == nil {
		problem(w, 503, "Durable security events are required")
		return
	}
	page, err := g.QueryEvents(r.Context(), eventstore.Query{
		Application: req.ApplicationID, Before: req.Sequence + 1, Limit: 1, From: time.Now().Add(-temporaryBlockEvidenceAge),
	})
	if err != nil {
		problem(w, 503, "Could not read the triggering security event")
		return
	}
	if len(page.Items) != 1 || page.Items[0].Sequence != req.Sequence {
		problem(w, 404, "Triggering security event is unavailable or older than one hour")
		return
	}
	event := page.Items[0]
	ip, err := netip.ParseAddr(event.IP)
	if err != nil || !event.ClientIPVerified || event.Aggregated || event.Occurrences != 1 ||
		(event.Action != "blocked" && event.Action != "detected") || event.TemporaryBlockID != "" ||
		(len(event.Matches) == 0 && event.AccessRuleAction != pathDenyLog) {
		problem(w, 400, "Select a rule match or path denial with a verified client address")
		return
	}
	var block temporaryBlock
	resource := fmt.Sprintf("%s event=%d minutes=%d %s", id, req.Sequence, req.Minutes, strings.TrimSpace(req.Reason))
	a.changeTemporaryBlock(w, r, "temporary_block.create", resource, func() int {
		deployment := g.active.Load()
		app := deployment.blockApplication(req.ApplicationID)
		now := time.Now()
		if app == nil || event.PolicyRevision != deployment.config.Revision ||
			now.Sub(event.Time) > temporaryBlockEvidenceAge || !event.Time.Before(now) {
			return http.StatusConflict
		}
		table := &app.blocks
		table.mu.Lock()
		defer table.mu.Unlock()
		for key, entry := range table.items {
			if !now.Before(entry.ExpiresAt) {
				delete(table.items, key)
			}
		}
		if _, exists := table.items[ip]; exists || len(table.items) >= maxTemporaryBlocks {
			return http.StatusConflict
		}
		block = temporaryBlock{ID: id, ApplicationID: req.ApplicationID, IP: ip.String(),
			TriggerID: event.ID, Sequence: event.Sequence, Revision: deployment.config.Revision,
			Reason: strings.TrimSpace(req.Reason), ExpiresAt: now.Add(time.Duration(req.Minutes) * time.Minute)}
		if table.items == nil {
			table.items = make(map[netip.Addr]temporaryBlock)
		}
		table.items[ip] = block
		return http.StatusCreated
	}, func() any { return block })
}

func (a *Admin) releaseTemporaryBlock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID            string `json:"id"`
		ApplicationID string `json:"application_id"`
		Reason        string `json:"reason"`
	}
	if decodeLimited(w, r, &req, 2048) != nil || !identifier.MatchString(req.ID) ||
		!identifier.MatchString(req.ApplicationID) || !validBlockReason(req.Reason) {
		problem(w, 400, "Provide a block, application, and release reason up to 60 bytes")
		return
	}
	a.changeTemporaryBlock(w, r, "temporary_block.release", req.ID+" "+strings.TrimSpace(req.Reason), func() int {
		app := a.gateway.active.Load().blockApplication(req.ApplicationID)
		if app != nil {
			app.blocks.mu.Lock()
			defer app.blocks.mu.Unlock()
			for ip, block := range app.blocks.items {
				if block.ID == req.ID && time.Now().Before(block.ExpiresAt) {
					delete(app.blocks.items, ip)
					return http.StatusOK
				}
			}
		}
		return http.StatusNotFound
	}, func() any { return map[string]bool{"released": true} })
}

func (a *Admin) changeTemporaryBlock(w http.ResponseWriter, r *http.Request, operation, resource string, change func() int, response func() any) {
	status := 0
	err := a.securityMutation(r, operation, resource, func() error {
		p, ok := a.liveIdentity(r)
		if !ok || !principalAllows(p, r.Method, r.URL.Path) {
			status = http.StatusForbidden
		} else {
			status = change()
		}
		if status >= 400 {
			return httpStatusError(status)
		}
		return nil
	})
	if err == nil {
		reply(w, status, response())
		return
	}
	switch status {
	case http.StatusForbidden:
		problem(w, status, "Authorization changed")
	case http.StatusConflict:
		problem(w, status, "Policy changed, address is already blocked, or the application has 32 active blocks")
	case http.StatusNotFound:
		problem(w, status, "Active block was not found")
	default:
		problem(w, 503, "Administration audit or update capacity unavailable")
	}
}

type httpStatusError int

func (e httpStatusError) Error() string { return http.StatusText(int(e)) }
