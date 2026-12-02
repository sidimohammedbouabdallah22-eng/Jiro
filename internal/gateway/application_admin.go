package gateway

import (
	"net/http"
	"strings"
)

func (a *Admin) createApplication(w http.ResponseWriter, r *http.Request) {
	a.checkApplicationDraft(w, r, false)
}

func (a *Admin) validateApplication(w http.ResponseWriter, r *http.Request) {
	a.checkApplicationDraft(w, r, true)
}

func (a *Admin) checkApplicationDraft(w http.ResponseWriter, r *http.Request, validateOnly bool) {
	var request struct {
		Revision      uint64   `json:"revision"`
		ApplicationID string   `json:"application_id"`
		Name          string   `json:"name"`
		Hosts         []string `json:"hosts"`
		Upstream      string   `json:"upstream"`
		Reason        string   `json:"reason"`
	}
	if err := decode(w, r, &request); err != nil {
		problem(w, 400, err.Error())
		return
	}
	c := a.gateway.Config()
	if request.Revision != c.Revision {
		problem(w, 409, "Configuration changed; reload before adding an application")
		return
	}
	if c.SchemaVersion != 2 {
		problem(w, 409, "Configure and save the existing application's hostnames before adding applications")
		return
	}
	if strings.TrimSpace(request.Reason) == "" {
		problem(w, 400, "A change reason is required")
		return
	}
	c.Applications = append(c.Applications, newDetectionApplication(request.ApplicationID, request.Name, request.Upstream, request.Hosts))
	updated, err := a.gateway.ApplyWithMetadata(c, validateOnly, a.actor(r), request.Reason)
	if err != nil {
		policyProblem(w, err)
		return
	}
	if validateOnly {
		reply(w, 200, map[string]uint64{"revision": updated.Revision})
		return
	}
	reply(w, 200, updated)
}

func newDetectionApplication(id, name, upstream string, hosts []string) Application {
	leaf := Defaults()
	leaf.ApplicationID, leaf.Name, leaf.Upstream, leaf.Mode = id, name, upstream, "detection"
	return ApplicationFromConfig(leaf, hosts)
}

func (a *Admin) deleteApplication(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Revision uint64 `json:"revision"`
		Reason   string `json:"reason"`
	}
	if err := decode(w, r, &request); err != nil {
		problem(w, 400, err.Error())
		return
	}
	c := a.gateway.Config()
	if request.Revision != c.Revision {
		problem(w, 409, "Configuration changed; reload before removing an application")
		return
	}
	if c.SchemaVersion != 2 || len(c.Applications) <= 1 {
		problem(w, 409, "The deployment must retain at least one application")
		return
	}
	if strings.TrimSpace(request.Reason) == "" {
		problem(w, 400, "A change reason is required")
		return
	}
	index := -1
	for i, app := range c.Applications {
		if app.ApplicationID == r.PathValue("application") {
			index = i
			break
		}
	}
	if index < 0 {
		problem(w, 404, "Application unavailable")
		return
	}
	c.Applications = append(c.Applications[:index], c.Applications[index+1:]...)
	updated, err := a.gateway.ApplyWithMetadata(c, false, a.actor(r), request.Reason)
	if err != nil {
		policyProblem(w, err)
		return
	}
	reply(w, 200, updated)
}
