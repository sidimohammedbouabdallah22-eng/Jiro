package gateway

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/adminaudit"
)

const dockerDiscoveryLifetime = 30 * time.Minute
const dockerDiscoveryOperation = "application.docker.draft"

var dockerProjectName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
var dockerServiceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

type DockerDiscoveryOptions struct {
	Project       string
	ListenerPorts [2]uint16
}

func (o DockerDiscoveryOptions) validate() error {
	if o.Project != "" && (!dockerProjectName.MatchString(o.Project) || o.ListenerPorts[0] == 0 || o.ListenerPorts[1] == 0) {
		return errors.New("Docker discovery requires a valid Compose project and fixed management and gateway listener ports")
	}
	return nil
}

type DockerDiscoverySnapshot struct {
	Version    int                      `json:"version"`
	Project    string                   `json:"compose_project"`
	CapturedAt time.Time                `json:"captured_at"`
	Services   []DockerDiscoveryService `json:"services"`
}

type DockerDiscoveryService struct {
	Service       string `json:"compose_service"`
	ContainerID   string `json:"container_id"`
	ApplicationID string `json:"application_id"`
	Hostname      string `json:"hostname"`
	ContainerPort uint16 `json:"container_port"`
	PublishedPort uint16 `json:"published_port"`
}

func (d DockerDiscoverySnapshot) Validate(now time.Time) error {
	if d.Version != 1 || !dockerProjectName.MatchString(d.Project) || len(d.Services) == 0 || len(d.Services) > MaxApplications {
		return errors.New("expected a version 1 Docker snapshot with a Compose project and 1–8 services")
	}
	if d.CapturedAt.After(now.Add(time.Minute)) || !now.Before(d.CapturedAt.Add(dockerDiscoveryLifetime)) {
		return errors.New("Docker snapshot is older than 30 minutes or its capture time is in the future")
	}
	ids, hosts, ports, services, containers := map[string]bool{}, map[string]bool{}, map[uint16]bool{}, map[string]bool{}, map[string]bool{}
	for _, route := range d.Services {
		host, err := normalizeHostname(route.Hostname)
		if err != nil || !strings.Contains(host, ".") || host == "localhost" || strings.HasSuffix(host, ".localhost") {
			return errors.New("Docker route requires an exact DNS hostname")
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return errors.New("Docker route requires a DNS hostname rather than an IP")
		}
		if !identifier.MatchString(route.ApplicationID) || !dockerServiceName.MatchString(route.Service) ||
			!policySHA256(route.ContainerID) || route.ContainerPort == 0 || route.PublishedPort == 0 {
			return errors.New("invalid Docker service identity, application ID or TCP port")
		}
		if ids[route.ApplicationID] || hosts[host] || ports[route.PublishedPort] || services[route.Service] || containers[route.ContainerID] {
			return errors.New("Docker snapshot repeats an application, hostname, host port, Compose service or container")
		}
		ids[route.ApplicationID], hosts[host], ports[route.PublishedPort], services[route.Service], containers[route.ContainerID] = true, true, true, true, true
	}
	return nil
}

func (g *Gateway) draftDockerRoutes(active Config, snapshot DockerDiscoverySnapshot) (Config, error) {
	if active.SchemaVersion != 2 {
		return Config{}, errors.New("save the existing application's hostnames before importing Docker routes")
	}
	candidate := active.clone()
	for _, route := range snapshot.Services {
		if slices.Contains(g.dockerDiscovery.ListenerPorts[:], route.PublishedPort) {
			return Config{}, errors.New("Docker route cannot point to a Jiro listener port")
		}
		host, _ := normalizeHostname(route.Hostname)
		upstream := fmt.Sprintf("http://127.0.0.1:%d", route.PublishedPort)
		candidate.Applications = append(candidate.Applications, newDetectionApplication(route.ApplicationID, route.Service, upstream, []string{host}))
	}
	return candidate, candidate.Validate()
}

func (a *Admin) previewDockerRoutes(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.policyStageAdministrator(w, r); !ok {
		return
	}
	g := a.gateway
	if g.dockerDiscovery.Project == "" {
		problem(w, http.StatusForbidden, "Docker discovery is disabled for this deployment")
		return
	}
	var request struct {
		Revision uint64 `json:"revision"`
		Snapshot string `json:"snapshot"`
	}
	if err := decodeLimited(w, r, &request, 32<<10); err != nil || len(request.Snapshot) > 16<<10 {
		problem(w, http.StatusBadRequest, "Expected a Docker discovery snapshot of at most 16 KiB")
		return
	}
	active := g.Config()
	if request.Revision != active.Revision {
		problem(w, http.StatusConflict, "Active policy changed. Reload it before importing Docker routes.")
		return
	}
	var snapshot DockerDiscoverySnapshot
	if err := decodeReplayJSON([]byte(request.Snapshot), &snapshot); err != nil || snapshot.Project != g.dockerDiscovery.Project {
		problem(w, http.StatusBadRequest, "Expected a discovery snapshot for the configured Compose project")
		return
	}
	if err := snapshot.Validate(time.Now()); err != nil {
		problem(w, http.StatusBadRequest, err.Error())
		return
	}
	candidate, err := g.draftDockerRoutes(active, snapshot)
	if err != nil {
		policyProblem(w, err)
		return
	}
	candidate, err = g.ApplyWithMetadata(candidate, true, a.actor(r), "Check Docker discovery draft")
	if err != nil {
		policyProblem(w, err)
		return
	}
	expires := snapshot.CapturedAt.Add(dockerDiscoveryLifetime).Unix()
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(request.Snapshot)))
	record, err := g.RecordAudit(adminaudit.Record{Operation: dockerDiscoveryOperation, Actor: a.actor(r), Outcome: "success",
		Revision: active.Revision, Resource: dockerDiscoveryTarget(g.dockerDiscovery.Project, policyDigest(candidate)) + "/" + strconv.FormatInt(expires, 10), Correlation: digest})
	if err != nil {
		auditAdmissionProblem(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"draft": candidate, "docker_draft_record": record.Sequence, "snapshot_sha256": digest,
		"expires_at": time.Unix(expires, 0).UTC(), "services": snapshot.Services})
}

func dockerDiscoveryTarget(project, candidate string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(project+"\x00"+candidate)))
}

func (g *Gateway) validDockerDraft(seq uint64, active Config, candidate Config, binding replayPolicy) bool {
	if seq == 0 || g.audit == nil || g.dockerDiscovery.Project == "" || len(candidate.Applications) <= len(active.Applications) {
		return false
	}
	records, err := g.audit.After(seq-1, 1)
	if err != nil || len(records) != 1 {
		return false
	}
	record := records[0]
	if record.Sequence != seq || record.Operation != dockerDiscoveryOperation || record.Outcome != "success" ||
		record.Revision != binding.Revision || !policySHA256(record.Correlation) {
		return false
	}
	target, expiry, ok := strings.Cut(record.Resource, "/")
	exp, err := strconv.ParseInt(expiry, 10, 64)
	if !ok || target != dockerDiscoveryTarget(g.dockerDiscovery.Project, binding.SHA256) || err != nil || time.Now().Unix() >= exp {
		return false
	}
	for _, app := range candidate.Applications[len(active.Applications):] {
		u, err := url.Parse(app.Upstream)
		if err != nil || u.Hostname() != "127.0.0.1" || u.Scheme != "http" {
			return false
		}
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || slices.Contains(g.dockerDiscovery.ListenerPorts[:], uint16(port)) {
			return false
		}
	}
	return true
}
