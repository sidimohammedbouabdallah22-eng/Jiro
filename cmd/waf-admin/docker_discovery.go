package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/gateway"
)

const dockerLabelsTemplate = `{"id":{{json .Id}},"running":{{json .State.Running}},"project":{{json (index .Config.Labels "com.docker.compose.project")}},"service":{{json (index .Config.Labels "com.docker.compose.service")}},"enabled":{{json (index .Config.Labels "io.jiro.discovery")}},"application":{{json (index .Config.Labels "io.jiro.application")}},"hostname":{{json (index .Config.Labels "io.jiro.hostname")}},"port":{{json (index .Config.Labels "io.jiro.port")}},"ports":{{json .NetworkSettings.Ports}}}`

var dockerID = regexp.MustCompile(`^[a-f0-9]{64}$`)

func runDockerDiscover(args []string) error {
	flags := flag.NewFlagSet("docker-discover", flag.ContinueOnError)
	project := flags.String("project", "", "Compose project to inspect")
	socket := flags.String("socket", "/var/run/docker.sock", "Local Linux Docker daemon Unix socket")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if flags.NArg() != 0 || *project == "" || len(*project) > 63 || runtime.GOOS != "linux" ||
		!filepath.IsAbs(*socket) || strings.ContainsAny(*socket, "\r\n?#") {
		return errors.New("docker-discover requires a Linux Docker host, a local Unix socket and an explicit Compose project")
	}
	info, err := os.Stat(*socket)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return errors.New("Docker Unix socket unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	output, err := dockerDiscoveryOutput(ctx, *socket, "container", "ls", "--no-trunc",
		"--filter", "label=com.docker.compose.project="+*project, "--filter", "label=io.jiro.discovery=true", "--format", "{{.ID}}")
	if err != nil {
		return err
	}
	ids := strings.Fields(output)
	if len(ids) == 0 || len(ids) > gateway.MaxApplications {
		return errors.New("expected 1–8 running containers with discovery enabled in the selected project")
	}
	for _, id := range ids {
		if !dockerID.MatchString(id) {
			return errors.New("Docker returned an invalid container ID")
		}
	}
	output, err = dockerDiscoveryOutput(ctx, *socket, append([]string{"container", "inspect", "--format", dockerLabelsTemplate}, ids...)...)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) != len(ids) {
		return errors.New("Docker container set changed during discovery; rerun the scan")
	}
	snapshot := gateway.DockerDiscoverySnapshot{Version: 1, Project: *project, CapturedAt: time.Now().UTC()}
	for i, line := range lines {
		service, err := parseDockerDiscoveryInspection(line, *project, ids[i])
		if err != nil {
			return err
		}
		snapshot.Services = append(snapshot.Services, service)
	}
	slices.SortFunc(snapshot.Services, func(a, b gateway.DockerDiscoveryService) int { return strings.Compare(a.Service, b.Service) })
	if err := snapshot.Validate(time.Now()); err != nil {
		return err
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(snapshot)
}

type dockerDiscoveryBuffer struct{ data bytes.Buffer }

func (b *dockerDiscoveryBuffer) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > 64<<10 {
		return 0, errors.New("Docker discovery reply exceeds the size limit")
	}
	return b.data.Write(p)
}

func dockerDiscoveryOutput(ctx context.Context, socket string, args ...string) (string, error) {
	command := exec.CommandContext(ctx, "docker", append([]string{"--host", "unix://" + socket}, args...)...)
	for _, entry := range command.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if !slices.Contains([]string{"DOCKER_CONTEXT", "DOCKER_HOST", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"}, name) {
			command.Env = append(command.Env, entry)
		}
	}
	command.WaitDelay = time.Second
	var result dockerDiscoveryBuffer
	command.Stdout = &result
	if err := command.Run(); err != nil {
		return "", errors.New("Docker inventory failed. Check the CLI, local socket access or whether containers changed, then retry.")
	}
	return result.data.String(), nil
}

func parseDockerDiscoveryInspection(data, project, id string) (gateway.DockerDiscoveryService, error) {
	var row struct {
		ID, Project, Service, Enabled, Application, Hostname, Port string
		Running                                                    bool
		Ports                                                      map[string][]struct{ HostIP, HostPort string }
	}
	if err := json.Unmarshal([]byte(data), &row); err != nil || row.ID != id ||
		row.Project != project || !row.Running || row.Enabled != "true" {
		return gateway.DockerDiscoveryService{}, errors.New("Docker container changed during discovery; rerun the scan")
	}
	port, err := strconv.ParseUint(row.Port, 10, 16)
	if err != nil || port == 0 || row.Port != strconv.FormatUint(port, 10) {
		return gateway.DockerDiscoveryService{}, fmt.Errorf("container %.12s needs a numeric io.jiro.port label for its TCP service", id)
	}
	published := row.Ports[row.Port+"/tcp"]
	if len(published) != 1 || published[0].HostIP != "127.0.0.1" {
		return gateway.DockerDiscoveryService{}, fmt.Errorf("container %.12s must publish the labeled TCP port exactly once on 127.0.0.1", id)
	}
	hostPort, err := strconv.ParseUint(published[0].HostPort, 10, 16)
	if err != nil || hostPort == 0 {
		return gateway.DockerDiscoveryService{}, fmt.Errorf("container %.12s has an invalid published TCP port", id)
	}
	return gateway.DockerDiscoveryService{Service: row.Service, ContainerID: row.ID, ApplicationID: row.Application,
		Hostname: row.Hostname, ContainerPort: uint16(port), PublishedPort: uint16(hostPort)}, nil
}
