package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestDockerProjectionRejectsAmbiguousOrExternalPorts(t *testing.T) {
	id := strings.Repeat("a", 64)
	row := func(ports string) string {
		return fmt.Sprintf(`{"id":%q,"project":"fixture","service":"catalog","running":true,"enabled":"true","application":"catalog","hostname":"catalog.example.test","port":"80","ports":%s}`, id, ports)
	}
	valid := row(`{"80/tcp":[{"HostIP":"127.0.0.1","HostPort":"18091"}],"81/tcp":null}`)
	service, err := parseDockerDiscoveryInspection(valid, "fixture", id)
	if err != nil || service.PublishedPort != 18091 || service.ContainerPort != 80 {
		t.Fatalf("valid port mapping failed: %+v %v", service, err)
	}
	for _, ports := range []string{
		`null`,
		`{"80/tcp":[{"HostIP":"0.0.0.0","HostPort":"18091"}]}`,
		`{"80/udp":[{"HostIP":"127.0.0.1","HostPort":"18091"}]}`,
		`{"80/tcp":[{"HostIP":"127.0.0.1","HostPort":"18091"},{"HostIP":"127.0.0.1","HostPort":"18092"}]}`,
	} {
		if _, err := parseDockerDiscoveryInspection(row(ports), "fixture", id); err == nil {
			t.Fatalf("invalid port mapping accepted: %s", ports)
		}
	}
	if _, err := parseDockerDiscoveryInspection(valid, "different-project", id); err == nil {
		t.Fatal("container outside the selected project was accepted")
	}
}
