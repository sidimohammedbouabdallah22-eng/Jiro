package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// ProxyFromEnvironment caches its first environment read. A child process keeps
// this end-to-end test independent of requests made by earlier package tests.
func TestSingleUpstreamIgnoresProxyEnvironment(t *testing.T) {
	if os.Getenv("JIRO_PROXY_REGRESSION_CHILD") != "1" {
		command := exec.Command(os.Args[0], "-test.run=^TestSingleUpstreamIgnoresProxyEnvironment$", "-test.count=1")
		command.Env = append(os.Environ(), "JIRO_PROXY_REGRESSION_CHILD=1")
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("isolated transport regression: %v\n%s", err, output)
		}
		return
	}
	var proxyCalls, backendCalls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyCalls.Add(1)
		http.Error(w, "unexpected environment proxy", http.StatusBadGateway)
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("https_proxy", proxy.URL)
	t.Setenv("no_proxy", "")
	t.Setenv("REQUEST_METHOD", "")
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendCalls.Add(1)
		fmt.Fprint(w, "direct backend")
	}))
	defer backend.Close()
	c := Defaults()
	c.Upstream = "http://jiro-proxy-subject.invalid:8080"
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := persist(path, c); err != nil {
		t.Fatal(err)
	}
	g, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close(context.Background())
	g.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == "jiro-proxy-subject.invalid:8080" {
			address = strings.TrimPrefix(backend.URL, "http://")
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	w := request(g, "GET", "/", "", "")
	if w.Code != 200 || w.Body.String() != "direct backend" || backendCalls.Load() != 1 || proxyCalls.Load() != 0 {
		t.Fatalf("unexpected routing: status=%d backend=%d proxy=%d", w.Code, backendCalls.Load(), proxyCalls.Load())
	}
}

func shareDeployment(count int, response bool, mode string, requestLimit int64) Config {
	c := Config{SchemaVersion: 2, Revision: 1}
	for i := 0; i < count; i++ {
		policy := Defaults()
		policy.ApplicationID = fmt.Sprintf("app-%d", i)
		policy.RequestLimit, policy.InspectResponse, policy.Mode = requestLimit, response, mode
		c.Applications = append(c.Applications, ApplicationFromConfig(policy, []string{fmt.Sprintf("app-%d.test", i)}))
	}
	return c
}

func TestAdmissionShareEnvelopeMatrix(t *testing.T) {
	for _, tc := range []struct {
		name     string
		count    int
		response bool
		mode     string
		limit    int64
		valid    bool
	}{
		{"six default applications", 6, false, "enforcing", 10 << 20, true},
		{"seven default applications", 7, false, "enforcing", 10 << 20, false},
		{"eight default applications", 8, false, "enforcing", 10 << 20, false},
		{"five with response inspection", 5, true, "enforcing", 10 << 20, true},
		{"six with response inspection", 6, true, "enforcing", 10 << 20, false},
		{"response inspection in detection", 6, true, "detection", 10 << 20, false},
		{"disabled response inspection", 6, true, "disabled", 10 << 20, true},
		{"sentinel exceeds exact share", 8, false, "enforcing", 8 << 20, false},
		{"sentinel fits exact share", 8, false, "enforcing", (8 << 20) - 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateAdmissionShares(shareDeployment(tc.count, tc.response, tc.mode, tc.limit), ResourceLimits{}.defaults())
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v: %v", tc.valid, err)
			}
		})
	}
	t.Run("larger process budget admits eight default envelopes", func(t *testing.T) {
		limits := ResourceLimits{BufferBytes: 321 << 20}.defaults()
		if err := validateAdmissionShares(shareDeployment(8, false, "enforcing", 10<<20), limits); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("malformed body limit rejected before reservation arithmetic", func(t *testing.T) {
		if err := validateAdmissionShares(shareDeployment(2, false, "enforcing", 1<<63-1), ResourceLimits{}.defaults()); err == nil {
			t.Fatal("invalid policy accepted")
		}
	})
}

func TestImpossibleShareRejectedBeforeStartupCompilation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := persist(path, shareDeployment(7, false, "enforcing", 10<<20)); err != nil {
		t.Fatal(err)
	}
	compilations := 0
	g, err := NewWithOptions(path, Options{EngineFactory: func(Config) (coraza.WAF, error) {
		compilations++
		return nil, errors.New("unexpected compilation")
	}})
	if g != nil {
		g.Close(context.Background())
	}
	if err == nil || compilations != 0 || !strings.Contains(err.Error(), "buffer") || !strings.Contains(err.Error(), "-buffer-mib") {
		t.Fatalf("expected actionable admission rejection before compilation, calls=%d err=%v", compilations, err)
	}
}

func TestImpossibleShareCannotChangeLiveOrPersistedPolicy(t *testing.T) {
	g, path := applicationFixture(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	revision := g.Config().Revision
	for _, validateOnly := range []bool{true, false} {
		c := g.Config()
		c.Applications[0].Policy.RequestLimit = 64 << 20
		if _, err := g.Apply(c, validateOnly); err == nil {
			t.Fatal("impossible policy accepted", validateOnly)
		}
		if after, err := os.ReadFile(path); err != nil || string(after) != string(before) || g.Config().Revision != revision {
			t.Fatal("failed validation changed policy or revision")
		}
	}
}
