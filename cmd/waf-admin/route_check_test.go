package main

import (
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckRouteVerifiesTLSAndStopsAtRedirect(t *testing.T) {
	var followed atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != "example.com" || !strings.HasPrefix(r.Host, "example.com:") {
			http.Error(w, "unexpected hostname", http.StatusMisdirectedRequest)
			return
		}
		switch r.URL.Path {
		case "/downgrade":
			http.Redirect(w, r, "http://example.com/followed", http.StatusFound)
		case "/external":
			http.Redirect(w, r, "https://other.example.com/followed", http.StatusFound)
		case "/same":
			http.Redirect(w, r, "/followed", http.StatusFound)
		case "/bad-redirect":
			w.Header().Set("Location", "/%zz?secret=private")
			w.WriteHeader(http.StatusFound)
		case "/followed":
			followed.Add(1)
		default:
			_, _ = fmt.Fprint(w, "sample application")
		}
	}))
	defer server.Close()
	ip, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "fixture.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	base := "https://example.com:" + port
	options := routeOptions{
		url: base + "/", frontendIP: ip, caFile: caPath, bodyMarker: "sample application",
		expectedStatus: 200, timeout: 3 * time.Second,
	}
	got, err := checkRoute(options)
	if err != nil || !got.TLSVerified || got.Status != 200 || got.Peer != server.Listener.Addr().String() {
		t.Fatalf("healthy route: %+v, %v", got, err)
	}
	options.bodyMarker = "wrong backend"
	if _, err := checkRoute(options); err == nil || !strings.Contains(err.Error(), "expected text") {
		t.Fatalf("unexpected marker check result: %v", err)
	}
	untrusted := options
	untrusted.caFile = ""
	if _, err := checkRoute(untrusted); err == nil {
		t.Fatal("untrusted certificate passed")
	}
	wrongHostname := options
	wrongHostname.url = "https://wrong.invalid:" + port + "/"
	if _, err := checkRoute(wrongHostname); err == nil {
		t.Fatal("wrong certificate hostname passed")
	}

	options.bodyMarker = ""
	options.expectedStatus = 302
	for _, tc := range []struct {
		path, result, message string
	}{
		{"/same", "same_hostname", ""},
		{"/downgrade", "https_to_http", "redirected to HTTP"},
		{"/external", "different_hostname", "leaves the application hostname"},
		{"/bad-redirect", "", "without a valid HTTP or HTTPS destination"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			options.url = base + tc.path
			got, err := checkRoute(options)
			if got.Status != 302 || got.Redirect != tc.result {
				t.Fatalf("redirect: %+v, %v", got, err)
			}
			if tc.message == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.message) || strings.Contains(err.Error(), "private") {
				t.Fatalf("unexpected redirect error: %v", err)
			}
		})
	}
	if followed.Load() != 0 {
		t.Fatal("probe followed a redirect")
	}
}
