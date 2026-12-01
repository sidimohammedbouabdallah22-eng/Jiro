package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProbeHealthChecksReadinessAndHealth(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
		code int
		want bool
	}{
		{"healthy", `{"ready":true,"healthy":true}`, 200, true},
		{"degraded", `{"ready":true,"healthy":false}`, 200, false},
		{"stopping", `{"ready":false,"healthy":false}`, 503, false},
		{"unauthorized", `{}`, 401, false},
		{"malformed", `oops`, 200, false},
		{"redirect", `{}`, 302, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/health" || r.Header.Get("Authorization") != "Bearer test-token" {
					t.Error("health request omitted its intended endpoint or credential")
				}
				if test.code == http.StatusFound {
					w.Header().Set("Location", "/unexpected")
				}
				w.WriteHeader(test.code)
				fmt.Fprint(w, test.body)
			}))
			defer server.Close()
			if err := probeHealth(strings.TrimPrefix(server.URL, "http://"), "test-token"); (err == nil) != test.want {
				t.Fatalf("probe result = %v, success wanted = %v", err, test.want)
			}
		})
	}
}
