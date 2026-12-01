package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/gateway"
)

// The caller has already checked that address names an explicit loopback IP.
func probeHealth(address, token string) error {
	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
		Timeout:   1500 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	endpoint := url.URL{Scheme: "http", Host: address, Path: "/api/v1/health"}
	request, err := http.NewRequest(http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return fmt.Errorf("health request: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("health request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("Jiro health endpoint returned HTTP %d", response.StatusCode)
	}
	var health gateway.HealthReport
	decoder := json.NewDecoder(io.LimitReader(response.Body, 16<<10))
	if err := decoder.Decode(&health); err != nil {
		return fmt.Errorf("invalid Jiro health response: %w", err)
	}
	if !health.Ready || !health.Healthy {
		return fmt.Errorf("Jiro is not healthy; check the management console")
	}
	return nil
}
