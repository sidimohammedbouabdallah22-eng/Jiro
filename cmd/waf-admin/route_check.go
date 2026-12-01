package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

type routeOptions struct {
	url, frontendIP, caFile, bodyMarker string
	expectedStatus                      int
	timeout                             time.Duration
}

type routeResult struct {
	Peer        string `json:"peer,omitempty"`
	Status      int    `json:"status,omitempty"`
	TLSVerified bool   `json:"tls_verified"`
	Redirect    string `json:"redirect,omitempty"`
}

func runRouteCheck(args []string) error {
	var options routeOptions
	flags := flag.NewFlagSet("check-route", flag.ContinueOnError)
	flags.StringVar(&options.url, "url", "", "Application URL through Jiro, using a read-only path")
	flags.StringVar(&options.frontendIP, "frontend-ip", "", "Use this gateway IP instead of DNS while retaining the URL hostname and TLS SNI")
	flags.StringVar(&options.caFile, "ca-file", "", "Optional additional PEM CA for the frontend certificate")
	flags.StringVar(&options.bodyMarker, "body-contains", "", "Optional public text expected in the first 256 KiB of the response")
	flags.IntVar(&options.expectedStatus, "expect-status", 200, "Expected HTTP status from 200 through 399")
	flags.DurationVar(&options.timeout, "timeout", 5*time.Second, "Total probe deadline from 1s through 30s")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	result, err := checkRoute(options)
	return writeResponse(response{Operation: "check-route", Result: result}, err)
}

func checkRoute(options routeOptions) (routeResult, error) {
	var result routeResult
	target, err := url.Parse(options.url)
	if err != nil || target.Hostname() == "" || (target.Scheme != "http" && target.Scheme != "https") ||
		target.User != nil || target.ForceQuery || target.RawQuery != "" || target.Fragment != "" {
		return result, errors.New("provide an HTTP or HTTPS application URL without credentials, query parameters or fragments")
	}
	if options.expectedStatus < 200 || options.expectedStatus > 399 || options.timeout < time.Second || options.timeout > 30*time.Second {
		return result, errors.New("expected status must be 200..399 and timeout must be 1s..30s")
	}
	var frontendIP netip.Addr
	if options.frontendIP != "" {
		frontendIP, err = netip.ParseAddr(options.frontendIP)
		if err != nil || frontendIP.Zone() != "" {
			return result, errors.New("frontend-ip must be a bare IPv4 or IPv6 address")
		}
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if options.caFile != "" {
		if target.Scheme != "https" {
			return result, errors.New("ca-file requires an HTTPS application URL")
		}
		pem, err := os.ReadFile(options.caFile)
		if err != nil {
			return result, fmt.Errorf("read frontend CA: %w", err)
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			return result, fmt.Errorf("read system trust roots: %w", err)
		}
		if !roots.AppendCertsFromPEM(pem) {
			return result, errors.New("ca-file contains no PEM certificates")
		}
		tlsConfig.RootCAs = roots
	}
	dialer := &net.Dialer{}
	transport := &http.Transport{
		TLSClientConfig:        tlsConfig,
		ForceAttemptHTTP2:      true,
		MaxResponseHeaderBytes: 64 << 10,
		DisableKeepAlives:      true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if frontendIP.IsValid() {
				_, port, err := net.SplitHostPort(address)
				if err != nil {
					return nil, err
				}
				address = net.JoinHostPort(frontendIP.String(), port)
			}
			return dialer.DialContext(ctx, network, address)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), options.timeout)
	defer cancel()
	defer transport.CloseIdleConnections()
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		result.Peer = info.Conn.RemoteAddr().String()
	}}
	request, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, target.String(), nil)
	if err != nil {
		return result, err
	}
	request.Header.Set("User-Agent", "Jiro route check")
	resp, err := transport.RoundTrip(request)
	if err != nil {
		return result, fmt.Errorf("request through Jiro: %w", err)
	}
	defer resp.Body.Close()
	result.Status = resp.StatusCode
	result.TLSVerified = resp.TLS != nil && len(resp.TLS.VerifiedChains) > 0
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		header := resp.Header.Get("Location")
		location, err := target.Parse(header)
		switch {
		case header == "" || err != nil || location.Hostname() == "" ||
			(location.Scheme != "http" && location.Scheme != "https") || location.User != nil:
			return result, errors.New("received a redirect without a valid HTTP or HTTPS destination")
		case target.Scheme == "https" && location.Scheme == "http":
			result.Redirect = "https_to_http"
			return result, errors.New("Jiro served HTTPS but the application redirected to HTTP")
		case !strings.EqualFold(target.Hostname(), location.Hostname()):
			result.Redirect = "different_hostname"
			return result, errors.New("redirect leaves the application hostname")
		default:
			result.Redirect = "same_hostname"
		}
	}
	if result.Status != options.expectedStatus {
		return result, fmt.Errorf("received HTTP %d, expected %d", result.Status, options.expectedStatus)
	}
	if options.bodyMarker != "" {
		body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		if err != nil {
			return result, fmt.Errorf("read response: %w", err)
		}
		if !bytes.Contains(body, []byte(options.bodyMarker)) {
			return result, errors.New("expected text was absent from the first 256 KiB")
		}
	}
	return result, nil
}
