package gateway

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/eventstore"
	"golang.org/x/net/http/httpguts"
)

func parseEventFilters(values url.Values, filters *eventstore.Query) error {
	for _, field := range []struct {
		name string
		ip   *string
	}{{"ip", &filters.IP}, {"destination_ip", &filters.DestinationIP}} {
		if value := values.Get(field.name); value != "" {
			addr, err := netip.ParseAddr(value)
			if err != nil || addr.Zone() != "" {
				return fmt.Errorf("%s must be an IPv4 or IPv6 address", field.name)
			}
			*field.ip = addr.Unmap().String()
		}
	}
	if value := values.Get("hostname"); value != "" {
		host, err := normalizeHostname(value)
		if err != nil {
			return errors.New("Hostname must be a DNS name or IP address without a port")
		}
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		filters.Authority = host
	}
	if value := values.Get("method"); value != "" {
		if len(value) > 32 || !httpguts.ValidHeaderFieldName(value) {
			return errors.New("HTTP method must be a token of at most 32 characters")
		}
		filters.Method = value
	}
	if value := values.Get("status"); value != "" {
		status, err := strconv.Atoi(value)
		if err != nil || status < 100 || status > 599 {
			return errors.New("HTTP status must be between 100 and 599")
		}
		filters.Status = status
	}
	if value := values.Get("rule_id"); value != "" {
		id, err := strconv.ParseInt(value, 10, 32)
		if err != nil || id < 1 {
			return errors.New("Rule ID must be a positive 32-bit integer")
		}
		filters.RuleID = int(id)
	}
	for _, field := range []struct {
		name string
		at   *time.Time
	}{{"from", &filters.From}, {"until", &filters.Until}} {
		if value := values.Get(field.name); value != "" {
			at, err := time.Parse(time.RFC3339Nano, value)
			if err != nil || !time.Unix(0, at.UnixNano()).Equal(at) {
				return fmt.Errorf("%s must be an RFC 3339 timestamp supported by the event store", field.name)
			}
			*field.at = at
		}
	}
	if !filters.From.IsZero() && !filters.Until.IsZero() && !filters.From.Before(filters.Until) {
		return errors.New("From must be earlier than Until")
	}
	return nil
}
