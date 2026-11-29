package gateway

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxPathAccessRules = 32
	pathAllowLog       = "allow_log"
	pathDenyLog        = "deny_log"
)

var pathAccessMethod = regexp.MustCompile("^[A-Z][A-Z0-9_-]{0,31}$")

// PathAccessRule is evaluated in policy order against the public request path.
type PathAccessRule struct {
	ID         string `json:"id"`
	Match      string `json:"match"`
	Path       string `json:"path"`
	Method     string `json:"method"`
	SourceCIDR string `json:"source_cidr,omitempty"`
	Action     string `json:"action"`
}

func canonicalAccessPath(value string) bool {
	if !strings.HasPrefix(value, "/") || !utf8.ValidString(value) ||
		strings.ContainsAny(value, "%\\;?#") || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	cleaned := path.Clean(value)
	return value == cleaned || (cleaned != "/" && value == cleaned+"/")
}

func validatePathAccessRules(rules []PathAccessRule) error {
	if len(rules) > maxPathAccessRules {
		return errors.New("path access rules are limited to 32 per application")
	}
	ids := make(map[string]bool, len(rules))
	for i, rule := range rules {
		var problem string
		switch {
		case !identifier.MatchString(rule.ID) || ids[rule.ID]:
			problem = "provide a unique ID of 1–64 letters, numbers, underscores or hyphens"
		case rule.Match != "exact" && rule.Match != "prefix":
			problem = "match must be exact or prefix"
		case len(rule.Path) > 512 || !exceptionPath.MatchString(rule.Path) ||
			!canonicalAccessPath(rule.Path) ||
			(rule.Match == "prefix" && rule.Path != "/" && strings.HasSuffix(rule.Path, "/")):
			problem = "provide a canonical path of at most 512 characters, with no trailing slash for a prefix other than /"
		case rule.Method != "*" && !pathAccessMethod.MatchString(rule.Method):
			problem = "method must be * or an uppercase method name"
		case rule.Action != pathAllowLog && rule.Action != pathDenyLog:
			problem = "action must be allow_log or deny_log"
		case rule.SourceCIDR != "":
			prefix, err := netip.ParsePrefix(rule.SourceCIDR)
			if err != nil || prefix.Addr().Is4In6() || prefix != prefix.Masked() {
				problem = "source must be an IPv4 or IPv6 CIDR with no host bits"
			}
		}
		if problem != "" {
			return fmt.Errorf("path access rule %d: %s", i+1, problem)
		}
		ids[rule.ID] = true
	}
	return nil
}

type compiledPathAccessRule struct {
	PathAccessRule
	source netip.Prefix
}

func compilePathAccessRules(rules []PathAccessRule) []compiledPathAccessRule {
	if len(rules) == 0 {
		return nil
	}
	compiled := make([]compiledPathAccessRule, 0, len(rules))
	for _, rule := range rules {
		source, _ := netip.ParsePrefix(rule.SourceCIDR) // Validated before runtime compilation.
		compiled = append(compiled, compiledPathAccessRule{PathAccessRule: rule, source: source})
	}
	return compiled
}

func matchPathAccess(rules []compiledPathAccessRule, r *http.Request, identity clientIdentity) (PathAccessRule, int, string) {
	if len(rules) == 0 || identity.Invalid {
		// Invalid forwarding retains its existing rejection and event reason.
		return PathAccessRule{}, 0, ""
	}
	if r.URL.RawPath != "" || !canonicalAccessPath(r.URL.Path) {
		return PathAccessRule{}, http.StatusBadRequest, "Noncanonical request path"
	}
	var source netip.Addr
	if identity.KnownIP && (!identity.TrustedPeer || identity.Forwarded) {
		source, _ = netip.ParseAddr(identity.IP)
	}
	for _, rule := range rules {
		if rule.Method != "*" && rule.Method != r.Method {
			continue
		}
		if rule.source.IsValid() && !rule.source.Contains(source) {
			continue
		}
		matches := r.URL.Path == rule.Path
		if !matches && rule.Match == "prefix" {
			matches = rule.Path == "/" || strings.HasPrefix(r.URL.Path, rule.Path+"/")
		}
		if matches {
			if rule.Action == pathDenyLog {
				return rule.PathAccessRule, http.StatusForbidden, "Request denied by path access rule"
			}
			return rule.PathAccessRule, 0, ""
		}
	}
	return PathAccessRule{}, 0, ""
}
