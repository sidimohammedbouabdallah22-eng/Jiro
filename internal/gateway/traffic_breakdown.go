package gateway

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"slices"
	"strings"
)

const (
	observationKeys    = 64
	observationTop     = 10
	observationMaxPath = 512
)

// A full table cancels one count from every key and the incoming key.
// Retained counts are exact until the first cancellation, then lower bounds.
type observedFrequency[K comparable] struct {
	counts           map[K]uint64
	total, cancelled uint64
}

func (f *observedFrequency[K]) record(key K) {
	f.total++
	if count := f.counts[key]; count > 0 {
		f.counts[key] = count + 1
		return
	}
	if len(f.counts) < observationKeys {
		f.counts[key] = 1
		return
	}
	f.cancelled++
	for existing, count := range f.counts {
		if count == 1 {
			delete(f.counts, existing)
		} else {
			f.counts[existing] = count - 1
		}
	}
}

type routeName struct {
	method, path string
	id           [16]byte
}

type routeHasher struct {
	hash.Hash
	input  [sha256.Size + 16]byte
	digest [sha256.Size]byte
}

type attributionCounts struct {
	Direct            uint64 `json:"direct"`
	Forwarded         uint64 `json:"forwarded"`
	MissingForwarding uint64 `json:"missing_forwarding"`
	InvalidForwarding uint64 `json:"invalid_forwarding"`
	UnknownPeer       uint64 `json:"unknown_peer"`
}

type trafficBreakdown struct {
	clients     observedFrequency[string]
	routes      observedFrequency[routeName]
	attribution attributionCounts
	knownPaths  map[routeName]string
	hasher      routeHasher
}

func newTrafficBreakdown(app *runtime) *trafficBreakdown {
	b := &trafficBreakdown{
		clients:    observedFrequency[string]{counts: make(map[string]uint64, observationKeys)},
		routes:     observedFrequency[routeName]{counts: make(map[routeName]uint64, observationKeys)},
		knownPaths: map[routeName]string{},
	}
	if app != nil {
		for _, exception := range app.config.ScopedExceptions {
			b.knownPaths[routeName{method: exception.Method, path: exception.Path}] = exception.Path
		}
		if reservation := app.traffic.ClientBodyReservation; reservation != nil {
			b.knownPaths[routeName{method: reservation.Method, path: reservation.Path}] = reservation.Path
		}
	}
	var secret [32]byte
	rand.Read(secret[:])
	b.hasher.Hash = hmac.New(sha256.New, secret[:])
	return b
}

func observationMethod(method string) string {
	for _, known := range [...]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"} {
		if method == known {
			return known
		}
	}
	return "Other"
}

func (b *trafficBreakdown) route(method, path string) routeName {
	method = observationMethod(method)
	if path == "/" {
		return routeName{method: method, path: "/"}
	}
	if path == "" || len(path) > observationMaxPath {
		return routeName{}
	}
	if known, exists := b.knownPaths[routeName{method: method, path: path}]; exists {
		return routeName{method: method, path: known}
	}
	return routeName{method: method, id: b.fingerprint(method, path)}
}

func (b *trafficBreakdown) fingerprint(domain, value string) [16]byte {
	h := &b.hasher
	data := append(h.input[:0], domain...)
	data = append(data, 0)
	valueHash := sha256.Sum256([]byte(value))
	data = append(data, valueHash[:]...)
	h.Reset()
	h.Write(data)
	digest := h.Sum(h.digest[:0])
	var id [16]byte
	copy(id[:], digest)
	return id
}

func (b *trafficBreakdown) record(identity clientIdentity, route routeName) {
	if route.method != "" {
		b.routes.record(route)
	}
	switch {
	case !identity.KnownIP:
		b.attribution.UnknownPeer++
		return
	case identity.Invalid:
		b.attribution.InvalidForwarding++
		return
	case identity.Forwarded:
		b.attribution.Forwarded++
	case identity.TrustedPeer:
		b.attribution.MissingForwarding++
		return
	default:
		b.attribution.Direct++
	}
	ip := identity.IP
	if b.clients.counts[ip] == 0 && len(b.clients.counts) < observationKeys {
		ip = strings.Clone(ip)
	}
	b.clients.record(ip)
}

type trafficGroup struct {
	Label    string `json:"label"`
	Attempts uint64 `json:"attempts"`
}

type trafficGroups struct {
	Items       []trafficGroup `json:"items"`
	Total       uint64         `json:"total"`
	Approximate bool           `json:"approximate"`
}

type trafficBreakdownSnapshot struct {
	Clients            trafficGroups     `json:"clients"`
	Routes             trafficGroups     `json:"routes"`
	Attribution        attributionCounts `json:"attribution"`
	ConcentratedClient bool              `json:"concentrated_client"`
}

func (b *trafficBreakdown) snapshot() trafficBreakdownSnapshot {
	clients := trafficGroups{Items: make([]trafficGroup, 0, len(b.clients.counts)), Total: b.clients.total, Approximate: b.clients.cancelled > 0}
	for ip, count := range b.clients.counts {
		clients.Items = append(clients.Items, trafficGroup{Label: ip, Attempts: count})
	}
	routes := trafficGroups{Items: make([]trafficGroup, 0, len(b.routes.counts)), Total: b.routes.total, Approximate: b.routes.cancelled > 0}
	for key, count := range b.routes.counts {
		label := key.path
		if label == "" {
			label = "Route " + hex.EncodeToString(key.id[:])
		}
		routes.Items = append(routes.Items, trafficGroup{Label: key.method + " " + label, Attempts: count})
	}
	return trafficBreakdownSnapshot{Clients: clients, Routes: routes, Attribution: b.attribution}
}

func (s *trafficBreakdownSnapshot) rank() {
	for _, groups := range []*trafficGroups{&s.Clients, &s.Routes} {
		slices.SortFunc(groups.Items, func(a, b trafficGroup) int {
			if a.Attempts != b.Attempts {
				return cmp.Compare(b.Attempts, a.Attempts)
			}
			return cmp.Compare(a.Label, b.Label)
		})
		groups.Items = groups.Items[:min(observationTop, len(groups.Items))]
	}
	total := s.Clients.Total
	s.ConcentratedClient = total >= 20 && len(s.Clients.Items) > 0 &&
		s.Clients.Items[0].Attempts >= total-total/2
}
