package operations

import (
	"errors"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/gateway"
	"strconv"
	"time"
)

// ProcessResources binds an offline rehearsal to the intended deployment settings.
// Durations use integer nanoseconds so the candidate must echo exact values.
type ProcessResources struct {
	MaxConcurrent  int           `json:"max_concurrent"`
	MaxConnections int           `json:"max_connections"`
	BufferMiB      int64         `json:"buffer_mib"`
	BodyTimeout    time.Duration `json:"body_timeout_ns"`
	RequestTimeout time.Duration `json:"request_timeout_ns"`
}

func DefaultProcessResources() ProcessResources {
	return ProcessResources{64, 256, 256, 15 * time.Second, 60 * time.Second}
}

func (r ProcessResources) validate() error {
	// Validate MiB before shifting; never allow overflow to become a default budget.
	if r.BufferMiB < 4 || r.BufferMiB > 8192 {
		return errors.New("buffer-mib must be 4..8192")
	}
	return r.limits().Validate()
}
func (r ProcessResources) limits() gateway.ResourceLimits {
	return gateway.ResourceLimits{MaxConcurrent: r.MaxConcurrent, MaxConnections: r.MaxConnections, BufferBytes: r.BufferMiB << 20, BodyReadTimeout: r.BodyTimeout, RequestTimeout: r.RequestTimeout}
}
func (r ProcessResources) args() []string {
	return []string{"-max-concurrent", strconv.Itoa(r.MaxConcurrent), "-max-connections", strconv.Itoa(r.MaxConnections), "-buffer-mib", strconv.FormatInt(r.BufferMiB, 10), "-body-timeout", r.BodyTimeout.String(), "-request-timeout", r.RequestTimeout.String()}
}
