//go:build !linux

package gateway

func feedbackProcessUsage() (float64, uint64) {
	return 0, 0
}
