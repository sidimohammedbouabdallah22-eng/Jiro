//go:build !linux

package gateway

// Non-Linux evidence covers file sync, atomic visibility and process exits only.
// Directory-durability qualification remains Linux-specific.
func syncPolicyDirectory(string) error { return nil }
