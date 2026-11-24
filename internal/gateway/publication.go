package gateway

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrPolicyPublicationUncertain means the new policy name is visible, but its
// durability has not been confirmed. Keep inspecting with the last runtime;
// refuse policy mutations/history claims until a verified restart reconciles it.
var ErrPolicyPublicationUncertain = errors.New("policy publication durability is uncertain; restart required")

func publishPolicy(from, to string) error {
	return publishPolicyWith(from, to, os.Rename, syncPolicyDirectory)
}
func publishPolicyWith(from, to string, rename func(string, string) error, syncDir func(string) error) error {
	if err := rename(from, to); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(to)); err != nil {
		return fmt.Errorf("%w: %v", ErrPolicyPublicationUncertain, err)
	}
	return nil
}

// Sync only newly created directories and the existing parent receiving their
// names. Traversal-only ancestors of an existing deployment need not be readable.
func ensurePolicyDirectory(path string, syncDir func(string) error) error {
	missing := []string{}
	current := path
	for {
		_, err := os.Stat(current)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		missing = append(missing, current)
		parent := filepath.Dir(current)
		if parent == current {
			return err
		}
		current = parent
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	for _, directory := range missing {
		if err := syncDir(directory); err != nil {
			return err
		}
	}
	if len(missing) > 0 {
		return syncDir(current)
	}
	return nil
}
