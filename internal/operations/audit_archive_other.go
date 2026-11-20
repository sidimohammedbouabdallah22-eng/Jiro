//go:build !linux

package operations

import (
	"errors"
	"os"
)

func preserveAuditOwner(f *os.File, source os.FileInfo) error {
	return errors.New("durable audit rotation is qualified on Linux only")
}

func preserveAuditLeaseOwner(f *os.File, source os.FileInfo) error {
	return preserveAuditOwner(f, source)
}
