package operations

import (
	"errors"
	"os"
	"syscall"
)

func preserveAuditOwner(f *os.File, source os.FileInfo) error {
	if source.Mode().Perm()&0077 != 0 {
		return errors.New("active audit journal must deny group and other access")
	}
	return auditOwnerMode(f, source, source.Mode().Perm())
}
func preserveAuditLeaseOwner(f *os.File, source os.FileInfo) error {
	return auditOwnerMode(f, source, 0600)
}
func auditOwnerMode(f *os.File, source os.FileInfo, mode os.FileMode) error {
	stat, ok := source.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("audit owner is unavailable")
	}
	if err := f.Chown(int(stat.Uid), int(stat.Gid)); err != nil {
		return err
	}
	return f.Chmod(mode)
}
