package operations

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

func TestAuditArchiveLinuxPreservesServiceFileOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("different-owner qualification requires owned root lab")
	}
	p, path, out := archiveFixture(t)
	_, _, options := archiveReceiver(t)
	if e := os.Chown(path, 65534, 65534); e != nil {
		t.Fatal(e)
	}
	if e := os.Chown(p, 65534, 65534); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(p, 0644); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(path + ".lock"); e != nil {
		t.Fatal(e)
	} // Simulate a fresh restore, with no existing lease inode.
	if _, e := ArchiveAudit(context.Background(), p, path, out, options); e != nil {
		t.Fatal(e)
	}
	for _, lock := range []string{p + ".lock", path + ".lock"} {
		info, e := os.Stat(lock)
		if e != nil {
			t.Fatal(e)
		}
		st := info.Sys().(*syscall.Stat_t)
		if st.Uid != 65534 || st.Gid != 65534 || info.Mode().Perm() != 0600 {
			t.Fatalf("new maintenance lock unusable by service: %s %+v", lock, st)
		}
	}
	info, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	stat := info.Sys().(*syscall.Stat_t)
	if stat.Uid != 65534 || stat.Gid != 65534 || info.Mode().Perm() != 0600 {
		t.Fatalf("service file owner/mode changed: %+v %v", stat, info.Mode())
	}
}

func TestAuditArchiveLinuxENOSPCLeavesActiveUntouched(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("owned tmpfs qualification requires root")
	}
	p, path, _ := archiveFixture(t)
	_, _, options := archiveReceiver(t)
	before, _ := os.ReadFile(path)
	mountpoint := filepath.Join(t.TempDir(), "bounded-filesystem")
	if e := os.Mkdir(mountpoint, 0700); e != nil {
		t.Fatal(e)
	}
	command := exec.Command("mount", "-t", "tmpfs", "-o", "size=4096,nr_inodes=32", "jiro-audit-test", mountpoint)
	if output, e := command.CombinedOutput(); e != nil {
		t.Fatalf("owned bounded filesystem mount: %s %v", output, e)
	}
	defer func() {
		if output, e := exec.Command("umount", mountpoint).CombinedOutput(); e != nil {
			t.Errorf("owned bounded filesystem cleanup: %s %v", output, e)
		}
	}()
	if _, e := ArchiveAudit(context.Background(), p, path, filepath.Join(mountpoint, "archive"), options); e == nil {
		t.Fatal("out-of-space archive succeeded")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("ENOSPC changed active journal")
	}
	if _, e := os.Stat(filepath.Join(mountpoint, "archive")); !os.IsNotExist(e) {
		t.Fatal("partial archive was published", e)
	}
}
