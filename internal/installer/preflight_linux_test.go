//go:build linux

package installer

import (
	"syscall"
	"testing"
)

func TestStorageRejectsReadOnlyAndOverflow(t *testing.T) {
	stats := syscall.Statfs_t{Type: 0x58465342, Bsize: 4096, Bavail: 1024, Flags: 1}
	if _, _, err := storageStats(stats); err == nil {
		t.Fatal("read-only XFS accepted despite free blocks")
	}
	stats.Flags = 0
	size, kind, err := storageStats(stats)
	if err != nil || kind != "xfs" || size != 4194304 {
		t.Fatalf("writable XFS: %d %s %v", size, kind, err)
	}
	stats.Bavail = ^uint64(0)
	if _, _, err = storageStats(stats); err == nil {
		t.Fatal("filesystem capacity overflow accepted")
	}
}
