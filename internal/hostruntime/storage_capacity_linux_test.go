//go:build linux

package hostruntime

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFleetDiskCapacityRequiresUsableInodesAndBytes(t *testing.T) {
	// 768 MiB retained plus the existing 768 MiB host headroom.
	exact := unix.Statfs_t{Type: unix.XFS_SUPER_MAGIC, Bsize: 4096, Bavail: (1536 << 20) / 4096, Files: 100, Ffree: 2}
	if err := fleetDiskCapacity(exact, 768); err != nil {
		t.Fatalf("exact fit: %v", err)
	}
	for name, damage := range map[string]func(*unix.Statfs_t){
		"exhausted":        func(s *unix.Statfs_t) { s.Ffree = 0 },
		"one inode short":  func(s *unix.Statfs_t) { s.Ffree-- },
		"unknown total":    func(s *unix.Statfs_t) { s.Files = 0 },
		"free above total": func(s *unix.Statfs_t) { s.Ffree = s.Files + 1 },
		"unknown counters": func(s *unix.Statfs_t) { s.Ffree, s.Files = ^uint64(0), ^uint64(0) },
		"one block short":  func(s *unix.Statfs_t) { s.Bavail-- },
		"bad block size":   func(s *unix.Statfs_t) { s.Bsize = 0 },
		"overflow":         func(s *unix.Statfs_t) { s.Bavail = ^uint64(0) },
		"read only":        func(s *unix.Statfs_t) { s.Flags |= unix.ST_RDONLY },
		"wrong filesystem": func(s *unix.Statfs_t) { s.Type = unix.TMPFS_MAGIC },
	} {
		t.Run(name, func(t *testing.T) {
			fs := exact
			damage(&fs)
			if err := fleetDiskCapacity(fs, 768); !errors.Is(err, ErrBusy) {
				t.Fatalf("unsafe admission: %v", err)
			}
		})
	}
}

func TestCheckpointDiskCapacityCountsBothCaptureCopies(t *testing.T) {
	shape := (Profile{}).RuntimeShape()
	for _, tc := range []struct {
		name    string
		capture bool
		copies  uint64
		initrd  bool
		inodes  uint64
	}{
		{"restore", false, 1, false, 12},
		{"restore with initrd", false, 1, true, 13},
		{"capture", true, 2, false, 11},
		{"capture with initrd", true, 2, true, 11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Profile{}
			if tc.initrd {
				p.Initrd = &Artifact{}
			}
			need := uint64(shape.MemoryMiB+shape.DiskMiB+64) * tc.copies << 20
			fs := unix.Statfs_t{Type: unix.XFS_SUPER_MAGIC, Bsize: 4096, Bavail: need/4096 + 1, Files: 100, Ffree: tc.inodes}
			if err := checkpointDiskCapacity(fs, p, tc.capture); err != nil {
				t.Fatal(err)
			}
			fs.Ffree--
			if err := checkpointDiskCapacity(fs, p, tc.capture); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatalf("one inode short: %v", err)
			}
			fs.Ffree++
			fs.Bavail--
			if err := checkpointDiskCapacity(fs, p, tc.capture); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatalf("one block short: %v", err)
			}
		})
	}
}
