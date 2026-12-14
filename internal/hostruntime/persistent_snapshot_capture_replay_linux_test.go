//go:build linux

package hostruntime

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// An interrupted clone can leave all the right bytes but no file sync.
// A directory sync alone cannot make those bytes durable on replay.
func TestSnapshotCaptureReplaySync(t *testing.T) {
	for _, tc := range []struct {
		name, disk string
		copyNumber int
		partial    bool
	}{
		{"root", "root.ext4", 1, false},
		{"data", "data.ext4", 2, false},
		{"partial root", "root.ext4", 1, true},
		{"partial data", "data.ext4", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			disk := tc.disk
			dir, p, r := snapshotPairFixture(t)
			id := r.Command.SnapshotID
			if err := snapshotWrite(dir, id+".intent.json", r); err != nil {
				t.Fatal(err)
			}
			intent := filepath.Join(dir, id+".intent.json")
			original, err := os.ReadFile(intent)
			if err != nil {
				t.Fatal(err)
			}
			f := PersistentFleet{p: Profile{Workspace: filepath.Dir(dir)}}
			pending := func() {
				t.Helper()
				raw, err := os.ReadFile(intent)
				if err != nil || !bytes.Equal(raw, original) {
					t.Fatal("intent changed", err)
				}
				used, held, err := f.snapshotUsage()
				if err != nil || used != 1 || !held {
					t.Fatalf("charge %d MiB pending %v error %v", used, held, err)
				}
				if blocked, err := f.snapshotOwnerPending(r.Command.DiskOwnerOperationID); err != nil || !blocked {
					t.Fatal("source no longer fenced", err)
				}
				if _, found, err := f.LookupSnapshot(t.Context(), r.Command); err != nil || found {
					t.Fatal("premature terminal result", err)
				}
			}
			interrupted := errors.New("interrupted before file sync")
			copies := 0
			clone := func(dst, src int) error {
				copies++
				if err := snapshotCopyClone(dst, src); err != nil {
					return err
				}
				if copies == tc.copyNumber {
					if tc.partial {
						if err := unix.Ftruncate(dst, 1); err != nil {
							return err
						}
					}
					return interrupted
				}
				return nil
			}
			publish := func() error { return publishSnapshotPairWithClone(t.Context(), dir, p, r, clone) }
			if err := publish(); !errors.Is(err, interrupted) {
				t.Fatal("missed interruption", err)
			}
			pending()
			path := filepath.Join(dir, id, disk)
			inode := hjInode(t, path)
			if tc.partial {
				for attempt := 0; attempt < 2; attempt++ {
					if err := publish(); !errors.Is(err, ErrRecoveryRequired) {
						t.Fatal("partial copy accepted", err)
					}
					if copies != tc.copyNumber || hjInode(t, path) != inode || snp58Size(t, path) != 1 {
						t.Fatal("partial copy overwritten")
					}
					snp58Absent(t, filepath.Join(dir, id, "seals.json"), "partial copy")
					pending()
				}
				return
			}
			fail := true
			synced := false
			setDurableHook(t, func(op durableOp) error {
				if op.Kind != "fsync" {
					return nil
				}
				var st unix.Stat_t
				if err := unix.Fstat(op.FD, &st); err != nil {
					return err
				}
				if st.Ino != inode {
					return nil
				}
				if !op.Done && fail {
					return unix.EIO
				}
				if op.Done && op.Err == nil {
					synced = true
				}
				return nil
			})
			if err := publish(); !errors.Is(err, unix.EIO) {
				t.Fatalf("replay missed failed %s sync: %v", disk, err)
			}
			if copies != tc.copyNumber || hjInode(t, path) != inode {
				t.Fatal("failed replay advanced or replaced a disk")
			}
			snp58Absent(t, filepath.Join(dir, id, "seals.json"), "failed file sync")
			pending()
			fail = false
			if err := publish(); err != nil {
				t.Fatal(err)
			}
			if !synced || copies != 2 || hjInode(t, path) != inode {
				t.Fatal("replay must sync and reuse the completed copy")
			}
			pending()
			if err := snapshotWrite(dir, id+".ready.json", r); err != nil {
				t.Fatal(err)
			}
			if result, found, err := f.LookupSnapshot(t.Context(), r.Command); err != nil || !found || result.ValidateFor(r.Command) != nil {
				t.Fatal("missing terminal pair", err)
			}
			if used, held, err := f.snapshotUsage(); err != nil || used != 1 || held {
				t.Fatalf("ready charge %d MiB pending %v error %v", used, held, err)
			}
		})
	}
}
