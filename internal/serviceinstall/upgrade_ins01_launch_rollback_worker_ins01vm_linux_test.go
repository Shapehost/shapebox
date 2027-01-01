//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package serviceinstall

import (
	"context"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestINS01RollbackSettlementWorker(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("reserved Linux root guest")
	}
	for _, mode := range []string{"hold", "busy", "completed-cycle", "canceled", "mismatched", "pending", "lost", "renamed", "changed-lock", "torn"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			name := root + "/service-agent"
			create := func() {
				if os.Mkdir(name, 0700) != nil || os.Chown(name, int(UID), int(GID)) != nil {
					t.Fatal("state")
				}
			}
			create()
			record := func(filename string) {
				if os.WriteFile(filename, nil, 0600) != nil || os.Chown(filename, int(UID), int(GID)) != nil {
					t.Fatal("record")
				}
			}
			record(name + "/lock")
			open := func(path string) *os.File {
				f, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { f.Close() })
				return f
			}
			state := restoredObserverState{open(root), open(name)}
			node, peer := open(name+"/lock"), open(name)
			lock := func(f *os.File, op int) error { return unix.Flock(int(f.Fd()), op|unix.LOCK_NB) }
			if lock(node, unix.LOCK_EX) != nil {
				t.Fatal("node lock")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			pending := name + "/exec-retention.json.pending"
			var finished chan error
			switch mode {
			case "busy", "completed-cycle":
				if lock(peer, unix.LOCK_SH) != nil {
					t.Fatal("worker")
				}
				if mode == "busy" {
					var stop context.CancelFunc
					ctx, stop = context.WithTimeout(ctx, 40*time.Millisecond)
					defer stop()
				} else {
					finished = make(chan error, 1)
					go func() {
						time.Sleep(25 * time.Millisecond)
						finished <- lock(peer, unix.LOCK_UN)
					}()
				}
			case "canceled":
				cancel()
			case "pending":
				if os.Symlink("missing", pending) != nil {
					t.Fatal("pending link")
				}
			case "mismatched":
				state.agent = open(t.TempDir())
			}
			var w ins01SettlementWorker
			defer w.hold.close()
			err := w.acquire(ctx, state)
			if finished != nil && <-finished != nil {
				t.Fatal("cycle release")
			}
			switch mode {
			case "busy", "canceled", "mismatched", "pending":
				if err != ErrRecoveryRequired || w.hold.file != nil || w.intact(ctx) {
					t.Fatal("unverified settlement")
				}
				if mode == "busy" && (!upgradeReviewExpired(ctx) || lock(peer, unix.LOCK_UN) != nil) {
					t.Fatal("caller deadline")
				}
				if lock(peer, unix.LOCK_EX) != nil {
					t.Fatal("leaked exclusion")
				}
				return
			}
			if err != nil || !w.intact(ctx) || w.acquire(ctx, state) == nil ||
				lock(peer, unix.LOCK_SH) != unix.EWOULDBLOCK || lock(open(name+"/lock"), unix.LOCK_EX) != unix.EWOULDBLOCK {
				t.Fatal("did not preserve worker and node ownership")
			}
			switch mode {
			case "hold", "completed-cycle":
				if w.hold.close() != nil || w.intact(ctx) || lock(peer, unix.LOCK_SH) != nil || w.acquire(ctx, state) == nil {
					t.Fatal("release")
				}
				return
			case "lost":
				if lock(w.hold.file, unix.LOCK_UN) != nil || lock(peer, unix.LOCK_EX) != nil {
					t.Fatal("lost lock")
				}
			case "renamed":
				if os.Rename(name, name+"-old") != nil {
					t.Fatal("rename")
				}
				create()
				record(name + "/lock")
			case "changed-lock":
				if os.Rename(name+"/lock", name+"/old") != nil {
					t.Fatal("rename")
				}
				record(name + "/lock")
			case "torn":
				record(pending)
			}
			if w.intact(ctx) || !w.hold.lost.Load() {
				t.Fatal("changed settlement state")
			}
			if mode == "torn" && os.Remove(pending) != nil {
				t.Fatal("remove pending")
			}
			if w.intact(ctx) {
				t.Fatal("recovered a failed hold")
			}
		})
	}
}
