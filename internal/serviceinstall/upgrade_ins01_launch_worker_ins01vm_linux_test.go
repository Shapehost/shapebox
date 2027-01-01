//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestINS01InstallerWorker(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("reserved Linux root guest")
	}
	for _, mode := range []string{"handoff", "unheld", "shared", "replaced", "unlocked", "wrong-owner", "wrong-root", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			root := t.TempDir()
			dir := root + "/service-agent"
			makeDir := func() {
				if os.Mkdir(dir, 0700) != nil || os.Chown(dir, int(UID), int(GID)) != nil {
					t.Fatal("state")
				}
			}
			makeDir()
			open := func(path string) *os.File {
				f, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { f.Close() })
				return f
			}
			state := restoredObserverState{open(root), open(dir)}
			cycle, worker := open(dir), open(dir)
			lock := func(f *os.File, op int) error { return unix.Flock(int(f.Fd()), op|unix.LOCK_NB) }
			op := unix.LOCK_EX
			if mode == "shared" {
				op = unix.LOCK_SH
			}
			if mode != "unheld" && lock(cycle, op) != nil {
				t.Fatal("cycle")
			}
			if mode == "wrong-root" {
				state.data = open(t.TempDir())
			}
			if mode == "canceled" {
				cancel()
			}
			var h ins01WorkerHold
			defer h.close()
			err := h.retain(ctx, state, cycle)
			switch mode {
			case "unheld", "shared", "wrong-root", "canceled":
				if err != ErrRecoveryRequired || h.file != nil || h.intact(ctx) {
					t.Fatal("unverified handoff")
				}
				return
			}
			if err != nil || h.file == nil || h.file.Fd() == cycle.Fd() || h.retain(ctx, state, cycle) == nil {
				t.Fatal("single handoff")
			}
			flags, e := unix.FcntlInt(h.file.Fd(), unix.F_GETFD, 0)
			if e != nil || flags&unix.FD_CLOEXEC == 0 || cycle.Close() != nil || !h.intact(ctx) || lock(worker, unix.LOCK_SH) != unix.EWOULDBLOCK {
				t.Fatal("lost worker exclusion")
			}
			switch mode {
			case "handoff":
				// This is a separate open description and the node's lifetime file.
				path := dir + "/lock"
				if os.WriteFile(path, nil, 0600) != nil || os.Chown(path, int(UID), int(GID)) != nil || lock(open(path), unix.LOCK_EX) != nil || !h.intact(ctx) {
					t.Fatal("node lifetime conflict")
				}
				if h.close() != nil || h.intact(ctx) || lock(worker, unix.LOCK_SH) != nil || h.retain(ctx, state, worker) == nil {
					t.Fatal("release")
				}
				return
			case "replaced":
				if os.Rename(dir, dir+"-old") != nil {
					t.Fatal("detach")
				}
				makeDir()
			case "unlocked":
				if lock(h.file, unix.LOCK_UN) != nil || lock(worker, unix.LOCK_EX) != nil {
					t.Fatal("release")
				}
			case "wrong-owner":
				if os.Chown(dir, 0, 0) != nil {
					t.Fatal("owner")
				}
			}
			if h.intact(ctx) || !h.lost.Load() {
				t.Fatal("lost identity or exclusion")
			}
			if mode == "wrong-owner" && os.Chown(dir, int(UID), int(GID)) != nil {
				t.Fatal("restore")
			}
			if h.intact(ctx) {
				t.Fatal("loss was reversible")
			}
		})
	}
}

func TestINS01SessionWitnessRefusal(t *testing.T) {
	for replies, want := range map[string]string{"": "preflight", "I": "issuer", "IC": "inventory", "ICC": "inventory-pair", "ICCI": "witnesses", "ICCII": "other-replies", "C": "other-replies"} {
		s := &ins01LaunchSession{phase: "child-preflight", replies: replies, timeline: &ins01LaunchTimeline{}}
		if !ins01ChildFailure(s.phase) || s.refusal() != "launch-child-"+want {
			t.Fatalf("unexpected stage %q", s.refusal())
		}
		s.phase = "child-worker"
		if !ins01ChildFailure(s.phase) || s.refusal() != "launch-child-worker" {
			t.Fatal("lost worker masked")
		}
	}
}
