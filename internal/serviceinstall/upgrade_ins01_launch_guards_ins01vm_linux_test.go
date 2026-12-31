//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestINS01HolderAgent(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("reserved Linux root guest")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dir := t.TempDir()
	parent, err := os.Open(dir)
	if err != nil {
		t.Fatal("state")
	}
	defer parent.Close()
	path := dir + "/lock"
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal("fixture")
	}
	defer f.Close()
	if f.Chown(int(UID), int(GID)) != nil || unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		t.Fatal("agent lock")
	}
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || !validUpgradeAgentLock(st) {
		t.Fatal("agent identity")
	}
	h := &ins01StageHolders{pid: os.Getpid(), state: restoredObserverState{agent: parent}}
	if !h.held(ctx, true) || h.agent.Load().held(ctx) {
		t.Fatal("agent mixed with owner")
	}
	if os.Rename(path, path+"-old") != nil || os.WriteFile(path, nil, 0600) != nil || os.Chown(path, int(UID), int(GID)) != nil {
		t.Fatal("rotate")
	}
	next, err := os.Open(path)
	if err != nil {
		t.Fatal("new lock")
	}
	defer next.Close()
	if unix.Flock(int(next.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil || h.held(ctx, true) {
		t.Fatal("replacement accepted")
	}
}

func TestINS01HolderRequiresProtection(t *testing.T) {
	for _, name := range []string{"state", "observer", "admission", "retired", "owner", "failed", "canceled"} {
		t.Run(name, func(t *testing.T) {
			reviewed := hash([]byte("plan"))
			o := &stageObserver{reviewed: reviewed}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			h := &ins01StageHolders{pid: os.Getpid(), reviewed: reviewed, live: func(context.Context) error { return nil }}
			switch name {
			case "observer":
				o.reviewed = hash(nil)
			case "admission":
				o.admissionClosed.Store(true)
			case "retired":
				o.retired.Store(true)
			case "owner":
				h.live = func(context.Context) error { return ErrRecoveryRequired }
			case "failed":
				o.failed.Store(true)
			case "canceled":
				cancel()
			}
			ctx = context.WithValue(ctx, stageGuardKey{}, o)
			if h.check(ctx, false) == nil || !h.lost.Load() || h.check(ctx, true) == nil || h.stage.Load() != nil {
				t.Fatal("insufficient guard")
			}
		})
	}
}
