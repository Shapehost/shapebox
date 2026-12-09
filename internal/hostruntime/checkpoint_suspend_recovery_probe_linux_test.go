//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// probeLiveBackend is the failed suspend's source session as the probe sees
// it: the owner facts a real persistentSession reports, and its jail root.
type probeLiveBackend struct {
	*suspendFaultBackend
	owner    suspendResidueOwner
	identity *checkpoint.RuntimeIdentity
	jailfd   int
	observed int
}

func (b *probeLiveBackend) observeSuspendResidueOwner(context.Context) (suspendResidueOwner, *checkpoint.RuntimeIdentity, int) {
	b.observed++
	return b.owner, b.identity, b.jailfd
}

// failedSuspendSource runs the real manager Suspend of retainedSourceRunning
// into a snapshot_create failure (the W3″ case) and installs the live source
// view the probe reads. jail, when set, is the jail root holding the
// snapshot outputs Firecracker left (owned by the runtime uid).
func failedSuspendSource(t *testing.T, owner suspendResidueOwner, jail bool) (*retainedSourceChain, *probeLiveBackend) {
	t.Helper()
	x := retainedSourceRunning(t)
	cut := fmt.Errorf("firecracker PUT /snapshot/create: %w", context.DeadlineExceeded)
	b := &suspendFaultBackend{exitedSourceBackend: x.b, captureErr: checkpointSuspendFailure("snapshot_create", cut)}
	x.m.session = b
	if _, err := x.m.suspend(context.Background(), x.suspend, x.observe); CheckpointSuspendFailureCause(err).Stage != "snapshot_create" {
		t.Fatal("fixture suspend", err)
	}
	identity := x.b.identity
	live := &probeLiveBackend{suspendFaultBackend: b, owner: owner, identity: &identity, jailfd: -1}
	if jail {
		root := filepath.Join(x.root, "jail-root")
		if err := os.Mkdir(root, 0700); err != nil {
			t.Fatal(err)
		}
		for name, size := range map[string]int64{"memory.bin": 1 << 20, "state.bin": 14749} {
			path := filepath.Join(root, "checkpoint-"+x.suspend.CheckpointID+"-"+name)
			if err := os.WriteFile(path, make([]byte, size), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chown(path, int(x.m.p.UID), int(x.m.p.GID)); err != nil {
				t.Fatal(err)
			}
		}
		// Kernel image and the rootfs live in the jail too; they are never residue.
		if err := os.WriteFile(filepath.Join(root, "vmlinux"), []byte("kernel"), 0600); err != nil {
			t.Fatal(err)
		}
		fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Close(fd) })
		live.jailfd = fd
	}
	x.m.session = live
	return x, live
}

func suspendProbeOf(x *retainedSourceChain) SuspendRecoveryProbe {
	now := time.Now().UTC()
	return SuspendRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("7", 32), Suspend: x.suspend, IssuedAt: now, ExpiresAt: now.Add(SuspendRecoveryProbeWindow)}
}

// workspaceTree lists every object under dir with its type, mode, size,
// modification and change times, inode and owner: the probe must leave it
// byte-for-byte as it found it.
func workspaceTree(t *testing.T, dirs ...string) string {
	t.Helper()
	var out []string
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			st, err := os.Lstat(path)
			if err != nil {
				return err
			}
			var sys unix.Stat_t
			if err = unix.Lstat(path, &sys); err != nil {
				return err
			}
			out = append(out, fmt.Sprintf("%s %v %d %d %d.%d %d.%d %d %d:%d", path, st.Mode(), st.Size(), sys.Nlink, sys.Mtim.Sec, sys.Mtim.Nsec, sys.Ctim.Sec, sys.Ctim.Nsec, sys.Ino, sys.Uid, sys.Gid))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

// CKP-105 follow-up S2 through real root records: the fleet probe of a
// suspend that failed after its intent computes the residue class under the
// manager lock, names the residue by identity and the exact live runtime,
// and changes nothing. W3″ (paused owner, two jail outputs) is R1 with the
// two outputs as residue; a running owner is R0; an unanswered Inspect is no
// observation; a lost owner is R4; a session that is not this suspend's
// source is unclassifiable.
func TestSuspendRecoveryProbeClassesThroughRealRecords(t *testing.T) {
	ctx := context.Background()
	paused := suspendResidueOwner{Session: true, IdentityEqual: true, VMState: "Paused"}
	t.Run("R1 with jail outputs", func(t *testing.T) {
		x, live := failedSuspendSource(t, paused, true)
		before := workspaceTree(t, x.m.p.Workspace, filepath.Join(x.root, "jail-root"))
		q := suspendProbeOf(x)
		o, err := x.f.ProbeSuspendRecovery(ctx, q)
		if err != nil || !o.ValidFor(q) || o.Class != SuspendResiduePausedUnpublished || o.VMState != "Paused" || o.Runtime == nil || *o.Runtime != x.b.identity || o.Store.Any() || live.observed != 1 {
			t.Fatalf("%+v %v", o, err)
		}
		if len(o.Residue) != 2 || o.Residue[0].Name != "jail/checkpoint-"+x.suspend.CheckpointID+"-memory.bin" || o.Residue[0].Bytes != 1<<20 || o.Residue[1].Name != "jail/checkpoint-"+x.suspend.CheckpointID+"-state.bin" || o.Residue[1].Bytes != 14749 || o.Residue[0].Inode == 0 {
			t.Fatalf("residue %+v", o.Residue)
		}
		if after := workspaceTree(t, x.m.p.Workspace, filepath.Join(x.root, "jail-root")); after != before {
			t.Fatalf("the probe changed the host:\n%s\n---\n%s", before, after)
		}
		if x.m.active.State != "suspending" || x.f.checkpointActivities[x.suspend.Source.DiskOwnerOperationID] != nil {
			t.Fatal("probe left state behind", x.m.active.State)
		}
		// The retry still refuses on the retained intent: the probe settled nothing.
		if _, err = x.m.suspend(ctx, x.suspend, x.observe); !errors.Is(err, ErrSuspendIntentRetained) {
			t.Fatal("retry after probe", err)
		}
	})
	t.Run("R1 hard-linked output is unclassifiable", func(t *testing.T) {
		x, _ := failedSuspendSource(t, paused, true)
		out := filepath.Join(x.root, "jail-root", "checkpoint-"+x.suspend.CheckpointID+"-memory.bin")
		if err := os.Link(out, filepath.Join(x.root, "jail-root", "second-name")); err != nil {
			t.Fatal(err)
		}
		q := suspendProbeOf(x)
		o, err := x.f.ProbeSuspendRecovery(ctx, q)
		if err != nil || o.Class != SuspendResidueUnclassifiable || len(o.Residue) != 0 {
			t.Fatalf("%+v %v", o, err)
		}
	})
	t.Run("R0", func(t *testing.T) {
		x, _ := failedSuspendSource(t, suspendResidueOwner{Session: true, IdentityEqual: true, VMState: "Running"}, false)
		q := suspendProbeOf(x)
		o, err := x.f.ProbeSuspendRecovery(ctx, q)
		if err != nil || o.Class != SuspendResidueRunningUnpublished || o.VMState != "Running" || o.Runtime == nil || len(o.Residue) != 0 {
			t.Fatalf("%+v %v", o, err)
		}
	})
	t.Run("undecided", func(t *testing.T) {
		x, _ := failedSuspendSource(t, suspendResidueOwner{Session: true, IdentityEqual: true}, true)
		if o, err := x.f.ProbeSuspendRecovery(ctx, suspendProbeOf(x)); !errors.Is(err, ErrSuspendRecoveryUndecided) {
			t.Fatalf("unanswered inspect observed %+v %v", o, err)
		}
	})
	t.Run("exited VMM is R4", func(t *testing.T) {
		x, _ := failedSuspendSource(t, suspendResidueOwner{Session: true, PIDFDReadable: true}, true)
		q := suspendProbeOf(x)
		o, err := x.f.ProbeSuspendRecovery(ctx, q)
		if err != nil || o.Class != SuspendResidueOwnerLost || o.Runtime != nil || o.VMState != "" || len(o.Residue) != 2 {
			t.Fatalf("%+v %v", o, err)
		}
	})
	t.Run("changed identity is R4", func(t *testing.T) {
		x, _ := failedSuspendSource(t, suspendResidueOwner{Session: true, VMState: "Paused"}, false)
		o, err := x.f.ProbeSuspendRecovery(ctx, suspendProbeOf(x))
		if err != nil || o.Class != SuspendResidueOwnerLost || o.Runtime != nil {
			t.Fatalf("%+v %v", o, err)
		}
	})
	t.Run("helper restart is R4", func(t *testing.T) {
		x, _ := failedSuspendSource(t, paused, false)
		// A restarted helper: the same fleet directory, no manager, no session.
		x.m.lock.Close()
		x.m.lock = nil
		restarted := &PersistentFleet{ctx: ctx, p: x.f.p, dir: x.f.dir, limits: x.f.limits, managers: map[string]*PersistentManager{}}
		before := workspaceTree(t, x.f.dir)
		q := suspendProbeOf(x)
		o, err := restarted.ProbeSuspendRecovery(ctx, q)
		if err != nil || !o.ValidFor(q) || o.Class != SuspendResidueOwnerLost || o.Runtime != nil {
			t.Fatalf("%+v %v", o, err)
		}
		if len(restarted.managers) != 0 {
			t.Fatal("probe created a manager")
		}
		if after := workspaceTree(t, x.f.dir); after != before {
			t.Fatalf("the probe changed the fleet:\n%s\n---\n%s", before, after)
		}
	})
	t.Run("session not suspending is unclassifiable", func(t *testing.T) {
		x, _ := failedSuspendSource(t, paused, false)
		x.m.active.State = "running"
		o, err := x.f.ProbeSuspendRecovery(ctx, suspendProbeOf(x))
		if err != nil || o.Class != SuspendResidueUnclassifiable || o.Runtime != nil {
			t.Fatalf("%+v %v", o, err)
		}
	})
	t.Run("foreign journal record is unclassifiable", func(t *testing.T) {
		x, _ := failedSuspendSource(t, paused, false)
		if err := os.WriteFile(filepath.Join(x.m.p.Workspace, "persistent-checkpoints", strings.Repeat("9", 32)+".unknown.json"), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
		o, err := x.f.ProbeSuspendRecovery(ctx, suspendProbeOf(x))
		// The live owner is this suspend's source, but an unclassifiable
		// observation never names a runtime (review rv964).
		if err != nil || o.Class != SuspendResidueUnclassifiable || o.Runtime != nil || o.VMState != "" {
			t.Fatalf("%+v %v", o, err)
		}
	})
	t.Run("session of another start command is unclassifiable", func(t *testing.T) {
		x, _ := failedSuspendSource(t, paused, true)
		x.m.active.CommandSHA256 = strings.Repeat("0", 64)
		o, err := x.f.ProbeSuspendRecovery(ctx, suspendProbeOf(x))
		if err != nil || o.Class != SuspendResidueUnclassifiable || o.Runtime != nil || len(o.Residue) != 0 {
			t.Fatalf("%+v %v", o, err)
		}
	})
	t.Run("refusals", func(t *testing.T) {
		x, live := failedSuspendSource(t, paused, false)
		expired := suspendProbeOf(x)
		expired.IssuedAt, expired.ExpiresAt = expired.IssuedAt.Add(-time.Minute), expired.ExpiresAt.Add(-time.Minute)
		if _, err := x.f.ProbeSuspendRecovery(ctx, expired); !errors.Is(err, ErrInvalid) {
			t.Fatal("expired probe", err)
		}
		other := suspendProbeOf(x)
		other.Suspend.Source.StartCommandSHA256 = strings.Repeat("0", 64)
		if _, err := x.f.ProbeSuspendRecovery(ctx, other); !errors.Is(err, ErrProfileConflict) {
			t.Fatal("other source", err)
		}
		owner := suspendProbeOf(x)
		owner.Suspend.Source.DiskOwnerOperationID = strings.Repeat("0", 32)
		if !owner.Valid() {
			t.Fatal("fixture")
		}
		if _, err := x.f.ProbeSuspendRecovery(ctx, owner); !errors.Is(err, ErrProfileConflict) {
			t.Fatal("other disk owner", err)
		}
		x.f.checkpointActivities = map[string]*fleetCheckpointActivity{x.suspend.Source.DiskOwnerOperationID: {done: make(chan struct{})}}
		if _, err := x.f.ProbeSuspendRecovery(ctx, suspendProbeOf(x)); !errors.Is(err, ErrBusy) {
			t.Fatal("concurrent checkpoint activity", err)
		}
		if live.observed != 0 {
			t.Fatal("a refused probe observed the owner")
		}
	})
}

// The probe classifies the S1 stages after capture through real records: R2
// after a publication without its exit, R3 after the source exit without the
// receipt (owner gone), and a settled suspend is no probe at all.
func TestSuspendRecoveryProbePublicationAndExitThroughRealRecords(t *testing.T) {
	ctx := context.Background()
	t.Run("R2", func(t *testing.T) {
		x := retainedSourceRunning(t)
		b := &suspendFaultBackend{exitedSourceBackend: x.b, exitErr: fmt.Errorf("exit: %w", ErrRecoveryRequired)}
		x.m.session = b
		if _, err := x.m.suspend(ctx, x.suspend, x.observe); CheckpointSuspendFailureCause(err).Stage != "exit" {
			t.Fatal(err)
		}
		identity := x.b.identity
		x.m.session = &probeLiveBackend{suspendFaultBackend: b, owner: suspendResidueOwner{Session: true, IdentityEqual: true, VMState: "Paused"}, identity: &identity, jailfd: -1}
		q := suspendProbeOf(x)
		o, err := x.f.ProbeSuspendRecovery(ctx, q)
		if err != nil || o.Class != SuspendResiduePublicationTraced || !o.Store.Directory || !o.ValidFor(q) {
			t.Fatalf("%+v %v", o, err)
		}
	})
	t.Run("R3 and settled", func(t *testing.T) {
		x := retainedSourceRunning(t)
		if _, err := x.m.suspend(ctx, x.suspend, x.observe); err != nil {
			t.Fatal(err)
		}
		// Settled: the receipt exists, so there is nothing to observe.
		x.m.session = nil
		if _, err := x.f.ProbeSuspendRecovery(ctx, suspendProbeOf(x)); err == nil {
			t.Fatal("settled suspend observed")
		}
		if err := os.Remove(filepath.Join(x.m.p.Workspace, "persistent-checkpoints", x.suspend.Source.SuspendOperationID+".suspended.json")); err != nil {
			t.Fatal(err)
		}
		q := suspendProbeOf(x)
		o, err := x.f.ProbeSuspendRecovery(ctx, q)
		if err != nil || o.Class != SuspendResidueSourceExited || o.Runtime != nil || !o.Store.SourceExit || !o.ValidFor(q) {
			t.Fatalf("%+v %v", o, err)
		}
	})
}
