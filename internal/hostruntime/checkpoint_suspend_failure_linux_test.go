//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// suspendFaultBackend is the real source backend of retainedSourceRunning
// with one step failing as the post-Pause steps fail on a host.
type suspendFaultBackend struct {
	*exitedSourceBackend
	captureErr error
	network    bool
	exitErr    error
}

func (b *suspendFaultBackend) CaptureCheckpoint(ctx context.Context, id string, c checkpoint.Compatibility) (*checkpointCapture, error) {
	if b.captureErr != nil {
		b.captures++
		return nil, b.captureErr
	}
	capture, err := b.exitedSourceBackend.CaptureCheckpoint(ctx, id, c)
	if err == nil && b.network {
		capture.Network = &checkpoint.NetworkSnapshot{AgentEpoch: "x", IfIndex: 2}
	}
	return capture, err
}
func (b *suspendFaultBackend) CheckpointExit(ctx context.Context) (checkpoint.RuntimeIdentity, error) {
	if b.exitErr != nil {
		b.exits++
		return checkpoint.RuntimeIdentity{}, b.exitErr
	}
	return b.exitedSourceBackend.CheckpointExit(ctx)
}

func suspendIntentPresent(t *testing.T, x *retainedSourceChain) bool {
	t.Helper()
	_, err := os.Lstat(filepath.Join(x.m.p.Workspace, "persistent-checkpoints", x.suspend.Source.SuspendOperationID+".suspend-intent.json"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

// The durable residue class of the fixture's suspend with the given owner.
func residueClass(t *testing.T, x *retainedSourceChain, owner suspendResidueOwner) SuspendResidueClass {
	t.Helper()
	f, err := observeSuspendResidueDurable(context.Background(), x.m.p, x.suspend, -1)
	if err != nil {
		t.Fatal(err)
	}
	f.Owner = owner
	c, _, err := classifySuspendResidue(f)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// CKP-105 follow-up S1 through the real manager Suspend: a failure after the
// intent names its stage, keeps the intent and leaves the manager
// "suspending"; the retry refuses with intent_retained without capturing
// again; the runtime lookup answers the typed unsettled state, with the
// stage while this helper process lives and "unknown" after a restart. The
// S0 residue reader sees R1 (paused owner) or R4 (owner lost).
func TestSuspendFailureAfterIntentIsTypedAndRetained(t *testing.T) {
	x := retainedSourceRunning(t)
	ctx := context.Background()
	cut := fmt.Errorf("firecracker PUT /snapshot/create: %s: %w", failureSecret, context.DeadlineExceeded)
	b := &suspendFaultBackend{exitedSourceBackend: x.b, captureErr: checkpointSuspendFailure("snapshot_create", withHostDetail("checkpoint snapshot create", cut))}
	x.m.session = b

	_, err := x.m.suspend(ctx, x.suspend, x.observe)
	cause := CheckpointSuspendFailureCause(err)
	if !errors.Is(err, context.DeadlineExceeded) || cause.Stage != "snapshot_create" || cause.Class != "deadline_exceeded" || !SuspendFailureCauseRetained(cause) {
		t.Fatalf("first failure %v, cause %+v", err, cause)
	}
	if !suspendIntentPresent(t, x) || x.m.active.State != "suspending" || b.captures != 1 || b.exits != 0 {
		t.Fatalf("after failure: intent %v state %q captures %d exits %d", suspendIntentPresent(t, x), x.m.active.State, b.captures, b.exits)
	}
	want := SuspendUnsettledRuntime{Version: 1, Scope: "persistent_runtime_suspend_unsettled", OperationID: x.suspend.Source.StartOperationID, CommandSHA256: x.suspend.Source.StartCommandSHA256, SuspendOperationID: x.suspend.Source.SuspendOperationID, CheckpointID: x.suspend.CheckpointID, Stage: "snapshot_create", Class: "deadline_exceeded"}
	if got, err := x.f.LookupSuspendUnsettled(ctx, x.suspend.Source.StartOperationID); err != nil || got != want {
		t.Fatalf("lookup %+v, %v; want %+v", got, err, want)
	}
	// The suspended lookup and Inspect still refuse: nothing is settled.
	if _, err := x.f.LookupSuspended(ctx, x.suspend.Source.StartOperationID); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("suspended lookup", err)
	}
	if got, err := x.f.LookupSuspendUnsettled(ctx, x.suspend.Source.SuspendOperationID); err == nil {
		t.Fatal("unsettled answer for an operation that is not the source", got)
	}

	// Every retry refuses on the retained intent, typed, without a capture.
	for i := 0; i < 2; i++ {
		_, err = x.m.suspend(ctx, x.suspend, x.observe)
		cause = CheckpointSuspendFailureCause(err)
		if !errors.Is(err, ErrSuspendIntentRetained) || !errors.Is(err, ErrRecoveryRequired) || cause.Class != SuspendIntentRetainedClass || cause.Stage != "unknown" || !SuspendFailureCauseRetained(cause) {
			t.Fatalf("retry %d: %v, cause %+v", i, err, cause)
		}
	}
	if b.captures != 1 {
		t.Fatalf("a retry captured again: %d", b.captures)
	}
	// The first failure's cause is kept: a retry never overwrites it.
	if got, _ := x.f.LookupSuspendUnsettled(ctx, x.suspend.Source.StartOperationID); got.Stage != "snapshot_create" {
		t.Fatalf("lookup after retries %+v", got)
	}

	// S0 residue: paused exact owner → R1; the owner lost → R4.
	if c := residueClass(t, x, suspendResidueOwner{Session: true, IdentityEqual: true, VMState: "Paused"}); c != SuspendResiduePausedUnpublished {
		t.Fatal("live paused owner", c)
	}
	if c := residueClass(t, x, suspendResidueOwner{}); c != SuspendResidueOwnerLost {
		t.Fatal("owner lost", c)
	}

	// A restarted helper (no session, no in-memory cause) still answers the
	// typed state, with an unknown stage and class.
	restarted := &PersistentManager{ctx: ctx, p: x.m.p}
	got, err := restarted.LookupSuspendUnsettled(ctx, x.suspend.Source.StartOperationID)
	if want.Stage, want.Class = "unknown", "unknown"; err != nil || got != want {
		t.Fatalf("restarted lookup %+v, %v", got, err)
	}
	// A retained session for another operation, or not suspending, refuses.
	// The running session names the exact source and its command, so only
	// its state refuses it.
	other := &PersistentManager{ctx: ctx, p: x.m.p, session: b, active: PersistentStatus{State: "running", OperationID: x.suspend.Source.StartOperationID, CommandSHA256: x.suspend.Source.StartCommandSHA256}}
	if _, err = other.LookupSuspendUnsettled(ctx, x.suspend.Source.StartOperationID); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("running session answered unsettled", err)
	}
}

// The network, publication-exit and receipt boundaries through the real
// manager: each failure names its stage and leaves the class the S0 reader
// assigns (R1 after the network check, R2 after publication without exit, R3
// after the source exit with no receipt).
func TestSuspendFailureStagesAfterCapture(t *testing.T) {
	ctx := context.Background()
	t.Run("network", func(t *testing.T) {
		x := retainedSourceRunning(t)
		b := &suspendFaultBackend{exitedSourceBackend: x.b, network: true}
		x.m.session = b
		_, err := x.m.suspend(ctx, x.suspend, x.observe)
		if c := CheckpointSuspendFailureCause(err); c.Stage != "network" || c.Class != "recovery_required" {
			t.Fatalf("%v %+v", err, c)
		}
		if c := residueClass(t, x, suspendResidueOwner{Session: true, IdentityEqual: true, VMState: "Paused"}); c != SuspendResiduePausedUnpublished {
			t.Fatal(c)
		}
	})
	t.Run("exit", func(t *testing.T) {
		x := retainedSourceRunning(t)
		b := &suspendFaultBackend{exitedSourceBackend: x.b, exitErr: fmt.Errorf("%s: %w", failureSecret, ErrRecoveryRequired)}
		x.m.session = b
		_, err := x.m.suspend(ctx, x.suspend, x.observe)
		if c := CheckpointSuspendFailureCause(err); c.Stage != "exit" || c.Class != "recovery_required" || b.exits != 1 {
			t.Fatalf("%v %+v exits %d", err, c, b.exits)
		}
		// Published, no ownership: R2 whether the owner lives or not.
		for _, owner := range []suspendResidueOwner{{Session: true, IdentityEqual: true, VMState: "Paused"}, {}} {
			if c := residueClass(t, x, owner); c != SuspendResiduePublicationTraced {
				t.Fatal(owner, c)
			}
		}
		if _, err = x.m.suspend(ctx, x.suspend, x.observe); !errors.Is(err, ErrSuspendIntentRetained) {
			t.Fatal("retry after exit failure", err)
		}
	})
	t.Run("receipt", func(t *testing.T) {
		x := retainedSourceRunning(t)
		result, err := x.m.suspend(ctx, x.suspend, x.observe)
		if err != nil || !result.ValidFor(x.suspend) {
			t.Fatal(err)
		}
		// A settled suspend is never "unsettled", with or without a session.
		if got, err := (&PersistentManager{ctx: ctx, p: x.m.p}).LookupSuspendUnsettled(ctx, x.suspend.Source.StartOperationID); err == nil {
			t.Fatal("settled suspend answered unsettled", got)
		}
		// Remove the receipt: what a failed receipt write leaves (the source
		// exit is recorded, the receipt is not).
		if err = os.Remove(filepath.Join(x.m.p.Workspace, "persistent-checkpoints", x.suspend.Source.SuspendOperationID+".suspended.json")); err != nil {
			t.Fatal(err)
		}
		if c := residueClass(t, x, suspendResidueOwner{}); c != SuspendResidueSourceExited {
			t.Fatal("source exited, owner gone", c)
		}
		if c := residueClass(t, x, suspendResidueOwner{Session: true, IdentityEqual: true, VMState: "Paused"}); c != SuspendResidueUnclassifiable {
			t.Fatal("source exited, owner alive", c)
		}
	})
}
