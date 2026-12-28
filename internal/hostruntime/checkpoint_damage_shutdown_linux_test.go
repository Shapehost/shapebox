//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

func (c *damageBootFixtureChild) shutdownDamage(_ context.Context, e ShutdownEvidence, record func(string, ShutdownEvidence) error) (ShutdownEvidence, error) {
	return c.shutdown(e, record)
}

func checkDamageShutdown(t *testing.T, f, fresh *PersistentFleet, r CheckpointDamageRecoveryResult, child *damageBootFixtureChild, kind string) {
	t.Helper()
	ctx := t.Context()
	stop := strings.Repeat("eb", 16)
	id := r.Status.OperationID
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	live := damageGrantTrust{signer.PublicKey(), r.Command.Candidate.Fence.Command.Resume().Manifest.Source.NodeID, r.Command.Candidate.Identity.NodeGenerationSHA256}
	trust := func() damageGrantTrust { return live }
	sign := func(op, hash string) executiongrant.Grant {
		g, e := signer.SignStop(hash, live.node, live.generation, id, op, time.Now())
		if e != nil {
			t.Fatal(e)
		}
		return g
	}
	grant := sign(stop, r.Status.CommandSHA256)
	attempt := f.damageAttempts[id]
	manager := attempt.child.(*damageRuntimeManager)
	failed := func(fleet *PersistentFleet, op string, g executiongrant.Grant) {
		t.Helper()
		if v, e := fleet.stopDamageRuntime(ctx, r, op, g, trust); e == nil || v.Version != 0 {
			t.Fatal("unconfirmed stop", e)
		}
	}
	failed(fresh, stop, grant)
	failed(f, stop, sign(stop, r.Command.MachineCommandSHA256))
	old := child.onInspect
	child.onInspect = func() { live.generation = "" }
	failed(f, stop, grant)
	live.generation = r.Command.Candidate.Identity.NodeGenerationSHA256
	child.onInspect = old
	if manager.stop != nil {
		t.Fatal("revoked grant committed intent")
	}
	var cleanupErr error
	calls := 0
	dir := filepath.Join(f.dir, id, damageAllocationJournal)
	diskDir := filepath.Join(f.dir, id, filepath.Join(coldDiskComponents(id)...))
	changeDisk := func(name string) {
		t.Helper()
		path := filepath.Join(diskDir, name)
		before, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		changeIntegrityByte(t, path)
		// Force a visible timestamp change even on coarse filesystems.
		later := before.ModTime().Add(2 * time.Second)
		if err = os.Chtimes(path, later, later); err != nil {
			t.Fatal(err)
		}
		after, err := os.Stat(path)
		if err != nil || !os.SameFile(before, after) || after.Size() != before.Size() {
			t.Fatal("disk identity or length changed", err)
		}
	}
	child.shutdown = func(e ShutdownEvidence, record func(string, ShutdownEvidence) error) (ShutdownEvidence, error) {
		calls++
		if !f.mu.TryLock() {
			t.Fatal("fleet held across guest shutdown")
		}
		f.mu.Unlock()
		if _, err := os.Stat(filepath.Join(dir, "stop-intent.json")); err != nil || !damageLockHeld(attempt.lock) {
			t.Fatal("shutdown before intent or without lock", err)
		}
		if kind == "launch_boot_stop_disk" {
			// Guest writes remain valid through the shutdown request.
			changeDisk(checkpoint.DataFileName)
		}
		if kind == "launch_boot_stop_cleanup" {
			stopped, err := (&scriptedShutdown{script: "request-cleanup-failure"}).Shutdown(ctx, e, record)
			if err == nil || !stopped.validFor(r.Status) {
				t.Fatal("expected cleanup failure after guest exit")
			}
			cleanupErr = err
			return stopped, err
		}
		if kind == "launch_boot_stop_missing_manifest" {
			return (&scriptedShutdown{script: "graceful"}).Shutdown(ctx, e, record)
		}
		e.Outcome = "unconfirmed_exit"
		if kind != "launch_boot_stop_missing_fallback" {
			if err := record("fallback", e); err != nil {
				return e, err
			}
		}
		e.Outcome, e.ProcessExited, e.Forced = "forced_termination", true, true
		return e, nil
	}
	fault := errors.New("stop interruption")
	var status PersistentStatus
	func() {
		saved := durableHook
		defer func() { durableHook = saved }()
		terminal := false
		durableHook = func(op durableOp) error {
			if !op.Done || op.Err != nil {
				return nil
			}
			if op.Kind == "fsync" && op.Label == "exclusive:stop-intent.json" {
				if kind == "launch_boot_stop_intent" {
					return fault
				}
				if kind == "launch_boot_stop_revoked" {
					live.generation = ""
				}
			}
			if op.Kind == "fsync" && op.Label == "exclusive:stop-completed.json" {
				terminal = true
				if kind == "launch_boot_stop_disk_commit" {
					changeDisk(checkpoint.RootFileName)
				}
			}
			if terminal && kind == "launch_boot_stop_dirsync" && op.Kind == "dirfsync" && op.Label == "dir:"+damageAllocationJournal {
				return fault
			}
			return nil
		}
		status, err = f.stopDamageRuntime(ctx, r, stop, grant, trust)
	}()
	live.generation = r.Command.Candidate.Identity.NodeGenerationSHA256
	if manager.stop == nil || !damageLockHeld(attempt.lock) {
		t.Fatal("lost hold", err)
	}
	if _, e := f.manageDamageRuntime(ctx, r); e == nil {
		t.Fatal("running after shutdown intent")
	}
	if _, e := f.lookupHeldDamage(ctx, r.Command); e == nil {
		t.Fatal("startup replay after shutdown intent")
	}
	want := error(nil)
	expected := 1
	switch kind {
	case "launch_boot_stop_cleanup":
		want = cleanupErr
	case "launch_boot_stop_revoked":
		want = executiongrant.ErrInvalid
		expected = 0
	case "launch_boot_stop_intent":
		want = fault
		expected = 0
	case "launch_boot_stop_dirsync":
		want = fault
	case "launch_boot_stop_disk_commit", "launch_boot_stop_missing_fallback":
		want = ErrRecoveryRequired
	}
	if !errors.Is(err, want) || calls != expected || manager.stop.complete != (want == nil) {
		t.Fatal("shutdown", err, want, calls)
	}
	if want != nil {
		residue := kind == "launch_boot_stop_dirsync" || kind == "launch_boot_stop_disk_commit"
		if _, e := os.Stat(filepath.Join(dir, "stop-completed.json")); residue && e != nil || !residue && !os.IsNotExist(e) {
			t.Fatal("unexpected terminal residue", e)
		}
		failed(f, stop, grant)
		if status.Version != 0 || calls != expected {
			t.Fatal("repeated incomplete shutdown")
		}
		return
	}
	if status.Shutdown == nil || status.Shutdown.StopOperationID != stop || !r.MatchesRuntimeObservation(status) {
		t.Fatal("unbound proof")
	}
	other := strings.Repeat("ae", 16)
	failed(f, other, sign(other, r.Status.CommandSHA256))
	failed(fresh, stop, grant)
	n := child.inspections
	again, e := f.stopDamageRuntime(ctx, r, stop, sign(stop, r.Status.CommandSHA256), trust)
	if e != nil || snapshotHash(again) != snapshotHash(status) || calls != 1 || child.inspections != n {
		t.Fatal("stop replay", e)
	}
	if kind == "launch_boot_stop_disk" {
		changeDisk(checkpoint.DataFileName)
		failed(f, stop, sign(stop, r.Status.CommandSHA256))
		if calls != 1 || !damageLockHeld(attempt.lock) {
			t.Fatal("lost hold or repeated shutdown after disk change")
		}
		return
	}
	path := filepath.Join(dir, "stop-completed.json")
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path+".new", raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(path+".new", path); e != nil {
		t.Fatal(e)
	}
	failed(f, stop, grant)
	if calls != 1 {
		t.Fatal("second guest shutdown")
	}
}
