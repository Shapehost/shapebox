//go:build integration

package machines

import (
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func TestCheckpointColdDisposalHoldsAndRaces(t *testing.T) {
	testColdDisposalHoldsAndRaces(t, false)
}

func TestCheckpointColdDisposalCommitFailure(t *testing.T) {
	testColdDisposalHoldsAndRaces(t, true)
}

func testColdDisposalHoldsAndRaces(t *testing.T, inject bool) {
	for _, winner := range []bool{false, true} {
		if winner && inject {
			continue // No disposal completion when the cold launch wins.
		}
		t.Run(map[bool]string{false: "disposal_wins", true: "completed_cold_wins"}[winner], func(t *testing.T) {
			s, db, ctx, cert, start, template := execStoreFixture(t)
			peer, _, e := s.Create(ctx, "operator", execProject, "peer", template.ID)
			if e != nil {
				t.Fatal(e)
			}
			current, launched := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
			q, _, e := s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256())
			if e != nil {
				t.Fatal(e)
			}
			r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, q.Resume.Manifest.CheckpointID))
			if e != nil {
				t.Fatal(e)
			}
			compat := q.Resume.CurrentCompatibility
			compat.CPUFingerprintSHA256 = strings.Repeat("f", 64)
			refused := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: compat, SourceExit: r.SuspendReceipt.SourceExit, OwnershipRevision: 1, ObservedAt: q.IssuedAt, Classification: hostruntime.CheckpointResumeRefusalClassification}
			if _, _, e = s.ObserveCheckpointRefusal(ctx, cert, refused); e != nil {
				t.Fatal(e)
			}

			r, _, e = s.AbortCheckpointResume(ctx, "operator", execProject, current.MachineID, "cancel")
			if e != nil {
				t.Fatal(e)
			}
			fence := hostruntime.CheckpointAbortResult{Version: 1, Command: *r.AbortCommand, FenceSHA256: r.AbortCommand.FenceSHA256(), SourceExit: refused.SourceExit, OwnershipRevision: 1, CompletedAt: r.AbortCommand.IssuedAt}
			if _, _, e = s.CompleteCheckpointAbort(ctx, cert, fence); e != nil {
				t.Fatal(e)
			}

			onCheckpointBoot(t, ctx, db, current.NodeID, fence.Command.Resume.Manifest.Compatibility)
			cold, _, e := s.ColdRecoverCheckpoint(ctx, "operator", execProject, current.MachineID, "cold", true)
			if e != nil {
				t.Fatal(e)
			}
			usageNow := func() Quota {
				tx, e := db.BeginTx(ctx, nil)
				if e != nil {
					t.Fatal(e)
				}
				defer tx.Rollback()
				v, e := usage(ctx, tx, "project_id", execProject)
				if e != nil {
					t.Fatal(e)
				}
				return v
			}
			before := usageNow()
			peerSnapshot := func() string {
				var raw string
				if e := db.QueryRowContext(ctx, `SELECT to_jsonb(r)::text FROM machine_reservations r WHERE machine_id=$1`, peer.ID).Scan(&raw); e != nil {
					t.Fatal(e)
				}
				return raw
			}
			peerBefore := peerSnapshot()
			if _, e = s.AuthorizeCheckpointCold(ctx, cert, cold.OperationID, cold.Command.SHA256()); e != nil {
				t.Fatal("original authority", e)
			}
			if _, _, e = s.DisposeCheckpointCold(ctx, "viewer", execProject, current.MachineID, "bad"); !errors.Is(e, ErrUnauthorized) {
				t.Fatal("viewer", e)
			}
			disposed := coldTerminalAdmission(t, ctx, s, inject, "machine.checkpoint.cold-dispose", usageNow, func(store *Store) (CheckpointColdOperation, bool, error) {
				return store.DisposeCheckpointCold(ctx, "operator", execProject, current.MachineID, "dispose")
			})
			if after := usageNow(); after != before {
				t.Fatal("admission released holds", before, after)
			}
			same, replay, e := s.DisposeCheckpointCold(ctx, "operator", execProject, current.MachineID, "dispose")
			if e != nil || !replay || same.DisposalCommand.SHA256() != disposed.DisposalCommand.SHA256() {
				t.Fatal("admission replay", e)
			}
			if _, e = s.AuthorizeCheckpointCold(ctx, cert, cold.OperationID, cold.Command.SHA256()); !errors.Is(e, ErrConflict) {
				t.Fatal("cold grant after disposal", e)
			}
			coldTerminalGrant(t, ctx, s, inject, cold, executiongrant.CheckpointColdDisposalScope, disposed.DisposalCommand.SHA256(), disposed.DisposalCommand.OperationID, usageNow, func(store *Store) (executiongrant.Grant, error) {
				return store.AuthorizeCheckpointColdDisposal(ctx, cert, cold.OperationID, disposed.DisposalCommand.SHA256())
			})
			qcold := *cold.Command.CheckpointColdRecovery
			status := launched.Status
			status.OperationID = cold.OperationID
			status.CommandSHA256 = cold.Command.SHA256()
			status.GuestBootID = "01234567-89ab-cdef-0123-456789abcdee"
			status.Evidence.GuestBootID = status.GuestBootID
			status.StartedAt = qcold.IssuedAt
			status.ProfileSHA256 = strings.Repeat("9", 64)
			runtime := launched.Runtime
			runtime.OperationID = cold.OperationID
			runtime.CommandSHA256 = cold.Command.SHA256()
			done := hostruntime.CheckpointColdRecoveryResult{Version: 1, Command: qcold, Status: status, Runtime: runtime, CurrentCompatibility: qcold.Abort.Command.Resume.Manifest.Compatibility, CompletedAt: qcold.IssuedAt, ProcessStateLost: true}
			proof := hostruntime.CheckpointColdDisposalResult{Version: 1, Command: *disposed.DisposalCommand, FenceSHA256: disposed.DisposalCommand.FenceSHA256(), ColdCommandSHA256: qcold.SHA256(), NoLaunchVerified: true, ArtifactsRemoved: true, CompletedAt: disposed.DisposalCommand.IssuedAt}
			if winner {
				if _, _, e = s.CompleteCheckpointCold(ctx, cert, done); e != nil {
					t.Fatal("completed winner", e)
				}
				if _, _, e = s.CompleteCheckpointColdDisposal(ctx, cert, proof); !errors.Is(e, ErrConflict) {
					t.Fatal("false fence", e)
				}
				if after := usageNow(); after != before {
					t.Fatal("winner released holds")
				}
				return
			}
			bad := proof
			bad.ArtifactsRemoved = false
			if _, _, e = s.CompleteCheckpointColdDisposal(ctx, cert, bad); e == nil {
				t.Fatal("incomplete cleanup accepted")
			}
			confirmed := checkpointReleaseCommit(t, ctx, s, inject, proof.Command.OperationID, func(store *Store) (CheckpointColdOperation, bool, error) {
				return store.CompleteCheckpointColdDisposal(ctx, cert, proof)
			})
			if !sameCheckpointJSON(confirmed.DisposalReceipt, proof) {
				t.Fatal("confirmed disposal receipt changed")
			}
			if _, replay, e = s.CompleteCheckpointColdDisposal(ctx, cert, proof); e != nil || !replay {
				t.Fatal("dispose replay", e)
			}
			if _, _, e = s.CompleteCheckpointCold(ctx, cert, done); !errors.Is(e, ErrConflict) {
				t.Fatal("late cold receipt", e)
			}
			observation, _, observeErr := s.ObserveRuntime(ctx, cert, RuntimeObservation{ReportKey: strings.Repeat("e", 32), OperationID: cold.OperationID, CommandSHA256: cold.Command.SHA256(), ObservedAt: time.Now().UTC(), Status: status})
			if observeErr == nil && observation.Applied {
				t.Fatal("late ordinary observation revived disposed target")
			}
			if observeErr != nil && !errors.Is(observeErr, ErrConflict) {
				t.Fatal("ordinary observation", observeErr)
			}
			listed, e := s.List(ctx, "operator", execProject)
			if e != nil {
				t.Fatal(e)
			}
			found := false
			for _, m := range listed {
				if m.ID == current.MachineID {
					found = m.ObservedState == "cold_disposed" && !m.ColdPending && m.ColdSourceHeld && m.LifecycleOperationID == disposed.DisposalCommand.OperationID
				}
			}
			if !found {
				t.Fatal("disposal inventory")
			}
			after := usageNow()
			if after.Machines != before.Machines || after.VCPUs != before.VCPUs-cold.Command.ReservedVCPUs || after.MemoryMiB != before.MemoryMiB-cold.Command.ReservedMemoryMiB || after.DiskMiB != before.DiskMiB-cold.Command.ReservedDiskMiB {
				t.Fatal("target-only release", before, after)
			}
			if e = s.ConfigureQuota(ctx, "admin", execProject, Quota{Pool: "lab", Machines: before.Machines, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
				t.Fatal(e)
			}
			if _, _, e = s.Create(ctx, "operator", execProject, "quota-probe", template.ID); !errors.Is(e, ErrQuotaExceeded) {
				t.Fatal("disposed logical machine omitted", e)
			}
			if _, _, e = s.Delete(ctx, "operator", execProject, current.MachineID, "generic-delete"); !errors.Is(e, ErrConflict) {
				t.Fatal("generic deletion", e)
			}
			if _, _, e = s.Start(ctx, "operator", execProject, current.MachineID, "restart"); !errors.Is(e, ErrConflict) {
				t.Fatal("restart", e)
			}
			cleanup, _, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "final")
			if e != nil {
				t.Fatal("source cleanup", e)
			}
			cc := *cleanup.CleanupCommand
			if cc.Disposal == nil || cc.Cold != nil || cc.StartOperationID != start.OperationID {
				t.Fatal("truthful source binding")
			}
			now := time.Now().UTC()
			terminal := hostruntime.CheckpointCleanupResult{Version: 1, Command: cc, ArtifactsRemoved: true, CompletedAt: now, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: cc.StartOperationID, CommandSHA256: cc.StartCommandSHA256, DeleteOperationID: cc.OperationID, ProfileSHA256: cc.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}}
			if _, _, e = s.CompleteCheckpointCleanup(ctx, cert, terminal); e != nil {
				t.Fatal("final source", e)
			}
			if _, replay, e = s.CompleteCheckpointCleanup(ctx, cert, terminal); e != nil || !replay {
				t.Fatal("final replay", e)
			}
			checkpointDeletedMachine(t, ctx, db, current.MachineID, cold.OperationID, cc.OperationID)
			if final := usageNow(); final.Machines != before.Machines-1 || final.VCPUs != template.Spec.VCPUs || final.MemoryMiB != template.Spec.MemoryMiB+template.Spec.OverheadMiB || final.DiskMiB != template.Spec.DiskMiB+template.Spec.SnapshotMiB {
				t.Fatal("final holds", final)
			}
			if peerSnapshot() != peerBefore {
				t.Fatal("unrelated hold changed")
			}
			if _, _, e = s.Create(ctx, "operator", execProject, "after-final", template.ID); e != nil {
				t.Fatal("logical quota not freed", e)
			}
		})
	}
}
