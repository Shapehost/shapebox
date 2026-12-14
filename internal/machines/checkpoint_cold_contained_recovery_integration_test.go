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

func TestCheckpointColdContainedRecoveryHoldsAndRaces(t *testing.T) {
	testCheckpointColdContainedRecovery(t, false)
}

func TestCheckpointColdContainedRecoveryCommitFailure(t *testing.T) {
	testCheckpointColdContainedRecovery(t, true)
}

func testCheckpointColdContainedRecovery(t *testing.T, inject bool) {
	for _, mode := range []string{"recovery_wins", "completed_cold_wins", "prior_disposal_wins", "dead_supersession_wins", "stale_contained_wins"} {
		if inject && mode != "recovery_wins" {
			continue
		}
		t.Run(mode, func(t *testing.T) {
			winner := mode == "completed_cold_wins"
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
			if _, _, e = s.RecoverCheckpointColdContained(ctx, "viewer", execProject, current.MachineID, "bad", true, true); !errors.Is(e, ErrUnauthorized) {
				t.Fatal("viewer", e)
			}
			if _, _, e = s.RecoverCheckpointColdContained(ctx, "operator", execProject, current.MachineID, "noack", false, true); !errors.Is(e, ErrInvalid) {
				t.Fatal("missing discard acknowledgment", e)
			}
			prior, _, e := s.DisposeCheckpointCold(ctx, "operator", execProject, current.MachineID, "prior-disposal")
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.AuthorizeCheckpointColdDisposal(ctx, cert, cold.OperationID, prior.DisposalCommand.SHA256()); e != nil {
				t.Fatal(e)
			}
			disposed := coldTerminalAdmission(t, ctx, s, inject, "machine.checkpoint.cold-recover-contained", usageNow, func(store *Store) (CheckpointColdOperation, bool, error) {
				return store.RecoverCheckpointColdContained(ctx, "operator", execProject, current.MachineID, "recover", true, true)
			})
			if after := usageNow(); after != before {
				t.Fatal("admission released holds", before, after)
			}
			same, replay, e := s.RecoverCheckpointColdContained(ctx, "operator", execProject, current.MachineID, "recover", true, true)
			if e != nil || !replay || same.ContainedRecoveryCommand.SHA256() != disposed.ContainedRecoveryCommand.SHA256() {
				t.Fatal("admission replay", e)
			}
			if _, e = s.AuthorizeCheckpointCold(ctx, cert, cold.OperationID, cold.Command.SHA256()); !errors.Is(e, ErrConflict) {
				t.Fatal("cold grant after disposal", e)
			}
			if _, e = s.AuthorizeCheckpointColdDisposal(ctx, cert, cold.OperationID, prior.DisposalCommand.SHA256()); !errors.Is(e, ErrConflict) {
				t.Fatal("superseded disposal grant", e)
			}
			if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$2,qualification_valid_until=clock_timestamp()-interval '1 second' WHERE id=$1`, cold.NodeID, strings.Repeat("d", 64)); e != nil {
				t.Fatal(e)
			}
			coldTerminalGrant(t, ctx, s, inject, cold, executiongrant.CheckpointColdContainedRecoveryScope, disposed.ContainedRecoveryCommand.SHA256(), disposed.ContainedRecoveryCommand.OperationID, usageNow, func(store *Store) (executiongrant.Grant, error) {
				return store.AuthorizeCheckpointColdContainedRecovery(ctx, cert, cold.OperationID, disposed.ContainedRecoveryCommand.SHA256())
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
			proof := hostruntime.CheckpointColdContainedRecoveryResult{Version: 1, Command: *disposed.ContainedRecoveryCommand, FenceSHA256: disposed.ContainedRecoveryCommand.FenceSHA256(), ColdCommandSHA256: qcold.SHA256(), TargetProfileSHA256: strings.Repeat("9", 64), PreparedSHA256: strings.Repeat("8", 64), ContainmentSHA256: strings.Repeat("7", 64), HostBootID: qcold.Abort.Command.Resume.Manifest.Compatibility.HostBootID, Helper: hostruntime.ProcessIdentity{PID: 100, StartTicks: 1000}, Cgroup: hostruntime.ObjectIdentity{Device: 1, Inode: 2}, HelperExited: true, KillIssued: true, KillRequestedAt: disposed.ContainedRecoveryCommand.IssuedAt, DrainedAt: disposed.ContainedRecoveryCommand.IssuedAt, ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: disposed.ContainedRecoveryCommand.IssuedAt}
			if mode == "dead_supersession_wins" || mode == "stale_contained_wins" {
				dead, _, err := s.RecoverCheckpointColdLaunch(ctx, "operator", execProject, current.MachineID, "explicit-dead-recovery", true)
				if err != nil {
					t.Fatal("explicit dead supersession", err)
				}
				if _, err = s.AuthorizeCheckpointColdContainedRecovery(ctx, cert, cold.OperationID, disposed.ContainedRecoveryCommand.SHA256()); !errors.Is(err, ErrConflict) {
					t.Fatal("superseded fresh contained grant", err)
				}
				if _, err = s.AuthorizeCheckpointColdLaunchRecovery(ctx, cert, cold.OperationID, dead.LaunchRecoveryCommand.SHA256()); err != nil {
					t.Fatal("dead authority", err)
				}
				if mode == "dead_supersession_wins" {
					d := *dead.LaunchRecoveryCommand
					dr := hostruntime.CheckpointColdLaunchRecoveryResult{Version: 1, Command: d, FenceSHA256: d.FenceSHA256(), ColdCommandSHA256: qcold.SHA256(), TargetProfileSHA256: proof.TargetProfileSHA256, PreparedSHA256: proof.PreparedSHA256, LaunchedSHA256: strings.Repeat("6", 64), HostBootID: proof.HostBootID, Helper: proof.Helper, Process: hostruntime.ProcessIdentity{PID: 101, StartTicks: 1001}, ExecutorsExited: true, ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: d.IssuedAt}
					if _, _, err = s.CompleteCheckpointColdLaunchRecovery(ctx, cert, dr); err != nil {
						t.Fatal("dead receipt", err)
					}
					if _, _, err = s.CompleteCheckpointColdContainedRecovery(ctx, cert, proof); !errors.Is(err, ErrConflict) {
						t.Fatal("stale contained defeated dead receipt", err)
					}
					return
				}
			}
			if mode == "prior_disposal_wins" {
				priorResult := hostruntime.CheckpointColdDisposalResult{Version: 1, Command: *prior.DisposalCommand, FenceSHA256: prior.DisposalCommand.FenceSHA256(), ColdCommandSHA256: qcold.SHA256(), NoLaunchVerified: true, ArtifactsRemoved: true, CompletedAt: time.Now().UTC()}
				if _, _, e = s.CompleteCheckpointColdDisposal(ctx, cert, priorResult); e != nil {
					t.Fatal("prior disposal winner", e)
				}
				if _, _, e = s.CompleteCheckpointColdContainedRecovery(ctx, cert, proof); !errors.Is(e, ErrConflict) {
					t.Fatal("recovery defeated disposal", e)
				}
				after := usageNow()
				if after.Machines != before.Machines || after.DiskMiB != before.DiskMiB-cold.Command.ReservedDiskMiB {
					t.Fatal("prior disposal accounting", after)
				}
				return
			}
			if winner {
				if _, _, e = s.CompleteCheckpointCold(ctx, cert, done); e != nil {
					t.Fatal("completed winner", e)
				}
				if _, _, e = s.CompleteCheckpointColdContainedRecovery(ctx, cert, proof); !errors.Is(e, ErrConflict) {
					t.Fatal("false fence", e)
				}
				if after := usageNow(); after != before {
					t.Fatal("winner released holds")
				}
				return
			}
			bad := proof
			bad.ArtifactsRemoved = false
			if _, _, e = s.CompleteCheckpointColdContainedRecovery(ctx, cert, bad); e == nil {
				t.Fatal("incomplete cleanup accepted")
			}
			confirmed := checkpointReleaseCommit(t, ctx, s, inject, proof.Command.OperationID, func(store *Store) (CheckpointColdOperation, bool, error) {
				return store.CompleteCheckpointColdContainedRecovery(ctx, cert, proof)
			})
			if !sameCheckpointJSON(confirmed.ContainedRecoveryReceipt, proof) {
				t.Fatal("confirmed recovery receipt changed")
			}
			if _, replay, e = s.CompleteCheckpointColdContainedRecovery(ctx, cert, proof); e != nil || !replay {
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
					found = m.ObservedState == "cold_contained_recovered" && !m.ColdPending && m.ColdSourceHeld && m.LifecycleOperationID == disposed.ContainedRecoveryCommand.OperationID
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
			if cc.ContainedRecovery == nil || cc.Cold != nil || cc.StartOperationID != start.OperationID {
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
			if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$2,qualification_valid_until=clock_timestamp()+interval '10 minutes' WHERE id=$1`, cold.NodeID, cold.Command.NodeGeneration); e != nil {
				t.Fatal(e)
			}
			if _, _, e = s.Create(ctx, "operator", execProject, "after-final", template.ID); e != nil {
				t.Fatal("logical quota not freed", e)
			}
		})
	}
}
