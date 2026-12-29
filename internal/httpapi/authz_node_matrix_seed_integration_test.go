//go:build integration

package httpapi

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/transitiontest"
	"github.com/shapehost/shapebox/internal/transitiontest/admissiontest"
)

// authzNodeReceiptBuilders build the receipts of authzNodeReceipts. Each is
// valid for the command it embeds (internal/transitiontest), so the store's
// self-consistency check passes and the request reaches the lookup of the
// record that command names (SEC-63).
var authzNodeReceiptBuilders = map[string]func(x *authzNodeMatrix, v authzNodeValues) any{
	"transition-resume-execution":   func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.ResumeExecution() },
	"transition-resume-result":      func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.ResumeResult() },
	"transition-terminal-execution": func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.TerminalExecution() },
	"transition-terminal-result":    func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.TerminalResult() },
	"transition-disposal-execution": func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.DisposalExecution() },
	"transition-disposal-result":    func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.DisposalResult() },
	"transition-ambiguous-execution": func(*authzNodeMatrix, authzNodeValues) any {
		e, _, _ := transitiontest.Ambiguous()
		return e
	},
	"transition-ambiguous-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, r, _ := transitiontest.Ambiguous()
		return r
	},
	"transition-ambiguous-disposal-execution":   func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.AmbiguousDisposalExecution() },
	"transition-ambiguous-disposal-result":      func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.AmbiguousDisposalResult() },
	"transition-predecessor-disposal-execution": func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.PredecessorDisposalExecution() },
	"transition-predecessor-disposal-result":    func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.PredecessorDisposalResult() },
	"transition-cleanup-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, r := transitiontest.TransitionCleanup()
		return r
	},
	"transition-collect-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, r := transitiontest.Collect()
		return r
	},
	"transition-observation-result": func(x *authzNodeMatrix, _ authzNodeValues) any {
		return transitiontest.ObservationResult(x.observation, x.f.signer, x.observation.IssuedAt.Add(time.Second))
	},
	// CKP-12: a typed failure report of the seeded transition's own
	// resume attempt (the stored command's digest), which the victim's
	// node records.
	"transition-resume-failure": func(*authzNodeMatrix, authzNodeValues) any {
		c := admissiontest.TransitionCommand()
		q := c.CheckpointTransition
		return machines.CheckpointResumeFailureReport{Version: 1, CheckpointID: q.Manifest.CheckpointID, OperationID: c.OperationID, CommandSHA256: q.SHA256(), AttemptKind: machines.ResumeAttemptTransition, Phase: "launch", Cause: hostruntime.FailureCause{Version: 1, Stage: "transition_provenance", Class: "unknown", Message: "root host generation changed"}}
	},
	"resume-retirement-execution": func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.ResumeRetirementExecution() },
	"resume-retirement-result":    func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.ResumeRetirementResult() },
	"resume-retirement-refusal":   func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.ResumeRetirementRefusal() },
	"resume-disposal-execution": func(*authzNodeMatrix, authzNodeValues) any {
		return transitiontest.ResumeDisposalExecution(admissiontest.ResumeDisposal())
	},
	"resume-disposal-result": func(*authzNodeMatrix, authzNodeValues) any {
		return transitiontest.ResumeDisposalResult(admissiontest.ResumeDisposal())
	},
	"refusal-result": func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.Refusal(authzOrdinaryResume()) },
	"damage-startup": func(*authzNodeMatrix, authzNodeValues) any {
		return transitiontest.DamageStartup(authzOrdinaryResume())
	},
	"damage-observation": func(*authzNodeMatrix, authzNodeValues) any {
		return transitiontest.DamageObservation(authzOrdinaryResume(), strings.Repeat("e", 32))
	},
	"damage-fence-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, r := transitiontest.DamageFence(authzOrdinaryResume(), strings.Repeat("e", 32), strings.Repeat("ef", 16))
		return r
	},
	"abort-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, r := transitiontest.Abort(authzOrdinaryResume())
		return r
	},
	"ordinary-recovery-execution": func(*authzNodeMatrix, authzNodeValues) any {
		_, e, _ := transitiontest.OrdinaryRecovery(authzOrdinaryResume())
		return e
	},
	"ordinary-recovery-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, _, r := transitiontest.OrdinaryRecovery(authzOrdinaryResume())
		return r
	},
	"ordinary-disposal-execution": func(*authzNodeMatrix, authzNodeValues) any {
		_, e, _ := transitiontest.OrdinaryDisposal(authzOrdinaryResume())
		return e
	},
	"ordinary-disposal-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, _, r := transitiontest.OrdinaryDisposal(authzOrdinaryResume())
		return r
	},
	"ordinary-cleanup-execution": func(*authzNodeMatrix, authzNodeValues) any {
		_, _, e, _ := transitiontest.OrdinaryCleanup(authzOrdinaryResume())
		return e
	},
	"ordinary-cleanup-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, _, _, r := transitiontest.OrdinaryCleanup(authzOrdinaryResume())
		return r
	},
	"ordinary-recovery-repair-execution": func(*authzNodeMatrix, authzNodeValues) any {
		_, e, _ := transitiontest.OrdinaryRecoveryRepair(authzOrdinaryResume())
		return e
	},
	"ordinary-recovery-repair-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, _, r := transitiontest.OrdinaryRecoveryRepair(authzOrdinaryResume())
		return r
	},
	"ordinary-disposal-repair-execution": func(*authzNodeMatrix, authzNodeValues) any {
		return transitiontest.OrdinaryDisposalRepairExecution(authzOrdinaryResume())
	},
	"ordinary-cleanup-repair-execution": func(*authzNodeMatrix, authzNodeValues) any {
		return transitiontest.OrdinaryCleanupRepairExecution(authzOrdinaryResume())
	},
	// A guest exec helper retirement of the victim's start operation under
	// the variant's owner operation, with its receipt.
	"exec-retirement": func(x *authzNodeMatrix, v authzNodeValues) any {
		c, r := authzExecRetirement(x.command.NodeGeneration, v.id)
		return map[string]any{"command": c, "receipt": r}
	},
	// The victim's guest exec and file commands under the variant's
	// identifier, with a completed result.
	"exec-result": func(x *authzNodeMatrix, v authzNodeValues) any {
		c := x.execCommand
		c.ExecID = v.id
		hash, _ := c.SHA256()
		code := 0
		at := c.IssuedAt.Add(time.Second)
		return map[string]any{"command": c, "result": guestexec.Result{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, Status: "completed", ExitCode: &code, StartedAt: at, CompletedAt: at}}
	},
	"file-result": func(x *authzNodeMatrix, v authzNodeValues) any {
		c := x.fileCommand
		c.FileID = v.id
		hash, _ := c.SHA256()
		data := []byte("matrix")
		at := c.IssuedAt.Add(time.Second)
		return map[string]any{"command": c, "result": guestfile.Result{Version: 1, FileID: c.FileID, CommandSHA256: hash, Status: "completed", Size: len(data), ContentSHA256: guestfile.ContentHash(data), Data: data, StartedAt: at, CompletedAt: at}}
	},
	// The ordinary lifecycle and cold recovery of the transition's
	// checkpoint (SEC-63). Each names the fixture checkpoint or the seeded
	// cold recovery by its fixed identifier.
	"suspend-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, r := transitiontest.Suspend()
		return r
	},
	"discovery-result": func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.Discovery() },
	"collect-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, r := transitiontest.CheckpointCollect()
		return r
	},
	"cleanup-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, r := transitiontest.CheckpointCleanup()
		return r
	},
	"resume-result": func(*authzNodeMatrix, authzNodeValues) any { return transitiontest.Launched(authzOrdinaryResume()) },
	// CKP-105 follow-up S2: a self-consistent owner_lost observation of a
	// probe of the variant's checkpoint (the victim's, or an unknown one).
	"suspend-recovery-observation": func(_ *authzNodeMatrix, v authzNodeValues) any {
		c, _ := transitiontest.Suspend()
		c.CheckpointID = v.id
		now := time.Now().UTC()
		q := hostruntime.SuspendRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("5", 32), Suspend: c, IssuedAt: now, ExpiresAt: now.Add(hostruntime.SuspendRecoveryProbeWindow)}
		o := hostruntime.SuspendRecoveryObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Class: hostruntime.SuspendResidueOwnerLost, Residue: []hostruntime.SuspendResidueObject{}, ObservedAt: now}
		if !o.ValidFor(q) {
			panic("invalid suspend recovery observation")
		}
		return o
	},
	// CKP-105 follow-up S4: a self-consistent abort receipt of a
	// running-unpublished observation of the variant's checkpoint.
	"suspend-abort-result": func(_ *authzNodeMatrix, v authzNodeValues) any {
		c, _ := transitiontest.Suspend()
		c.CheckpointID = v.id
		now := time.Now().UTC()
		q := hostruntime.SuspendRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("5", 32), Suspend: c, IssuedAt: now, ExpiresAt: now.Add(hostruntime.SuspendRecoveryProbeWindow)}
		runtime := checkpoint.RuntimeIdentity{OperationID: c.Source.StartOperationID, CommandSHA256: c.Source.StartCommandSHA256, HostBootID: "boot", PID: 42, StartTicks: 7}
		o := hostruntime.SuspendRecoveryObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Class: hostruntime.SuspendResidueRunningUnpublished, Runtime: &runtime, VMState: "Running", Residue: []hostruntime.SuspendResidueObject{}, ObservedAt: now}
		command := hostruntime.SuspendAbortCommand{Version: 1, OperationID: strings.Repeat("6", 32), Observation: o, IssuedAt: now}
		r := hostruntime.SuspendAbortResult{Version: 1, Command: command, CommandSHA256: command.SHA256(), Class: o.Class, Runtime: runtime, Removed: []hostruntime.SuspendResidueObject{}, ClockSync: hostruntime.SuspendAbortClockNotNeeded, CompletedAt: now}
		if !r.ValidFor(command) {
			panic("invalid suspend abort receipt")
		}
		return r
	},
	// CKP-105 follow-up S5b: the receipt of the seeded R4 residue disposal.
	"suspend-residue-disposal-result": func(*authzNodeMatrix, authzNodeValues) any {
		c := authzSuspendDisposal()
		r := hostruntime.SuspendResidueDisposalResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Removed: []hostruntime.SuspendResidueObject{}, CompletedAt: c.IssuedAt.Add(time.Second)}
		if !r.ValidFor(c) {
			panic("invalid suspend residue disposal receipt")
		}
		return r
	},
	"recovery-observation": func(*authzNodeMatrix, authzNodeValues) any {
		return transitiontest.RecoveryObservation(authzOrdinaryResume())
	},
	"cold-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, r := transitiontest.Cold(authzOrdinaryResume())
		return r
	},
	"cold-disposal-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, r := transitiontest.ColdDisposal(authzOrdinaryResume())
		return r
	},
	"cold-launch-recovery-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, r := transitiontest.ColdLaunchRecovery(authzOrdinaryResume())
		return r
	},
	"cold-contained-recovery-result": func(*authzNodeMatrix, authzNodeValues) any {
		_, r := transitiontest.ColdContainedRecovery(authzOrdinaryResume())
		return r
	},
	// Export requests of the variant's publication on the victim node.
	"publication-result": func(_ *authzNodeMatrix, v authzNodeValues) any {
		r := machines.PublicationResult{Command: transitiontest.Export(v.id, "node-a"), ManifestSHA256: strings.Repeat("a", 64)}
		if !r.Valid() {
			panic("invalid publication result")
		}
		return r
	},
	"publication-release": func(_ *authzNodeMatrix, v authzNodeValues) any {
		return transitiontest.ExportReleased(transitiontest.Export(v.id, "node-a"), "verified")
	},
	"publication-drain": func(_ *authzNodeMatrix, v authzNodeValues) any { return authzCancellation(v.id) },
	"publication-cancellation-release": func(_ *authzNodeMatrix, v authzNodeValues) any {
		c := authzCancellation(v.id)
		return map[string]any{"cancellation": c, "receipt": transitiontest.ExportReleased(c.Command, "canceled")}
	},
	"publication-cancellation-refusal": func(_ *authzNodeMatrix, v authzNodeValues) any {
		return machines.PublicationCancellationRefusalRequest{Cancellation: authzCancellation(v.id), Reason: machines.PublicationCancellationRefusalReasons[0]}
	},
	"publication-journal-retirement": func(_ *authzNodeMatrix, v authzNodeValues) any {
		c := transitiontest.Export(v.id, "node-a")
		return machines.PublicationJournalRetirementRequest{PublicationID: v.id, CommandSHA256: c.SHA256(), Outcome: "released", Receipt: transitiontest.ExportReleased(c, "verified")}
	},
	// An abort of the variant's restore operation and command hash (the
	// victim's start operation: a v4 restore is what the route accepts).
	"restore-abort": func(x *authzNodeMatrix, v authzNodeValues) any {
		a, _ := transitiontest.RestoreAbort(x.snapshotManifest, x.f.machine, v.id, v.sha, authzRestoreAbortAt)
		return map[string]any{"abort": a}
	},
	"restore-abort-result": func(x *authzNodeMatrix, v authzNodeValues) any {
		_, r := transitiontest.RestoreAbort(x.snapshotManifest, x.f.machine, v.id, v.sha, authzRestoreAbortAt)
		return map[string]any{"receipt": r}
	},
	// Host qualification evidence of the variant's challenge. The victim's
	// accepted qualification has the lane generation and the provenance's
	// receipt digest, so the provenance is its exact acceptance while the
	// root smoke names a generation the node does not report.
	"qualification-result": func(_ *authzNodeMatrix, v authzNodeValues) any {
		return transitiontest.QualificationReceipt(transitiontest.QualificationRoot(), v.id)
	},
	"qualification-provenance": func(_ *authzNodeMatrix, v authzNodeValues) any {
		return transitiontest.QualificationProvenance(v.id)
	},
	// Reboot requests of the variant's registration or collection with a
	// valid observation of the lane generation the victim reports.
	"reboot-confirmation": func(_ *authzNodeMatrix, v authzNodeValues) any {
		return map[string]any{"registration_id": v.id, "registration_sha256": v.sha, "current_generation": transitiontest.GenerationObservation(transitiontest.QualificationLane())}
	},
	"reboot-collection-authorization": func(_ *authzNodeMatrix, v authzNodeValues) any {
		return map[string]any{"operation_id": v.id, "current_generation": transitiontest.GenerationObservation(transitiontest.QualificationLane())}
	},
}

// authzRestoreAbortAt is the request time of every restore-abort receipt.
var authzRestoreAbortAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// authzCancellation is a cancellation of the export of publication on the
// victim node, valid for that export.
func authzCancellation(publication string) machines.PublicationCancellation {
	c := transitiontest.Export(publication, "node-a")
	v := machines.PublicationCancellation{Command: c, CancelOperationID: strings.Repeat("e5", 16), RequestedAt: authzRestoreAbortAt}
	if !v.ValidFor(c) {
		panic("invalid publication cancellation")
	}
	return v
}

// authzNodeVariantReceipts are built per variant from {id}, so their unknown
// probe is the receipt under a fresh identifier. Every other receipt names
// the fixtures' fixed identifiers and is probed before they are seeded.
var authzNodeVariantReceipts = map[string]bool{"suspend-recovery-observation": true, "exec-result": true, "file-result": true, "exec-retirement": true, "publication-result": true, "publication-release": true, "publication-drain": true, "publication-cancellation-release": true, "publication-cancellation-refusal": true, "publication-journal-retirement": true, "restore-abort": true, "restore-abort-result": true, "qualification-result": true, "qualification-provenance": true, "reboot-confirmation": true, "reboot-collection-authorization": true}

// authzExecRetirement is a one-entry exec helper retirement of the owner
// operation on the victim node and its receipt.
func authzExecRetirement(generation, owner string) (guestexec.RetirementCommand, guestexec.RetirementReceipt) {
	window := int64(1767225600)
	c := guestexec.RetirementCommand{Version: 1, RetirementID: strings.Repeat("e1", 16), OwnerOperationID: owner, NodeID: "node-a", NodeGenerationSHA256: generation, Sequence: 1, RejectThroughUnix: window, Entries: []guestexec.RetirementEntry{{ExecID: strings.Repeat("e2", 16), CommandSHA256: strings.Repeat("a", 64), StartOperationID: owner, RequestWindowUnix: window - 60, ExpiresAt: time.Unix(window, 0).UTC(), ResultSHA256: strings.Repeat("b", 64), Status: "completed"}}}
	hash, _ := c.SHA256()
	return c, guestexec.RetirementReceipt{RetiredCount: 1, Version: 1, RetirementID: c.RetirementID, CommandSHA256: hash, OwnerOperationID: owner, Sequence: 1, RejectThroughUnix: window, CompletedAt: time.Unix(window, 0).UTC()}
}

// authzOrdinaryResume is the fixtures' ordinary resume bound to its machine
// command, as the CP issues it.
func authzOrdinaryResume() hostruntime.ResumeCommand {
	return *admissiontest.ResumeCommand(transitiontest.OrdinaryResume()).CheckpointResume
}

func (x *authzNodeMatrix) receipt(t *testing.T, name string, v authzNodeValues) string {
	t.Helper()
	build, ok := authzNodeReceiptBuilders[name]
	if !ok {
		t.Fatal("no builder for receipt", name)
	}
	raw, e := json.Marshal(build(x, v))
	if e != nil {
		t.Fatal(e)
	}
	return string(raw)
}

// seedTransitions gives the victim an installed transition shaped like the
// internal/transitiontest fixtures (SEC-63): a second checkpoint under the
// fixtures' checkpoint identifier, resumed by the fixtures' resume attempt,
// the transition's evidence preparation and policy, its terminal, ambiguous,
// disposal, predecessor-disposal, collection and cleanup lifecycle records
// and a pending ownership observation. Every stored command is the fixture's
// own, so each store reader accepts it and the victim's request reaches the
// checkpoint's node binding. The records claim no host evidence; the
// checkpoint is retired, so no victim request can advance them.
func (x *authzNodeMatrix) seedTransitions(t *testing.T) {
	t.Helper()
	f := x.f
	ctx, db := f.ctx, f.db
	exec := func(q string, args ...any) {
		t.Helper()
		if _, e := db.ExecContext(ctx, q, args...); e != nil {
			t.Fatal("seed transition: ", q, e)
		}
	}
	marshal := func(v any) string {
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return string(raw)
	}
	op := func(id, action string) {
		t.Helper()
		exec(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,$3,$1,decode(repeat('a',64),'hex'),'{}')`, id, f.projectA, action)
	}
	// A transition is requested by a platform administrator who operates the
	// project; its delivery re-checks both, so the issuer must hold both.
	issuer := authzHex(t)
	exec(`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES($1,'matrix-transition-issuer@example.test','!',true)`, issuer)
	exec(`INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'operator')`, f.projectA, issuer)
	resume, _ := transitiontest.Resume()
	checkpoint, resumeOp := resume.Manifest.CheckpointID, resume.Identity.OperationID
	suspend := authzHex(t)
	op(suspend, "machine.suspend")
	op(resumeOp, "machine.checkpoint-transition")
	command := marshal(admissiontest.TransitionCommand())
	exec(`INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at,discovery_result,suspend_command,suspend_receipt,resume_issuer_id,resume_operation_id,resume_command) SELECT $2,project_id,machine_id,node_id,issuer_id,source_operation_id,$3,'retired',discovery,discovery_expires_at,'{}','{}','{}',$6,$4,$5 FROM machine_checkpoints WHERE id=$1 AND node_id='node-a'`, f.resources["checkpoint"], checkpoint, suspend, resumeOp, command, issuer)
	// Its source cleanup under the lifecycle fixture's operation; the command
	// is a placeholder, so cleanup-complete is refused after the node binding.
	op(transitiontest.CheckpointCleanupOperationID, "checkpoint.cleanup")
	exec(`UPDATE machine_checkpoints SET cleanup_operation_id=$2,cleanup_command='{}' WHERE id=$1`, checkpoint, transitiontest.CheckpointCleanupOperationID)
	exec(`INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command) SELECT $1,id,project_id,machine_id,node_id,$4,$2 FROM machine_checkpoints WHERE id=$3`, resumeOp, command, checkpoint, issuer)
	policy := resume.Policy
	exec(`INSERT INTO checkpoint_transition_policies(id,issuer_id,request_key,pool,policy,policy_sha256) VALUES($1,$2,$1,'lab',$3,$4)`, policy.PolicyID, issuer, marshal(policy), policy.SHA256())
	evidence := resume.Evidence
	evidence.NodeID = "node-a"
	exec(`INSERT INTO checkpoint_transition_preparations(id,issuer_id,request_key,project_id,machine_id,checkpoint_id,node_id,policy_id,artifact_policy_id,evidence,evidence_sha256,expires_at) SELECT $1,$2,$1,project_id,machine_id,id,node_id,$3,$4,$5,$6,clock_timestamp()+interval '9 minutes' FROM machine_checkpoints WHERE id=$7`, resume.PreparationID, issuer, policy.PolicyID, f.policy, marshal(evidence), evidence.SHA256(), checkpoint)
	exec(`INSERT INTO checkpoint_transition_attempts(operation_id,preparation_id,policy_id,transition_id) VALUES($1,$2,$3,$4)`, resumeOp, resume.PreparationID, policy.PolicyID, authzHex(t))
	lifecycle := func(id, kind string, command any) {
		t.Helper()
		op(id, "checkpoint.transition-"+kind)
		var retired any
		if kind == "predecessor_disposal" {
			retired = resumeOp
		}
		exec(`INSERT INTO checkpoint_transition_lifecycle(operation_id,resume_operation_id,kind,retired_resume_operation_id,issuer_id,command) VALUES($1,$2,$3,$4,$5,$6)`, id, resumeOp, kind, retired, issuer, marshal(command))
	}
	terminal, disposal, predecessor := transitiontest.Terminal(), transitiontest.Disposal(), transitiontest.PredecessorDisposal()
	ambiguous, _, ambiguousDisposal := transitiontest.Ambiguous()
	collect, _ := transitiontest.Collect()
	cleanup, _ := transitiontest.TransitionCleanup()
	lifecycle(terminal.OperationID, terminal.Kind, terminal)
	lifecycle(disposal.OperationID, "disposal", disposal)
	lifecycle(ambiguous.Command.OperationID, "ambiguous", ambiguous.Command)
	lifecycle(ambiguousDisposal.OperationID, "ambiguous_disposal", ambiguousDisposal)
	lifecycle(predecessor.OperationID, "predecessor_disposal", predecessor)
	lifecycle(collect.OperationID, "collection", collect)
	lifecycle(cleanup.OperationID, "cleanup", cleanup)
	// The checkpoint's ordinary resume retirement (the transition fixture's
	// predecessor attempt) and the pending disposal of its copy.
	retirement := transitiontest.ResumeRetirementResult().Command
	resumeDisposal := admissiontest.ResumeDisposal()
	op(retirement.Resume.Identity.OperationID, "machine.resume")
	op(resumeDisposal.OperationID, "checkpoint.resume-disposal")
	exec(`INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command) SELECT $1,id,project_id,machine_id,node_id,$3,$4 FROM machine_checkpoints WHERE id=$2`, retirement.Resume.Identity.OperationID, checkpoint, issuer, marshal(admissiontest.ResumeCommand(transitiontest.OrdinaryResume())))
	exec(`INSERT INTO checkpoint_resume_retirements(operation_id,resume_operation_id,checkpoint_id,issuer_id,command) VALUES($1,$2,$3,$4,$5)`, retirement.OperationID, retirement.Resume.Identity.OperationID, checkpoint, issuer, marshal(retirement))
	exec(`INSERT INTO checkpoint_resume_disposals(operation_id,retirement_operation_id,resume_operation_id,checkpoint_id,issuer_id,reservation_kind,copy_disk_mib,command) VALUES($1,$2,$3,$4,$5,'attempt_additional',$6,$7)`, resumeDisposal.OperationID, retirement.OperationID, retirement.Resume.Identity.OperationID, checkpoint, issuer, resumeDisposal.CopyBudgetMiB(), marshal(resumeDisposal))
	// The completed ordinary recovery of that resume attempt, the completed
	// disposal of its recovered copy and the pending source cleanup (each
	// store reader requires its predecessor's receipt).
	ordinary := authzOrdinaryResume()
	recovery, recoveryExecution, recovered := transitiontest.OrdinaryRecovery(ordinary)
	disposalCommand, disposalExecution, disposed := transitiontest.OrdinaryDisposal(ordinary)
	cleanupCommand, amounts, cleanupExecution, _ := transitiontest.OrdinaryCleanup(ordinary)
	recoveryRepair, _, _ := transitiontest.OrdinaryRecoveryRepair(ordinary)
	for _, id := range []string{recovery.OperationID, disposalCommand.OperationID, cleanupCommand.OperationID, recoveryRepair.RepairID, transitiontest.OrdinaryDisposalRepairID, transitiontest.OrdinaryCleanupRepairID} {
		op(id, "checkpoint.ordinary-resume")
	}
	exec(`INSERT INTO checkpoint_ordinary_resume_recoveries(operation_id,resume_operation_id,checkpoint_id,issuer_id,command_sha256,command,result) VALUES($1,$2,$3,$4,$5,$6,$7)`, recovery.OperationID, ordinary.Identity.OperationID, checkpoint, issuer, recovery.SHA256(), marshal(recovery), marshal(recovered))
	exec(`INSERT INTO checkpoint_ordinary_resume_disposals(operation_id,recovery_operation_id,resume_operation_id,checkpoint_id,issuer_id,copy_disk_mib,command,result,completed_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp())`, disposalCommand.OperationID, recovery.OperationID, ordinary.Identity.OperationID, checkpoint, issuer, disposalCommand.CopyBudgetMiB(), marshal(disposalCommand), marshal(disposed))
	exec(`INSERT INTO checkpoint_ordinary_resume_cleanups(operation_id,disposal_operation_id,resume_operation_id,checkpoint_id,issuer_id,amounts,command) VALUES($1,$2,$3,$4,$5,$6,$7)`, cleanupCommand.OperationID, disposalCommand.OperationID, ordinary.Identity.OperationID, checkpoint, issuer, marshal(amounts), marshal(cleanupCommand))

	// The first repair of each: pending, after the original execution.
	exec(`INSERT INTO checkpoint_ordinary_recovery_repairs(repair_id,recovery_operation_id,sequence,issuer_id,prior_execution_sha256,command_sha256,command) VALUES($1,$2,1,$3,$4,$5,$6)`, recoveryRepair.RepairID, recovery.OperationID, issuer, recoveryExecution.SHA256(), recoveryRepair.SHA256(), marshal(recoveryRepair))
	exec(`INSERT INTO checkpoint_ordinary_disposal_repairs(repair_id,disposal_operation_id,generation,issuer_id,prior_execution_sha256,command_sha256) VALUES($1,$2,1,$3,$4,$5)`, transitiontest.OrdinaryDisposalRepairID, disposalCommand.OperationID, issuer, disposalExecution.SHA256(), disposalCommand.SHA256())
	exec(`INSERT INTO checkpoint_ordinary_cleanup_repairs(repair_id,cleanup_operation_id,generation,issuer_id,prior_execution_sha256,command_sha256) VALUES($1,$2,1,$3,$4,$5)`, transitiontest.OrdinaryCleanupRepairID, cleanupCommand.OperationID, issuer, cleanupExecution.SHA256(), cleanupCommand.SHA256())

	// A completed cold recovery of the checkpoint. Its command and receipt
	// are placeholders: every cold route binds the checkpoint's node before
	// it parses them, so the victim is refused after that binding.
	cold := transitiontest.ColdOperationID
	op(cold, "checkpoint.cold-recovery")
	exec(`INSERT INTO machine_checkpoint_cold_recoveries(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,receipt,source_disk_mib) SELECT $1,id,project_id,machine_id,node_id,$3,'{}','{}',256 FROM machine_checkpoints WHERE id=$2`, cold, checkpoint, issuer)
	exec(`INSERT INTO checkpoint_transition_owner_observations(challenge_id,resume_operation_id,issuer_id,preparation_request) VALUES($1,$2,$3,$4)`, x.observation.ChallengeID, resumeOp, issuer, marshal(x.observation))
	// CKP-105 follow-up S5b: an admitted R4 residue disposal of the
	// checkpoint, without its receipt. The checkpoint is retired, so the
	// victim's own node is refused after the node binding.
	residue := authzSuspendDisposal()
	if residue.Suspend().CheckpointID != checkpoint {
		t.Fatal("suspend residue disposal fixture names another checkpoint")
	}
	op(residue.OperationID, "machine.checkpoint.suspend-residue-dispose")
	exec(`INSERT INTO checkpoint_suspend_residue_disposals(operation_id,checkpoint_id,machine_id,project_id,node_id,issuer_id,command_sha256,command) SELECT $1,id,machine_id,project_id,node_id,$3,$4,$5 FROM machine_checkpoints WHERE id=$2`, residue.OperationID, checkpoint, issuer, residue.SHA256(), marshal(residue))

	hash := func() string { return authzHex(t) + authzHex(t) }
	for name, id := range map[string]string{
		"transition-resume":               resumeOp,
		"transition-preparation":          resume.PreparationID,
		"transition-terminal":             terminal.OperationID,
		"transition-disposal":             disposal.OperationID,
		"transition-ambiguous":            ambiguous.Command.OperationID,
		"transition-ambiguous-disposal":   ambiguousDisposal.OperationID,
		"transition-predecessor-disposal": predecessor.OperationID,
		"transition-cleanup":              cleanup.OperationID,
		"transition-collect":              collect.OperationID,
		"transition-observation":          x.observation.ChallengeID,
		"resume-retirement":               retirement.OperationID,
		"resume-disposal":                 resumeDisposal.OperationID,
		"cold":                            cold,
		"transition-checkpoint":           checkpoint,
		"checkpoint-cleanup":              transitiontest.CheckpointCleanupOperationID,
		"ordinary-recovery":               recovery.OperationID,
		"ordinary-disposal":               disposalCommand.OperationID,
		"ordinary-cleanup":                cleanupCommand.OperationID,
		"ordinary-recovery-repair":        recoveryRepair.RepairID,
		"ordinary-disposal-repair":        transitiontest.OrdinaryDisposalRepairID,
		"ordinary-cleanup-repair":         transitiontest.OrdinaryCleanupRepairID,
		"suspend-residue-disposal":        residue.OperationID,
	} {
		x.victim[name] = authzNodeValues{id, hash()}
	}
	x.markers = append(x.markers, checkpoint, resumeOp, resume.PreparationID)
}

// seedStates gives the victim a record in the state each "state" row of
// SEC-05 accepts (SEC-63): a deleting snapshot with its pending delete
// operation, and a pending guest exec inside its window. The snapshot copies
// the fixture snapshot's command and manifest under new identifiers; the exec
// copies the aged fixture exec with its window restored. Both are bound to
// the victim node; neither claims host evidence.
func (x *authzNodeMatrix) seedStates(t *testing.T) {
	t.Helper()
	f := x.f
	ctx, db := f.ctx, f.db
	exec := func(q string, args ...any) {
		t.Helper()
		if _, e := db.ExecContext(ctx, q, args...); e != nil {
			t.Fatal("seed state: ", q, e)
		}
	}
	marshal := func(v any) string {
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return string(raw)
	}
	op := func(action string) string {
		id := authzHex(t)
		exec(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,$3,$1,decode(repeat('a',64),'hex'),'{}')`, id, f.projectA, action)
		return id
	}

	var rawCommand, rawManifest []byte
	if e := db.QueryRowContext(ctx, `SELECT command,manifest FROM disk_snapshots WHERE id=$1 AND node_id='node-a'`, f.resources["snapshot"]).Scan(&rawCommand, &rawManifest); e != nil {
		t.Fatal(e)
	}
	var create hostruntime.SnapshotCommand
	var manifest hostruntime.SnapshotManifest
	if json.Unmarshal(rawCommand, &create) != nil || json.Unmarshal(rawManifest, &manifest) != nil || json.Unmarshal(rawManifest, &x.snapshotManifest) != nil {
		t.Fatal("fixture snapshot")
	}
	snapshot := authzHex(t)
	create.SnapshotID, create.OperationID = snapshot, op("snapshot.create")
	manifest.Command = create
	if !manifest.Valid() {
		t.Fatal("deleting snapshot manifest")
	}
	remove := create
	remove.Action, remove.OperationID, remove.SnapshotManifestSHA256 = "delete", op("snapshot.delete"), manifest.SHA256()
	if !remove.Valid() {
		t.Fatal("snapshot delete command")
	}
	exec(`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,created_at,ready_at) SELECT $2,project_id,source_machine_id,node_id,template_id,$3,'deleting',$4,$5,$6,created_at,ready_at FROM disk_snapshots WHERE id=$1`, f.resources["snapshot"], snapshot, create.OperationID, marshal(create), marshal(manifest), manifest.SHA256())
	f.seedSnapshotBacking(t, manifest)
	exec(`INSERT INTO snapshot_operations(operation_id,snapshot_id,node_id,action,command,command_sha256) VALUES($1,$2,'node-a','delete',$3,$4)`, remove.OperationID, snapshot, marshal(remove), remove.SHA256())
	x.victim["snapshot-delete"] = authzNodeValues{remove.OperationID, remove.SHA256()}

	var rawExec []byte
	if e := db.QueryRowContext(ctx, `SELECT command_private FROM machine_execs WHERE id=$1 AND node_id='node-a'`, f.resources["exec"]).Scan(&rawExec); e != nil {
		t.Fatal(e)
	}
	var c guestexec.Command
	if e := json.Unmarshal(rawExec, &c); e != nil {
		t.Fatal(e)
	}
	x.execCommand = c
	var rawFile []byte
	if e := db.QueryRowContext(ctx, `SELECT command_private FROM machine_files WHERE id=$1 AND node_id='node-a'`, f.resources["file"]).Scan(&rawFile); e != nil || json.Unmarshal(rawFile, &x.fileCommand) != nil {
		t.Fatal("fixture file command", e)
	}
	shift := time.Since(c.IssuedAt)
	c.ExecID, c.IssuedAt, c.ExpiresAt = authzHex(t), c.IssuedAt.Add(shift), c.ExpiresAt.Add(shift)
	encoded, e := c.Canonical()
	if e != nil {
		t.Fatal("pending exec command", e)
	}
	hash, e := c.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	exec(`INSERT INTO machine_execs(id,project_id,machine_id,requester_user_id,request_key,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,issued_at,expires_at,private_until,command_private,request_window_unix) SELECT $2,project_id,machine_id,requester_user_id,'matrix-pending-exec',request_sha256,node_id,start_operation_id,assignment_id,$3,$4,$5,$5::timestamptz+interval '15 minutes',$6,request_window_unix FROM machine_execs WHERE id=$1`, f.resources["exec"], c.ExecID, hash, c.IssuedAt, c.ExpiresAt, string(encoded))
	x.victim["exec-pending"] = authzNodeValues{c.ExecID, hash}

	// An acknowledged exec helper retirement of the victim's start operation
	// (acknowledged, so it holds no lifecycle authority over the machine).
	start := x.victim["start"].id
	retirement, receipt := authzExecRetirement(x.command.NodeGeneration, start)
	if retirement.Validate() != nil || receipt.ValidateFor(retirement) != nil {
		t.Fatal("exec retirement fixture")
	}
	completions := []machines.ExecCompletion{{ExecID: retirement.Entries[0].ExecID, CommandSHA256: retirement.Entries[0].CommandSHA256, ResultSHA256: retirement.Entries[0].ResultSHA256, ReceivedAt: time.Unix(retirement.RejectThroughUnix, 0).UTC()}}
	exec(`INSERT INTO exec_helper_retirements(owner_operation_id,node_id,project_id,machine_id,sequence,command,completions,receipt,acknowledged) VALUES($1,'node-a',$2,$3,1,$4,$5,$6,true)`, start, f.projectA, f.machine, marshal(retirement), marshal(completions), marshal(receipt))
	x.victim["exec-retirement"] = authzNodeValues{start, x.victim["start"].sha}

	// A released copy of the fixture publication with a dispatch (placeholder
	// command, so every export request is refused after the node binding)
	// and a live tombstone the victim collects. Its grace period has not
	// ended, so no collection is handed out.
	publication, publish, tombstone := authzHex(t), op("snapshot.publish"), op("snapshot.publication-tombstone")
	exec(`INSERT INTO snapshot_publications(id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,state,dispatch_started_at,issuer_user_id) SELECT $2,$3,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,'released',clock_timestamp(),issuer_user_id FROM snapshot_publications WHERE id=$1 AND node_id='node-a'`, f.resources["publication"], publication, publish)
	exec(`INSERT INTO snapshot_publication_dispatch(publication_id,command,command_sha256) VALUES($1,'{}',repeat('a',64))`, publication)
	exec(`INSERT INTO snapshot_publication_tombstones(operation_id,publication_id,project_id,node_id,collector_node_id,requested_by,tombstoned_at,grace_until,next_check_at) SELECT $2,id,project_id,node_id,node_id,issuer_user_id,clock_timestamp(),clock_timestamp()+interval '1 day',clock_timestamp()+interval '1 day' FROM snapshot_publications WHERE id=$1`, publication, tombstone)
	x.victim["publication-tombstoned"] = authzNodeValues{publication, authzHex(t) + authzHex(t)}
	x.markers = append(x.markers, snapshot, remove.OperationID, c.ExecID, publication, publish, tombstone)
}

// seedReboot gives the victim the reboot recovery family (SEC-63) on a
// machine of its own, because a reboot retirement fences every write of its
// machine: a copy of the fixture machine, fenced and without a reservation;
// a recovery root registration of the victim; a pending retirement of that
// machine under it; and a storage collection of that retirement. The
// registration, graph, ownership closure, fence and commands are
// placeholders: every reboot node route reads the record's node and binds
// the certificate to it before it decodes them, so the victim is refused
// after that binding and the other node exactly like an unknown record.
func (x *authzNodeMatrix) seedReboot(t *testing.T) {
	t.Helper()
	f := x.f
	ctx, db := f.ctx, f.db
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, e := tx.ExecContext(ctx, q, args...); e != nil {
			t.Fatal("seed reboot: ", q, e)
		}
	}
	op := func(action string) string {
		id := authzHex(t)
		exec(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,$3,$1,decode(repeat('a',64),'hex'),'{}')`, id, f.projectA, action)
		return id
	}
	machine, create, assignment := authzHex(t), op("machine.create"), authzHex(t)
	exec(`INSERT INTO machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state,current_operation_id) SELECT $2,project_id,template_id,$3,$4,node_id,node_generation_sha256,1,1,'reboot_fenced','reboot_fenced',$3 FROM machines WHERE id=$1 AND node_id='node-a'`, f.machine, machine, create, assignment)
	exec(`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) SELECT operation_id,id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256 FROM machines WHERE id=$1`, machine)
	registration := authzHex(t)
	exec(`INSERT INTO node_recovery_registrations(id,node_id,issuer_id,registration_sha256,registration,graph,ownership_closure) VALUES($1,'node-a',$2,repeat('a',64),'{}','{}','{}')`, registration, f.admin.id)
	retirement := op("machine.reboot-retire")
	exec(`INSERT INTO machine_reboot_retirements(operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,fence_epoch,fence_sha256,fence,command) VALUES($1,$2,'node-a',$3,$4,$5,'matrix-reboot-retirement',1,repeat('a',64),'{}','{}')`, retirement, registration, machine, f.projectA, f.admin.id)
	collection := authzHex(t)
	exec(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status)
 VALUES($1,$2,'machine.reboot.collect',$1,decode(repeat('a',64),'hex'),jsonb_build_object('machine_id',$3::text),'running')`, collection, f.projectA, machine)
	exec(`INSERT INTO machine_reboot_collections(operation_id,retirement_operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,command_sha256,command) VALUES($1,$2,$3,'node-a',$4,$5,$6,'matrix-reboot-collection',repeat('a',64),'{}')`, collection, retirement, registration, machine, f.projectA, f.admin.id)
	if e = tx.Commit(); e != nil {
		t.Fatal("seed reboot", e)
	}
	hash := func() string { return authzHex(t) + authzHex(t) }
	f.resources["reboot-collection"] = collection
	f.resources["reboot-machine"] = machine
	x.victim["reboot-registration"] = authzNodeValues{registration, hash()}
	x.victim["reboot-retirement"] = authzNodeValues{retirement, hash()}
	x.victim["reboot-collection"] = authzNodeValues{collection, hash()}
	x.markers = append(x.markers, machine, create, registration, retirement, collection)
}

// authzSuspendDisposal is an R4 residue disposal command of the transition
// fixture's checkpoint (CKP-105 follow-up S5b): a held owner_lost observation
// with nothing at rest, under fixed identifiers and times.
func authzSuspendDisposal() hostruntime.SuspendResidueDisposalCommand {
	c, _ := transitiontest.Suspend()
	r, _ := transitiontest.Resume()
	c.CheckpointID = r.Manifest.CheckpointID
	at := c.IssuedAt.Add(time.Minute)
	q := hostruntime.SuspendRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("d6", 16), Suspend: c, IssuedAt: at, ExpiresAt: at.Add(hostruntime.SuspendRecoveryProbeWindow)}
	o := hostruntime.SuspendRecoveryObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Class: hostruntime.SuspendResidueOwnerLost, Residue: []hostruntime.SuspendResidueObject{}, ObservedAt: at}
	d := hostruntime.SuspendResidueDisposalCommand{Version: 1, OperationID: strings.Repeat("d5", 16), Observation: o, IssuedAt: at.Add(time.Second)}
	if !d.Valid() {
		panic("invalid suspend residue disposal fixture")
	}
	return d
}
