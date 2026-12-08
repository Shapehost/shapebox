//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/hoststack"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

// changeHostGeneration gives the node a new accepted qualification whose host
// generation is its current one with change applied, and makes the node report
// it, as an automatic requalification after a host change does. It returns the
// new generation.
func changeHostGeneration(t *testing.T, ctx context.Context, db *sql.DB, node string, change func(*hostruntime.HostGeneration)) string {
	t.Helper()
	var raw []byte
	if e := db.QueryRowContext(ctx, `SELECT q.receipt->'host_generation' FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1`, node).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var host hostruntime.HostGeneration
	if e := json.Unmarshal(raw, &host); e != nil {
		t.Fatal(e)
	}
	change(&host)
	raw, _ = json.Marshal(host)
	digest := sha256.Sum256(raw)
	generation := hex.EncodeToString(digest[:])
	requalify(t, ctx, db, node, qualificationtest.Requalification{Generation: `$2`, Receipt: `jsonb_set(q.receipt,'{host_generation}',$3::jsonb)`, Args: []any{generation, string(raw)}})
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$2 WHERE id=$1`, node, generation); e != nil {
		t.Fatal(e)
	}
	return generation
}

// sameBootCPUChange makes the current host generation the checkpoint's host
// boot, identity and architecture, with the given CPU identity: a late
// microcode load (or another CPU identity change) without a reboot.
func sameBootCPUChange(source checkpoint.Compatibility, cpu string) func(*hostruntime.HostGeneration) {
	return func(h *hostruntime.HostGeneration) {
		h.BootID, h.MachineIDHash, h.Architecture, h.CPUIdentitySHA256 = source.HostBootID, source.HostID, source.Architecture, cpu
	}
}

// CKP-22 follow-up (rv847): a suspended RAM checkpoint whose node changed its
// host generation within the same boot (a CPU identity change such as a late
// microcode load, after host-stack-sanction --disarm) has a typed way back.
// The resume is admitted only for its refusal probe, never authorized to
// restore RAM state; the helper's refusal records resume_refused; abort and
// cold recovery then boot the retained disks on the new generation. Every
// other generation change keeps the plain refusal and records nothing.
func TestCheckpointResumeAfterSameBootGenerationChangeRecoversCold(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	collectionResumeAttempt(t, s, ctx, cert, start, "generation-suspend", nil, true)
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND state='suspended'`, start.MachineID))
	if e != nil {
		t.Fatal(e)
	}
	source := r.SuspendReceipt.Manifest.Compatibility
	oldGeneration := start.NodeGeneration
	newCPU := strings.Repeat("c", 64)
	if newCPU == source.CPUFingerprintSHA256 {
		t.Fatal("fixture CPU identity")
	}
	var incarnations int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_incarnations WHERE machine_id=$1`, start.MachineID).Scan(&incarnations); e != nil {
		t.Fatal(e)
	}
	unchanged := func(step, key string) {
		t.Helper()
		var ops, inc int
		var desired, observed, state string
		var probe sql.NullString
		if e := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM operations WHERE action='machine.resume' AND idempotency_key=$2),(SELECT count(*) FROM machine_incarnations WHERE machine_id=$1),m.desired_state,m.observed_state,k.state,k.refusal_probe::text FROM machines m JOIN machine_checkpoints k ON k.machine_id=m.id WHERE m.id=$1`, start.MachineID, key).Scan(&ops, &inc, &desired, &observed, &state, &probe); e != nil || ops != 0 || inc != incarnations || desired != "suspended" || observed != "suspended" || state != "suspended" || probe.Valid {
			t.Fatal(step, "refused resume changed state", ops, inc, desired, observed, state, probe, e)
		}
	}
	refused := func(step string, change func(*hostruntime.HostGeneration)) {
		t.Helper()
		changeHostGeneration(t, ctx, db, start.NodeID, change)
		_, _, e := s.Resume(ctx, "operator", execProject, start.MachineID, "resume-"+step)
		if !errors.Is(e, ErrNoCapacity) {
			t.Fatal(step, "want no_capacity", e)
		}
		unchanged(step, "resume-"+step)
	}

	planChoices := func(step string, want ...string) {
		t.Helper()
		p, e := s.NodeMaintenancePlan(ctx, "admin", start.NodeID)
		if e != nil {
			t.Fatal(step, "plan", e)
		}
		if m := planMachine(t, p, start.MachineID); m.Checkpoint == nil || !m.Checkpoint.Stranded || !slices.Contains(m.Refusals, RefuseCheckpointIncompatible) || !slices.Equal(m.Choices, want) {
			t.Fatal(step, "plan choices", m.Choices, m.Refusals)
		}
	}

	// A reboot (any kernel change) strands the checkpoint through the boot
	// binding: the helper's probe and abort are same-boot only (CKP-06).
	refused("reboot", func(h *hostruntime.HostGeneration) {
		sameBootCPUChange(source, newCPU)(h)
		h.BootID = "01234567-89ab-cdef-0123-456789abcdef"
	})
	// The maintenance plan offers deletion alone (CKP-109): no explicit
	// recovery exists after a reboot.
	planChoices("reboot", ChoiceDelete)
	// Only a qualification for the reported generation proves the boot: a
	// reported generation without one proves nothing, as for the admission.
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$2 WHERE id=$1`, start.NodeID, strings.Repeat("b", 64)); e != nil {
		t.Fatal(e)
	}
	planChoices("reboot, unqualified", ChoiceExplicitRecovery, ChoiceDelete)
	refused("host", func(h *hostruntime.HostGeneration) {
		sameBootCPUChange(source, newCPU)(h)
		h.MachineIDHash = strings.Repeat("a", 64)
	})
	planChoices("host", ChoiceDelete)
	refused("architecture", func(h *hostruntime.HostGeneration) {
		sameBootCPUChange(source, newCPU)(h)
		h.Architecture = "arm64"
	})
	// A generation change the checkpoint compatibility does not see (here the
	// workspace identity) would never yield the helper's refusal.
	refused("cpu-unchanged", func(h *hostruntime.HostGeneration) {
		sameBootCPUChange(source, source.CPUFingerprintSHA256)(h)
		h.WorkspaceInode++
	})

	// Every other launch condition is checked on the new generation.
	newGeneration := changeHostGeneration(t, ctx, db, start.NodeID, sameBootCPUChange(source, newCPU))
	planChoices("same boot", ChoiceExplicitRecovery, ChoiceDelete)
	if _, e = db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp() WHERE id=$1`, start.Template.ArtifactPolicyID); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Resume(ctx, "operator", execProject, start.MachineID, "resume-revoked"); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("revoked policy", e)
	}
	unchanged("revoked", "resume-revoked")
	if _, e = db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=NULL WHERE id=$1`, start.Template.ArtifactPolicyID); e != nil {
		t.Fatal(e)
	}
	// The node reports a generation its current qualification is not for.
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$2 WHERE id=$1`, start.NodeID, strings.Repeat("b", 64)); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Resume(ctx, "operator", execProject, start.MachineID, "resume-unqualified"); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("unqualified generation", e)
	}
	unchanged("unqualified", "resume-unqualified")
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$2 WHERE id=$1`, start.NodeID, newGeneration); e != nil {
		t.Fatal(e)
	}
	// The armed CKP-22 guard still holds first: nothing is recorded.
	h1, h2 := strings.Repeat("1", 64), strings.Repeat("2", 64)
	if e = hostStackHeartbeat(t, db, ctx, cert, `{"version":1,"state":"changed","baseline_sha256":"`+h1+`","current_sha256":"`+h2+`","changed_fields":["cpu"]}`); e != nil {
		t.Fatal(e)
	}
	_, _, e = s.Resume(ctx, "operator", execProject, start.MachineID, "resume-held")
	expectHostStackRefusal(t, e, hoststack.ReasonChanged)
	unchanged("held", "resume-held")
	// Disarmed: the node reports unbaselined.
	if e = hostStackHeartbeat(t, db, ctx, cert, `{"version":1,"state":"unbaselined","current_sha256":"`+h2+`"}`); e != nil {
		t.Fatal(e)
	}
	// An idle wake is not an explicit resume and keeps the plain refusal.
	if _, e = db.ExecContext(ctx, `UPDATE machine_idle_policies SET suspension_reason='idle' WHERE machine_id=$1`, start.MachineID); e != nil {
		t.Fatal(e)
	}
	wake, e := s.Wake(ctx, terminalTestPrincipal(t, db, ctx, "operator"), execProject, start.MachineID)
	if e != nil || wake.Status != "capacity_unavailable" {
		t.Fatal("idle wake", wake.Status, e)
	}
	unchanged("idle", "idle-wake:"+r.ID)

	// The explicit resume is admitted, still bound to the source generation,
	// on a draining node too (draining keeps same-host resume).
	if _, e = db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true,drain_only=true WHERE node_id=$1`, start.NodeID); e != nil {
		t.Fatal(e)
	}
	admitted, replayed, e := s.Resume(ctx, "operator", execProject, start.MachineID, "resume-changed")
	if e != nil || replayed {
		t.Fatal("probe-only admission", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=false,drain_only=false WHERE node_id=$1`, start.NodeID); e != nil {
		t.Fatal(e)
	}
	current := *admitted.ResumeCommand
	if current.NodeGeneration != oldGeneration || current.CheckpointResume.Identity.NodeGenerationSHA256 != oldGeneration || current.Generation != start.Generation+1 || admitted.State != "resuming" {
		t.Fatal("admitted attempt rebound", current.NodeGeneration, admitted.State)
	}
	if again, replayed, e := s.Resume(ctx, "operator", execProject, start.MachineID, "resume-changed"); e != nil || !replayed || again.ResumeCommand.SHA256() != current.SHA256() {
		t.Fatal("admission replay", e)
	}
	// Fail closed: no warm launch authority on the changed generation.
	if _, e = s.AuthorizeResume(ctx, cert, admitted.ID, current.SHA256()); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("warm resume authorized across generations", e)
	}
	var receipts int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_command_receipts WHERE operation_id=$1`, current.OperationID).Scan(&receipts); e != nil || receipts != 0 {
		t.Fatal("warm resume receipt", receipts, e)
	}

	// The helper's refusal probe records resume_refused.
	q, _, e := s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal("refusal probe", e)
	}
	observedCompat := q.Resume.CurrentCompatibility
	observedCompat.CPUFingerprintSHA256 = newCPU
	refusal := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: observedCompat, SourceExit: r.SuspendReceipt.SourceExit, OwnershipRevision: 1, ObservedAt: q.IssuedAt, Classification: hostruntime.CheckpointResumeRefusalClassification}
	if _, _, e = s.ObserveCheckpointRefusal(ctx, cert, refusal); e != nil {
		t.Fatal("refusal", e)
	}
	var observed string
	if e = db.QueryRowContext(ctx, `SELECT observed_state FROM machines WHERE id=$1`, start.MachineID).Scan(&observed); e != nil || observed != "resume_refused" {
		t.Fatal("resume_refused not recorded", observed, e)
	}

	// Abort, then cold recovery on the new generation.
	aborting, _, e := s.AbortCheckpointResume(ctx, "operator", execProject, start.MachineID, "abort-changed")
	if e != nil {
		t.Fatal("abort", e)
	}
	if _, e = s.AuthorizeCheckpointAbort(ctx, cert, aborting.ID, aborting.AbortCommand.SHA256()); e != nil {
		t.Fatal("abort authority", e)
	}
	fence := hostruntime.CheckpointAbortResult{Version: 1, Command: *aborting.AbortCommand, FenceSHA256: aborting.AbortCommand.FenceSHA256(), SourceExit: refusal.SourceExit, OwnershipRevision: 1, CompletedAt: aborting.AbortCommand.IssuedAt}
	if _, _, e = s.CompleteCheckpointAbort(ctx, cert, fence); e != nil {
		t.Fatal("abort completion", e)
	}
	// CKP-102 remainder 3: the helper boots a cold recovery only on the
	// checkpoint's own host boot (ColdCompatibilityMatches), so the CP admits
	// none on another boot or host, or while it cannot prove the current boot.
	// A refused admission changes nothing.
	coldState := func() string {
		t.Helper()
		var raw string
		if e := db.QueryRowContext(ctx, `SELECT jsonb_build_object('machine',(SELECT to_jsonb(m) FROM machines m WHERE id=$1),'checkpoints',(SELECT jsonb_agg(to_jsonb(k) ORDER BY id) FROM machine_checkpoints k WHERE machine_id=$1),'cold',(SELECT count(*) FROM machine_checkpoint_cold_recoveries WHERE machine_id=$1),'incarnations',(SELECT count(*) FROM machine_incarnations WHERE machine_id=$1),'operations',(SELECT count(*) FROM operations WHERE action='machine.checkpoint.cold-recover'),'reservations',(SELECT jsonb_agg(to_jsonb(x) ORDER BY machine_id) FROM machine_reservations x))::text`, start.MachineID).Scan(&raw); e != nil {
			t.Fatal(e)
		}
		return raw
	}
	coldRefused := func(step string, want func(error) bool, change func(*hostruntime.HostGeneration)) {
		t.Helper()
		if change != nil {
			changeHostGeneration(t, ctx, db, start.NodeID, change)
		}
		before := coldState()
		if _, _, e := s.ColdRecoverCheckpoint(ctx, "operator", execProject, start.MachineID, "cold-"+step, true); !want(e) {
			t.Fatal(step, "cold recovery admitted or wrong refusal", e)
		}
		if coldState() != before {
			t.Fatal(step, "refused cold recovery changed state")
		}
	}
	oldBoot := func(e error) bool {
		var refusal *CheckpointColdRefusal
		return errors.As(e, &refusal) && refusal.Reason == CheckpointColdOldBoot && errors.Is(e, ErrConflict)
	}
	coldRefused("reboot", oldBoot, func(h *hostruntime.HostGeneration) {
		sameBootCPUChange(source, newCPU)(h)
		h.BootID = "01234567-89ab-cdef-0123-456789abcdef"
	})
	coldRefused("host", oldBoot, func(h *hostruntime.HostGeneration) {
		sameBootCPUChange(source, newCPU)(h)
		h.MachineIDHash = strings.Repeat("a", 64)
	})
	// A reported generation without its qualification proves no boot.
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$2 WHERE id=$1`, start.NodeID, strings.Repeat("b", 64)); e != nil {
		t.Fatal(e)
	}
	coldRefused("unqualified", func(e error) bool { return errors.Is(e, ErrNoCapacity) }, nil)
	// Nor does an accepted qualification whose host generation names no boot.
	coldRefused("no-boot", func(e error) bool { return errors.Is(e, ErrNoCapacity) }, func(h *hostruntime.HostGeneration) {
		sameBootCPUChange(source, newCPU)(h)
		h.BootID = ""
	})
	// Back on the checkpoint's boot, the cold recovery is admitted.
	newGeneration = changeHostGeneration(t, ctx, db, start.NodeID, sameBootCPUChange(source, newCPU))
	cold, replayed, e := s.ColdRecoverCheckpoint(ctx, "operator", execProject, start.MachineID, "cold-changed", true)
	if e != nil || replayed {
		t.Fatal("cold recovery", e)
	}
	if cold.Command.NodeGeneration != newGeneration || cold.Command.CheckpointColdRecovery.Abort.Command.Resume.Identity.NodeGenerationSHA256 != oldGeneration || cold.CheckpointID != r.ID {
		t.Fatal("cold generations")
	}
	// The disks are intact: the cold command boots exactly the suspended
	// manifest's disks, and the source checkpoint and its disk charge stay held.
	if cold.Command.CheckpointColdRecovery.Abort.Command.Resume.Manifest.SHA256() != r.SuspendReceipt.Manifest.SHA256() || cold.Command.CheckpointColdRecovery.Abort.Command.Resume.Manifest.Artifacts != r.SuspendReceipt.Manifest.Artifacts {
		t.Fatal("cold source manifest")
	}
	var debt, disk int64
	var state string
	var cleanup sql.NullString
	if e = db.QueryRowContext(ctx, `SELECT c.source_disk_mib,h.disk_mib,k.state,k.cleanup_command::text FROM machine_checkpoint_cold_recoveries c JOIN machine_reservations h ON h.machine_id=c.machine_id JOIN machine_checkpoints k ON k.id=c.checkpoint_id WHERE c.operation_id=$1 AND c.source_disk_released_at IS NULL AND h.released_at IS NULL AND h.disk_released_at IS NULL`, cold.OperationID).Scan(&debt, &disk, &state, &cleanup); e != nil || debt != start.ReservedDiskMiB || disk != start.ReservedDiskMiB || state != "aborted" || cleanup.Valid {
		t.Fatal("source disks not held", debt, disk, state, cleanup, e)
	}
	if _, e = s.AuthorizeCheckpointCold(ctx, cert, cold.OperationID, cold.Command.SHA256()); e != nil {
		t.Fatal("cold authority", e)
	}
}

// A resume_retryable checkpoint (a retired claimed attempt) is not admitted
// for a probe after a generation change: its retry ownership has no refusal
// and abort path. It keeps the plain refusal and records nothing.
func TestCheckpointRetryResumeAfterGenerationChangeStaysRefused(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "retry-attempt")
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE resume_operation_id=$1`, current.OperationID))
	if e != nil {
		t.Fatal(e)
	}
	identity := current.CheckpointResume.ResumeIdentity()
	expected := checkpoint.Ownership{Version: 1, CheckpointID: r.ID, ManifestSHA256: r.SuspendReceipt.Manifest.SHA256(), Revision: 2, Phase: "resume_claimed", SourceExit: &r.SuspendReceipt.SourceExit, Resume: &identity}
	pin := strings.Repeat("e", 64)
	if _, e = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
	if r, _, e = s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "retire", expected, pin, pin); e != nil {
		t.Fatal(e)
	}
	rq, _, e := s.PrepareCheckpointResumeRetirement(ctx, cert, r.ID, r.ResumeRetirementCommand.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	p := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: rq.Command.SHA256(), RequestSHA256: rq.SHA256(), SessionID: strings.Repeat("e", 32), InventorySHA256: pin, PreparedAt: rq.IssuedAt, ExpiresAt: rq.ExpiresAt}
	if _, e = s.AuthorizeCheckpointResumeRetirement(ctx, cert, hostruntime.CheckpointResumeRetirementExecution{Command: rq.Command, Preparation: p}); e != nil {
		t.Fatal(e)
	}
	result := hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: rq.Command, FenceSHA256: rq.Command.FenceSHA256(), Preparation: p, QuarantineSHA256: pin, RetainedDiskMiB: 128, CompletedAt: p.PreparedAt.Add(time.Microsecond)}
	if r, _, e = s.CompleteCheckpointResumeRetirement(ctx, cert, result); e != nil || r.State != "resume_retryable" {
		t.Fatal("retirement", e)
	}
	source := r.SuspendReceipt.Manifest.Compatibility
	changeHostGeneration(t, ctx, db, start.NodeID, sameBootCPUChange(source, strings.Repeat("c", 64)))
	if _, _, e = s.Resume(ctx, "operator", execProject, current.MachineID, "retry-changed"); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("retry admitted after a generation change", e)
	}
	var ops int
	var state string
	if e = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM operations WHERE action='machine.resume' AND idempotency_key='retry-changed'),k.state FROM machine_checkpoints k WHERE k.id=$1`, r.ID).Scan(&ops, &state); e != nil || ops != 0 || state != "resume_retryable" {
		t.Fatal("refused retry changed state", ops, state, e)
	}
}

// pointNodeAt makes the node's current qualification q, for generation, in x.
func pointNodeAt(t *testing.T, ctx context.Context, x interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, node, q, generation string) {
	t.Helper()
	if _, e := x.ExecContext(ctx, `UPDATE nodes SET qualification_id=$2,qualification_valid_until=(SELECT valid_until FROM node_qualifications WHERE id=$2),reported_generation=$3 WHERE id=$1`, node, q, generation); e != nil {
		t.Fatal(e)
	}
}

// CKP-109 race: the probe-only admission is decided on the node row that the
// resume locks (FOR UPDATE) before it reads the qualification, so a
// requalification committed while the resume waits for that lock is what
// the resume sees. A reboot committed first is refused and records nothing;
// a same-boot CPU change committed first is admitted, still bound to the
// source generation, and never authorized warm. Two concurrent explicit
// resumes admit one attempt.
func TestCheckpointProbeOnlyAdmissionRacesRequalification(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	collectionResumeAttempt(t, s, ctx, cert, start, "race-suspend", nil, true)
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND state='suspended'`, start.MachineID))
	if e != nil {
		t.Fatal(e)
	}
	source := r.SuspendReceipt.Manifest.Compatibility
	newCPU := strings.Repeat("c", 64)
	current := func() (q, generation string) {
		t.Helper()
		if e := db.QueryRowContext(ctx, `SELECT qualification_id,reported_generation FROM nodes WHERE id=$1`, start.NodeID).Scan(&q, &generation); e != nil {
			t.Fatal(e)
		}
		return q, generation
	}
	changeHostGeneration(t, ctx, db, start.NodeID, sameBootCPUChange(source, newCPU))
	sameQ, sameGen := current()
	changeHostGeneration(t, ctx, db, start.NodeID, func(h *hostruntime.HostGeneration) {
		sameBootCPUChange(source, newCPU)(h)
		h.BootID = "01234567-89ab-cdef-0123-456789abcdef"
	})
	rebootQ, rebootGen := current()

	// race starts a resume while another transaction holds the node row and
	// has switched it from (fromQ, fromGen) to (toQ, toGen), and commits that
	// switch only once the resume is waiting for the row lock.
	race := func(key, fromQ, fromGen, toQ, toGen string) (CheckpointOperation, error) {
		t.Helper()
		pointNodeAt(t, ctx, db, start.NodeID, fromQ, fromGen)
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		if _, e = tx.ExecContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, start.NodeID); e != nil {
			t.Fatal(e)
		}
		pointNodeAt(t, ctx, tx, start.NodeID, toQ, toGen)
		type result struct {
			r CheckpointOperation
			e error
		}
		done := make(chan result, 1)
		go func() {
			r, _, e := s.Resume(ctx, "operator", execProject, start.MachineID, key)
			done <- result{r, e}
		}()
		deadline := time.Now().Add(20 * time.Second)
		for {
			var waiting int
			if e = db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'SELECT id FROM nodes WHERE id=$1 FOR UPDATE%'`).Scan(&waiting); e != nil {
				t.Fatal(e)
			}
			if waiting > 0 {
				break
			}
			select {
			case got := <-done:
				t.Fatal(key, "resume did not wait for the node row", got.e)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatal(key, "resume never waited for the node row")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if e = tx.Commit(); e != nil {
			t.Fatal(e)
		}
		got := <-done
		return got.r, got.e
	}

	// Admissible when the resume started, a reboot by the time it decided.
	if _, e = race("race-reboot", sameQ, sameGen, rebootQ, rebootGen); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("reboot committed during admission", e)
	}
	var ops, attempts int
	var state, observed string
	if e = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM operations WHERE action='machine.resume' AND idempotency_key='race-reboot'),(SELECT count(*) FROM checkpoint_resume_attempts WHERE checkpoint_id=$1),k.state,m.observed_state FROM machine_checkpoints k JOIN machines m ON m.id=k.machine_id WHERE k.id=$1`, r.ID).Scan(&ops, &attempts, &state, &observed); e != nil || ops != 0 || attempts != 0 || state != "suspended" || observed != "suspended" {
		t.Fatal("refused race recorded", ops, attempts, state, observed, e)
	}

	// Refused when the resume started, a same-boot CPU change by the time it
	// decided: admitted for the probe alone, on the source generation.
	admitted, e := race("race-same-boot", rebootQ, rebootGen, sameQ, sameGen)
	if e != nil || admitted.ResumeCommand == nil || admitted.ResumeCommand.NodeGeneration != start.NodeGeneration || admitted.ResumeCommand.CheckpointResume.Identity.NodeGenerationSHA256 != start.NodeGeneration {
		t.Fatal("same-boot change committed during admission", e)
	}
	if _, e = s.AuthorizeResume(ctx, cert, admitted.ID, admitted.ResumeCommand.SHA256()); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("warm resume authorized across generations", e)
	}
	// A requalification that flips back to the reboot does not help either.
	pointNodeAt(t, ctx, db, start.NodeID, rebootQ, rebootGen)
	if _, e = s.AuthorizeResume(ctx, cert, admitted.ID, admitted.ResumeCommand.SHA256()); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("warm resume authorized after a reboot", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_command_receipts WHERE operation_id=$1`, admitted.ResumeCommand.OperationID).Scan(&ops); e != nil || ops != 0 {
		t.Fatal("warm resume receipt", ops, e)
	}
}

// CKP-109: two explicit resumes that race for the same probe-admissible
// checkpoint admit exactly one attempt.
func TestCheckpointProbeOnlyAdmissionConcurrentResumes(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	collectionResumeAttempt(t, s, ctx, cert, start, "pair-suspend", nil, true)
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND state='suspended'`, start.MachineID))
	if e != nil {
		t.Fatal(e)
	}
	changeHostGeneration(t, ctx, db, start.NodeID, sameBootCPUChange(r.SuspendReceipt.Manifest.Compatibility, strings.Repeat("c", 64)))
	const n = 4
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			_, _, e := s.Resume(ctx, "operator", execProject, start.MachineID, "pair-"+string(rune('a'+i)))
			errs <- e
		}(i)
	}
	admitted := 0
	for i := 0; i < n; i++ {
		if e := <-errs; e == nil {
			admitted++
		}
	}
	var attempts int
	var state string
	if e = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM checkpoint_resume_attempts WHERE checkpoint_id=$1),state FROM machine_checkpoints WHERE id=$1`, r.ID).Scan(&attempts, &state); e != nil || admitted != 1 || attempts != 1 || state != "resuming" {
		t.Fatal("concurrent probe-only resumes", admitted, attempts, state, e)
	}
}
