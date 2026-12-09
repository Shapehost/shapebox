//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func ordinaryRecoveryFixture(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, Command, hostruntime.ResumeResult, OrdinaryResumeRecoveryAdmission) {
	t.Helper()
	s, db, _, cert, current, _ := execStoreFixture(t)
	ctx := ordinaryDrainContext(t)
	// Preserve an earlier accepted checkpoint as well as the current failed
	// attempt, matching the source/target retention boundary of the lab failure.
	current = warmCleanupCycle(t, s, ctx, cert, current, "earlier-complete")
	current, result := warmCleanupResumeAttempt(t, s, ctx, cert, current, "launched-without-completion")
	return s, db, ctx, cert, current, result, ordinaryRecoveryAdmissionFor(t, db, ctx, current)
}

// ordinaryDrainContext replaces the shared 45s fixture deadline for tests that
// must wait out the fixed recovery grant drain (35s) before preparation, which
// otherwise leaves only ~10s for every other step. It keeps the usual 45s
// working budget on top of the mandatory wait.
func ordinaryDrainContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), hostruntime.OrdinaryResumeRecoveryGrantDrain+45*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func ordinaryRecoveryAdmissionFor(t *testing.T, db *sql.DB, ctx context.Context, current Command) OrdinaryResumeRecoveryAdmission {
	t.Helper()
	r, err := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE resume_operation_id=$1`, current.OperationID))
	if err != nil {
		t.Fatal(err)
	}
	rc := *current.CheckpointResume
	identity := rc.ResumeIdentity()
	owner := checkpoint.Ownership{Version: 1, CheckpointID: r.ID, ManifestSHA256: rc.ManifestSHA256, Revision: 2, Phase: "resume_claimed", SourceExit: &r.SuspendReceipt.SourceExit, Resume: &identity}
	p := hostruntime.PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: current.OperationID, CommandSHA256: rc.SHA256(), ProfileSHA256: rc.ProfileSHA256, RuntimeProfileSHA256: rc.Manifest.Source.RuntimeProfileSHA256, NetworkMode: rc.Manifest.Source.NetworkMode, RuntimeUID: 200000, RuntimeGID: 200000, BootID: rc.Manifest.Compatibility.HostBootID, Helper: hostruntime.ProcessIdentity{PID: 100, StartTicks: 1000}, Work: hostruntime.ObjectIdentity{Device: 1, Inode: 2}, Jail: hostruntime.ObjectIdentity{Device: 1, Inode: 3}, RootDisk: hostruntime.ObjectIdentity{Device: 1, Inode: 4}, DataDisk: hostruntime.ObjectIdentity{Device: 1, Inode: 5}, Cgroup: hostruntime.ObjectIdentity{Device: 1, Inode: 6}, Namespace: hostruntime.ObjectIdentity{Device: 1, Inode: 7}, RootSize: rc.Manifest.Artifacts.Root.Bytes, DataSize: rc.Manifest.Artifacts.Data.Bytes, PreparedAtUTC: rc.IssuedAt}
	preparedSHA, err := p.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	launched := hostruntime.LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", PreparedSHA256: preparedSHA, OperationID: current.OperationID, Process: hostruntime.ProcessIdentity{PID: 200, StartTicks: 2000}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 8}, LaunchedAt: rc.IssuedAt}
	var artifacts hostruntime.RuntimeArtifacts
	if err = json.Unmarshal(current.Artifacts, &artifacts); err != nil {
		t.Fatal(err)
	}
	in := OrdinaryResumeRecoveryAdmission{ResumeOperationID: current.OperationID, ResumeCommandSHA256: current.SHA256(), ExpectedOwnership: owner, Prepared: p, Launched: launched, HistoricalHelperSHA256: artifacts.Helper, HistoricalProvenanceSHA256: strings.Repeat("e", 64), RecoveryHelperSHA256: strings.Repeat("f", 64)}
	return in
}

func ordinaryRecoverySnapshot(t *testing.T, db *sql.DB, ctx context.Context, operation string) string {
	t.Helper()
	var raw string
	err := db.QueryRowContext(ctx, `SELECT jsonb_build_object('machines',(SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM machines t),'machine_holds',(SELECT jsonb_agg(to_jsonb(t) ORDER BY machine_id) FROM machine_reservations t),'checkpoint_holds',(SELECT jsonb_agg(to_jsonb(t) ORDER BY checkpoint_id) FROM machine_checkpoint_reservations t),'attempts',(SELECT jsonb_agg(to_jsonb(t) ORDER BY operation_id) FROM checkpoint_resume_attempts t),'checkpoints',(SELECT jsonb_agg(to_jsonb(t)-'state' ORDER BY id) FROM machine_checkpoints t),'original_operation',(SELECT to_jsonb(t) FROM operations t WHERE id=$1))::text`, operation).Scan(&raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOrdinaryResumeRecoveryAdmissionFencesWithoutInventingEvidence(t *testing.T) {
	s, db, ctx, cert, current, late, in := ordinaryRecoveryFixture(t)
	grant, grantErr := s.AuthorizeResume(ctx, cert, current.CheckpointResume.Manifest.CheckpointID, current.SHA256())
	if grantErr != nil || grant.Payload.ExpiresAt.Sub(grant.Payload.IssuedAt)+5*time.Second != hostruntime.OrdinaryResumeRecoveryGrantDrain {
		t.Fatal("recovery grace does not cover the actual original issuer", grantErr)
	}
	before := ordinaryRecoverySnapshot(t, db, ctx, current.OperationID)
	if _, _, err := s.requestOrdinaryResumeRecovery(ctx, "operator", execProject, current.MachineID, "recover", in); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("non-administrator admission", err)
	}
	if _, _, err := s.requestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "recover", in); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("administrator without project membership", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*OrdinaryResumeRecoveryAdmission)
	}{
		{"wrong-operation", func(q *OrdinaryResumeRecoveryAdmission) { q.ResumeOperationID = strings.Repeat("a", 32) }},
		{"wrong-command", func(q *OrdinaryResumeRecoveryAdmission) { q.ResumeCommandSHA256 = strings.Repeat("a", 64) }},
		{"wrong-source-helper", func(q *OrdinaryResumeRecoveryAdmission) { q.HistoricalHelperSHA256 = strings.Repeat("a", 64) }},
		{"wrong-claim", func(q *OrdinaryResumeRecoveryAdmission) { q.ExpectedOwnership.Revision++ }},
		{"wrong-launched-binding", func(q *OrdinaryResumeRecoveryAdmission) { q.Launched.PreparedSHA256 = strings.Repeat("a", 64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := in
			tc.mutate(&changed)
			if _, _, err := s.requestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, tc.name, changed); err == nil {
				t.Fatal("invalid comparison accepted")
			}
		})
	}
	admitted, replayed, err := s.requestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "recover", in)
	if err != nil || replayed {
		t.Fatal("admission", err)
	}
	if admitted.Command.Resume.SHA256() != current.CheckpointResume.SHA256() || admitted.Command.NotBefore.Sub(admitted.Command.IssuedAt) != 35*time.Second {
		t.Fatal("authority changed original command or issuer grace bound")
	}
	again, replayed, err := s.requestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "recover", in)
	if err != nil || !replayed || again.Command.SHA256() != admitted.Command.SHA256() {
		t.Fatal("exact immutable replay", err)
	}
	changed := in
	changed.RecoveryHelperSHA256 = strings.Repeat("d", 64)
	if _, _, err = s.requestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "recover", changed); !errors.Is(err, ErrConflict) {
		t.Fatal("changed recovery helper on replay", err)
	}
	if _, _, err = s.requestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "other-key", in); !errors.Is(err, ErrConflict) {
		t.Fatal("competing recovery admitted", err)
	}
	if _, err = s.AuthorizeResume(ctx, cert, admitted.CheckpointID, current.SHA256()); !errors.Is(err, ErrConflict) {
		t.Fatal("fresh original resume grant after fence", err)
	}
	if _, _, err = s.CompleteResume(ctx, cert, late); !errors.Is(err, ErrConflict) {
		t.Fatal("late original completion after fence", err)
	}
	lateObservation := RuntimeObservation{ReportKey: strings.Repeat("c", 32), OperationID: current.OperationID, CommandSHA256: current.SHA256(), ObservedAt: time.Now().UTC(), Status: late.Status}
	if _, _, err = s.ObserveRuntime(ctx, cert, lateObservation); !errors.Is(err, ErrConflict) {
		t.Fatal("late ordinary runtime observation crossed recovery fence", err)
	}
	if next, err := s.NextCheckpoint(ctx, cert); err != nil || next != nil {
		t.Fatal("ordinary worker redelivered fenced resume", err)
	}
	if _, _, err = s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "delete"); !errors.Is(err, ErrConflict) {
		t.Fatal("fence became cleanup authority", err)
	}
	if _, _, err = s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "never-launched", in.ExpectedOwnership, in.HistoricalHelperSHA256, in.HistoricalProvenanceSHA256); err == nil {
		t.Fatal("fenced launched recovery became never-launched retirement")
	}
	if after := ordinaryRecoverySnapshot(t, db, ctx, current.OperationID); after != before {
		t.Fatal("admission changed original history, machine state or any reservation")
	}
	var state string
	if err = db.QueryRowContext(ctx, `SELECT state FROM machine_checkpoints WHERE id=$1`, admitted.CheckpointID).Scan(&state); err != nil || state != "resume_recovering" {
		t.Fatal("missing durable fence", state, err)
	}
	for _, query := range []string{`UPDATE checkpoint_ordinary_resume_recoveries SET command='{}'`, `DELETE FROM checkpoint_ordinary_resume_recoveries`} {
		if _, err = db.ExecContext(ctx, query); err == nil {
			t.Fatal("recovery authority history mutable")
		}
	}
	if _, err = db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=false WHERE id='admin'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.requestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "recover", in); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revoked administrator replay", err)
	}
}

func TestOrdinaryResumeRecoveryAdmissionSerializesWithCompletion(t *testing.T) {
	s, db, ctx, cert, current, completion, in := ordinaryRecoveryFixture(t)
	if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var recoveryErr, completionErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, _, recoveryErr = s.requestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "race", in)
	}()
	go func() { defer wg.Done(); <-start; _, _, completionErr = s.CompleteResume(ctx, cert, completion) }()
	close(start)
	wg.Wait()
	if (recoveryErr == nil) == (completionErr == nil) {
		t.Fatal("admission and original completion must serialize to one winner", recoveryErr, completionErr)
	}
	if recoveryErr != nil && !errors.Is(recoveryErr, ErrConflict) || completionErr != nil && !errors.Is(completionErr, ErrConflict) {
		t.Fatal("unexpected race refusal", recoveryErr, completionErr)
	}
	var recoveries, receipts int
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM checkpoint_ordinary_resume_recoveries),(SELECT count(*) FROM machine_checkpoints WHERE resume_operation_id=$1 AND resume_receipt IS NOT NULL)`, current.OperationID).Scan(&recoveries, &receipts); err != nil || recoveries+receipts != 1 {
		t.Fatal("mixed recovery and completion authority", recoveries, receipts, err)
	}
}

func TestOrdinaryResumeRecoveryRefusesAlreadyCompletedResume(t *testing.T) {
	s, db, ctx, cert, current, completion, in := ordinaryRecoveryFixture(t)
	if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CompleteResume(ctx, cert, completion); err != nil {
		t.Fatal("ordinary completion must win before recovery admission", err)
	}
	before := ordinaryRecoverySnapshot(t, db, ctx, current.OperationID)
	if _, _, err := s.requestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "too-late", in); !errors.Is(err, ErrConflict) {
		t.Fatal("recovery admitted after accepted completion", err)
	}
	if ordinaryRecoverySnapshot(t, db, ctx, current.OperationID) != before {
		t.Fatal("refused recovery changed accepted runtime or holds")
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_ordinary_resume_recoveries`).Scan(&count); err != nil || count != 0 {
		t.Fatal("invented recovery authority for accepted resume", count, err)
	}
}

func TestOrdinaryResumeRecoveryDeliveryRetainsHistoryAndRequiresIssuedGrant(t *testing.T) {
	s, db, ctx, cert, current, _, in := ordinaryRecoveryFixture(t)
	if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); err != nil {
		t.Fatal(err)
	}
	o, _, err := s.requestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "delivery", in)
	if err != nil {
		t.Fatal(err)
	}
	before := ordinaryRecoverySnapshot(t, db, ctx, current.OperationID)
	if _, _, err = s.PrepareOrdinaryResumeRecovery(ctx, cert, o.Command.OperationID, o.Command.SHA256()); !errors.Is(err, ErrConflict) {
		t.Fatal("grant issued before fixed drain", err)
	}
	// Exercise the real database clock and immutable admission interval. No
	// authority rows or protected timestamps are rewritten to skip the fence.
	time.Sleep(time.Until(o.Command.NotBefore) + 10*time.Millisecond)
	q, g, err := s.PrepareOrdinaryResumeRecovery(ctx, cert, o.Command.OperationID, o.Command.SHA256())
	if err != nil || g.Payload.CommandSHA256 != q.SHA256() {
		t.Fatal("prepare", err)
	}

	substituted := q
	substituted.Command.OperationID = strings.Repeat("9", 32)
	substitutedRaw, _ := json.Marshal(substituted)
	if _, err = db.ExecContext(ctx, `UPDATE checkpoint_ordinary_resume_recoveries SET preparation_request=$2 WHERE operation_id=$1`, o.Command.OperationID, string(substitutedRaw)); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.PrepareOrdinaryResumeRecovery(ctx, cert, o.Command.OperationID, o.Command.SHA256()); !errors.Is(err, ErrConflict) {
		t.Fatal("substituted preparation signed", err)
	}
	originalRequest, _ := json.Marshal(q)
	if _, err = db.ExecContext(ctx, `UPDATE checkpoint_ordinary_resume_recoveries SET preparation_request=$2 WHERE operation_id=$1`, o.Command.OperationID, string(originalRequest)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p := hostruntime.OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: o.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("a", 32), InventorySHA256: strings.Repeat("b", 64), SourceEvidenceSHA256: strings.Repeat("c", 64), Executor: hostruntime.OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: o.Command.Prepared.BootID, Process: hostruntime.ProcessIdentity{PID: 300, StartTicks: 3000}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 9}, HelperSHA256: o.Command.RecoveryHelperSHA256, ObservedAt: now}, PreparedAt: now, ExpiresAt: q.ExpiresAt}
	execution := hostruntime.OrdinaryResumeRecoveryExecution{Command: o.Command, Preparation: p}
	result := hostruntime.OrdinaryResumeRecoveryResult{Version: 1, Command: o.Command, Preparation: p, ExecutionSHA256: execution.SHA256(), FenceSHA256: o.Command.FenceSHA256(), ProcessInventorySHA256: strings.Repeat("d", 64), ResourceInventorySHA256: strings.Repeat("e", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: now}
	if !execution.Valid() || !result.ValidFor(o.Command) {
		t.Fatal("invalid fixture")
	}
	if _, _, err = s.CompleteOrdinaryResumeRecovery(ctx, cert, result); !errors.Is(err, ErrConflict) {
		t.Fatal("unissued execution accepted", err)
	}
	grant, err := s.AuthorizeOrdinaryResumeRecovery(ctx, cert, execution)
	if err != nil {
		t.Fatal("authorize", err)
	}
	if grant.Payload.ExpiresAt.Sub(grant.Payload.IssuedAt) != 30*time.Second {
		t.Fatal("wrong mutation lifetime")
	}

	result.CompletedAt = grant.Payload.IssuedAt.Add(time.Millisecond)
	qRaw, _ := json.Marshal(q)
	eRaw, _ := json.Marshal(execution)
	gRaw, _ := json.Marshal(grant)
	if !ordinaryRecoveryIssuedResult(s.signer.PublicKey(), o.Command, qRaw, eRaw, gRaw, result) {
		t.Fatal("issued authority rejected")
	}
	for _, mutate := range []func(*executiongrant.Grant){
		func(g *executiongrant.Grant) { g.Payload.Scope = executiongrant.OrdinaryResumeRecoveryPrepareScope },
		func(g *executiongrant.Grant) { g.Payload.CommandSHA256 = strings.Repeat("a", 64) },
		func(g *executiongrant.Grant) { g.Payload.OperationID = strings.Repeat("a", 32) },
		func(g *executiongrant.Grant) { g.Signature = "invalid" },
	} {
		bad := grant
		mutate(&bad)
		raw, _ := json.Marshal(bad)
		if ordinaryRecoveryIssuedResult(s.signer.PublicKey(), o.Command, qRaw, eRaw, raw, result) {
			t.Fatal("corrupt issued authority accepted")
		}
	}
	changedQ := q
	changedQ.IssuedAt = changedQ.IssuedAt.Add(time.Millisecond)
	badQ, _ := json.Marshal(changedQ)
	if ordinaryRecoveryIssuedResult(s.signer.PublicKey(), o.Command, badQ, eRaw, gRaw, result) {
		t.Fatal("substituted retained request accepted")
	}
	result.CompletedAt = grant.Payload.IssuedAt.Add(-time.Nanosecond)
	if _, _, err = s.CompleteOrdinaryResumeRecovery(ctx, cert, result); !errors.Is(err, ErrConflict) {
		t.Fatal("pre-grant result accepted", err)
	}
	result.CompletedAt = grant.Payload.ExpiresAt
	if _, _, err = s.CompleteOrdinaryResumeRecovery(ctx, cert, result); !errors.Is(err, ErrConflict) {
		t.Fatal("expired mutation result accepted", err)
	}
	if _, err = db.ExecContext(ctx, `DELETE FROM project_memberships WHERE project_id=$1 AND user_id='admin'`, execProject); err != nil {
		t.Fatal(err)
	}
	if _, err = s.AuthorizeOrdinaryResumeRecovery(ctx, cert, execution); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revoked issuer granted work", err)
	}
	if _, _, err = s.PrepareOrdinaryResumeRecovery(ctx, cert, o.Command.OperationID, o.Command.SHA256()); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revoked issuer prepared work", err)
	}
	if _, err = s.NextOrdinaryResumeRecovery(ctx, cert, o.Command.OperationID, o.Command.SHA256()); err != nil {
		t.Fatal("revocation prevented historical receipt delivery", err)
	}
	result.CompletedAt = time.Now().UTC()
	accepted, replayed, err := s.CompleteOrdinaryResumeRecovery(ctx, cert, result)
	if err != nil || replayed || accepted.SHA256() != result.SHA256() {
		t.Fatal("completion", err)
	}
	if _, replayed, err = s.CompleteOrdinaryResumeRecovery(ctx, cert, result); err != nil || !replayed {
		t.Fatal("lost acknowledgment replay", err)
	}
	changed := result
	changed.ProcessInventorySHA256 = strings.Repeat("f", 64)
	if _, _, err = s.CompleteOrdinaryResumeRecovery(ctx, cert, changed); !errors.Is(err, ErrConflict) {
		t.Fatal("changed terminal replay", err)
	}
	if _, err = s.AuthorizeOrdinaryResumeRecovery(ctx, cert, execution); !errors.Is(err, ErrConflict) {
		t.Fatal("terminal work reauthorized", err)
	}
	if _, _, err = s.PrepareOrdinaryResumeRecovery(ctx, cert, o.Command.OperationID, o.Command.SHA256()); !errors.Is(err, ErrConflict) {
		t.Fatal("terminal preparation reauthorized", err)
	}
	if before != ordinaryRecoverySnapshot(t, db, ctx, current.OperationID) {
		t.Fatal("terminal recovery changed original history or holds")
	}
	if _, err = db.ExecContext(ctx, `DELETE FROM checkpoint_ordinary_recovery_grants WHERE operation_id=$1`, o.Command.OperationID); err == nil {
		t.Fatal("grant history deleted")
	}
	if _, err = db.ExecContext(ctx, `UPDATE checkpoint_ordinary_resume_recoveries SET result=NULL WHERE operation_id=$1`, o.Command.OperationID); err == nil {
		t.Fatal("terminal proof erased")
	}
}
