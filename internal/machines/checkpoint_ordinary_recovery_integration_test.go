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

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

func ordinaryRecoveryFixture(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, Command, hostruntime.ResumeResult, OrdinaryResumeRecoveryAdmission) {
	t.Helper()
	s, db, ctx, cert, current, _ := execStoreFixture(t)
	// Preserve an earlier accepted checkpoint as well as the current failed
	// attempt, matching the source/target retention boundary of the lab failure.
	current = warmCleanupCycle(t, s, ctx, cert, current, "earlier-complete")
	current, result := warmCleanupResumeAttempt(t, s, ctx, cert, current, "launched-without-completion")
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
	return s, db, ctx, cert, current, result, in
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
