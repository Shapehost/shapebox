//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// M7-02 key-rotation drill, CP half: a recovery admitted and granted before
// the execution signing key is replaced must still reach its terminal result
// after the CP restarts with the new key, provided the operator lists the
// replaced public key as verification-only. Without it the retained grant
// fails closed (the pre-fix behaviour) and no fresh grant is ever signed with
// the retired key.
func TestOrdinaryRecoveryCompletesAcrossExecutionKeyRotation(t *testing.T) {
	s, db, ctx, cert, current, _, in := ordinaryRecoveryFixture(t)
	if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); err != nil {
		t.Fatal(err)
	}
	o, _, err := s.requestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "rotation", in)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(o.Command.NotBefore) + 10*time.Millisecond)
	q, _, err := s.PrepareOrdinaryResumeRecovery(ctx, cert, o.Command.OperationID, o.Command.SHA256())
	if err != nil {
		t.Fatal("prepare", err)
	}
	now := time.Now().UTC()
	p := hostruntime.OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: o.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("a", 32), InventorySHA256: strings.Repeat("b", 64), SourceEvidenceSHA256: strings.Repeat("c", 64), Executor: hostruntime.OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: o.Command.Prepared.BootID, Process: hostruntime.ProcessIdentity{PID: 300, StartTicks: 3000}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 9}, HelperSHA256: o.Command.RecoveryHelperSHA256, ObservedAt: now}, PreparedAt: now, ExpiresAt: q.ExpiresAt}
	execution := hostruntime.OrdinaryResumeRecoveryExecution{Command: o.Command, Preparation: p}
	result := hostruntime.OrdinaryResumeRecoveryResult{Version: 1, Command: o.Command, Preparation: p, ExecutionSHA256: execution.SHA256(), FenceSHA256: o.Command.FenceSHA256(), ProcessInventorySHA256: strings.Repeat("d", 64), ResourceInventorySHA256: strings.Repeat("e", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true}
	grant, err := s.AuthorizeOrdinaryResumeRecovery(ctx, cert, execution)
	if err != nil {
		t.Fatal("authorize", err)
	}
	result.CompletedAt = grant.Payload.IssuedAt.Add(time.Millisecond)
	before := ordinaryRecoverySnapshot(t, db, ctx, current.OperationID)
	retired := s.signer.PublicKey()

	// Scheduled rotation: the CP restarts with a fresh execution signing key.
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	next, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	unrelatedKey, _ := executiongrant.GenerateKey()
	unrelated, _ := executiongrant.NewSigner(unrelatedKey)

	failClosed := NewStoreWithSigner(db, next)
	if _, _, err = failClosed.CompleteOrdinaryResumeRecovery(ctx, cert, result); !errors.Is(err, ErrConflict) {
		t.Fatal("retained grant accepted without its verification key", err)
	}
	wrong, err := NewStoreWithExecutionKeys(db, next, []string{unrelated.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = wrong.CompleteOrdinaryResumeRecovery(ctx, cert, result); !errors.Is(err, ErrConflict) {
		t.Fatal("unrelated retired key verified a retained grant", err)
	}
	rotated, err := NewStoreWithExecutionKeys(db, next, []string{retired})
	if err != nil {
		t.Fatal(err)
	}
	accepted, replayed, err := rotated.CompleteOrdinaryResumeRecovery(ctx, cert, result)
	if err != nil || replayed || accepted.SHA256() != result.SHA256() {
		t.Fatal("in-flight recovery stranded by key rotation", err)
	}
	if _, replayed, err = rotated.CompleteOrdinaryResumeRecovery(ctx, cert, result); err != nil || !replayed {
		t.Fatal("lost acknowledgment replay after rotation", err)
	}
	if _, err = rotated.AuthorizeOrdinaryResumeRecovery(ctx, cert, execution); !errors.Is(err, ErrConflict) {
		t.Fatal("terminal work reauthorized after rotation", err)
	}
	if before != ordinaryRecoverySnapshot(t, db, ctx, current.OperationID) {
		t.Fatal("rotation completion changed original history or holds")
	}
	if _, err = NewStoreWithExecutionKeys(db, next, []string{next.PublicKey()}); !errors.Is(err, ErrInvalid) {
		t.Fatal("current key accepted as retired", err)
	}
}
