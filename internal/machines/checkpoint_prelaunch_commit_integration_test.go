//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestCheckpointPrelaunchDeliveryCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "prelaunch")
	id := current.CheckpointResume.Manifest.CheckpointID
	var issued hostruntime.CheckpointResumeRefusalProbe
	for _, commit := range []bool{false, true, true} {
		q, g, err := unconfirmedRelease(t, ctx, s, commit).CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256())
		if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(q).IsZero() || !reflect.ValueOf(g).IsZero() {
			t.Errorf("commit=%v unconfirmed probe: %v", commit, err)
		}
		var raw []byte
		err = db.QueryRowContext(ctx, `SELECT refusal_probe FROM machine_checkpoints WHERE id=$1`, id).Scan(&raw)
		if err != nil || (len(raw) > 0) != commit {
			t.Fatal("probe persistence", err)
		}
		if commit {
			var next hostruntime.CheckpointResumeRefusalProbe
			if json.Unmarshal(raw, &next) != nil || (issued.Version != 0 && issued.SHA256() != next.SHA256()) {
				t.Fatal("probe changed on replay")
			}
			issued = next
		}
	}
	q, g, err := s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256())
	if err != nil || q.SHA256() != issued.SHA256() {
		t.Fatal("probe retry", err)
	}
	verify := func(grant executiongrant.Grant, scope, hash, op string) {
		t.Helper()
		if err := executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), grant, scope, hash, current.NodeID, current.NodeGeneration, op, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	verify(g, executiongrant.CheckpointResumeRefusalProbeScope, q.SHA256(), current.OperationID)
	r, err := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, id))
	if err != nil {
		t.Fatal(err)
	}
	compat := q.Resume.CurrentCompatibility
	compat.CPUFingerprintSHA256 = strings.Repeat("f", 64)
	refused := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: compat, SourceExit: r.SuspendReceipt.SourceExit, OwnershipRevision: 1, ObservedAt: q.IssuedAt, Classification: hostruntime.CheckpointResumeRefusalClassification}
	var initial int64
	if err = db.QueryRowContext(ctx, `SELECT observed_revision FROM machines WHERE id=$1`, current.MachineID).Scan(&initial); err != nil {
		t.Fatal(err)
	}
	for _, commit := range []bool{false, true, true} {
		got, replay, err := unconfirmedRelease(t, ctx, s, commit).ObserveCheckpointRefusal(ctx, cert, refused)
		if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
			t.Errorf("commit=%v observation replay=%v err=%v", commit, replay, err)
		}
		var revision, count int64
		var state string
		err = db.QueryRowContext(ctx, `SELECT observed_revision, observed_state,(SELECT count(*) FROM outbox_events WHERE operation_id=$2 AND event_type='machine.runtime_observed') FROM machines WHERE id=$1`, current.MachineID, current.OperationID).Scan(&revision, &state, &count)
		want, delta := "resuming", int64(0)
		if commit {
			want, delta = "resume_refused", 1
		}
		if err != nil || revision != initial+delta || state != want || count != delta {
			t.Fatal("refusal state", revision, state, count, err)
		}
	}
	observed, replay, err := s.ObserveCheckpointRefusal(ctx, cert, refused)
	if err != nil || !replay || !sameCheckpointJSON(observed, refused) {
		t.Fatal("observation retry", err)
	}
	audits := auditCount(t, ctx, db)
	var operation string
	for _, commit := range []bool{false, true, true} {
		got, replay, err := unconfirmedRelease(t, ctx, s, commit).AbortCheckpointResume(ctx, "operator", execProject, current.MachineID, "cancel")
		if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
			t.Errorf("commit=%v abort replay=%v err=%v", commit, replay, err)
		}
		var op string
		var count int
		err = db.QueryRowContext(ctx, `SELECT COALESCE(abort_operation_id,''),(SELECT count(*) FROM operations WHERE action='machine.checkpoint.abort') FROM machine_checkpoints WHERE id=$1`, id).Scan(&op, &count)
		if err != nil || count > 1 || (count == 1) != commit || (op != "") != commit || (operation != "" && operation != op) || auditCount(t, ctx, db) != audits+count {
			t.Fatal("abort", op, count, err)
		}
		operation = op
	}
	abort, replay, err := s.AbortCheckpointResume(ctx, "operator", execProject, current.MachineID, "cancel")
	if err != nil || !replay || abort.AbortCommand == nil || abort.AbortCommand.OperationID != operation {
		t.Fatal("abort retry", err)
	}
	for _, commit := range []bool{false, true} {
		grant, err := unconfirmedRelease(t, ctx, s, commit).AuthorizeCheckpointAbort(ctx, cert, id, abort.AbortCommand.SHA256())
		if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(grant).IsZero() {
			t.Errorf("commit=%v unconfirmed abort grant: %v", commit, err)
		}
	}
	grant, err := s.AuthorizeCheckpointAbort(ctx, cert, id, abort.AbortCommand.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	verify(grant, executiongrant.CheckpointAbortScope, abort.AbortCommand.SHA256(), operation)
	var held bool
	if err = db.QueryRowContext(ctx, `SELECT compute_released_at IS NULL AND disk_released_at IS NULL AND released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, current.MachineID).Scan(&held); err != nil || !held || auditCount(t, ctx, db) != audits+1 {
		t.Fatal("reservation or audit changed", err)
	}
}
