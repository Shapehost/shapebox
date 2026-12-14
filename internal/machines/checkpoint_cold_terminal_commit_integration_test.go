//go:build integration

package machines

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func coldTerminalAdmission(t *testing.T, ctx context.Context, s *Store, inject bool, action string, usageNow func() Quota, admit func(*Store) (CheckpointColdOperation, bool, error)) CheckpointColdOperation {
	t.Helper()
	if !inject {
		got, replay, err := admit(s)
		if err != nil || replay {
			t.Fatal("admission", replay, err)
		}
		return got
	}
	initial, before := auditCount(t, ctx, s.db), usageNow()
	var id string
	for _, commit := range []bool{false, true, true} {
		got, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
		if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
			t.Errorf("commit=%v admission replay=%v err=%v", commit, replay, err)
		}
		var current string
		var events int
		err = s.db.QueryRowContext(ctx, `SELECT COALESCE((SELECT id FROM operations WHERE action=$1),''),
 (SELECT count(*) FROM outbox_events e JOIN operations o ON o.id=e.operation_id WHERE o.action=$1 AND e.event_type='operation.requested')`, action).Scan(&current, &events)
		if err != nil || events > 1 || (events == 1) != commit || (current != "") != commit || (id != "" && current != id) || auditCount(t, ctx, s.db) != initial+events || usageNow() != before {
			t.Fatal("admission state", current, events, err)
		}
		id = current
	}
	got, replay, err := admit(s)
	if err != nil || !replay || auditCount(t, ctx, s.db) != initial+1 || usageNow() != before {
		t.Fatal("admission retry", replay, err)
	}
	if !(got.DisposalCommand != nil && got.DisposalCommand.OperationID == id || got.LaunchRecoveryCommand != nil && got.LaunchRecoveryCommand.OperationID == id || got.ContainedRecoveryCommand != nil && got.ContainedRecoveryCommand.OperationID == id) {
		t.Fatal("operation changed on retry")
	}
	return got
}

func coldTerminalGrant(t *testing.T, ctx context.Context, s *Store, inject bool, cold CheckpointColdOperation, scope, hash, operation string, usageNow func() Quota, authorize func(*Store) (executiongrant.Grant, error)) {
	t.Helper()
	before := usageNow()
	if inject {
		for _, commit := range []bool{false, true} {
			got, err := authorize(unconfirmedRelease(t, ctx, s, commit))
			if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(got).IsZero() {
				t.Errorf("commit=%v unconfirmed grant: %v", commit, err)
			}
			if usageNow() != before {
				t.Fatal("unconfirmed grant changed holds")
			}
		}
	}
	g, err := authorize(s)
	if err != nil {
		t.Fatal(err)
	}
	if err = executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), g, scope, hash, cold.NodeID, cold.Command.NodeGeneration, operation, time.Now()); err != nil {
		t.Fatal("grant binding", err)
	}
	if usageNow() != before {
		t.Fatal("grant changed holds")
	}
}
