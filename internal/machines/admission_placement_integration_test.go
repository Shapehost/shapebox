//go:build integration

package machines

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

// L18 placement matrix, using simulated identities. A has two slots so a stale
// heartbeat alone must exclude its remaining slot. B has one.
//
// A after ack         B                    Expected result
// stale               locked               Canceled admission leaves no claim.
// stale               ready                New project uses B. Retry stays on A.
// failed, disk held   assigned             No replacement under a one-machine quota.
// delete confirmed    assigned             Replacement uses A with new IDs.
//
// A host outage cannot by itself authorize reassignment of an uncertain create.
func TestAdmissionInterruptedTwoNodePlacement(t *testing.T) {
	f := schedulingFixture(t, "peer")
	auditSigner(t, f.s)
	f.capacity(t, "node-a", 2)
	f.node(t, "node-b", "b1", 1)
	requalify(t, f.ctx, f.db, "node-b", qualificationtest.Requalification{Generation: "repeat('b',64)"})
	if _, err := f.db.ExecContext(f.ctx, `UPDATE nodes SET reported_generation=repeat('b',64) WHERE id='node-b'`); err != nil {
		t.Fatal(err)
	}
	certA := deliveryCert(t, f.db, f.ctx, "node-a")
	certB := deliveryCert(t, f.db, f.ctx, "node-b")
	if err := f.s.ConfigureQuota(f.ctx, "admin", "project", Quota{Pool: "lab", Machines: 1, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); err != nil {
		t.Fatal(err)
	}
	first, replay, err := f.s.Create(f.ctx, "operator", "project", "same", f.template.ID)
	if err != nil || replay || first.NodeID != "node-a" || first.NodeGenerationSHA256 != strings.Repeat("d", 64) {
		t.Fatal(first, replay, err)
	}
	a, err := f.s.NextCommand(f.ctx, certA)
	if err != nil || a == nil || a.OperationID != first.OperationID {
		t.Fatal(a, err)
	}
	if _, err = f.s.AckCommand(f.ctx, certA, a.OperationID, a.SHA256()); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ExecContext(f.ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '1 day' WHERE id='node-a'`); err != nil {
		t.Fatal(err)
	}

	requested := assertPlacementClaim(t, f, first, true, true)
	events := placementHistory(t, f)
	original := events(first, -1)
	if original.Terminal || len(original.Events) != 1 || original.Revision != 0 {
		t.Fatal(original)
	}
	cancelBlockedPlacement(t, f)
	assertAdmissionRows(t, f.db, f.ctx, 1)
	second := racePlacementRetries(t, f, first)
	if second.NodeID != "node-b" || second.NodeGenerationSHA256 != strings.Repeat("b", 64) {
		t.Fatal(second)
	}
	b, err := f.s.NextCommand(f.ctx, certB)
	if err != nil || b == nil || b.OperationID != second.OperationID || b.NodeGeneration != second.NodeGenerationSHA256 {
		t.Fatal(b, err)
	}
	if _, err = f.s.AckCommand(f.ctx, certB, a.OperationID, a.SHA256()); err == nil {
		t.Fatal("B acknowledged A's interrupted create")
	}
	if got := events(first, -1); !reflect.DeepEqual(got, original) {
		t.Fatal("replay changed A's event", got)
	}
	assertAdmissionRows(t, f.db, f.ctx, 2)
	assertPlacementClaim(t, f, first, true, true)
	assertPlacementClaim(t, f, second, true, true)
	assertCapacityInvariant(t, f.db, f.ctx)

	if _, err = f.db.ExecContext(f.ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id='node-a'`); err != nil {
		t.Fatal(err)
	}
	stopped := runtimeReport(*a, "stopped", false)
	if _, _, err = f.s.ObserveRuntime(f.ctx, certA, stopped); err != nil {
		t.Fatal(err)
	}
	assertPlacementClaim(t, f, first, false, true)
	d, _, err := f.s.Delete(f.ctx, "operator", "project", first.ID, "delete")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.s.AuthorizeDelete(f.ctx, certA, a.OperationID, a.SHA256()); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.s.Create(f.ctx, "operator", "project", "replacement", f.template.ID); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatal("premature quota release", err)
	}
	receipt := deleteReceipt(*a, d, stopped)
	if _, _, err = f.s.CompleteDelete(f.ctx, certA, receipt); err != nil {
		t.Fatal(err)
	}
	replacement, replay, err := f.s.Create(f.ctx, "operator", "project", "replacement", f.template.ID)
	if err != nil || replay || replacement.NodeID != "node-a" || replacement.ID == first.ID || replacement.OperationID == first.OperationID || replacement.AssignmentID == first.AssignmentID {
		t.Fatal(replacement, replay, err)
	}
	if _, again, err := f.s.CompleteDelete(f.ctx, certA, receipt); err != nil || !again {
		t.Fatal("delete replay", again, err)
	}
	if got, again, err := f.s.Create(f.ctx, "operator", "project", "same", f.template.ID); err != nil || !again || !reflect.DeepEqual(got, first) {
		t.Fatal("late retry", got, again, err)
	}
	tail := events(first, original.Revision)
	if !tail.Terminal || len(tail.Events) != 1 || tail.Events[0].Revision != 1 || tail.Events[0].Type != "operation.transitioned" {
		t.Fatal(tail)
	}
	if got := events(first, -1); !reflect.DeepEqual(got.Events, append(original.Events, tail.Events...)) {
		t.Fatal("cursor replay mismatch", got)
	}
	if got := assertPlacementClaim(t, f, first, false, false); got != requested {
		t.Fatalf("request event changed from %s to %s", requested, got)
	}
	if rows := createRows(t, f); rows["operations"] != 4 || rows["machine_incarnations"] != 3 || rows["machine_reservations"] != 3 || rows["machine_command_receipts"] != 1 || rows["operation_transitions"] != 3 {
		t.Fatal("unexpected admission or release records", rows)
	}
	assertPlacementClaim(t, f, second, true, true)
	assertPlacementClaim(t, f, replacement, true, true)
	assertCapacityInvariant(t, f.db, f.ctx)
}

func placementHistory(t *testing.T, f schedulingEnv) func(Machine, int64) auth.OperationEventBatch {
	t.Helper()
	service := auth.NewService(f.db)
	const issuer = "https://placement.example.test"
	if err := service.BindOIDC(f.ctx, issuer, "operator", "operator@example.test"); err != nil {
		t.Fatal(err)
	}
	login, err := service.LoginOIDC(f.ctx, issuer, "operator")
	if err != nil {
		t.Fatal(err)
	}
	return func(m Machine, after int64) auth.OperationEventBatch {
		t.Helper()
		batch, err := service.OperationEvents(f.ctx, login.SessionToken, m.ProjectID, m.OperationID, after)
		if err != nil {
			t.Fatal(err)
		}
		return batch
	}
}

// Use the database wait graph so cancellation lands during the authoritative
// capacity check and cannot pass just because the caller never ran.
func cancelBlockedPlacement(t *testing.T, f schedulingEnv) {
	t.Helper()
	tx, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var pid int
	if err = tx.QueryRowContext(f.ctx, `SELECT pg_backend_pid() FROM node_capacities WHERE node_id='node-b' FOR UPDATE`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, _, err := f.s.Create(ctx, "operator", "peer", "same", f.template.ID)
		result <- err
	}()
	for {
		var blocked bool
		if err = f.db.QueryRowContext(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case err := <-result:
			t.Fatal("admission returned before cancellation", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	if err = <-result; !errors.Is(err, context.Canceled) {
		t.Fatal("blocked admission", err)
	}
}
