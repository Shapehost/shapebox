//go:build integration

package machines

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// An acknowledged command can outlive a caller that never reports a boot.
// Exercise the store boundary with synthetic runtime and removal evidence.
func TestUnconfirmedStartGrantRetryThroughDelete(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	auditSigner(t, s)
	hash := c.SHA256()
	checkPending := func() {
		t.Helper()
		var pending bool
		err := db.QueryRowContext(ctx, `SELECT m.observed_state='pending' AND m.desired_state='running'
 AND o.status='pending' AND r.compute_released_at IS NULL AND r.disk_released_at IS NULL AND r.released_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM machine_runtime_observations WHERE machine_id=m.id)
 AND (SELECT count(*) FROM machine_command_receipts WHERE machine_id=m.id)=1
 FROM machines m JOIN operations o ON o.id=m.current_operation_id
 JOIN machine_reservations r ON r.machine_id=m.id
 JOIN machine_command_receipts a ON a.operation_id=o.id AND a.assignment_id=m.assignment_id
 WHERE m.id=$1 AND o.id=$2 AND a.command_sha256=$3`, c.MachineID, c.OperationID, hash).Scan(&pending)
		if err != nil || !pending {
			t.Fatal("start changed assignment, receipt or reservation before observation", err)
		}
	}
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		grant, err := fault.AuthorizeStart(ctx, cert, c.OperationID, hash)
		if !errors.Is(err, errReleaseCommit) || grant != (executiongrant.Grant{}) {
			t.Fatalf("commit=%t: unconfirmed start returned a grant or wrong error: %v", commit, err)
		}
		checkPending()
	}
	authorize := func() {
		t.Helper()
		grant, err := s.AuthorizeStart(ctx, cert, c.OperationID, hash)
		if err != nil {
			t.Fatal(err)
		}
		if err := executiongrant.VerifyFor(s.signer.PublicKey(), grant, hash, c.NodeID, c.NodeGeneration, c.OperationID, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	authorize() // The caller disconnects before submitting any observation.
	if _, _, err := s.Stop(ctx, "operator", "project", c.MachineID, "stop"); !errors.Is(err, ErrConflict) {
		t.Fatal("pending stop", err)
	}
	if _, _, err := s.Delete(ctx, "operator", "project", c.MachineID, "delete"); !errors.Is(err, ErrConflict) {
		t.Fatal("pending delete", err)
	}
	var template string
	if err := db.QueryRowContext(ctx, `SELECT template_id FROM machines WHERE id=$1`, c.MachineID).Scan(&template); err != nil {
		t.Fatal(err)
	}
	m, replay, err := s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template)
	if err != nil || !replay || m.ID != c.MachineID || m.OperationID != c.OperationID {
		t.Fatal("create retry changed identity", replay, err)
	}
	if cmd, err := s.NextCommand(ctx, cert); err != nil || cmd != nil {
		t.Fatal("redelivered acknowledged command", err)
	}
	authorize()
	checkPending()
	running := runtimeReport(c, "running", true)
	if r, again, err := s.ObserveRuntime(ctx, cert, running); err != nil || again || !r.Applied || r.ObservedState != "running" {
		t.Fatal("retry observation", r, again, err)
	}
	if _, err := s.AuthorizeStart(ctx, cert, c.OperationID, hash); !errors.Is(err, ErrConflict) {
		t.Fatal("authorized another start after boot", err)
	}

	stop, replay, err := s.Stop(ctx, "operator", "project", c.MachineID, "stop")
	if err != nil || replay {
		t.Fatal("stop after retry", replay, err)
	}
	if a, err := s.AuthorizeStop(ctx, cert, c.OperationID, hash); err != nil || a.StopOperationID != stop.OperationID {
		t.Fatal("stop authorization", err)
	}
	stopped := shutdownObservation(t, c, running, stop.OperationID)
	if r, again, err := s.ObserveRuntime(ctx, cert, stopped); err != nil || again || !r.Applied {
		t.Fatal("shutdown observation", r, again, err)
	}
	releases := func() (sql.NullTime, sql.NullTime) {
		t.Helper()
		var compute, full sql.NullTime
		var earlyDiskRelease bool
		err := db.QueryRowContext(ctx, `SELECT compute_released_at,released_at,
 disk_released_at IS NOT NULL AND released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, c.MachineID).Scan(&compute, &full, &earlyDiskRelease)
		if err != nil || earlyDiskRelease {
			t.Fatal("unexpected disk release", earlyDiskRelease, full, err)
		}
		return compute, full
	}
	if compute, full := releases(); compute.Valid || full.Valid {
		t.Fatal("observation released resources before stop completion")
	}
	input := StopResult{StopOperationID: stop.OperationID, CommandSHA256: hash, Status: stopped.Status}
	if r, again, err := s.CompleteStop(ctx, cert, input); err != nil || again || !r.ComputeReleased {
		t.Fatal("stop settlement", r, again, err)
	}
	compute, full := releases()
	if !compute.Valid || full.Valid {
		t.Fatal("stop must release only compute")
	}
	d, replay, err := s.Delete(ctx, "operator", "project", c.MachineID, "delete")
	if err != nil || replay {
		t.Fatal("delete after stop", replay, err)
	}
	if a, err := s.AuthorizeDelete(ctx, cert, c.OperationID, hash); err != nil || a.DeleteOperationID != d.OperationID {
		t.Fatal("delete authorization", err)
	}
	if at, all := releases(); at != compute || all.Valid {
		t.Fatal("delete authorization changed reservations")
	}
	receipt := deleteReceipt(c, d, stopped)
	result, replay, err := s.CompleteDelete(ctx, cert, receipt)
	if err != nil || replay || !result.ResourcesReleased {
		t.Fatal("delete settlement", result, replay, err)
	}
	after, full := releases()
	if after != compute || !full.Valid {
		t.Fatal("delete changed compute release or retained disk")
	}
	if r, again, err := s.CompleteDelete(ctx, cert, receipt); err != nil || !again || r != result {
		t.Fatal("delete replay", r, again, err)
	}
	if at, all := releases(); at != compute || all != full {
		t.Fatal("delete replay changed releases")
	}
	assertCapacityInvariant(t, db, ctx)
}
