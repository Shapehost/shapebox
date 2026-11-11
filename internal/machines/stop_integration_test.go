//go:build integration

package machines

import (
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"reflect"
	"testing"
	"time"
)

func TestStopDesiredAuthorityCompletionAndConservativeReservations(t *testing.T) {
	s, db, ctx, cert, c, prior := deletionFixture(t)
	desired, e := s.Desired(ctx, cert, c.OperationID, c.SHA256())
	if e != nil || desired.DesiredState != "running" || desired.DesiredRevision != 0 {
		t.Fatal(desired, e)
	}
	for _, actor := range []string{"viewer", "foreign"} {
		if _, _, e = s.Stop(ctx, actor, "project", c.MachineID, "stop"); !errors.Is(e, ErrUnauthorized) {
			t.Fatal(actor, e)
		}
	}
	d, replayed, e := s.Stop(ctx, "operator", "project", c.MachineID, "stop")
	if e != nil || replayed {
		t.Fatal(d, e)
	}
	again, replayed, e := s.Stop(ctx, "operator", "project", c.MachineID, "stop")
	if e != nil || !replayed || !reflect.DeepEqual(d, again) {
		t.Fatal("stop replay", e)
	}
	if _, _, e = s.Stop(ctx, "operator", "project", c.MachineID, "another"); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if _, _, e = s.Delete(ctx, "operator", "project", c.MachineID, "delete-early"); !errors.Is(e, ErrConflict) {
		t.Fatal("delete superseded incomplete stop", e)
	}
	desired, e = s.Desired(ctx, cert, c.OperationID, c.SHA256())
	if e != nil || desired.DesiredState != "stopped" || desired.DesiredRevision != 1 || desired.StopOperationID != d.OperationID {
		t.Fatal(desired, e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp()`); e != nil {
		t.Fatal(e)
	}
	a, e := s.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256())
	if e != nil || a.StopOperationID != d.OperationID || executiongrant.VerifyStopFor(s.signer.PublicKey(), a.Grant, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, d.OperationID, time.Now()) != nil {
		t.Fatal(a, e)
	}
	input := StopResult{StopOperationID: d.OperationID, CommandSHA256: c.SHA256(), Status: prior.Status}
	bad := input
	bad.Status.ProfileSHA256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	if _, _, e = s.CompleteStop(ctx, cert, bad); !errors.Is(e, ErrConflict) {
		t.Fatal("mismatched stopped proof", e)
	}
	result, replayed, e := s.CompleteStop(ctx, cert, input)
	if e != nil || replayed || !result.ReservationsHeld {
		t.Fatal(result, e)
	}
	replay, replayed, e := s.CompleteStop(ctx, cert, input)
	if e != nil || !replayed || !reflect.DeepEqual(result, replay) {
		t.Fatal("completion replay", e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, c.MachineID).Scan(&held); e != nil || !held {
		t.Fatal("stop released resources", e)
	}
	if _, e = s.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal("completed replay authority", e)
	}
	deletion, _, e := s.Delete(ctx, "operator", "project", c.MachineID, "delete")
	if e != nil {
		t.Fatal(e)
	}
	desired, e = s.Desired(ctx, cert, c.OperationID, c.SHA256())
	if e != nil || desired.DesiredState != "deleted" || desired.DesiredRevision != 2 || desired.DeleteOperationID != deletion.OperationID {
		t.Fatal(desired, e)
	}
	if _, replayed, e = s.CompleteStop(ctx, cert, input); e != nil || !replayed {
		t.Fatal("historical completion denied", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET revoked_at=clock_timestamp() WHERE id=$1`, c.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Desired(ctx, cert, c.OperationID, c.SHA256()); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked poll", e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, input); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked completion replay", e)
	}
}
func TestStopRejectsUnstartedAssignment(t *testing.T) {
	s, _, ctx, cert, c := observationFixture(t)
	if _, _, e := s.Stop(ctx, "operator", "project", c.MachineID, "stop"); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if _, e := s.Desired(ctx, cert, c.OperationID, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
}
func TestRunningStopRequiresPersistedExactTerminalObservation(t *testing.T) {
	s, _, ctx, cert, c := observationFixture(t)
	running := runtimeReport(c, "running", true)
	if _, _, e := s.ObserveRuntime(ctx, cert, running); e != nil {
		t.Fatal(e)
	}
	d, _, e := s.Stop(ctx, "operator", "project", c.MachineID, "stop-running")
	if e != nil {
		t.Fatal(e)
	}
	stopped := running
	stopped.ReportKey = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	stopped.Status.State = "stopped"
	end := time.Now().UTC()
	stopped.Status.StoppedAt = &end
	stopped.ObservedAt = end
	stopped.Status.Evidence.CleanupVerified = true
	input := StopResult{StopOperationID: d.OperationID, CommandSHA256: c.SHA256(), Status: stopped.Status}
	if _, _, e = s.CompleteStop(ctx, cert, input); !errors.Is(e, ErrConflict) {
		t.Fatal("unobserved terminal completed", e)
	}
	if _, _, e = s.ObserveRuntime(ctx, cert, stopped); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, input); e != nil {
		t.Fatal(e)
	}
}
