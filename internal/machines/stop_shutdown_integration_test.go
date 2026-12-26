//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestStopCompletionBindsEmbeddedShutdownToRequestedStop(t *testing.T) {
	for _, matching := range []bool{false, true} {
		name := "other_stop"
		if matching {
			name = "exact_stop"
		}
		t.Run(name, func(t *testing.T) {
			s, db, ctx, cert, c := observationFixture(t)
			running := runtimeReport(c, "running", true)
			if _, _, e := s.ObserveRuntime(ctx, cert, running); e != nil {
				t.Fatal(e)
			}
			stop, _, e := s.Stop(ctx, "operator", "project", c.MachineID, "shutdown-stop")
			if e != nil {
				t.Fatal(e)
			}
			if !matching {
				stopID := strings.Repeat("f", 32)
				if stopID == stop.OperationID {
					stopID = strings.Repeat("e", 32)
				}
				wrong := shutdownObservation(t, c, running, stopID)
				if got, replay, err := s.ObserveRuntime(ctx, cert, wrong); !errors.Is(err, ErrConflict) || replay || got != (ObservationReceipt{}) {
					t.Fatal("foreign shutdown observation", got, replay, err)
				}
				input := StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: wrong.Status}
				if _, _, err := s.CompleteStop(ctx, cert, input); !errors.Is(err, ErrInvalid) {
					t.Fatal("other stop evidence accepted", err)
				}
				var retained bool
				e = db.QueryRowContext(ctx, `SELECT m.observed_state='running' AND m.desired_state='stopped'
 AND s.completed_at IS NULL AND s.receipt_sha256 IS NULL AND o.status='pending' AND o.revision=0
 AND r.compute_released_at IS NULL AND r.disk_released_at IS NULL AND r.released_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM machine_runtime_observations WHERE operation_id=s.create_operation_id AND report_key=$2)
 FROM machine_stops s JOIN machines m ON m.id=s.machine_id
 JOIN operations o ON o.id=s.operation_id JOIN machine_reservations r ON r.machine_id=m.id
 WHERE s.operation_id=$1`, stop.OperationID, wrong.ReportKey).Scan(&retained)
				if e != nil || !retained {
					t.Fatal("rejected observation changed pending stop or reservations", e)
				}
			}
			// A correction can use the same report key as the rejected observation.
			stopped := shutdownObservation(t, c, running, stop.OperationID)
			receipt, replay, e := s.ObserveRuntime(ctx, cert, stopped)
			if e != nil || replay || !receipt.Applied || !receipt.ReservationsHeld {
				t.Fatal("matching shutdown observation", receipt, replay, e)
			}
			input := StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: stopped.Status}
			result, replay, e := s.CompleteStop(ctx, cert, input)
			if e != nil || replay || !result.ComputeReleased {
				t.Fatal("matching shutdown completion", result, e)
			}
			if _, replay, e = s.CompleteStop(ctx, cert, input); e != nil || !replay {
				t.Fatal("exact replay", e)
			}
			if got, replay, err := s.ObserveRuntime(ctx, cert, stopped); err != nil || !replay || got != receipt {
				t.Fatal("observation replay after completion", got, replay, err)
			}
		})
	}
}

func shutdownObservation(t *testing.T, c Command, running RuntimeObservation, stopID string) RuntimeObservation {
	t.Helper()
	q := guestprotocol.ShutdownRequest{Version: 1, StopOperationID: stopID, StartOperationID: c.OperationID, StartCommandSHA256: c.SHA256(), GuestBootID: running.Status.GuestBootID, AgentEpoch: strings.Repeat("d", 32)}
	exit := 0
	evidence := &hostruntime.ShutdownEvidence{Version: 1, StopOperationID: q.StopOperationID, StartOperationID: q.StartOperationID, StartCommandSHA256: q.StartCommandSHA256, GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, RequestSHA256: q.SHA256(), GuestAccepted: true, GuestDrained: true, GuestSynced: true, ProcessExited: true, ExitCode: &exit, Outcome: "guest_shutdown_observed"}
	stopped := running
	stopped.ReportKey = strings.Repeat("4", 32)
	stopped.ObservedAt = time.Now().UTC()
	stopped.Status.State = "stopped"
	stopped.Status.StoppedAt = &stopped.ObservedAt
	stopped.Status.Evidence.CleanupVerified = true
	stopped.Status.Shutdown = evidence
	if !stopped.Status.ValidObservation() {
		t.Fatal("fixture must be structurally valid")
	}
	return stopped
}

// Both acknowledgements can be lost independently. Inspect the committed
// records through the normal connection before permitting each replay.
func TestShutdownLostObservationAndCompletionCommits(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	auditSigner(t, s)
	if _, err := s.AuthorizeStart(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	running := runtimeReport(c, "running", true)
	if _, _, err := s.ObserveRuntime(ctx, cert, running); err != nil {
		t.Fatal(err)
	}
	stop, _, err := s.Stop(ctx, "operator", "project", c.MachineID, "lost-shutdown")
	if err != nil {
		t.Fatal(err)
	}
	if auth, err := s.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256()); err != nil || auth.StopOperationID != stop.OperationID {
		t.Fatal("stop authorization", err)
	}
	stopped := shutdownObservation(t, c, running, stop.OperationID)
	input := StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: stopped.Status}
	lost := unconfirmedRelease(t, ctx, s, true)
	if got, replay, err := lost.ObserveRuntime(ctx, cert, stopped); !errors.Is(err, errReleaseCommit) || replay || got != (ObservationReceipt{}) {
		t.Fatal("unconfirmed observation returned a receipt", err)
	}
	proof, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	var observed ObservationReceipt
	err = db.QueryRowContext(ctx, `SELECT o.receipt FROM machine_runtime_observations o
 JOIN machines m ON m.id=o.machine_id AND m.observed_revision=o.applied_revision
 JOIN machine_reservations r ON r.machine_id=m.id
 JOIN machine_stops s ON s.machine_id=m.id
 WHERE o.report_key=$1 AND o.operation_id=$2 AND m.observed_state='stopped'
 AND r.compute_released_at IS NULL AND r.released_at IS NULL
 AND s.operation_id=$3 AND s.completed_at IS NULL`, stopped.ReportKey, c.OperationID, stop.OperationID).Scan(&raw)
	if err != nil || json.Unmarshal(raw, &observed) != nil || !observed.Applied || !observed.ReservationsHeld {
		t.Fatal("observation missing or reservations released before completion", err)
	}
	if got, replay, err := s.ObserveRuntime(ctx, cert, stopped); err != nil || !replay || got != observed {
		t.Fatal("observation receipt changed", err)
	}
	changed := input
	at := stopped.ObservedAt.Add(time.Nanosecond)
	changed.Status.StoppedAt = &at
	if _, _, err := s.CompleteStop(ctx, cert, changed); !errors.Is(err, ErrConflict) {
		t.Fatal("changed terminal accepted before completion", err)
	}
	if got, replay, err := lost.CompleteStop(ctx, cert, input); !errors.Is(err, errReleaseCommit) || replay || got != (StopCompletion{}) {
		t.Fatal("unconfirmed stop returned a receipt", err)
	}
	checkCommitted := func() StopCompletion {
		t.Helper()
		var done StopCompletion
		err := db.QueryRowContext(ctx, `SELECT s.completion FROM machine_stops s
 JOIN machine_reservations r ON r.machine_id=s.machine_id AND r.node_id=s.node_id
 JOIN operations op ON op.id=s.operation_id
 WHERE s.operation_id=$1 AND r.released_at IS NULL AND r.compute_released_at=s.completed_at
 AND s.runtime_receipt::jsonb=$3::jsonb
 AND op.status='succeeded' AND op.revision=2
 AND (SELECT count(*) FROM operation_transitions WHERE operation_id=$1)=2
 AND (SELECT count(*) FROM outbox_events WHERE operation_id=$1 AND event_type='operation.transitioned')=2
 AND (SELECT count(*) FROM machine_runtime_observations WHERE operation_id=$2)=2
 AND (SELECT count(*) FROM outbox_events WHERE operation_id=$2 AND event_type='machine.runtime_observed')=2`, stop.OperationID, c.OperationID, string(proof)).Scan(&raw)
		if err != nil || json.Unmarshal(raw, &done) != nil || !done.ComputeReleased || !done.ReservationsHeld || done.OperationID != stop.OperationID || done.MachineID != c.MachineID {
			t.Fatal("unexpected committed stop, event count or reservation state", err)
		}
		wantCompletion(t, ctx, db, "machine.stop", c.MachineID, stop.OperationID, c.NodeID)
		return done
	}
	done := checkCommitted()
	if _, _, err := s.CompleteStop(ctx, cert, changed); !errors.Is(err, ErrConflict) {
		t.Fatal("changed terminal accepted on replay", err)
	}
	if got, replay, err := s.CompleteStop(ctx, cert, input); err != nil || !replay || got != done {
		t.Fatal("completion receipt changed", err)
	}
	if checkCommitted() != done {
		t.Fatal("persisted receipt changed")
	}
}

func TestShutdownCompletionAfterRollbackRequiresPendingStop(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	running := runtimeReport(c, "running", true)
	if _, _, err := s.ObserveRuntime(ctx, cert, running); err != nil {
		t.Fatal(err)
	}
	stop, _, err := s.Stop(ctx, "operator", "project", c.MachineID, "shutdown-rollback")
	if err != nil {
		t.Fatal(err)
	}
	stopped := shutdownObservation(t, c, running, stop.OperationID)
	if _, _, err = s.ObserveRuntime(ctx, cert, stopped); err != nil {
		t.Fatal(err)
	}
	input := StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: stopped.Status}
	if got, replay, err := unconfirmedRelease(t, ctx, s, false).CompleteStop(ctx, cert, input); !errors.Is(err, errReleaseCommit) || replay || got != (StopCompletion{}) {
		t.Fatal("rolled back completion", got, replay, err)
	}
	t.Run("premature_compute_release", func(t *testing.T) {
		var released time.Time
		if err := db.QueryRowContext(ctx, `UPDATE machine_reservations SET compute_released_at=clock_timestamp()
 WHERE machine_id=$1 AND compute_released_at IS NULL RETURNING compute_released_at`, c.MachineID).Scan(&released); err != nil {
			t.Fatal(err)
		}
		if got, replay, err := s.CompleteStop(ctx, cert, input); !errors.Is(err, ErrConflict) || replay || got != (StopCompletion{}) {
			t.Fatal("accepted prematurely released compute", got, replay, err)
		}
		var unchanged bool
		if err := db.QueryRowContext(ctx, `SELECT s.completed_at IS NULL AND s.receipt_sha256 IS NULL AND o.status='pending' AND o.revision=0
 AND r.compute_released_at=$2 AND r.disk_released_at IS NULL AND r.released_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM operation_transitions WHERE operation_id=$1)
 AND NOT EXISTS (SELECT 1 FROM outbox_events WHERE operation_id=$1 AND event_type='operation.transitioned')
 FROM machine_stops s JOIN machine_reservations r ON r.machine_id=s.machine_id
 JOIN operations o ON o.id=s.operation_id WHERE s.operation_id=$1`, stop.OperationID, released).Scan(&unchanged); err != nil || !unchanged {
			t.Fatal("premature release changed pending stop", err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=NULL WHERE machine_id=$1`, c.MachineID); err != nil {
			t.Fatal(err)
		}
	})
	checkPendingStopDrift(t, ctx, db, c, stop, func(t *testing.T) {
		if got, replay, err := s.CompleteStop(ctx, cert, input); !errors.Is(err, ErrConflict) || replay || got != (StopCompletion{}) {
			t.Fatal("accepted inconsistent stop", got, replay, err)
		}
		var retained bool
		if err := db.QueryRowContext(ctx, `SELECT s.completed_at IS NULL AND r.compute_released_at IS NULL AND r.released_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM operation_transitions WHERE operation_id=$1)
 AND NOT EXISTS (SELECT 1 FROM outbox_events WHERE operation_id=$1 AND event_type='operation.transitioned')
 FROM machine_stops s JOIN machine_reservations r ON r.machine_id=s.machine_id WHERE s.operation_id=$1`, stop.OperationID).Scan(&retained); err != nil || !retained {
			t.Fatal("partial completion", err)
		}
	})
	done, replay, err := s.CompleteStop(ctx, cert, input)
	if err != nil || replay || !done.ComputeReleased || !done.ReservationsHeld {
		t.Fatal(done, replay, err)
	}
	if got, replay, err := s.CompleteStop(ctx, cert, input); err != nil || !replay || got != done {
		t.Fatal("replay", got, replay, err)
	}
	var revision int
	if err := db.QueryRowContext(ctx, `SELECT revision FROM operations WHERE id=$1 AND status='succeeded'`, stop.OperationID).Scan(&revision); err != nil || revision != 2 {
		t.Fatal("revision", revision, err)
	}
}

func TestFailedStartupStopKeepsOriginalComputeRelease(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	failed := runtimeReport(c, "stopped", false)
	if _, _, err := s.ObserveRuntime(ctx, cert, failed); err != nil {
		t.Fatal(err)
	}
	release := func() time.Time {
		t.Helper()
		var at time.Time
		if err := db.QueryRowContext(ctx, `SELECT compute_released_at FROM machine_reservations
 WHERE machine_id=$1 AND disk_released_at IS NULL AND released_at IS NULL`, c.MachineID).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	initial := release()
	stop, _, err := s.Stop(ctx, "operator", "project", c.MachineID, "failed-stop")
	if err != nil {
		t.Fatal(err)
	}
	input := StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: failed.Status}
	done, replay, err := s.CompleteStop(ctx, cert, input)
	if err != nil || replay || !done.ComputeReleased || !done.ReservationsHeld || !release().Equal(initial) {
		t.Fatal("failed boot settlement", done, replay, err)
	}
	if got, replay, err := s.CompleteStop(ctx, cert, input); err != nil || !replay || got != done || !release().Equal(initial) {
		t.Fatal("failed boot replay", got, replay, err)
	}
}

// A later report may receive a receipt without becoming the applied proof.
// The node must keep the original terminal even if a later lookup disagrees.
func TestAppliedShutdownSurvivesLaterReports(t *testing.T) {
	s, _, ctx, cert, c := observationFixture(t)
	running := runtimeReport(c, "running", true)
	if got, _, err := s.ObserveRuntime(ctx, cert, running); err != nil || !got.Applied {
		t.Fatal("running observation", err)
	}
	stop, _, err := s.Stop(ctx, "operator", "project", c.MachineID, "later-reports")
	if err != nil {
		t.Fatal(err)
	}
	first := shutdownObservation(t, c, running, stop.OperationID)
	receipt, replay, err := s.ObserveRuntime(ctx, cert, first)
	if err != nil || replay || !receipt.Applied || receipt.ObservedState != "stopped" {
		t.Fatal("original shutdown", receipt, replay, err)
	}
	changed := first
	at := first.ObservedAt.Add(time.Nanosecond)
	changed.Status.StoppedAt = &at
	for i, later := range []RuntimeObservation{changed, running} {
		later.ReportKey = strings.Repeat([]string{"6", "7"}[i], 32)
		later.ObservedAt = time.Now().UTC()
		got, replay, err := s.ObserveRuntime(ctx, cert, later)
		if err != nil || replay || got.Applied || got.ReportedState != later.Status.State || got.ObservedState != "stopped" || !got.ReservationsHeld {
			t.Fatal("later report changed applied state", got, replay, err)
		}
		if again, replay, err := s.ObserveRuntime(ctx, cert, later); err != nil || !replay || again != got {
			t.Fatal("later receipt replay", err)
		}
	}
	input := StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: changed.Status}
	if _, _, err := s.CompleteStop(ctx, cert, input); !errors.Is(err, ErrConflict) {
		t.Fatal("accepted unapplied terminal", err)
	}
	input.Status = first.Status
	if done, replay, err := s.CompleteStop(ctx, cert, input); err != nil || replay || !done.ComputeReleased || !done.ReservationsHeld {
		t.Fatal("original completion", done, replay, err)
	}
	if got, replay, err := s.ObserveRuntime(ctx, cert, first); err != nil || !replay || got != receipt {
		t.Fatal("original receipt changed", err)
	}
}
