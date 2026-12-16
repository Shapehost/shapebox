//go:build integration

package machines

import (
	"crypto/sha256"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRunningDeleteStopsThenReleasesCurrentIncarnation(t *testing.T) {
	for _, existingStop := range []bool{false, true} {
		t.Run(map[bool]string{false: "new-stop", true: "existing-stop"}[existingStop], func(t *testing.T) {
			s, db, ctx, cert, c := observationFixture(t)
			key, _ := executiongrant.GenerateKey()
			s.signer, _ = executiongrant.NewSigner(key)
			running := runtimeReport(c, "running", true)
			if _, _, e := s.ObserveRuntime(ctx, cert, running); e != nil {
				t.Fatal(e)
			}
			var oldStop StopRequest
			if existingStop {
				var e error
				oldStop, _, e = s.Stop(ctx, "operator", "project", c.MachineID, "stop")
				if e != nil {
					t.Fatal(e)
				}
			}
			d, replayed, e := s.Delete(ctx, "operator", "project", c.MachineID, "delete-running")
			if e != nil || replayed {
				t.Fatal(d, e)
			}
			again, replayed, e := s.Delete(ctx, "operator", "project", c.MachineID, "delete-running")
			if e != nil || !replayed || !reflect.DeepEqual(d, again) {
				t.Fatal("delete replay", e)
			}
			desired, e := s.Desired(ctx, cert, c.OperationID, c.SHA256())
			if e != nil || desired.DesiredState != "deleted" || desired.StopOperationID == "" || desired.DeleteOperationID != d.OperationID {
				t.Fatal(desired, e)
			}
			if existingStop && desired.StopOperationID != oldStop.OperationID {
				t.Fatal("existing stop replaced")
			}
			var count int
			if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_stops WHERE create_operation_id=$1`, c.OperationID).Scan(&count); e != nil || count != 1 {
				t.Fatal(count, e)
			}
			if _, e = s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256()); !errors.Is(e, ErrConflict) {
				t.Fatal("delete grant before stop", e)
			}
			auth, e := s.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256())
			if e != nil || auth.StopOperationID != desired.StopOperationID {
				t.Fatal(auth, e)
			}
			stopped := running
			stopped.ReportKey = strings.Repeat("e", 32)
			stopped.Status.State = "stopped"
			end := time.Now().UTC()
			stopped.Status.StoppedAt = &end
			stopped.Status.Evidence.CleanupVerified = true
			stopped.ObservedAt = end
			if _, _, e = s.ObserveRuntime(ctx, cert, stopped); e != nil {
				t.Fatal(e)
			}
			if _, e = s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256()); !errors.Is(e, ErrConflict) {
				t.Fatal("delete grant before stop completion", e)
			}
			if _, _, e = s.CompleteDelete(ctx, cert, deleteReceipt(c, d, stopped)); !errors.Is(e, ErrConflict) {
				t.Fatal("completion bypassed unfinished stop", e)
			}
			var retained bool
			if e = db.QueryRowContext(ctx, `SELECT compute_released_at IS NULL AND released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, c.MachineID).Scan(&retained); e != nil || !retained {
				t.Fatal("stopped observation prematurely released reservations", retained, e)
			}
			input := StopResult{StopOperationID: desired.StopOperationID, CommandSHA256: c.SHA256(), Status: stopped.Status}
			if !existingStop {
				// A coherent request for a different deletion cannot settle this stop.
				bind := func(id string) {
					t.Helper()
					body := deleteStopRequestBytes(c.MachineID, id)
					digest := sha256.Sum256(body)
					if _, err := db.ExecContext(ctx, `UPDATE operations SET desired_state=$2,request_sha256=$3,idempotency_key=$4 WHERE id=$1`,
						input.StopOperationID, string(body), digest[:], "delete:"+id); err != nil {
						t.Fatal(err)
					}
				}
				bind(c.OperationID)
				if got, replay, err := s.CompleteStop(ctx, cert, input); !errors.Is(err, ErrConflict) || replay || got != (StopCompletion{}) {
					t.Fatal("wrong deletion accepted", got, replay, err)
				}
				bind(d.OperationID)
			}
			completed, replayed, e := s.CompleteStop(ctx, cert, input)
			if e != nil || replayed || !completed.ComputeReleased {
				t.Fatal(completed, e)
			}
			if _, replayed, e = s.CompleteStop(ctx, cert, input); e != nil || !replayed {
				t.Fatal("stop lostack replay", e)
			}
			var correct bool
			if e = db.QueryRowContext(ctx, `SELECT m.desired_state='deleted' AND m.current_operation_id=$2 AND r.compute_released_at IS NOT NULL AND r.released_at IS NULL FROM machines m JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1`, c.MachineID, c.OperationID).Scan(&correct); e != nil || !correct {
				t.Fatal(correct, e)
			}
			if _, e = s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256()); e != nil {
				t.Fatal(e)
			}
			receipt := deleteReceipt(c, d, stopped)
			if _, _, e = s.CompleteDelete(ctx, cert, receipt); e != nil {
				t.Fatal(e)
			}
			if _, replayed, e = s.CompleteStop(ctx, cert, input); e != nil || !replayed {
				t.Fatal("historical stop afterdelete", e)
			}
			if _, _, e = s.Start(ctx, "operator", "project", c.MachineID, "resurrect"); !errors.Is(e, ErrConflict) {
				t.Fatal("deleted restart", e)
			}
		})
	}
}

func TestConcurrentUserStopAndRunningDeleteHaveOneStop(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	if _, _, e := s.ObserveRuntime(ctx, cert, runtimeReport(c, "running", true)); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	var stopErr, deleteErr error
	wg.Add(2)
	go func() { defer wg.Done(); _, _, stopErr = s.Stop(ctx, "operator", "project", c.MachineID, "user-stop") }()
	go func() {
		defer wg.Done()
		_, _, deleteErr = s.Delete(ctx, "operator", "project", c.MachineID, "delete-race")
	}()
	wg.Wait()
	if deleteErr != nil || (stopErr != nil && !errors.Is(stopErr, ErrConflict)) {
		t.Fatal(stopErr, deleteErr)
	}
	var stops, deletions int
	var desired string
	if e := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM machine_stops WHERE machine_id=m.id),(SELECT count(*) FROM machine_deletions WHERE machine_id=m.id),m.desired_state FROM machines m WHERE m.id=$1`, c.MachineID).Scan(&stops, &deletions, &desired); e != nil || stops != 1 || deletions != 1 || desired != "deleted" {
		t.Fatal(stops, deletions, desired, e)
	}
}
