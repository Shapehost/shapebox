//go:build integration

package machines

import (
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/qualificationtest"
)

// Two simulated nodes have room for one machine each. The project may
// retain both disks but only one machine's compute. Force rollback and
// then lose the reply at the transaction that should free that compute.
func TestPlacementAfterInterruptedStop(t *testing.T) {
	for _, scenario := range []string{"successful boot", "failed boot"} {
		t.Run(scenario, func(t *testing.T) {
			f := schedulingFixture(t)
			s, db, ctx := f.s, f.db, f.ctx
			auditSigner(t, s)
			f.capacity(t, "node-a", 1)
			f.node(t, "node-b", "b1", 1)
			requalify(t, ctx, db, "node-b", qualificationtest.Requalification{Generation: "repeat('b',64)"})
			cert := deliveryCert(t, db, ctx, "node-b")
			events := placementHistory(t, f)
			if _, err := db.ExecContext(ctx, `
 UPDATE nodes SET reported_generation=repeat('b',64) WHERE id='node-b';
 UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '1 day' WHERE id='node-a'`); err != nil {
				t.Fatal(err)
			}
			limit := Quota{Pool: "lab", Machines: 2, VCPUs: 1, MemoryMiB: slotMiB, DiskMiB: 2 * slotMiB}
			if err := s.ConfigureQuota(ctx, "admin", "project", limit); err != nil {
				t.Fatal(err)
			}
			create := func(key string) (Machine, bool, error) {
				return s.Create(ctx, "operator", "project", key, f.template.ID)
			}
			first, replay, err := create("first")
			if err != nil || replay || first.NodeID != "node-b" || first.NodeGenerationSHA256 != strings.Repeat("b", 64) {
				t.Fatal(first, replay, err)
			}
			cmd, err := s.NextCommand(ctx, cert)
			if err != nil || cmd == nil || cmd.OperationID != first.OperationID {
				t.Fatal(cmd, err)
			}
			if _, err := s.AckCommand(ctx, cert, cmd.OperationID, cmd.SHA256()); err != nil {
				t.Fatal(err)
			}
			if _, err := s.AuthorizeStart(ctx, cert, cmd.OperationID, cmd.SHA256()); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id='node-a'`); err != nil {
				t.Fatal(err)
			}
			original := assertPlacementClaim(t, f, first, true, true)
			blocked := func() {
				t.Helper()
				if m, again, err := create("replacement"); !errors.Is(err, ErrQuotaExceeded) || again || !reflect.DeepEqual(m, Machine{}) {
					t.Fatal("premature compute reuse", m, again, err)
				}
				if assertPlacementClaim(t, f, first, true, true) != original {
					t.Fatal("original request changed")
				}
			}
			requestStop := func() StopRequest {
				t.Helper()
				stop, again, err := s.Stop(ctx, "operator", "project", first.ID, "stop")
				if err != nil || again {
					t.Fatal(stop, again, err)
				}
				return stop
			}
			var stop StopRequest
			stopped := runtimeReport(*cmd, "stopped", false)
			releasing := first
			if scenario == "successful boot" {
				running := runtimeReport(*cmd, "running", true)
				if obs, again, err := s.ObserveRuntime(ctx, cert, running); err != nil || again || !obs.Applied {
					t.Fatal(obs, again, err)
				}
				stop = requestStop()
				if auth, err := s.AuthorizeStop(ctx, cert, cmd.OperationID, cmd.SHA256()); err != nil || auth.StopOperationID != stop.OperationID {
					t.Fatal(auth, err)
				}
				stopped = shutdownObservation(t, *cmd, running, stop.OperationID)
				if obs, again, err := s.ObserveRuntime(ctx, cert, stopped); err != nil || again || !obs.Applied {
					t.Fatal(obs, again, err)
				}
				releasing = Machine{ProjectID: first.ProjectID, OperationID: stop.OperationID}
			}
			input := StopResult{StopOperationID: stop.OperationID, CommandSHA256: cmd.SHA256(), Status: stopped.Status}
			pending := events(releasing, -1)
			if pending.Terminal || pending.Revision != 0 || len(pending.Events) != 1 {
				t.Fatal("unexpected pending history", pending)
			}
			blocked()
			before := createRows(t, f)
			for _, commit := range []bool{false, true} {
				fault := unconfirmedRelease(t, ctx, s, commit)
				if scenario == "successful boot" {
					if got, again, err := fault.CompleteStop(ctx, cert, input); !errors.Is(err, errReleaseCommit) || again || got != (StopCompletion{}) {
						t.Fatal("unconfirmed stop", got, again, err)
					}
				} else {
					if got, again, err := fault.ObserveRuntime(ctx, cert, stopped); !errors.Is(err, errReleaseCommit) || again || got != (ObservationReceipt{}) {
						t.Fatal("unconfirmed failed start", got, again, err)
					}
				}
				if !commit {
					blocked()
					if !reflect.DeepEqual(events(releasing, -1), pending) || !reflect.DeepEqual(createRows(t, f), before) {
						t.Fatal("rollback changed durable history")
					}
				}
			}
			releasedAt := func() time.Time {
				t.Helper()
				var at time.Time
				if err := db.QueryRowContext(ctx, `SELECT compute_released_at FROM machine_reservations
 WHERE machine_id=$1 AND disk_released_at IS NULL AND released_at IS NULL`, first.ID).Scan(&at); err != nil {
					t.Fatal(err)
				}
				return at
			}
			released := releasedAt()
			settled := events(releasing, -1)
			wantRevision := int64(1) // failed create
			if scenario == "successful boot" {
				wantRevision = 2 // running and succeeded on the stop operation
			}
			if !settled.Terminal || settled.Revision != wantRevision || int64(len(settled.Events)) != wantRevision+1 ||
				!reflect.DeepEqual(events(releasing, pending.Revision).Events, settled.Events[1:]) {
				t.Fatal("missing committed cursor tail", settled)
			}
			// A can now take the slot before B retries the lost response.
			second, again, err := create("replacement")
			if err != nil || again || second.NodeID != "node-a" || second.NodeGenerationSHA256 != strings.Repeat("d", 64) ||
				second.ID == first.ID || second.OperationID == first.OperationID || second.AssignmentID == first.AssignmentID {
				t.Fatal("replacement on A", second, again, err)
			}
			other := assertPlacementClaim(t, f, second, true, true)
			if scenario == "failed boot" {
				if obs, again, err := s.ObserveRuntime(ctx, cert, stopped); err != nil || !again || !obs.Applied {
					t.Fatal("failed start replay", obs, again, err)
				}
				input.StopOperationID = requestStop().OperationID
			}
			done, again, err := s.CompleteStop(ctx, cert, input)
			if err != nil || again != (scenario == "successful boot") || !done.ComputeReleased || !done.ReservationsHeld {
				t.Fatal("stop settlement", done, again, err)
			}
			if got, again, err := s.CompleteStop(ctx, cert, input); err != nil || !again || got != done {
				t.Fatal("stop replay", got, again, err)
			}
			if got, again, err := create("replacement"); err != nil || !again || !reflect.DeepEqual(got, second) {
				t.Fatal("replacement replay", got, again, err)
			}
			if !releasedAt().Equal(released) || assertPlacementClaim(t, f, first, false, true) != original ||
				assertPlacementClaim(t, f, second, true, true) != other || !reflect.DeepEqual(events(releasing, -1), settled) {
				t.Fatal("late settlement changed a claim, release or operation history")
			}
			tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			used, err := projectQuotaUsage(ctx, tx, "project")
			limit.Pool = ""
			if err != nil || used != limit {
				t.Fatal("wrong project charge", used, err)
			}
			assertCapacityInvariant(t, db, ctx)
		})
	}
}
