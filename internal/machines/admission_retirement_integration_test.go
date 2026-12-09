//go:build integration

package machines

import (
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/guestexec"
	"strings"
	"testing"
	"time"
)

func TestRetirementPendingLifecycleRollbackAndSameKey(t *testing.T) {
	for _, action := range []string{"suspend", "stop", "delete", "checkpoint-delete"} {
		t.Run(action, func(t *testing.T) {
			s, db, ctx, cert, c, _ := execStoreFixture(t)
			if action == "checkpoint-delete" {
				next, receipt := collectionResumeAttempt(t, s, ctx, cert, c, "warm-first", nil)
				if _, _, e := s.CompleteResume(ctx, cert, receipt); e != nil {
					t.Fatal(e)
				}
				c = next
			}
			row, _, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, fmt.Sprintf("exec-v2-%d-%s", time.Now().Unix(), strings.Repeat("e", 64)), execInput())
			if e != nil {
				t.Fatal(e)
			}
			command, e := s.NextExec(ctx, cert)
			if e != nil || command == nil {
				t.Fatal(e)
			}
			result := execResult(*command)
			result.RetirementVersion = 1
			if _, e = s.CompleteExec(ctx, cert, *command, result); e != nil {
				t.Fatal(e)
			}
			if _, e = db.ExecContext(ctx, `UPDATE machine_execs SET request_window_unix=$2::bigint,issued_at=to_timestamp($2::bigint::double precision),expires_at=to_timestamp($2::bigint::double precision)+interval '5 minutes',private_until=to_timestamp($2::bigint::double precision)+interval '20 minutes' WHERE id=$1`, row.ID, time.Now().Add(-time.Hour).Unix()); e != nil {
				t.Fatal(e)
			}
			batch, e := s.NextExecRetirement(ctx, cert)
			if e != nil || batch == nil {
				t.Fatal(e)
			}
			if action == "checkpoint-delete" {
				probe, _, e := s.CheckpointRecoveryProbe(ctx, cert, c.OperationID, c.SHA256())
				if e != nil {
					t.Fatal(e)
				}
				if _, _, e = s.ObserveCheckpointRecovery(ctx, cert, recoveryReport(probe)); e != nil {
					t.Fatal(e)
				}
			}
			invoke := func() (string, bool, error) {
				switch action {
				case "checkpoint-delete":
					r, b, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, c.MachineID, "same-key")
					return r.ID, b, e
				case "suspend":
					r, b, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "same-key")
					return r.ID, b, e
				case "stop":
					r, b, e := s.Stop(ctx, "operator", execProject, c.MachineID, "same-key")
					return r.OperationID, b, e
				default:
					r, b, e := s.Delete(ctx, "operator", execProject, c.MachineID, "same-key")
					return r.OperationID, b, e
				}
			}
			for i := 0; i < 2; i++ {
				if _, _, e = invoke(); !errors.Is(e, ErrExecRetirementPending) {
					t.Fatal("missing exact non-admission proof", e)
				}
				var n int
				if e = db.QueryRowContext(ctx, `SELECT count(*) FROM operations WHERE idempotency_key='same-key'`).Scan(&n); e != nil || n != 0 {
					t.Fatal("partial admission survived", n, e)
				}
			}
			hash, _ := batch.Command.SHA256()
			receipt := guestexec.RetirementReceipt{Version: 1, RetirementID: batch.Command.RetirementID, CommandSHA256: hash, OwnerOperationID: batch.Command.OwnerOperationID, Sequence: 1, RejectThroughUnix: batch.Command.RejectThroughUnix, RetiredCount: 1, CompletedAt: time.Now().UTC()}
			if _, e = s.CompleteExecRetirement(ctx, cert, batch.Command, receipt); e != nil {
				t.Fatal(e)
			}
			if _, e = s.AckExecRetirement(ctx, cert, batch.Command); e != nil {
				t.Fatal(e)
			}
			id, replay, e := invoke()
			if e != nil || replay || id == "" {
				t.Fatal("same key not admitted after ACK", e)
			}
			again, replay, e := invoke()
			if e != nil || !replay || again != id {
				t.Fatal("successful replay changed", e)
			}
		})
	}
}
