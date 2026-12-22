//go:build integration

package machines

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestCustomerWakeRecheck(t *testing.T) {
	for _, stage := range []string{"membership", "withdrawal"} {
		t.Run(stage, func(t *testing.T) {
			s, db, ctx, p, c, cp := idleSuspendedFixture(t)
			authority, a, b, receipt, withdraw := verifiedStreamBinding(t, s, db, ctx)
			proof := customerRouteProof{a, b, receipt}

			// Each independent decision must be able to commit a conflicting
			// change through the same pool before wake admission resumes.
			db.SetMaxOpenConns(1)
			resolved, fetched := false, false
			resolve := func(check context.Context, project string) (customerAuthority, customerRouteProof, error) {
				if project != execProject || resolved || db.Stats().InUse != 0 {
					t.Fatal("unexpected project, repeated lookup or held connection during resolution")
				}
				resolved = true
				if stage == "membership" {
					res, err := db.ExecContext(check, `DELETE FROM project_memberships WHERE project_id=$1 AND user_id=$2`, project, p.User.ID)
					if err != nil {
						t.Fatal(err)
					}
					if n, err := res.RowsAffected(); err != nil || n != 1 {
						t.Fatal("membership removal", n, err)
					}
					return authority, proof, nil
				}
				attempt := authority
				attempt.Fetch = func(check context.Context, nonce [32]byte) (customerApproval, []byte, error) {
					if fetched || db.Stats().InUse != 0 {
						t.Fatal("repeated approval or held connection during operator lookup")
					}
					fetched = true
					decision, sig, err := authority.Fetch(check, nonce)
					if err != nil || len(sig) == 0 {
						t.Fatal("operator approval", err)
					}
					withdraw()
					if err := check.Err(); err != nil {
						t.Fatal("withdrawal missed approval deadline", err)
					}
					return decision, sig, nil
				}
				return attempt, proof, nil
			}

			wake, err := s.startCustomerPreview(ctx, p, execProject, c.MachineID, "preview-wake", 8080, resolve)
			want := ErrUnauthorized
			if stage == "withdrawal" {
				want = ErrConflict
			}
			if !resolved || (stage == "withdrawal" && !fetched) || !errors.Is(err, want) || !reflect.ValueOf(wake).IsZero() {
				t.Fatal("wake after authority change", resolved, fetched, wake.Wake.Status, err)
			}
			var intact bool
			err = db.QueryRowContext(ctx, `SELECT c.state='suspended' AND c.resume_operation_id IS NULL
 AND i.wake_operation_id IS NULL AND i.wake_checkpoint_id IS NULL AND i.suspension_reason='idle'
 AND EXISTS(SELECT FROM machine_checkpoint_reservations WHERE checkpoint_id=c.id AND released_at IS NULL)
 AND NOT EXISTS(SELECT FROM audit_events WHERE target_id=c.machine_id AND action='machine.resume')
 AND NOT EXISTS(SELECT FROM operations WHERE project_id=$1 AND action='machine.resume')
 AND NOT EXISTS(SELECT FROM preview_routes WHERE machine_id=c.machine_id)
 FROM machine_checkpoints c JOIN machine_idle_policies i ON i.machine_id=c.machine_id WHERE c.id=$2`, execProject, cp.ID).Scan(&intact)
			if err != nil || !intact {
				t.Fatal("refusal changed suspension or admitted a preview", err)
			}
		})
	}
}
