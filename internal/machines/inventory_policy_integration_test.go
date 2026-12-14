//go:build integration

package machines

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// A refused completion must leave the same operation visible in active
// inventory. Only its accepted receipt moves the machine to history.
func TestInventoryPolicyDeleteRefusalAndRetry(t *testing.T) {
	s, db, ctx, cert, c, prior := deletionFixture(t)
	d, replay, err := s.Delete(ctx, "operator", "project", c.MachineID, "cleanup")
	if err != nil || replay {
		t.Fatal("delete admission", replay, err)
	}
	check := func(view, state, status string, released bool) Machine {
		t.Helper()
		var current Machine
		for _, v := range []string{"active", "history"} {
			page, err := s.ListPage(ctx, "viewer", "project", InventoryQuery{View: v, Limit: 1})
			if err != nil || page.NextAfter != "" {
				t.Fatal(v, err)
			}
			if v != view {
				if len(page.Machines) != 0 {
					t.Fatal("unexpected membership in", v)
				}
				continue
			}
			if len(page.Machines) != 1 {
				t.Fatal("missing machine in", v)
			}
			current = page.Machines[0]
		}
		if current.ID != c.MachineID || current.CurrentOperationID != c.OperationID || current.LifecycleOperationID != d.OperationID || current.DesiredState != "deleted" || current.ObservedState != state {
			t.Fatal("incorrect lifecycle projection", current)
		}
		exact, err := s.ListPage(ctx, "viewer", "project", InventoryQuery{View: "all", ID: c.MachineID, Limit: 1})
		if err != nil || len(exact.Machines) != 1 || !reflect.DeepEqual(exact.Machines[0], current) {
			t.Fatal("exact lookup disagrees", err)
		}
		var ok bool
		if err = db.QueryRowContext(ctx, `SELECT o.status=$2 AND (r.released_at IS NOT NULL)=$3 FROM machine_deletions d JOIN operations o ON o.id=d.operation_id JOIN machine_reservations r ON r.machine_id=d.machine_id WHERE d.operation_id=$1`, d.OperationID, status, released).Scan(&ok); err != nil || !ok {
			t.Fatal("operation or reservation disagrees", err)
		}
		return current
	}
	pending := check("active", "stopped", "pending", false)
	receipt := deleteReceipt(c, d, prior)
	wrong := receipt
	wrong.ProfileSHA256 = strings.Repeat("f", 64)
	if _, _, err = s.CompleteDelete(ctx, cert, wrong); !errors.Is(err, ErrConflict) {
		t.Fatal("wrong profile", err)
	}
	if again, replayed, err := s.Delete(ctx, "operator", "project", c.MachineID, "cleanup"); err != nil || !replayed || again.OperationID != d.OperationID {
		t.Fatal("admission retry", replayed, err)
	}
	if got := check("active", "stopped", "pending", false); got.ObservedRevision != pending.ObservedRevision {
		t.Fatal("refusal or retry advanced observation")
	}
	for _, wantReplay := range []bool{false, true} {
		done, replayed, err := s.CompleteDelete(ctx, cert, receipt)
		if err != nil || replayed != wantReplay || !done.ResourcesReleased {
			t.Fatal("completion", replayed, err)
		}
		if got := check("history", "deleted", "succeeded", true); got.ObservedRevision != pending.ObservedRevision+1 {
			t.Fatal("completion did not advance exactly once")
		}
	}
}

func TestInventoryPolicyLeaseExpiryRequestsSuspend(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	policy, err := s.GetIdlePolicy(ctx, p, execProject, c.MachineID)
	if err != nil || policy.IdleDeadline != nil || policy.MaxRuntimeDeadline != nil {
		t.Fatal("unexpected default deadline", err)
	}
	if _, err = s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{Version: 1, IdleSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	lease, err := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, "keep", 60)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `WITH aged AS (UPDATE machine_running_intervals SET accepted_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1) UPDATE machine_idle_policies SET last_activity_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1`, c.MachineID); err != nil {
		t.Fatal(err)
	}
	check := func(desired string, held bool) {
		t.Helper()
		if err := s.reconcileIdleMachine(ctx, execProject, c.MachineID); err != nil {
			t.Fatal(err)
		}
		page, err := s.ListPage(ctx, "viewer", execProject, InventoryQuery{View: "active", Limit: 1})
		if err != nil || len(page.Machines) != 1 {
			t.Fatal("active inventory", err)
		}
		m := page.Machines[0]
		if m.ID != c.MachineID || m.DesiredState != desired || m.ObservedState != "running" || m.CheckpointHeld != held || m.CurrentOperationID != c.OperationID {
			t.Fatal("unexpected idle projection", m)
		}
	}
	check("running", false)
	if _, err = db.ExecContext(ctx, `UPDATE machine_keepalive_leases SET created_at=clock_timestamp()-interval '61 seconds',expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, lease.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RenewKeepalive(ctx, p, execProject, c.MachineID, lease.ID, 60); !errors.Is(err, ErrConflict) {
		t.Fatal("expired lease renewed", err)
	}
	check("suspended", true)
	check("suspended", true)
	var intact bool
	if err = db.QueryRowContext(ctx, `SELECT compute_released_at IS NULL AND released_at IS NULL
 AND (SELECT count(*) FROM machine_checkpoints WHERE machine_id=$1 AND state='discovering')=1
 AND NOT EXISTS(SELECT FROM machine_deletions WHERE machine_id=$1)
 FROM machine_reservations WHERE machine_id=$1`, c.MachineID).Scan(&intact); err != nil || !intact {
		t.Fatal("suspend admission changed resource ownership", err)
	}
}
