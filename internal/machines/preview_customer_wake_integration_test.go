//go:build integration

package machines

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestCustomerWake(t *testing.T) {
	s, db, ctx, p, c, cp := idleSuspendedFixture(t)
	outsider := terminalTestPrincipal(t, db, ctx, "foreign")
	var template string
	if err := db.QueryRowContext(ctx, "SELECT template_id FROM machines WHERE id=$1", c.MachineID).Scan(&template); err != nil {
		t.Fatal(err)
	}
	other, _, err := s.Create(ctx, "operator", "project", "other-machine", template)
	if err != nil {
		t.Fatal(err)
	}
	authority, a, b, receipt, _ := verifiedStreamBinding(t, s, db, ctx)
	proof := customerRouteProof{a, b, receipt}
	const key = "wake"
	unreachable := func(context.Context, string) (customerAuthority, customerRouteProof, error) {
		t.Fatal("resolved customer binding before checking project and machine access")
		return customerAuthority{}, customerRouteProof{}, ErrConflict
	}
	got, err := s.startCustomerPreview(ctx, outsider, execProject, c.MachineID, key, 8080, unreachable)
	if !errors.Is(err, ErrUnauthorized) || !reflect.ValueOf(got).IsZero() {
		t.Fatal("foreign project", err)
	}
	got, err = s.startCustomerPreview(ctx, p, execProject, other.ID, key, 8080, unreachable)
	if !errors.Is(err, ErrUnauthorized) || !reflect.ValueOf(got).IsZero() {
		t.Fatal("machine from another project", err)
	}

	// A missing binding must never fall back to a shared preview wake.
	db.SetMaxOpenConns(1)
	resolutions := 0
	available := false
	resolve := func(_ context.Context, project string) (customerAuthority, customerRouteProof, error) {
		resolutions++
		if project != execProject || db.Stats().InUse != 0 {
			t.Fatal("wrong project or database connection held while resolving")
		}
		if !available {
			return customerAuthority{}, customerRouteProof{}, ErrConflict
		}
		return authority, proof, nil
	}
	got, err = s.startCustomerPreview(ctx, p, execProject, c.MachineID, key, 8080, resolve)
	if err == nil || !reflect.ValueOf(got).IsZero() || resolutions != 1 {
		t.Fatal("missing binding", err, resolutions)
	}
	var untouched bool
	err = db.QueryRowContext(ctx, `SELECT c.state='suspended' AND c.resume_operation_id IS NULL
 AND i.wake_checkpoint_id IS NULL AND i.wake_operation_id IS NULL
 AND NOT EXISTS(SELECT FROM operations WHERE project_id=$1 AND action='machine.resume')
 AND NOT EXISTS(SELECT FROM preview_routes)
 FROM machine_checkpoints c JOIN machine_idle_policies i ON i.machine_id=c.machine_id WHERE c.id=$2`, execProject, cp.ID).Scan(&untouched)
	if err != nil || !untouched {
		t.Fatal("refusal changed the suspended checkpoint or created a preview", err)
	}

	available = true
	var op string
	for i := 0; i < 2; i++ {
		got, err = s.startCustomerPreview(ctx, p, execProject, c.MachineID, key, 8080, resolve)
		if err != nil || got.Wake.Status != "resuming" || got.Route != (PreviewRoute{}) || got.Origin != "" || got.Replay || got.Wake.Checkpoint == nil || got.Wake.Checkpoint.ID != cp.ID ||
			got.Wake.Checkpoint.ResumeCommand == nil || resolutions != i+2 {
			t.Fatal("customer wake", i, err, resolutions)
		}
		id := got.Wake.Checkpoint.ResumeCommand.OperationID
		if id == "" || i > 0 && id != op {
			t.Fatal("retry changed the wake operation")
		}
		op = id
	}
	var bound bool
	err = db.QueryRowContext(ctx, `SELECT wake_checkpoint_id=$2 AND wake_operation_id=$3
 AND (SELECT count(*) FROM operations WHERE project_id=$4 AND action='machine.resume')=1
 AND NOT EXISTS(SELECT FROM preview_routes)
 FROM machine_idle_policies WHERE machine_id=$1`, c.MachineID, cp.ID, op, execProject).Scan(&bound)
	if err != nil || !bound {
		t.Fatal("expected one bound resume operation and no preview before running", err)
	}
}

func TestCustomerWakeReplay(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	authority, a, b, receipt, withdraw := verifiedStreamBinding(t, s, db, ctx)
	resolve := func(context.Context, string) (customerAuthority, customerRouteProof, error) {
		return authority, customerRouteProof{a, b, receipt}, nil
	}
	wake := func(port uint16) (customerStart, error) {
		return s.startCustomerPreview(ctx, p, execProject, c.MachineID, "running", port, resolve)
	}
	first, err := wake(8080)
	if err != nil || first.Wake.Status != "running" || first.Replay || first.Route.ID == "" {
		t.Fatal("initial wake", err)
	}
	if got, err := wake(8080); err != nil || got.Wake.Status != "running" || !got.Replay || got.Route.ID != first.Route.ID {
		t.Fatal("same request", err)
	}
	refuse := func(port uint16) {
		t.Helper()
		if got, err := wake(port); !errors.Is(err, ErrConflict) || !reflect.ValueOf(got).IsZero() {
			t.Fatal("unexpected replay", err)
		}
	}
	refuse(8081)
	if _, err = s.RevokePreview(ctx, p, execProject, c.MachineID, first.Route.ID); err != nil {
		t.Fatal(err)
	}
	refuse(8080)
	withdraw()
	refuse(8080)
}
