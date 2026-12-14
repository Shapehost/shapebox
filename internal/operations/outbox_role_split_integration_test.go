//go:build integration

package operations

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
)

// Run O3 through the control plane's login. The owner independently reads
// committed state, and only the owner can reconcile a lost DELETE grant.
func TestRuntimeRetentionWithSplitRole(t *testing.T) {
	f := rolesplittest.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	reconcile := func() {
		t.Helper()
		if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
			t.Fatal(err)
		}
		if err := migrations.CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); err != nil {
			t.Fatal(err)
		}
	}
	reconcile()
	s := Store{DB: f.Runtime}
	req := request("split-role-prune")
	op, fresh, err := s.Admit(ctx, req)
	if err != nil || !fresh {
		t.Fatal("admission", fresh, err)
	}
	// All rows are old enough. The highest revision predates the superseded
	// one by wall clock, so a timestamp-only retention rule loses evidence.
	if _, err = f.Runtime.ExecContext(ctx, `UPDATE outbox_events SET created_at=now()-interval '5 days'`); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Runtime.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload,created_at)
 VALUES ('superseded',$1,'machine.runtime_observed',1,'{"state":"running"}',now()-interval '2 days'),
 ('latest',$1,'machine.runtime_observed',2,'{"state":"stopped"}',now()-interval '3 days')`, op.ID); err != nil {
		t.Fatal(err)
	}
	// Include payloads, leases, event IDs and timestamps in the comparison.
	snapshot := func(excludeSuperseded bool) string {
		t.Helper()
		var rows string
		if err := f.Owner.QueryRowContext(ctx, `SELECT jsonb_agg(e ORDER BY e.id)::text FROM outbox_events e
 WHERE NOT $1 OR e.id <> 'superseded'
 HAVING bool_or(e.operation_id=$2 AND e.event_type='operation.requested' AND e.operation_revision=0)
 AND bool_or(e.operation_id=$2 AND e.event_type='machine.runtime_observed' AND e.operation_revision=2)`,
			excludeSuperseded, op.ID).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	before, retained := snapshot(false), snapshot(true)
	if _, err = f.Owner.ExecContext(ctx, "REVOKE DELETE ON outbox_events FROM "+f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	if err = migrations.CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); !errors.Is(err, migrations.ErrRuntimeRole) {
		t.Fatal("startup accepted missing DELETE", err)
	}
	var pg *pgconn.PgError
	if n, err := s.PruneRuntimeEvents(ctx, time.Hour, 1000); n != 0 || !errors.As(err, &pg) || pg.Code != "42501" {
		t.Fatal("expected PostgreSQL insufficient privilege and zero committed rows", n, err)
	}
	if snapshot(false) != before {
		t.Fatal("failed prune changed the outbox")
	}
	reconcile()
	for _, want := range []int64{1, 0} {
		if n, err := s.PruneRuntimeEvents(ctx, time.Hour, 1000); err != nil || n != want {
			t.Fatalf("committed %d rows, want %d: %v", n, want, err)
		}
		if snapshot(false) != retained {
			t.Fatal("request or highest runtime revision changed")
		}
	}
	if replay, created, err := s.Admit(ctx, req); err != nil || created || !reflect.DeepEqual(replay, op) {
		t.Fatal("admission replay changed", created, err)
	}
	if err = migrations.CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
}
