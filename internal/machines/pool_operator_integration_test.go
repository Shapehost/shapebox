//go:build integration

package machines

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestPoolOperatorNoSpilloverDuringDrainOrStaleHeartbeat(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	var manifest string
	if err := db.QueryRowContext(ctx, `SELECT manifest::text FROM node_artifact_policies WHERE id=$1`, policy).Scan(&manifest); err != nil {
		t.Fatal(err)
	}
	addQualifiedNode(t, db, ctx, "node-b", strings.Repeat("b", 32), "bb", manifest)
	// Model a second pool with the same approved artifacts and spare capacity.
	for _, q := range []string{
		`INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256)
 SELECT repeat('b',32),issuer_user_id,repeat('b',32),'other',manifest,manifest_sha256 FROM node_artifact_policies WHERE pool='lab'`,
		`UPDATE nodes SET pool='other' WHERE id='node-b'`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	capacity := Capacity{VCPUs: 4, MemoryMiB: 1536, DiskMiB: 1536}
	if err := s.ConfigureCapacity(ctx, "admin", "node-b", capacity); err != nil {
		t.Fatal(err)
	}
	pending, _, err := s.Create(ctx, "operator", "project", "first", template.ID)
	if err != nil {
		t.Fatal(err)
	}
	check := func(key string) {
		t.Helper()
		var state string
		if err := db.QueryRowContext(ctx, `SELECT state FROM node_inventory WHERE id='node-b' AND pool='other'`).Scan(&state); err != nil || state != "Ready" {
			t.Fatal("second pool not ready", state, err)
		}
		if _, _, err := s.Create(ctx, "operator", "project", key, template.ID); !errors.Is(err, ErrNoCapacity) {
			t.Fatal("expected scoped capacity refusal", key, err)
		}
		assertAdmissionRows(t, db, ctx, 1)
		var held bool
		if err := db.QueryRowContext(ctx, `SELECT node_id='node-a' AND released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, pending.ID).Scan(&held); err != nil || !held {
			t.Fatal("lost original reservation", err)
		}
	}
	change, err := s.SetNodeMaintenanceMode(ctx, "admin", "node-a", NodeMaintenanceTransition{NodeModeActive, NodeModeDraining})
	if err != nil {
		t.Fatal(err)
	}
	check("draining")
	if err = s.ConfigureCapacity(ctx, "admin", "node-a", capacity); err != nil {
		t.Fatal(err)
	}
	plan, err := s.NodeMaintenancePlan(ctx, "admin", "node-a")
	last := plan.LastMaintenanceTransition
	if err != nil || last == nil || last.Sequence != change.Sequence+1 || last.ActorID != "admin" || last.Source != "capacity" || last.From != "draining" || last.To != "active" {
		t.Fatal("missing maintenance rollback record", err)
	}
	events := auditEvents(t, ctx, db, "node.capacity.set", "node-a")
	if len(events) != 2 || detail(events[1], "previous_maintenance") != "true" || detail(events[1], "maintenance") != "false" {
		t.Fatal("missing rollback audit")
	}
	if _, err = db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '10 minutes' WHERE id='node-a'`); err != nil {
		t.Fatal(err)
	}
	check("stale")
	// Positive control while lab remains stale. The other project can place
	// work there, but cannot select a template from lab.
	if err = s.ConfigureQuota(ctx, "admin", "foreign-project", Quota{Pool: "other", Machines: 2, VCPUs: 4, MemoryMiB: 1536, DiskMiB: 1536}); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.Create(ctx, "foreign", "foreign-project", "second", template.ID); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("cross-pool template accepted", err)
	}
	assertAdmissionRows(t, db, ctx, 1)
	spec := template.Spec
	spec.Pool, spec.ArtifactPolicyID, spec.Name = "other", strings.Repeat("b", 32), "second"
	other, _, err := s.RegisterTemplate(ctx, "admin", strings.Repeat("2", 32), spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.Create(ctx, "foreign", "foreign-project", "second", other.ID); err != nil {
		t.Fatal(err)
	}
	assertAdmissionRows(t, db, ctx, 2)
	if _, err = db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id='node-a'`); err != nil {
		t.Fatal(err)
	}
	if _, replayed, err := s.Create(ctx, "operator", "project", "stale", template.ID); err != nil || replayed {
		t.Fatal("capacity refusal consumed admission key", err)
	}
	assertAdmissionRows(t, db, ctx, 3)
}

// A racing create may win before draining commits. Every winner must already
// appear in the first post-commit plan, even while the callers are finishing.
func TestPoolOperatorDrainDuringAdmission(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	if err := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 16, MemoryMiB: 16384, DiskMiB: 16384}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Create(ctx, "operator", "project", "existing", template.ID); err != nil {
		t.Fatal(err)
	}
	const workers = 8
	start := make(chan struct{})
	done := make(chan error, workers)
	for i := range workers {
		go func() {
			<-start
			_, _, err := s.Create(ctx, "operator", "project", fmt.Sprintf("race-%d", i), template.ID)
			done <- err
		}()
	}
	close(start)
	_, drainErr := s.SetNodeMaintenanceMode(ctx, "admin", "node-a", NodeMaintenanceTransition{NodeModeActive, NodeModeDraining})
	plan, planErr := s.NodeMaintenancePlan(ctx, "admin", "node-a")
	admitted := 1
	for range workers {
		if err := <-done; err == nil {
			admitted++
		} else if !errors.Is(err, ErrNoCapacity) {
			t.Error("unexpected create result", err)
		}
	}
	if drainErr != nil || planErr != nil || plan.MaintenanceMode != NodeModeDraining || plan.Upgrade.Allowed || len(plan.Machines) != admitted {
		t.Fatalf("drain=%v plan=%v machines=%d admitted=%d", drainErr, planErr, len(plan.Machines), admitted)
	}
	if _, _, err := s.Create(ctx, "operator", "project", "after", template.ID); !errors.Is(err, ErrNoCapacity) {
		t.Fatal("admitted after drain", err)
	}
	assertAdmissionRows(t, db, ctx, admitted)
}
