//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

// Race a same-project quota denial against retries on both projects. The
// idempotency key is deliberately shared across the project boundary.
func racePlacementRetries(t *testing.T, f schedulingEnv, first Machine) Machine {
	t.Helper()
	type result struct {
		project, key string
		machine      Machine
		replay       bool
		err          error
	}
	const rounds = 4
	results := make(chan result, 3*rounds)
	start := make(chan struct{})
	for range rounds {
		for _, attempt := range []result{{project: "project", key: "same"}, {project: "project", key: "replacement"}, {project: "peer", key: "same"}} {
			go func(r result) {
				<-start
				r.machine, r.replay, r.err = f.s.Create(f.ctx, "operator", r.project, r.key, f.template.ID)
				results <- r
			}(attempt)
		}
	}
	close(start)
	var peer Machine
	admitted := 0
	for range 3 * rounds {
		r := <-results
		switch {
		case r.key == "replacement":
			if !errors.Is(r.err, ErrQuotaExceeded) || r.replay || r.machine.ID != "" {
				t.Errorf("replacement bypassed quota: %+v", r)
			}
		case r.project == "project":
			if r.err != nil || !r.replay || !reflect.DeepEqual(r.machine, first) {
				t.Errorf("original retry drift: %+v", r)
			}
		default:
			if r.err != nil || r.machine.ProjectID != "peer" || (peer.ID != "" && !reflect.DeepEqual(r.machine, peer)) {
				t.Errorf("peer retry drift: %+v", r)
			}
			if !r.replay {
				admitted++
			}
			peer = r.machine
		}
	}
	if admitted != 1 {
		t.Fatalf("new peer admissions %d, want one", admitted)
	}
	return peer
}

// Bind the command to the same assignment, generation and reserved resources
// as the machine, its incarnation and the durable idempotency response.
func assertPlacementClaim(t *testing.T, f schedulingEnv, m Machine, compute, disk bool) string {
	t.Helper()
	var eventID string
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	err = f.db.QueryRowContext(f.ctx, `
 SELECT e.id FROM machines m
 JOIN machine_incarnations i ON i.machine_id=m.id AND i.operation_id=m.operation_id
 JOIN machine_reservations r ON r.machine_id=m.id AND r.node_id=m.node_id AND r.project_id=m.project_id
 JOIN operations o ON o.id=m.operation_id AND o.project_id=m.project_id AND o.action='machine.create'
 JOIN outbox_events e ON e.operation_id=o.id AND e.event_type='operation.requested' AND e.operation_revision=0
 WHERE m.id=$1 AND m.project_id=$2 AND m.operation_id=$3 AND m.current_operation_id=m.operation_id
 AND m.assignment_id=$4 AND m.node_id=$5 AND m.node_generation_sha256=$6 AND m.generation=1 AND m.assignment_epoch=1
 AND i.assignment_id=m.assignment_id AND i.node_id=m.node_id AND i.node_generation_sha256=m.node_generation_sha256
 AND i.generation=m.generation AND i.assignment_epoch=m.assignment_epoch AND i.admission_result=$10::jsonb
 AND r.vcpus=1 AND r.memory_mib=$7 AND r.disk_mib=$7
 AND (r.compute_released_at IS NULL AND r.released_at IS NULL)=$8
 AND (r.disk_released_at IS NULL AND r.released_at IS NULL)=$9
 AND (r.released_at IS NULL)=($8 OR $9)
 AND e.payload @> jsonb_build_object('machine_id',m.id,'operation_id',m.operation_id,
 'assignment_id',m.assignment_id,'node_id',m.node_id,'node_generation_sha256',m.node_generation_sha256,
 'assignment_epoch',m.assignment_epoch,'generation',m.generation,'reserved_vcpus',r.vcpus,
 'reserved_memory_mib',r.memory_mib,'reserved_disk_mib',r.disk_mib)`,
		m.ID, m.ProjectID, m.OperationID, m.AssignmentID, m.NodeID, m.NodeGenerationSHA256, slotMiB, compute, disk, string(raw)).Scan(&eventID)
	if err != nil || eventID == "" {
		t.Fatalf("placement mismatch for %s (compute=%t disk=%t): %v", m.ID, compute, disk, err)
	}
	return eventID
}
