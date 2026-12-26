//go:build integration

package machines

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

func TestTeardownOwnerRestart(t *testing.T) {
	s, db, ctx, cert, first, _ := teardownStoreFixture(t)
	stop, _, err := s.Stop(ctx, "operator", execProject, first.MachineID, "stop")
	if err != nil {
		t.Fatal(err)
	}
	stopped := observeTeardownStop(t, ctx, s, db, cert, first)
	if _, _, err := s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: first.SHA256(), Status: stopped.Status}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Start(ctx, "operator", execProject, first.MachineID, "restart"); err != nil {
		t.Fatal(err)
	}
	head, err := s.NextCommand(ctx, cert)
	if err != nil || head == nil || head.Generation != 2 || head.PreviousOperationID != first.OperationID {
		t.Fatal(head, err)
	}
	if _, err := s.AckCommand(ctx, cert, head.OperationID, head.SHA256()); err != nil {
		t.Fatal(err)
	}
	prior := runtimeReport(*head, "stopped", true)
	if _, _, err := s.ObserveRuntime(ctx, cert, prior); err != nil {
		t.Fatal(err)
	}
	d, _, err := s.Delete(ctx, "operator", execProject, first.MachineID, "delete")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeDelete(ctx, cert, head.OperationID, head.SHA256()); err != nil {
		t.Fatal(err)
	}
	receipt := deleteReceipt(*head, d, prior)
	if _, _, err := s.CompleteDelete(ctx, cert, receipt); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true WHERE node_id='node-a'`); err != nil {
		t.Fatal(err)
	}

	t.Run("anchored assignment", func(t *testing.T) { checkRestartAssignment(t, ctx, db, first, *head, d.OperationID) })
	want := hostruntime.RecoveryOwnerClaim{OwnerOperationID: first.OperationID, MachineID: first.MachineID, ProjectID: execProject}
	got, err := s.teardownOwnerCandidates(ctx, "admin", "node-a", first.NodeGeneration)
	if err != nil || len(got) != 1 || got[0] != want {
		t.Fatalf("owners %v, want %v, error %v", got, want, err)
	}
	proof, err := s.teardownEvidence(ctx, teardownFixtureSchema(ctx, s), "admin", "node-a", first.NodeGeneration, teardownFixtureQualificationID)
	if err != nil || proof.Generation.SHA256() != first.NodeGeneration || len(proof.Owners) != 1 {
		t.Fatal("missing generation or terminal evidence", err)
	}
	expected := teardownTerminalProof{Owner: want, HeadOperationID: head.OperationID,
		GenerationSHA256: first.NodeGeneration, StopSHA256: checkpointDeletedDigest(prior.Status),
		DeleteSHA256: checkpointDeletedDigest(receipt)}
	if proof.Owners[0] != expected {
		t.Fatal("restart did not retain the original owner and exact head journal digests")
	}
	if got, err := s.teardownEvidence(ctx, teardownFixtureSchema(ctx, s), "operator", "node-a", first.NodeGeneration, teardownFixtureQualificationID); got != nil || !errors.Is(err, ErrUnauthorized) {
		t.Fatal("unprivileged evidence", err)
	}
	t.Run("clean failed boot", func(t *testing.T) {
		failed := runtimeReport(*head, "stopped", false)
		if !failed.Status.ValidObservation() || failed.Status.StartedSuccessfully() {
			t.Fatal("bad fixture")
		}
		raw, err := json.Marshal(failed)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.ExecContext(ctx, `UPDATE machine_runtime_observations SET report=$1,request_sha256=$2 WHERE operation_id=$3`, string(raw), digest[:], head.OperationID); err != nil {
			t.Fatal(err)
		}
		if err := teardownOrdinaryDeletion(ctx, tx, want, first.NodeID, first.NodeGeneration); !errors.Is(err, ErrConflict) {
			t.Fatalf("expected refusal, got %v", err)
		}
	})
	// Simulate damaged evidence inside a rolled-back fixture transaction.
	// Migration 0086 normally prevents changes to a completed deletion.
	for _, tc := range []struct{ name, query, id string }{
		{"deleted snapshot", `INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,deleted_at)
 SELECT repeat('a',32),project_id,id,node_id,template_id,operation_id,'deleted','{}','{}',repeat('a',64),now() FROM machines WHERE id=$1`, first.MachineID},
		{"delete revision", `UPDATE operations SET revision=revision+1 WHERE id=$1`, d.OperationID},
		{"spontaneous head compute release", `UPDATE machine_reservations SET compute_released_at=compute_released_at-interval '1 microsecond' WHERE machine_id=$1`, first.MachineID},
		{"delete digest", `UPDATE machine_deletions SET receipt_sha256=decode(repeat('00',32),'hex') WHERE operation_id=$1`, d.OperationID},
		{"delete request digest", `UPDATE operations SET request_sha256=decode(repeat('00',32),'hex') WHERE id=$1`, d.OperationID},
		{"delete extra target field", `UPDATE operations SET desired_state=desired_state || '{"extra":true}'::jsonb WHERE id=$1`, d.OperationID},
		{"delete before admission", `UPDATE machine_deletions d SET requested_at=o.created_at-interval '1 microsecond' FROM operations o WHERE d.operation_id=$1 AND o.id=d.operation_id`, d.OperationID},
		{"delete after completion", `UPDATE machine_deletions SET requested_at=completed_at+interval '1 microsecond' WHERE operation_id=$1`, d.OperationID},
		{"delete release time", `UPDATE machine_reservations SET released_at=released_at+interval '1 microsecond' WHERE machine_id=(SELECT machine_id FROM machine_deletions WHERE operation_id=$1)`, d.OperationID},
		{"delete completion time", `UPDATE machine_deletions SET completion=jsonb_set(completion,'{completed_at}',to_jsonb(completed_at+interval '1 microsecond')) WHERE operation_id=$1`, d.OperationID},
		{"delete completion names owner", `UPDATE machine_deletions d SET completion=jsonb_set(d.completion,'{create_operation_id}',to_jsonb(m.operation_id)) FROM machines m WHERE d.operation_id=$1 AND d.machine_id=m.id`, d.OperationID},
		{"delete resources held", `UPDATE machine_deletions SET completion=jsonb_set(completion,'{resources_released}','false') WHERE operation_id=$1`, d.OperationID},
		{"delete completion alias", `UPDATE machine_deletions SET completion=(completion-'node_id') || jsonb_build_object('NODE_ID',node_id) WHERE operation_id=$1`, d.OperationID},
		{"wrong delete target", `UPDATE operations SET desired_state='{"machine_id":"other"}' WHERE id=$1`, d.OperationID},
		{"wrong restart target", `UPDATE operations SET desired_state='{"machine_id":"other"}' WHERE id=$1`, head.OperationID},
		{"wrong create template", `UPDATE operations SET desired_state='{"template_id":"other"}' WHERE id=$1`, first.OperationID},
		{"late predecessor stop", `UPDATE machine_runtime_observations v SET applied_revision=m.observed_revision+1 FROM machines m WHERE v.operation_id=$1 AND v.machine_id=m.id AND v.report->'status'->>'state'='stopped'`, first.OperationID},
		{"delete operation", `UPDATE operations SET action='machine.stop' WHERE id=$1`, d.OperationID},
		{"owner command", `UPDATE outbox_events SET payload=payload-'machine_id' WHERE operation_id=$1 AND operation_revision=0`, first.OperationID},
		{"head command", `UPDATE outbox_events SET payload=jsonb_set(payload,'{disk_owner_operation_id}',to_jsonb(operation_id)) WHERE operation_id=$1 AND operation_revision=0`, head.OperationID},
		{"wrong ack machine", `UPDATE machine_command_receipts SET machine_id=repeat('a',32) WHERE operation_id=$1`, head.OperationID},
		{"wrong ack node", `UPDATE machine_command_receipts SET node_id='node-b' WHERE operation_id=$1`, head.OperationID},
		{"wrong stop node", `UPDATE machine_stops SET node_id='node-b' WHERE operation_id=$1`, stop.OperationID},
		{"wrong observation machine", `UPDATE machine_runtime_observations SET machine_id=repeat('a',32) WHERE operation_id=$1`, head.OperationID},
		{"wrong observation node", `UPDATE machine_runtime_observations SET node_id='node-b' WHERE operation_id=$1`, head.OperationID},
		{"missing ack", `DELETE FROM machine_command_receipts WHERE operation_id=$1`, head.OperationID},
		{"missing predecessor stop", `DELETE FROM machine_stops WHERE operation_id=$1`, stop.OperationID},
		{"predecessor stop revision", `UPDATE operations SET revision=revision+1 WHERE id=$1`, stop.OperationID},
		{"stop before admission", `UPDATE machine_stops s SET requested_at=o.created_at-interval '1 microsecond' FROM operations o WHERE s.operation_id=$1 AND o.id=s.operation_id`, stop.OperationID},
		{"stop after completion", `UPDATE machine_stops SET requested_at=completed_at+interval '1 microsecond' WHERE operation_id=$1`, stop.OperationID},
		{"empty stop ID on spontaneous head", `WITH op AS (
            INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state)
            SELECT '',project_id,'machine.stop','empty-head',request_sha256,desired_state FROM operations WHERE id=$1
            RETURNING id)
            INSERT INTO machine_stops(machine_id,operation_id,create_operation_id,node_id,command_sha256)
            SELECT d.machine_id,op.id,d.create_operation_id,d.node_id,d.command_sha256 FROM machine_deletions d CROSS JOIN op WHERE d.operation_id=$1`, d.OperationID},
		{"stop compute held", `UPDATE machine_stops SET completion=jsonb_set(completion,'{compute_released}','false') WHERE operation_id=$1`, stop.OperationID},
		{"stop completion time", `UPDATE machine_stops SET completion=jsonb_set(completion,'{completed_at}',to_jsonb(completed_at+interval '1 microsecond')) WHERE operation_id=$1`, stop.OperationID},
		{"predecessor stop request digest", `UPDATE operations SET request_sha256=decode(repeat('00',32),'hex') WHERE id=$1`, stop.OperationID},
		{"predecessor stop extra field", `UPDATE operations SET desired_state=desired_state || '{"extra":true}'::jsonb WHERE id=$1`, stop.OperationID},
		{"stop digest", `UPDATE machine_stops SET receipt_sha256=decode(repeat('00',32),'hex') WHERE operation_id=$1`, stop.OperationID},
		{"missing head observation", `DELETE FROM machine_runtime_observations WHERE operation_id=$1`, head.OperationID},
		{"observation digest", `UPDATE machine_runtime_observations SET request_sha256=decode(repeat('00',32),'hex') WHERE operation_id=$1`, head.OperationID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.ExecContext(ctx, `SET LOCAL session_replication_role=replica`); err != nil {
				t.Fatal(err)
			}
			result, err := tx.ExecContext(ctx, tc.query, tc.id)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := result.RowsAffected(); err != nil || n != 1 {
				t.Fatalf("changed %d rows, error %v", n, err)
			}
			if err := teardownOrdinaryDeletion(ctx, tx, want, first.NodeID, first.NodeGeneration); !errors.Is(err, ErrConflict) {
				t.Fatalf("expected refusal, got %v", err)
			}
		})
	}

	if _, err := db.ExecContext(ctx, `UPDATE machine_incarnations SET previous_operation_id=operation_id WHERE operation_id=$1`, head.OperationID); err != nil {
		t.Fatal(err)
	}
	got, err = s.teardownOwnerCandidates(ctx, "admin", "node-a", first.NodeGeneration)
	if got != nil || !errors.Is(err, ErrConflict) {
		t.Fatalf("self-referencing restart returned owners %v, error %v", got, err)
	}

	if _, err := db.ExecContext(ctx, `UPDATE machine_incarnations SET previous_operation_id=$1 WHERE operation_id=$2`, first.OperationID, head.OperationID); err != nil {
		t.Fatal(err)
	}
	// A later challenge cannot reuse the previous challenge's receipt.
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{})
	got, err = s.teardownOwnerCandidates(ctx, "admin", "node-a", first.NodeGeneration)
	if got != nil || !errors.Is(err, ErrConflict) {
		t.Fatalf("mismatched challenge returned owners %v, error %v", got, err)
	}
}
