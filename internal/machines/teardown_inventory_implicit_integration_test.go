//go:build integration

package machines

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestTeardownOwnerImplicitStop(t *testing.T) {
	s, db, ctx, cert, c, _ := teardownStoreFixture(t)
	d, replay, err := s.Delete(ctx, "operator", execProject, c.MachineID, "delete-running")
	if err != nil || replay {
		t.Fatal(d, replay, err)
	}
	auth, err := s.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	prior := observeTeardownStop(t, ctx, s, db, cert, c)
	if _, _, err := s.CompleteStop(ctx, cert, StopResult{StopOperationID: auth.StopOperationID, CommandSHA256: c.SHA256(), Status: prior.Status}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CompleteDelete(ctx, cert, deleteReceipt(c, d, prior)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true WHERE node_id=$1`, c.NodeID); err != nil {
		t.Fatal(err)
	}

	want := hostruntime.RecoveryOwnerClaim{OwnerOperationID: c.OperationID, MachineID: c.MachineID, ProjectID: execProject}
	got, err := s.teardownOwnerCandidates(ctx, "admin", c.NodeID, c.NodeGeneration)
	if err != nil || len(got) != 1 || got[0] != want {
		t.Fatalf("owners %v, want %v, error %v", got, want, err)
	}

	// Keep the wrong ID internally consistent across the body, digest and key.
	wrong, _ := json.Marshal(map[string]string{"machine_id": c.MachineID, "delete_operation_id": c.OperationID})
	hash := sha256.Sum256(wrong)
	for _, tc := range []struct {
		name, query string
		args        []any
	}{
		{"implicit stop revision", `UPDATE operations SET revision=1 WHERE id=$1`, nil},
		{"implicit stop compute release", `UPDATE machine_reservations SET compute_released_at=compute_released_at-interval '1 microsecond' WHERE machine_id=(SELECT machine_id FROM machine_stops WHERE operation_id=$1)`, nil},
		{"stop compute held", `UPDATE machine_stops SET completion=jsonb_set(completion,'{compute_released}','false') WHERE operation_id=$1`, nil},
		{"stop completion time", `UPDATE machine_stops SET completion=jsonb_set(completion,'{completed_at}',to_jsonb(completed_at+interval '1 microsecond')) WHERE operation_id=$1`, nil},
		{"wrong delete ID", `UPDATE operations SET desired_state=$2,request_sha256=$3,idempotency_key=$4 WHERE id=$1`, []any{string(wrong), hash[:], "delete:" + c.OperationID}},
		{"wrong key", `UPDATE operations SET idempotency_key='other' WHERE id=$1`, nil},
		{"wrong digest", `UPDATE operations SET request_sha256=decode(repeat('00',32),'hex') WHERE id=$1`, nil},
		{"extra field", `UPDATE operations SET desired_state=desired_state || '{"extra":true}'::jsonb WHERE id=$1`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			result, err := tx.ExecContext(ctx, tc.query, append([]any{auth.StopOperationID}, tc.args...)...)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := result.RowsAffected(); err != nil || n != 1 {
				t.Fatalf("changed %d rows, error %v", n, err)
			}
			if err := teardownOrdinaryDeletion(ctx, tx, want, c.NodeID, c.NodeGeneration); !errors.Is(err, ErrConflict) {
				t.Fatalf("expected refusal, got %v", err)
			}
		})
	}
}
