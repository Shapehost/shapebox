//go:build integration

package machines

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Use the actual admission, restart and deletion writers. Copying the fixture
// head simulates a separately retained anchor only in this test.
func checkRestartAssignment(t *testing.T, ctx context.Context, db *sql.DB, first, head Command, deleteID string) {
	t.Helper()
	scope := teardownAssignmentAnchor{NodeID: first.NodeID, GenerationSHA256: first.NodeGeneration, InstallPlanSHA256: strings.Repeat("a", 64)}
	var hash []byte
	if err := db.QueryRowContext(ctx, "SELECT seq,row_hash FROM audit_chain_head").Scan(&scope.Seq, &hash); err != nil || copy(scope.Hash[:], hash) != 32 {
		t.Fatal("bad fixture head", err)
	}
	rows, err := db.QueryContext(ctx, `SELECT seq,event_id,schema,occurred_at,actor_kind,actor_id,authn_method,auth_session_id,
 node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,target_kind,target_id,operation_id,
 request_id,details::text,prev_hash,row_hash FROM audit_events ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var history []audit.Row
	for rows.Next() {
		var r audit.Row
		if err := rows.Scan(&r.Seq, &r.EventID, &r.Schema, &r.OccurredAt, &r.ActorKind, &r.ActorID, &r.AuthnMethod, &r.AuthSessionID,
			&r.NodeCertFingerprint, &r.PlatformAdmin, &r.Action, &r.Outcome, &r.ReasonCode, &r.ProjectID, &r.TargetKind, &r.TargetID,
			&r.OperationID, &r.RequestID, &r.Details, &r.PrevHash, &r.RowHash); err != nil {
			t.Fatal(err)
		}
		history = append(history, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err := db.QueryRowContext(ctx, "SELECT runtime_receipt FROM machine_deletions WHERE operation_id=$1", deleteID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	records := teardownAssignmentRecords{Deletes: map[string][]byte{deleteID: raw}, Commands: map[string][]byte{}}
	for _, op := range []string{first.OperationID, head.OperationID} {
		var payload []byte
		if err := db.QueryRowContext(ctx, `SELECT payload FROM outbox_events WHERE operation_id=$1 AND event_type='operation.requested' AND operation_revision=0`, op).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		records.Commands[op] = payload
	}
	expected := teardownproof.Assignments{Kind: teardownproof.AssignmentsKind, NodeID: scope.NodeID, InstallPlanSHA256: scope.InstallPlanSHA256,
		GenerationSHA256: scope.GenerationSHA256, Owners: []teardownproof.Assignment{{OwnerOperationID: first.OperationID, ProjectID: execProject,
			MachineID: first.MachineID, HeadOperationID: head.OperationID, CommandSHA256: head.SHA256()}}}
	if got, err := teardownAssignmentDigest(scope, history, records); err != nil || got != expected.SHA256() {
		t.Fatal("unexpected persisted assignment", err)
	}
}
