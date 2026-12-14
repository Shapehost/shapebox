//go:build integration

package machines

import (
	"strings"
	"testing"
)

// M5-06 S0. Even with a ready alternative whose ID is supplied as the
// idempotency key, only the machine's node can get the resume.
func TestLocalResumeUsesMachineNode(t *testing.T) {
	s, db, ctx, cert, source, _ := execStoreFixture(t)
	collectionResumeAttempt(t, s, ctx, cert, source, "suspend", nil, true)
	const other = "node-b"
	addQualifiedNode(t, db, ctx, other, strings.Repeat("b", 32), "bb", string(source.Artifacts))
	if err := s.ConfigureCapacity(ctx, "admin", other, Capacity{VCPUs: 20, MemoryMiB: 20000, DiskMiB: 20000}); err != nil {
		t.Fatal(err)
	}
	var node string
	if err := db.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1`, source.MachineID).Scan(&node); err != nil || node != source.NodeID || node == other {
		t.Fatal("machine source", node, err)
	}
	for _, retry := range []bool{false, true} {
		r, replayed, err := s.Resume(ctx, "operator", execProject, source.MachineID, other)
		if err != nil || replayed != retry || r.NodeID != node || r.ResumeCommand == nil || r.ResumeCommand.NodeID != node {
			t.Fatalf("resume retry=%t, node=%q, replayed=%t, error=%v", retry, r.NodeID, replayed, err)
		}
		var matched bool
		if err := db.QueryRowContext(ctx, `SELECT m.node_id=$2 AND a.node_id=m.node_id AND i.node_id=m.node_id
 FROM machines m JOIN checkpoint_resume_attempts a ON a.machine_id=m.id
 JOIN machine_incarnations i ON i.operation_id=a.operation_id
 WHERE m.id=$1 AND a.operation_id=$3`, source.MachineID, node, r.ResumeCommand.OperationID).Scan(&matched); err != nil || !matched {
			t.Fatal("resume and incarnation must stay on the original node", err)
		}
	}
}
