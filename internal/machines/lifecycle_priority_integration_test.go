//go:build integration

package machines

import (
	"errors"
	"testing"
)

func TestLifecyclePriorityTracksPendingCleanupAndRevocation(t *testing.T) {
	s, db, ctx, cert, c, prior := deletionFixture(t)
	ids, e := s.LifecyclePriority(ctx, cert, "")
	if e != nil || len(ids) != 0 {
		t.Fatal(ids, e)
	}
	stop, _, e := s.Stop(ctx, "operator", "project", c.MachineID, "priority-stop")
	if e != nil {
		t.Fatal(e)
	}
	ids, e = s.LifecyclePriority(ctx, cert, "")
	if e != nil || len(ids) != 1 || ids[0] != c.OperationID {
		t.Fatal(ids, e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: prior.Status}); e != nil {
		t.Fatal(e)
	}
	ids, e = s.LifecyclePriority(ctx, cert, c.OperationID)
	if e != nil || len(ids) != 0 {
		t.Fatal(ids, e)
	}
	d, _, e := s.Delete(ctx, "operator", "project", c.MachineID, "priority-delete")
	if e != nil {
		t.Fatal(e)
	}
	ids, e = s.LifecyclePriority(ctx, cert, c.OperationID)
	if e != nil || len(ids) != 1 || ids[0] != c.OperationID {
		t.Fatal(ids, e)
	}
	_ = d
	if _, e = s.LifecyclePriority(ctx, cert, "bad"); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET revoked_at=clock_timestamp() WHERE id=$1`, c.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.LifecyclePriority(ctx, cert, ""); !errors.Is(e, ErrUnauthorized) {
		t.Fatal(e)
	}
}
