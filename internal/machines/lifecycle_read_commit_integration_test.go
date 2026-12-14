//go:build integration

package machines

import (
	"errors"
	"testing"
)

func TestLifecycleReadCommitConfirmation(t *testing.T) {
	s, _, ctx, cert, c, _ := deletionFixture(t)
	stop, _, err := s.Stop(ctx, "operator", "project", c.MachineID, "read-stop")
	if err != nil {
		t.Fatal(err)
	}
	q := InventoryQuery{View: "all", Limit: 1}
	for _, committed := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, committed)
		page, err := fault.ListPage(ctx, "viewer", "project", q)
		if !errors.Is(err, errReleaseCommit) || page.Machines != nil || page.NextAfter != "" {
			t.Errorf("commit=%t: inventory returned %d rows, cursor %q, err %v", committed, len(page.Machines), page.NextAfter, err)
		}
		state, err := fault.Desired(ctx, cert, c.OperationID, c.SHA256())
		if !errors.Is(err, errReleaseCommit) || state != (DesiredState{}) {
			t.Errorf("commit=%t: desired returned %q, err %v", committed, state.DesiredState, err)
		}
		ids, err := fault.LifecyclePriority(ctx, cert, "")
		if !errors.Is(err, errReleaseCommit) || ids != nil {
			t.Errorf("commit=%t: priority returned %d IDs, err %v", committed, len(ids), err)
		}
		page, err = s.ListPage(ctx, "viewer", "project", q)
		if err != nil || len(page.Machines) != 1 || page.Machines[0].ID != c.MachineID {
			t.Fatal("inventory retry", err)
		}
		state, err = s.Desired(ctx, cert, c.OperationID, c.SHA256())
		if err != nil || state.StopOperationID != stop.OperationID || state.DesiredState != "stopped" {
			t.Fatal("desired retry", state, err)
		}
		ids, err = s.LifecyclePriority(ctx, cert, "")
		if err != nil || len(ids) != 1 || ids[0] != c.OperationID {
			t.Fatal("priority retry", ids, err)
		}
	}
}
