package nodeclient

import (
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestDamageStartupRoom(t *testing.T) {
	r := damageStopFixture(t)
	q := hostruntime.DamageStartupRef{OperationID: r.Status.OperationID, CommandSHA256: r.Status.CommandSHA256}
	node := r.Command.Candidate.Fence.Command.Resume().Manifest.Source.NodeID
	occupied := damageInventory{records: map[string]hostruntime.CheckpointDamageRecoveryResult{q.OperationID: r}}
	empty := damageInventory{}
	edge := damageInventory{entries: 1022, bytes: damageStartupLimit - 2*hostruntime.CheckpointPrelaunchMaxBytes}
	check := func(ref hostruntime.DamageStartupRef, out, accepted damageInventory, want, fail bool) {
		t.Helper()
		got, err := damageStartupRoom(ref, node, out, accepted)
		if got != want || (err != nil) != fail {
			t.Fatal(got, err)
		}
	}
	check(q, edge, edge, true, false)
	check(q, occupied, empty, false, false)
	check(q, empty, occupied, false, false)
	check(q, occupied, occupied, false, false)
	changed := r
	changed.CompletedAt = changed.CompletedAt.Add(time.Second)
	check(q, occupied, damageInventory{records: map[string]hostruntime.CheckpointDamageRecoveryResult{q.OperationID: changed}}, false, true)
	other := q
	other.OperationID = r.Command.Candidate.Identity.AssignmentID
	check(other, occupied, edge, false, true)
	check(other, occupied, empty, true, false)
	for _, full := range []damageInventory{{entries: 1023}, {bytes: edge.bytes + 1}} {
		check(q, full, empty, false, true)
		check(q, empty, full, false, true)
	}
}

func TestDamageRecoveryCloseWaits(t *testing.T) {
	c := &Client{}
	c.damageRecoveryMu.Lock()
	closed := make(chan struct{})
	go func() { c.Close(); close(closed) }()
	notReturned(t, closed, "Close")
	if !c.lifecycleMu.TryLock() {
		t.Fatal("waiting for recovery blocked stop dispatch")
	}
	c.lifecycleMu.Unlock()
	c.damageRecoveryMu.Unlock()
	returned(t, closed, "Close")
}
