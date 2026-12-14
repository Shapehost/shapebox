//go:build integration

package machines

import (
	"crypto/x509"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

// Keep replenishing winners during pressure, then stop new submissions and
// retry the finite backlog. First-fit offers no per-project ordering. Measure
// streaks during pressure without turning observed luck into a CI guarantee.
func TestSchedulingRepeatedClaimsAndDrain(t *testing.T) {
	const projects, pressure, slots = 8, 16, 2
	names := make([]string, projects)
	for i := range names {
		names[i] = fmt.Sprintf("queue-%d", i)
	}
	f := schedulingFixture(t, names...)
	auditSigner(t, f.s)
	f.capacity(t, "node-a", 1)
	f.node(t, "node-b", "b1", 1)
	certs := map[string]*x509.Certificate{}
	for _, node := range []string{"node-a", "node-b"} {
		certs[node] = deliveryCert(t, f.db, f.ctx, node)
	}
	for _, p := range names {
		if err := f.s.ConfigureQuota(f.ctx, "admin", p, Quota{Pool: "lab", Machines: 1, VCPUs: 1, MemoryMiB: slotMiB, DiskMiB: slotMiB}); err != nil {
			t.Fatal(err)
		}
	}
	type attempt struct {
		index   int
		key     string
		machine Machine
		replay  bool
		err     error
	}
	var wins, misses, longest [projects]int
	var drained [projects]bool
	for round := 0; round < pressure+projects/slots; round++ {
		gate := make(chan struct{})
		results := make(chan attempt, projects)
		pending := 0
		for i, p := range names {
			if drained[i] {
				continue
			}
			pending++
			key := fmt.Sprintf("claim-%d", wins[i])
			go func() {
				<-gate
				m, replayed, err := f.s.Create(f.ctx, "operator", p, key, f.template.ID)
				results <- attempt{i, key, m, replayed, err}
			}()
		}
		close(gate)
		var admitted []attempt
		for range pending {
			a := <-results
			i := a.index
			switch {
			case a.replay:
				t.Fatal("unexpected replay", round, i, a.key)
			case errors.Is(a.err, ErrNoCapacity) && reflect.DeepEqual(a.machine, Machine{}):
				misses[i]++
				if round < pressure {
					longest[i] = max(longest[i], misses[i])
				}
			case a.err == nil && a.machine.ProjectID == names[i]:
				admitted = append(admitted, a)
				if round < pressure {
					wins[i]++
					misses[i] = 0
				} else {
					drained[i] = true
				}
			default:
				t.Fatal("unexpected result", round, i, a.machine.ID, a.err)
			}
		}
		if got := placements(t, f.db, f.ctx); len(admitted) != slots || got["node-a"] != 1 || got["node-b"] != 1 {
			t.Fatalf("round %d admitted %d placements %v", round, len(admitted), got)
		}
		assertCapacityInvariant(t, f.db, f.ctx)
		for _, a := range admitted {
			m := a.machine
			assertPlacementClaim(t, f, m, true, true)
			retirePlacement(t, f, certs[m.NodeID], m)
			if got, again, err := f.s.Create(f.ctx, "operator", m.ProjectID, a.key, f.template.ID); err != nil || !again || !reflect.DeepEqual(got, m) {
				t.Fatal("retired key changed", m.ProjectID, a.key, again, err)
			}
		}
		if got := placements(t, f.db, f.ctx); len(got) != 0 {
			t.Fatal("unreleased placements", got)
		}
		rows := createRows(t, f)
		n := (round + 1) * slots
		// Both operations emit requests. The failed create transitions once,
		// the delete twice. Stop and deletion each emit a runtime observation.
		if rows["machines"] != n || rows["machine_reservations"] != n ||
			rows["machine_incarnations"] != n || rows["machine_command_receipts"] != n ||
			rows["operations"] != 2*n || rows["operation_transitions"] != 3*n || rows["outbox_events"] != 7*n {
			t.Fatal("unexpected lifecycle totals", round, rows)
		}
		assertCapacityInvariant(t, f.db, f.ctx)
	}
	for i := range names {
		if !drained[i] {
			t.Fatal("undrained", names[i])
		}
	}
	t.Logf("pressure wins=%v longest consecutive refusals=%v", wins, longest)
}

func retirePlacement(t *testing.T, f schedulingEnv, cert *x509.Certificate, m Machine) {
	t.Helper()
	c, err := f.s.NextCommand(f.ctx, cert)
	if err != nil || c == nil || c.OperationID != m.OperationID {
		t.Fatal("command mismatch", m.ID, err)
	}
	if _, err = f.s.AckCommand(f.ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	stopped := runtimeReport(*c, "stopped", false)
	if _, _, err = f.s.ObserveRuntime(f.ctx, cert, stopped); err != nil {
		t.Fatal(err)
	}
	d, again, err := f.s.Delete(f.ctx, "operator", m.ProjectID, m.ID, "delete-"+m.ID)
	if err != nil || again {
		t.Fatal("delete", again, err)
	}
	if _, err = f.s.AuthorizeDelete(f.ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	assertPlacementClaim(t, f, m, false, true)
	if _, again, err = f.s.CompleteDelete(f.ctx, cert, deleteReceipt(*c, d, stopped)); err != nil || again {
		t.Fatal("receipt", again, err)
	}
	assertPlacementClaim(t, f, m, false, false)
}
