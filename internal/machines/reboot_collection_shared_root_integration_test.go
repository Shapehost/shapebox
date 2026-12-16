//go:build integration

package machines

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The helper needs an exact full graph before recording its first intent.
// The first removal changes that graph, even for an unrelated peer owner.
func TestRebootCollectionSharedRootAdmission(t *testing.T) {
	for _, name := range []string{"same", "alias"} {
		t.Run(name, func(t *testing.T) {
			f := newRebootCollectionCP(t, false, true)
			graph := f.input.Graph
			for _, owner := range graph.Owners {
				f.retire(t, owner.MachineID, true)
			}
			first, peer := graph.Owners[0], graph.Owners[1]
			a := f.fresh(t, strings.Repeat("c", 32), graph, 10*time.Minute)
			b := f.fresh(t, strings.Repeat("d", 32), graph, 10*time.Minute)
			admit := func(machine string, reg RebootRegistration, request string) (hostruntime.RebootCollectionCommand, error) {
				return f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, reg.Registration.RegistrationID, request, true)
			}
			winner, err := admit(first.MachineID, a, "first")
			if err != nil {
				t.Fatal(err)
			}
			checkReplay := func() {
				t.Helper()
				got, err := admit(first.MachineID, a, "first")
				if err != nil || got.SHA256For(graph) != winner.SHA256For(graph) {
					t.Fatal("original command replay", err)
				}
			}
			tx, err := f.db.BeginTx(f.ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			node, workspace := a.Registration.NodeID, graph.FleetProfile.Workspace
			for _, scope := range []struct{ node, path string }{{node + "-other", workspace}, {node, workspace + "-other"}} {
				if busy, err := rebootCollectionRootBusy(f.ctx, tx, scope.node, scope.path); err != nil || busy {
					t.Fatalf("unrelated scope %+v blocked: %v", scope, err)
				}
			}
			if err := tx.Rollback(); err != nil {
				t.Fatal(err)
			}
			before := holdState(t, f)
			audits := auditCount(t, f.ctx, f.db)
			checkReplay()
			reg := a
			if name == "alias" {
				reg = b
			}
			key := "peer-" + reg.Registration.RegistrationID
			got, err := admit(peer.MachineID, reg, key)
			if !errors.Is(err, ErrConflict) || got.OperationID != "" {
				t.Errorf("overlapping root collection accepted for registration %s: %v", reg.Registration.RegistrationID, err)
			}
			if before != holdState(t, f) || audits != auditCount(t, f.ctx, f.db) {
				t.Fatal("refusal or replay changed holds, commands or audit events")
			}
			current := a.Registration.CurrentGeneration
			if _, err = f.s.AuthorizeRebootCollection(f.ctx, f.cert, winner.OperationID, rebootObservation(current)); err != nil {
				t.Fatal(err)
			}
			if err = f.s.CompleteRebootCollection(f.ctx, f.cert, winner.OperationID, collectionReceipt(winner, graph, current)); err != nil {
				t.Fatal(err)
			}
			checkReplay()

			if got, err := admit(peer.MachineID, reg, key); err == nil || got.OperationID != "" {
				t.Fatal("stale full graph accepted")
			}
			remaining := graph
			remaining.Owners = []hostruntime.RecoveryOwnerProfile{peer}
			remaining.Nodes = nil
			for _, n := range graph.Nodes {
				if n.OwnerOperationID == peer.OwnerOperationID {
					remaining.Nodes = append(remaining.Nodes, n)
				}
			}
			fresh := f.fresh(t, strings.Repeat("e", 32), remaining, 10*time.Minute)
			next, err := admit(peer.MachineID, fresh, key)
			if err != nil || !next.ValidFor(remaining) || next.OperationID == winner.OperationID {
				t.Fatal("reduced graph refused", err)
			}
		})
	}
}

// Hold the node until both clients are waiting on its row. Starting two
// goroutines alone could accidentally exercise only sequential admission.
func TestRebootCollectionSharedRootConcurrent(t *testing.T) {
	f := newRebootCollectionCP(t, false, true)
	g := f.input.Graph
	for _, owner := range g.Owners {
		f.retire(t, owner.MachineID, true)
	}
	regs := []RebootRegistration{
		f.fresh(t, strings.Repeat("c", 32), g, 10*time.Minute),
		f.fresh(t, strings.Repeat("d", 32), g, 10*time.Minute),
	}
	ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
	var clients sync.WaitGroup
	defer clients.Wait()
	defer cancel()
	gate, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback()
	var node string
	if err := gate.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, regs[0].Registration.NodeID).Scan(&node); err != nil {
		t.Fatal(err)
	}
	type result struct {
		cmd hostruntime.RebootCollectionCommand
		err error
	}
	var results [2]result
	for i, reg := range regs {
		clients.Go(func() {
			machine := g.Owners[i].MachineID
			results[i].cmd, results[i].err = f.s.AdmitRebootCollection(ctx, "operator", execProject, machine, reg.Registration.RegistrationID, "collect-"+machine, true)
		})
	}
	for {
		var waiting int
		err := f.db.QueryRowContext(ctx, `SELECT count(DISTINCT a.pid) FROM pg_stat_activity a
 JOIN pg_locks l ON l.pid=a.pid
 WHERE a.application_name=current_setting('application_name') AND a.wait_event_type='Lock'
 AND l.locktype='tuple' AND l.relation='nodes'::regclass`).Scan(&waiting)
		if err != nil {
			t.Fatal("waiting for both node locks", err)
		}
		if waiting == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := gate.Rollback(); err != nil {
		t.Fatal(err)
	}
	clients.Wait()
	var winner string
	for i, r := range results {
		if errors.Is(r.err, ErrConflict) && r.cmd.OperationID == "" {
			continue
		}
		if r.err != nil || winner != "" || !r.cmd.ValidFor(g) || r.cmd.MachineID != g.Owners[i].MachineID || r.cmd.Registration.RegistrationID != regs[i].Registration.RegistrationID {
			t.Fatalf("unexpected admission for client %d: operation %q, error %v", i, r.cmd.OperationID, r.err)
		}
		winner = r.cmd.OperationID
	}
	var count int
	var stored string
	if err := f.db.QueryRowContext(ctx, `SELECT count(*), COALESCE(min(operation_id),'') FROM machine_reboot_collections WHERE node_id=$1 AND result IS NULL`, node).Scan(&count, &stored); err != nil || count != 1 || winner == "" || stored != winner {
		t.Fatalf("pending commands %d, stored %q, winner %q, error %v", count, stored, winner, err)
	}
}
