//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Keep the admitted resume route and checkpoint manifest in both graphs.
// Only the network journal and pool records should vary between them.
func rebootCheckpointNetworkFixture(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, Command, RebootRegistration) {
	t.Helper()
	s, db, ctx, cert, start, input := rebootCPFixtureWithNetwork(t, true)
	if e := s.ConfigureCapacity(ctx, "admin", start.NodeID, Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	g := &input.Graph
	if _, e := db.ExecContext(ctx, `UPDATE machine_runtime_observations SET report=jsonb_set(report,'{status,profile_sha256}',to_jsonb($2::text)) WHERE operation_id=$1`, start.OperationID, g.Owners[0].ProfileSHA256); e != nil {
		t.Fatal(e)
	}
	resume := warmCleanupCycle(t, s, ctx, cert, start, "reboot-network")
	manifest := resume.CheckpointResume.Manifest
	node := g.Nodes[0]
	route := *node.Route
	route.OperationID, route.CommandSHA256 = resume.OperationID, resume.SHA256()
	node.Route = &route
	node.Path = "fleet/" + resume.OperationID + ".json"
	node.Identity.Inode = 19
	node.ContentSHA256 = rebootTestHash(route)
	g.Nodes = append(g.Nodes, node)
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].Path < g.Nodes[j].Path })
	g.Nodes = append(g.Nodes, hostruntime.RecoveryGraphNode{Kind: "manifest", OwnerOperationID: start.OperationID, Path: "fleet/" + start.OperationID + "/checkpoint-artifacts/" + manifest.CheckpointID + "/manifest.json", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 20}, Mode: 0600, Links: 1, Size: 512, ContentSHA256: rebootTestHash(manifest), Manifest: &manifest})
	input.Registration.GraphSHA256 = g.SHA256()
	if !input.Registration.ValidFor(*g) {
		t.Fatal("invalid baseline resume graph")
	}
	return s, db, ctx, cert, resume, input
}

// rebootCheckpointNetworkGraph adds to in's graph the nodes the CKP-06 N2
// adapter emits for a completed restricted warm resume of the graph's first
// owner: the checkpoint-network journal (intent, result, result) and the
// stage-shaped pool set (network), with the tenant pool directory. The
// control plane reads no row for them (design §3.2: checkpoints register by
// suspend receipt and manifest, and the CP reads no pool record).
func rebootCheckpointNetworkGraph(t *testing.T, in RebootRegistration, resume string) RebootRegistration {
	t.Helper()
	owner := in.Graph.Owners[0].OwnerOperationID
	g := in.Graph
	g.Nodes = append([]hostruntime.RecoveryGraphNode(nil), g.Nodes...)
	network := hostruntime.RecoveryRootComponent{Path: g.FleetProfile.Workspace + "/persistent-network", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 60}, UID: g.FleetDirectory.UID, GID: g.FleetDirectory.GID, Mode: 0700}
	g.NetworkDirectory = &network
	inode := uint64(61)
	node := func(kind, path string) {
		g.Nodes = append(g.Nodes, hostruntime.RecoveryGraphNode{Kind: kind, OwnerOperationID: owner, Path: path, Identity: hostruntime.ObjectIdentity{Device: 1, Inode: inode}, Mode: 0600, Links: 1, Size: 512, ContentSHA256: strings.Repeat("c", 64)})
		inode++
	}
	journal := "fleet/" + owner + "/checkpoint-network/" + resume
	node("intent", journal+".request.json")
	node("result", journal+".ack.json")
	node("result", journal+".active.json")
	for _, phase := range []string{"intent", "staged", "activation-intent", "active"} {
		node("network", "persistent-network/"+resume+"."+phase+".json")
	}
	sort.Slice(g.Nodes, func(i, j int) bool {
		a, b := g.Nodes[i], g.Nodes[j]
		return a.Kind+"\x00"+a.OwnerOperationID+"\x00"+a.Path < b.Kind+"\x00"+b.OwnerOperationID+"\x00"+b.Path
	})
	in.Graph = g
	in.Registration.GraphSHA256 = g.SHA256()
	if !in.Registration.ValidFor(in.Graph) {
		t.Fatal("checkpoint network graph fixture invalid")
	}
	return in
}

// TestRebootRegistrationCheckpointNetworkNodesBindNoRow pins N2's "no CP
// change" (design §3.2). A graph carrying a restricted warm resume's journal
// and stage-shaped pool set registers with exactly the ownership closure of
// the same graph without them (only the graph digest differs), and the
// registration is confirmed. The nodes add no closure field, version or
// row.
func TestRebootRegistrationCheckpointNetworkNodesBindNoRow(t *testing.T) {
	s, db, ctx, cert, resume, input := rebootCheckpointNetworkFixture(t)
	with := rebootCheckpointNetworkGraph(t, input, resume.OperationID)
	closure := func(in RebootRegistration) RebootOwnershipClosure {
		t.Helper()
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		c, e := validateRebootOwnership(ctx, tx, in.Registration, in.Graph)
		if e != nil {
			t.Fatal("ownership", e)
		}
		return c
	}
	base, bound := closure(input), closure(with)
	if bound.GraphSHA256 != with.Graph.SHA256() || base.GraphSHA256 == bound.GraphSHA256 {
		t.Fatal("closure graph digest")
	}
	base.GraphSHA256, bound.GraphSHA256 = "", ""
	if !reflect.DeepEqual(base, bound) || bound.Version != 1 || len(bound.Snapshots) != 0 || len(bound.Cleaned) != 0 {
		t.Fatalf("closure changed: %+v vs %+v", base, bound)
	}
	if e := s.RegisterRebootRoot(ctx, "admin", with); e != nil {
		t.Fatal("register", e)
	}
	r := with.Registration
	if e := s.ConfirmRebootRoot(ctx, cert, r.RegistrationID, r.SHA256(), rebootObservation(r.CurrentGeneration)); e != nil {
		t.Fatal("confirm", e)
	}
	var raw []byte
	var stored RebootOwnershipClosure
	if e := db.QueryRowContext(ctx, `SELECT ownership_closure FROM node_recovery_registrations WHERE id=$1`, r.RegistrationID).Scan(&raw); e != nil || json.Unmarshal(raw, &stored) != nil {
		t.Fatal("stored closure", e)
	}
	stored.GraphSHA256 = ""
	if !reflect.DeepEqual(stored, base) {
		t.Fatalf("stored closure %+v", stored)
	}
}

// TestRebootRegistrationCheckpointNetworkLockOrder: N2 takes no lock, so a
// registration of a graph with its nodes waits only on the machine lock a
// resume writer holds (ObserveRuntime records the resume's running
// evidence, whose CheckpointNetwork the journal mirrors, after locking the
// machine), then succeeds once the writer committed its observation row.
func TestRebootRegistrationCheckpointNetworkLockOrder(t *testing.T) {
	_, db, ctx, _, resume, input := rebootCheckpointNetworkFixture(t)
	with := rebootCheckpointNetworkGraph(t, input, resume.OperationID)
	writer, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer writer.Rollback()
	if _, e = writer.ExecContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, resume.MachineID); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() {
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			done <- e
			return
		}
		defer tx.Rollback()
		_, e = validateRebootOwnership(ctx, tx, with.Registration, with.Graph)
		done <- e
	}()
	select {
	case e = <-done:
		t.Fatal("registration did not wait for the machine writer", e)
	case <-time.After(750 * time.Millisecond):
	}
	// The writer's next write: a runtime observation row of the machine's
	// operation, as ObserveRuntime records it after the machine lock.
	var observed string
	if e = writer.QueryRowContext(ctx, `INSERT INTO machine_runtime_observations(operation_id,report_key,machine_id,node_id,request_sha256,report,receipt) SELECT operation_id,md5('n2-lock-order'),machine_id,node_id,request_sha256,report,receipt FROM machine_runtime_observations WHERE operation_id=$1 ORDER BY received_at DESC LIMIT 1 RETURNING operation_id`, resume.OperationID).Scan(&observed); e != nil || observed != resume.OperationID {
		t.Fatal("observation writer refused", e)
	}
	if e = writer.Commit(); e != nil {
		t.Fatal(e)
	}
	select {
	case e = <-done:
		if e != nil {
			t.Fatal("registration refused after the writer", e)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("registration never finished")
	}
}
