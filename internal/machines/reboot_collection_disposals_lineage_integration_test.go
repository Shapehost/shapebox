//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// rebootLineage is a reboot registration whose single owner carries a full
// version 2 lineage: a retired and disposed warm resume, the exact retry, its
// successor checkpoint and the version 2 collection of the first checkpoint.
type rebootLineage struct {
	cp    *rebootCollectionCP
	f     collectedCheckpoint
	graph hostruntime.RecoveryGraph
}

// newRebootLineage builds that lineage through the real control-plane paths
// and the registered graph exactly as the reboot inventory records it: a route
// for every incarnation, every checkpoint's manifest (the collected one on its
// .collected.json), the completed collection record and the disposal receipt.
func newRebootLineage(t *testing.T) rebootLineage {
	t.Helper()
	s, db, ctx, cert, start, input := rebootCPFixture(t)
	owner := input.Graph.Owners[0]
	if e := s.ConfigureCapacity(ctx, "admin", start.NodeID, Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE machine_runtime_observations SET report=jsonb_set(report,'{status,profile_sha256}',to_jsonb($2::text)) WHERE operation_id=$1`, start.OperationID, owner.ProfileSHA256); e != nil {
		t.Fatal(e)
	}
	f := versionTwoCollect(t, s, db, ctx, cert, start)
	g := input.Graph
	base := "fleet/" + owner.OwnerOperationID + "/"
	inode := uint64(100)
	add := func(n hostruntime.RecoveryGraphNode) {
		inode++
		n.OwnerOperationID = owner.OwnerOperationID
		n.Identity = hostruntime.ObjectIdentity{Device: 1, Inode: inode}
		n.Mode, n.Links, n.Size = 0600, 1, 512
		if n.ContentSHA256 == "" {
			n.ContentSHA256 = strings.Repeat("d", 64)
		}
		g.Nodes = append(g.Nodes, n)
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	rows, e := tx.QueryContext(ctx, `SELECT operation_id FROM machine_incarnations WHERE machine_id=$1 ORDER BY generation`, start.MachineID)
	if e != nil {
		t.Fatal(e)
	}
	var operations []string
	for rows.Next() {
		var op string
		if e = rows.Scan(&op); e != nil {
			t.Fatal(e)
		}
		operations = append(operations, op)
	}
	rows.Close()
	for _, op := range operations {
		if op == owner.OwnerOperationID {
			continue
		}
		c, e := loadCommand(ctx, tx, start.NodeID, op)
		if e != nil {
			t.Fatal("incarnation command", op, e)
		}
		route := *g.Nodes[0].Route
		route.OperationID = op
		route.CommandSHA256 = c.SHA256()
		add(hostruntime.RecoveryGraphNode{Kind: "fleet", Route: &route, Path: "fleet/" + op + ".json"})
	}
	tx.Rollback()
	checkpoints, e := db.QueryContext(ctx, `SELECT id,suspend_receipt FROM machine_checkpoints WHERE machine_id=$1 ORDER BY id`, start.MachineID)
	if e != nil {
		t.Fatal(e)
	}
	for checkpoints.Next() {
		var id string
		var raw []byte
		var receipt hostruntime.SuspendResult
		if e = checkpoints.Scan(&id, &raw); e != nil || json.Unmarshal(raw, &receipt) != nil {
			t.Fatal("checkpoint receipt", e)
		}
		manifest := receipt.Manifest
		if id == f.id {
			add(hostruntime.RecoveryGraphNode{Kind: "collection", Path: base + "checkpoint-artifacts/" + id + ".collected.json", Manifest: &manifest})
			continue
		}
		add(hostruntime.RecoveryGraphNode{Kind: "manifest", Path: base + "checkpoint-artifacts/" + id + "/manifest.json", Manifest: &manifest})
	}
	checkpoints.Close()
	for _, n := range f.graph() {
		add(n)
	}
	l := rebootLineage{cp: &rebootCollectionCP{s: s, db: db, ctx: ctx, cert: cert, start: start, input: input}, f: f}
	l.graph = l.sorted(g)
	l.cp.input = l.registration(t, strings.Repeat("b", 32), l.graph)
	return l
}

func (l rebootLineage) sorted(g hostruntime.RecoveryGraph) hostruntime.RecoveryGraph {
	g.Nodes = append([]hostruntime.RecoveryGraphNode(nil), g.Nodes...)
	sort.Slice(g.Nodes, func(i, j int) bool {
		a, b := g.Nodes[i], g.Nodes[j]
		return a.Kind+"\x00"+a.OwnerOperationID+"\x00"+a.Path < b.Kind+"\x00"+b.OwnerOperationID+"\x00"+b.Path
	})
	return g
}

// without returns the lineage graph lacking the node at path.
func (l rebootLineage) without(path string) hostruntime.RecoveryGraph {
	g := l.graph
	g.Nodes = nil
	for _, n := range l.graph.Nodes {
		if n.Path != path {
			g.Nodes = append(g.Nodes, n)
		}
	}
	return g
}

func (l rebootLineage) registration(t *testing.T, id string, g hostruntime.RecoveryGraph) RebootRegistration {
	t.Helper()
	r := l.cp.input.Registration
	r.RegistrationID = id
	r.GraphSHA256 = g.SHA256()
	r.IssuedAt = time.Now().UTC()
	r.ExpiresAt = r.IssuedAt.Add(10 * time.Minute)
	if !r.ValidFor(g) {
		t.Fatal("lineage registration fixture invalid")
	}
	return RebootRegistration{Registration: r, Graph: g}
}

// tamper changes rows permanently with triggers disabled; restore undoes it.
func (l rebootLineage) tamper(t *testing.T, statements ...string) {
	t.Helper()
	tx, e := l.f.db.BeginTx(l.f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(l.f.ctx, `SET LOCAL session_replication_role=replica`); e != nil {
		t.Fatal(e)
	}
	for _, statement := range statements {
		if _, e = tx.ExecContext(l.f.ctx, statement); e != nil {
			t.Fatal(statement, e)
		}
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
}

// TestRebootRegistrationBindsVersionTwoCollectionDisposals drives the real
// registration path (RegisterRebootRoot -> validateRebootOwnership) over a
// version 2 lineage. A graph that lacks the disposal receipt, or a control
// plane whose typed disposal receipt is gone, is refused only by
// rebootCollectedDisposalsBound: every other ownership check still holds.
func TestRebootRegistrationBindsVersionTwoCollectionDisposals(t *testing.T) {
	l := newRebootLineage(t)
	s, ctx := l.cp.s, l.cp.ctx
	if e := s.RegisterRebootRoot(ctx, "admin", l.registration(t, strings.Repeat("1", 32), l.without(l.f.disposalPath()))); !errors.Is(e, ErrConflict) {
		t.Fatal("registration without the disposal receipt accepted", e)
	}
	collection := "fleet/" + l.f.result.Command.DiskOwnerOperationID + "/checkpoint-collections/" + l.f.id + ".completed.json"
	if e := s.RegisterRebootRoot(ctx, "admin", l.registration(t, strings.Repeat("2", 32), l.without(collection))); !errors.Is(e, ErrConflict) {
		t.Fatal("registration without the collection record accepted", e)
	}
	var raw string
	if e := l.f.db.QueryRowContext(ctx, `SELECT result::text FROM checkpoint_resume_disposals WHERE operation_id=$1`, l.f.disposal.Command.OperationID).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	l.tamper(t, `UPDATE checkpoint_resume_disposals SET result=NULL,completed_at=NULL WHERE operation_id='`+l.f.disposal.Command.OperationID+`'`)
	if e := s.RegisterRebootRoot(ctx, "admin", l.registration(t, strings.Repeat("3", 32), l.graph)); !errors.Is(e, ErrConflict) {
		t.Fatal("registration without the typed disposal receipt accepted", e)
	}
	l.tamper(t, `UPDATE checkpoint_resume_disposals SET result='`+strings.ReplaceAll(raw, "'", "''")+`'::jsonb,completed_at=clock_timestamp() WHERE operation_id='`+l.f.disposal.Command.OperationID+`'`)
	l.cp.register(t, l.cp.input)
}

// TestRebootCollectionAdmissionBindsDisposedCopies drives the real reboot
// storage collection admission (AdmitRebootCollection -> rebootCollectionHolds)
// over a version 2 lineage. A disposal whose command names another receipt than
// the retirement row's is refused only by rebootCollectionDisposedCopiesBound:
// registration still passes, because the collection's own references name the
// disposal's retirement. (In this lineage the disposed copy is the
// checkpoint's initial reservation, so the plan's copy exclusion is not what
// would differ; the test pins that the plan refuses any unbound disposal.)
func TestRebootCollectionAdmissionBindsDisposedCopies(t *testing.T) {
	l := newRebootLineage(t)
	f := l.cp
	machine := f.start.MachineID
	f.register(t, f.input)
	f.retire(t, machine, true)
	retirement := l.f.disposal.Command.Retirement
	stale := retirement
	stale.CompletedAt = stale.CompletedAt.Add(time.Microsecond)
	if stale.SHA256() == "" || stale.SHA256() == retirement.SHA256() {
		t.Fatal("stale retirement must be a different self-valid receipt")
	}
	l.tamper(t, `UPDATE checkpoint_resume_retirements SET result=`+sqlJSON(t, stale)+` WHERE operation_id='`+retirement.Command.OperationID+`'`)
	next := f.fresh(t, strings.Repeat("c", 32), l.graph, 10*time.Minute)
	if _, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, next.Registration.RegistrationID, "stale", true); !errors.Is(e, ErrConflict) {
		t.Fatal("collection plan admitted over an unbound disposal", e)
	}
	l.tamper(t, `UPDATE checkpoint_resume_retirements SET result=`+sqlJSON(t, retirement)+` WHERE operation_id='`+retirement.Command.OperationID+`'`)
	next = f.fresh(t, strings.Repeat("d", 32), l.graph, 10*time.Minute)
	command, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, next.Registration.RegistrationID, "collect", true)
	if e != nil {
		t.Fatal("exactly bound lineage refused", e)
	}
	if len(command.Reservations.Checkpoints) == 0 {
		t.Fatal("admission bound no checkpoint hold", command.Reservations)
	}
}
