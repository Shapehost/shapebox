//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/jackc/pgx/v5/pgconn"
)

// rebootNodeHeldCP is a registered-root fixture whose node holds, beside its
// one graph owner: a ready snapshot of that owner (1), a deleted snapshot (2)
// and a deleted snapshot whose host tombstone is gone (4); a released
// publication of 1, a publication of 2 canceled after dispatch, and one
// canceled before dispatch; and a completed import abort of a restore on the
// node (CKP-06 S1). A released publication of 4 follows 4 out of scope.
type rebootNodeHeldCP struct {
	s     *Store
	db    *sql.DB
	ctx   context.Context
	cert  *x509.Certificate
	start Command
	input RebootRegistration
	node  string
	g     hostruntime.RecoveryGraph
}

const (
	nhReady, nhDeleted, nhGone          = "10000000000000000000000000000001", "10000000000000000000000000000002", "10000000000000000000000000000004"
	nhReleased, nhCanceled, nhUndrained = "20000000000000000000000000000001", "20000000000000000000000000000002", "20000000000000000000000000000003"
	nhGonePublication                   = "20000000000000000000000000000004"
	nhRestore, nhAbort                  = "30000000000000000000000000000001", "30000000000000000000000000000002"
)

func nhDigest(c byte) string { return strings.Repeat(string(c), 64) }

func newRebootNodeHeldCP(t *testing.T) *rebootNodeHeldCP {
	t.Helper()
	s, db, ctx, cert, start, input := rebootCPFixture(t)
	f := &rebootNodeHeldCP{s: s, db: db, ctx: ctx, cert: cert, start: start, input: input, node: start.NodeID}
	var template string
	if e := db.QueryRowContext(ctx, `SELECT template_id FROM machines WHERE id=$1`, start.MachineID).Scan(&template); e != nil {
		t.Fatal(e)
	}
	op := func(id, action string) string {
		return fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('%s','%s','%s','%s',decode(repeat('a',64),'hex'),'{}')`, id, execProject, action, "nh-"+id)
	}
	snapshot := func(id, state, manifest string) []string {
		create := "4" + id[1:]
		deleted := "NULL"
		released := "NULL"
		if state == "deleted" {
			deleted, released = "clock_timestamp()", "clock_timestamp()"
		}
		return []string{op(create, "snapshot.create"),
			fmt.Sprintf(`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,ready_at,deleted_at) VALUES('%s','%s','%s','%s','%s','%s','%s','{}','{}','%s',clock_timestamp(),%s)`, id, execProject, start.MachineID, f.node, template, create, state, manifest, deleted),
			fmt.Sprintf(`INSERT INTO snapshot_reservations(snapshot_id,project_id,node_id,disk_mib,released_at) VALUES('%s','%s','%s',1,%s)`, id, execProject, f.node, released)}
	}
	publication := func(id, snap, state, extra string) []string {
		operation := "5" + id[1:]
		cancel, canceledAt, dispatched := "NULL", "NULL", "clock_timestamp()"
		out := []string{op(operation, "snapshot.publish")}
		if state == "canceled" || state == "canceled_dispatched" {
			cancel = "'" + "6" + id[1:] + "'"
			canceledAt = "clock_timestamp()"
			out = append(out, op("6"+id[1:], "snapshot.publication.cancel"))
		}
		if state == "canceled" {
			dispatched = "NULL"
		}
		out = append(out, fmt.Sprintf(`INSERT INTO snapshot_publications(id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,state,dispatch_started_at,canceled_at,cancel_operation_id,issuer_user_id) VALUES('%s','%s','%s','%s','%s','backend',repeat('a',64),'local',repeat('a',64),'{}',1,40,'%s',%s,%s,%s,'admin')`, id, operation, execProject, snap, f.node, state, dispatched, canceledAt, cancel))
		return append(out, extra)
	}
	seed := []string{`BEGIN`}
	seed = append(seed, snapshot(nhReady, "ready", nhDigest('a'))...)
	seed = append(seed, snapshot(nhDeleted, "deleted", nhDigest('b'))...)
	seed = append(seed, snapshot(nhGone, "deleted", nhDigest('c'))...)
	seed = append(seed, publication(nhReleased, nhReady, "released", fmt.Sprintf(`INSERT INTO snapshot_publication_dispatch(publication_id,command,command_sha256,result,result_sha256,completion,release_receipt,release_sha256,released_completion) VALUES('%s','{}','%s','{}',decode(repeat('ab',32),'hex'),'{}','{}',decode('%s','hex'),'{}')`, nhReleased, nhDigest('d'), nhDigest('e')))...)
	seed = append(seed, publication(nhCanceled, nhDeleted, "canceled_dispatched", fmt.Sprintf(`INSERT INTO snapshot_publication_dispatch(publication_id,command,command_sha256) VALUES('%s','{}','%s');INSERT INTO snapshot_publication_cancellations(publication_id,cancel_operation_id,cancellation,cancellation_sha256,requested_at,drained_completion,release_receipt,release_sha256,released_completion) VALUES('%s','%s','{}',decode(repeat('ab',32),'hex'),clock_timestamp(),'{}','{}',decode('%s','hex'),'{}')`, nhCanceled, nhDigest('f'), nhCanceled, "6"+nhCanceled[1:], nhDigest('1')))...)
	seed = append(seed, publication(nhUndrained, nhReady, "canceled", `SELECT 1`)...)
	// A released publication of snapshot 4: out of scope with its snapshot.
	seed = append(seed, publication(nhGonePublication, nhGone, "released", fmt.Sprintf(`INSERT INTO snapshot_publication_dispatch(publication_id,command,command_sha256,result,result_sha256,completion,release_receipt,release_sha256,released_completion) VALUES('%s','{}','%s','{}',decode(repeat('ab',32),'hex'),'{}','{}',decode('%s','hex'),'{}')`, nhGonePublication, nhDigest('4'), nhDigest('5')))...)
	// The aborted import's machine: deleted by the abort, holds released.
	seed = append(seed, op(nhRestore, "machine.restore"), op(nhAbort, "machine.restore.abort"),
		fmt.Sprintf(`INSERT INTO machines(id,project_id,template_id,operation_id,current_operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state) VALUES('restored','%s','%s','%s','%s','assignment-restored','%s',repeat('d',64),1,1,'deleted','deleted')`, execProject, template, nhRestore, nhRestore, f.node),
		fmt.Sprintf(`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES('%s','restored','%s','assignment-restored',1,1,repeat('d',64))`, nhRestore, f.node),
		fmt.Sprintf(`INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib,released_at,compute_released_at) VALUES('restored','%s','%s',1,320,1024,clock_timestamp(),clock_timestamp())`, f.node, execProject),
		fmt.Sprintf(`INSERT INTO publication_restore_references(operation_id,publication_id,machine_id,node_id,project_id,issuer_user_id,staging_mib,released_at) VALUES('%s','%s','restored','%s','%s','admin',40,clock_timestamp())`, nhRestore, nhReleased, f.node, execProject),
		fmt.Sprintf(`INSERT INTO publication_restore_aborts(operation_id,abort_operation_id,machine_id,abort,abort_sha256,requested_at,drained_at,receipt,receipt_sha256,released_at) VALUES('%s','%s','restored','{}','%s',clock_timestamp(),clock_timestamp(),'{}',decode('%s','hex'),clock_timestamp())`, nhRestore, nhAbort, nhDigest('2'), nhDigest('3')),
		`COMMIT`)
	if _, e := db.ExecContext(ctx, strings.Join(seed, ";\n")); e != nil {
		t.Fatal("seed", e)
	}
	f.g = f.graph(nil)
	return f
}

// graph returns the fixture's graph with the host sets of every node-held
// record above (not 4, whose tombstone is gone); change edits the bindings
// before the nodes are built.
func (f *rebootNodeHeldCP) graph(change func(*nhSets)) hostruntime.RecoveryGraph {
	sets := &nhSets{
		snapshots: map[string]hostruntime.RecoverySnapshotBinding{
			nhReady:   {SnapshotID: nhReady, ProjectID: execProject, SourceMachineID: f.start.MachineID, ManifestSHA256: nhDigest('a'), State: hostruntime.RecoverySnapshotReady, DiskMiB: 1},
			nhDeleted: {SnapshotID: nhDeleted, ProjectID: execProject, SourceMachineID: f.start.MachineID, ManifestSHA256: nhDigest('b'), State: hostruntime.RecoverySnapshotDeleted, DiskMiB: 1},
		},
		exports: map[string]hostruntime.RecoverySnapshotExportBinding{
			nhReleased: {PublicationID: nhReleased, SnapshotID: nhReady, SnapshotManifestSHA256: nhDigest('a'), CommandSHA256: nhDigest('d'), Outcome: "verified", ReleaseSHA256: nhDigest('e')},
			nhCanceled: {PublicationID: nhCanceled, SnapshotID: nhDeleted, SnapshotManifestSHA256: nhDigest('b'), CommandSHA256: nhDigest('f'), Outcome: "canceled", ReleaseSHA256: nhDigest('1')},
		},
		aborts: map[string]hostruntime.RecoveryImportAbortBinding{
			nhRestore: {OperationID: nhRestore, AbortOperationID: nhAbort, AbortSHA256: nhDigest('2'), ReceiptSHA256: nhDigest('3')},
		},
	}
	if change != nil {
		change(sets)
	}
	g := f.input.Graph
	g.Nodes = append([]hostruntime.RecoveryGraphNode{}, g.Nodes...)
	inode := uint64(100)
	add := func(n hostruntime.RecoveryGraphNode) {
		inode++
		n.Identity = hostruntime.ObjectIdentity{Device: 1, Inode: inode}
		n.Mode, n.Links, n.Size = 0600, 1, 300
		if n.ContentSHA256 == "" {
			n.ContentSHA256 = nhDigest('9')
		}
		g.Nodes = append(g.Nodes, n)
	}
	for id, b := range sets.snapshots {
		b := b
		members := []string{id + ".intent.json", id + ".ready.json", id + "/root.ext4", id + "/data.ext4", id + "/seals.json"}
		if b.State == hostruntime.RecoverySnapshotDeleted {
			members = []string{id + ".intent.json", id + ".ready.json", id + ".delete.json", id + ".deleted.json", id + "/seals.json"}
		}
		for _, m := range members {
			add(hostruntime.RecoveryGraphNode{Kind: "snapshot", Path: "paired-snapshots/" + m, Snapshot: &b})
		}
	}
	for id, b := range sets.exports {
		b := b
		if b.Outcome == "canceled" {
			add(hostruntime.RecoveryGraphNode{Kind: "snapshot-export", Path: "snapshot-exports/" + id + ".canceled-before-begin.json", SnapshotExport: &b, ContentSHA256: b.ReleaseSHA256})
			continue
		}
		for _, m := range []string{"preparing", "closing"} {
			add(hostruntime.RecoveryGraphNode{Kind: "snapshot-export", Path: "snapshot-exports/" + id + "." + m + ".json", SnapshotExport: &b})
		}
		add(hostruntime.RecoveryGraphNode{Kind: "snapshot-export", Path: "snapshot-exports/" + id + ".released.json", SnapshotExport: &b, ContentSHA256: b.ReleaseSHA256})
	}
	for id, b := range sets.aborts {
		b := b
		add(hostruntime.RecoveryGraphNode{Kind: "import-abort", Path: "publication-import-aborts/" + id + ".closing.json", ImportAbort: &b})
		add(hostruntime.RecoveryGraphNode{Kind: "import-abort", Path: "publication-import-aborts/" + id + ".receipt.json", ImportAbort: &b, ContentSHA256: b.ReceiptSHA256})
	}
	sort.Slice(g.Nodes, func(i, j int) bool {
		a, b := g.Nodes[i], g.Nodes[j]
		return a.Kind+"\x00"+a.OwnerOperationID+"\x00"+a.Path < b.Kind+"\x00"+b.OwnerOperationID+"\x00"+b.Path
	})
	return g
}

type nhSets struct {
	snapshots map[string]hostruntime.RecoverySnapshotBinding
	exports   map[string]hostruntime.RecoverySnapshotExportBinding
	aborts    map[string]hostruntime.RecoveryImportAbortBinding
}

func (f *rebootNodeHeldCP) registration(t *testing.T, g hostruntime.RecoveryGraph) RebootRegistration {
	t.Helper()
	r := f.input.Registration
	r.GraphSHA256 = g.SHA256()
	if r.GraphSHA256 == "" || !r.ValidFor(g) {
		t.Fatal("invalid node-held graph")
	}
	return RebootRegistration{Registration: r, Graph: g}
}

// validate runs the ownership rule in a transaction that is rolled back,
// after the statements prepare it.
func (f *rebootNodeHeldCP) validate(t *testing.T, g hostruntime.RecoveryGraph, statements ...string) (RebootOwnershipClosure, error) {
	t.Helper()
	in := f.registration(t, g)
	tx, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	for _, q := range statements {
		if _, e = tx.ExecContext(f.ctx, q); e != nil {
			t.Fatal(q, e)
		}
	}
	return validateRebootOwnership(f.ctx, tx, in.Registration, in.Graph)
}

func TestRebootRegistrationBindsNodeHeldArtifacts(t *testing.T) {
	f := newRebootNodeHeldCP(t)
	// Before S1 the owner's ready snapshot refused the machine. The graph
	// without node-held sets still refuses: a held CP row without its set.
	if _, e := f.validate(t, f.input.Graph); !errors.Is(e, ErrConflict) {
		t.Fatal("rows without host sets accepted", e)
	}
	closure, e := f.validate(t, f.g)
	if e != nil {
		t.Fatal("node-held artifacts refused", e)
	}
	want := []RebootSnapshotBinding{{SnapshotID: nhReady, ProjectID: execProject, ManifestSHA256: nhDigest('a'), State: "ready", DiskMiB: 1}, {SnapshotID: nhDeleted, ProjectID: execProject, ManifestSHA256: nhDigest('b'), State: "deleted", DiskMiB: 1}}
	if closure.Version != rebootClosureVersionNodeHeld || fmt.Sprint(closure.Snapshots) != fmt.Sprint(want) || len(closure.Reservations) != 1 {
		t.Fatalf("closure %+v", closure)
	}
	in := f.registration(t, f.g)
	if e = f.s.RegisterRebootRoot(f.ctx, "admin", in); e != nil {
		t.Fatal("register", e)
	}
	var stored []byte
	if e = f.db.QueryRowContext(f.ctx, `SELECT ownership_closure FROM node_recovery_registrations WHERE id=$1`, in.Registration.RegistrationID).Scan(&stored); e != nil {
		t.Fatal(e)
	}
	var decoded RebootOwnershipClosure
	if json.Unmarshal(stored, &decoded) != nil || decoded.Version != 3 || len(decoded.Snapshots) != 2 {
		t.Fatalf("stored closure %s", stored)
	}
	r := in.Registration
	observed := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: r.CurrentGeneration, SHA256: r.CurrentGenerationSHA256}
	if e = f.s.ConfirmRebootRoot(f.ctx, f.cert, r.RegistrationID, r.SHA256(), observed); e != nil {
		t.Fatal("confirm", e)
	}
	// The registration's lifetime fences the bound rows (migration 0085):
	// a delete request or a reservation release is refused; an unbound row
	// (4, deleted, no host tombstone) stays writable.
	fence := func(q string) error {
		tx, e := f.db.BeginTx(f.ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		_, e = tx.ExecContext(f.ctx, q)
		return e
	}
	for _, q := range []string{`UPDATE disk_snapshots SET state='deleting' WHERE id='` + nhReady + `'`, `UPDATE snapshot_reservations SET released_at=clock_timestamp() WHERE snapshot_id='` + nhReady + `'`, `UPDATE snapshot_reservations SET released_at=released_at WHERE snapshot_id='` + nhDeleted + `'`} {
		var pg *pgconn.PgError
		if e = fence(q); !errors.As(e, &pg) || pg.Code != "23514" || pg.ConstraintName != "machine_reboot_recovery_fence" {
			t.Errorf("bound row written, err=%v: %s", e, q)
		}
	}
	if e = fence(`UPDATE snapshot_reservations SET released_at=released_at WHERE snapshot_id='` + nhGone + `'`); e != nil {
		t.Fatal("unbound row fenced", e)
	}
	// Retirement admission re-reads the rows: the closure, snapshots
	// included, is unchanged, so the owner is admitted; registration
	// released no snapshot or publication hold.
	if _, e = f.s.AdmitRebootRetirement(f.ctx, "operator", execProject, f.start.MachineID, r.RegistrationID, "retire-node-held", true); e != nil {
		t.Fatal("admit", e)
	}
	var held int
	if e = f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM snapshot_reservations WHERE snapshot_id=$1 AND released_at IS NULL`, nhReady).Scan(&held); e != nil || held != 1 {
		t.Fatal("ready snapshot hold changed", held, e)
	}
	// A stored version 1 closure (registered before S1) never matches the
	// recomputed version 3 one, and a changed snapshot binding is refused.
	tx, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	registered, original, e := loadRebootRegistration(f.ctx, tx, r.RegistrationID)
	if e != nil {
		t.Fatal(e)
	}
	current, e := validateRebootOwnership(f.ctx, tx, r, in.Graph)
	if e != nil {
		t.Fatal(e)
	}
	if e = validateRebootClosureProgress(f.ctx, tx, registered, original, current); e != nil {
		t.Fatal("unchanged closure refused", e)
	}
	old := original
	old.Version, old.Snapshots = 1, nil
	if e = validateRebootClosureProgress(f.ctx, tx, registered, old, current); !errors.Is(e, ErrConflict) {
		t.Fatal("version 1 closure matched", e)
	}
	changed := original
	changed.Snapshots = append([]RebootSnapshotBinding{}, original.Snapshots...)
	changed.Snapshots[0].DiskMiB++
	if e = validateRebootClosureProgress(f.ctx, tx, registered, changed, current); !errors.Is(e, ErrConflict) {
		t.Fatal("changed snapshot binding matched", e)
	}
}

func TestRebootRegistrationNodeHeldScopeRefusals(t *testing.T) {
	f := newRebootNodeHeldCP(t)
	set := func(change func(*nhSets)) hostruntime.RecoveryGraph { return f.graph(change) }
	cases := map[string]struct {
		g          hostruntime.RecoveryGraph
		statements []string
	}{
		"ready row without its set": {g: set(func(s *nhSets) {
			delete(s.snapshots, nhReady)
			delete(s.exports, nhReleased)
		})},
		"host set without a row": {g: set(func(s *nhSets) {
			s.snapshots["10000000000000000000000000000009"] = hostruntime.RecoverySnapshotBinding{SnapshotID: "10000000000000000000000000000009", ProjectID: execProject, SourceMachineID: f.start.MachineID, ManifestSHA256: nhDigest('a'), State: "deleted", DiskMiB: 1}
		})},
		"deleted tombstone resurrected": {g: set(func(s *nhSets) {
			s.snapshots[nhGone] = hostruntime.RecoverySnapshotBinding{SnapshotID: nhGone, ProjectID: execProject, SourceMachineID: f.start.MachineID, ManifestSHA256: nhDigest('c'), State: "ready", DiskMiB: 1}
		})},
		"capturing": {g: f.g, statements: []string{`UPDATE disk_snapshots SET state='capturing',manifest=NULL,manifest_sha256=NULL WHERE id='` + nhReady + `'`}},
		"deleting":  {g: f.g, statements: []string{`UPDATE disk_snapshots SET state='deleting' WHERE id='` + nhReady + `'`}},
		"manifest": {g: set(func(s *nhSets) {
			b := s.snapshots[nhReady]
			b.ManifestSHA256 = nhDigest('0')
			s.snapshots[nhReady] = b
			e := s.exports[nhReleased]
			e.SnapshotManifestSHA256 = nhDigest('0')
			s.exports[nhReleased] = e
		})},
		"disk":    {g: set(func(s *nhSets) { b := s.snapshots[nhReady]; b.DiskMiB = 2; s.snapshots[nhReady] = b })},
		"project": {g: set(func(s *nhSets) { b := s.snapshots[nhReady]; b.ProjectID = "other"; s.snapshots[nhReady] = b })},
		"source machine": {g: set(func(s *nhSets) {
			b := s.snapshots[nhReady]
			b.SourceMachineID = strings.Repeat("9", 32)
			s.snapshots[nhReady] = b
		})},
		// Review of #806: a deleted row whose host set is still ready.
		"deleted row bound ready": {g: set(func(s *nhSets) { b := s.snapshots[nhDeleted]; b.State = "ready"; s.snapshots[nhDeleted] = b })},
		"ready released":          {g: f.g, statements: []string{`UPDATE snapshot_reservations SET released_at=clock_timestamp() WHERE snapshot_id='` + nhReady + `'`}},
		"deleted held":            {g: f.g, statements: []string{`UPDATE snapshot_reservations SET released_at=NULL WHERE snapshot_id='` + nhDeleted + `'`}},
		// A scoped row without its reservation and without a host set, of a
		// machine that is no graph owner: only the row count sees it, because
		// the join drops it.
		"reservation missing": {g: f.g, statements: []string{
			`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('40000000000000000000000000000007','` + execProject + `','snapshot.create','nh-7',decode(repeat('a',64),'hex'),'{}')`,
			`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,ready_at) SELECT '10000000000000000000000000000007',project_id,'restored',node_id,template_id,'40000000000000000000000000000007','ready','{}','{}',repeat('a',64),clock_timestamp() FROM disk_snapshots WHERE id='` + nhReady + `'`,
		}},
		"publication pending":                        {g: f.g, statements: []string{`UPDATE snapshot_publications SET state='pending' WHERE id='` + nhReleased + `'`}},
		"publication verified":                       {g: f.g, statements: []string{`UPDATE snapshot_publications SET state='verified' WHERE id='` + nhReleased + `'`}},
		"publication canceling":                      {g: f.g, statements: []string{`UPDATE snapshot_publications SET state='canceling',canceled_at=NULL WHERE id='` + nhCanceled + `'`}},
		"unbound snapshot's publication dispatching": {g: f.g, statements: []string{`UPDATE snapshot_publications SET state='verified' WHERE id='` + nhGonePublication + `'`}},
		"queued publication":                         {g: f.g, statements: []string{`UPDATE snapshot_publications SET state='pending',canceled_at=NULL,cancel_operation_id=NULL WHERE id='` + nhUndrained + `'`}},
		"release receipt": {g: set(func(s *nhSets) {
			e := s.exports[nhReleased]
			e.ReleaseSHA256 = nhDigest('0')
			s.exports[nhReleased] = e
		})},
		"cancel receipt": {g: set(func(s *nhSets) {
			e := s.exports[nhCanceled]
			e.ReleaseSHA256 = nhDigest('0')
			s.exports[nhCanceled] = e
		})},
		"export command": {g: set(func(s *nhSets) {
			e := s.exports[nhReleased]
			e.CommandSHA256 = nhDigest('0')
			s.exports[nhReleased] = e
		})},
		"export outcome": {g: set(func(s *nhSets) { e := s.exports[nhReleased]; e.Outcome = "canceled"; s.exports[nhReleased] = e })},
		"export snapshot": {g: set(func(s *nhSets) {
			e := s.exports[nhCanceled]
			e.SnapshotID, e.SnapshotManifestSHA256 = nhReady, nhDigest('a')
			s.exports[nhCanceled] = e
		})},
		"export missing":      {g: set(func(s *nhSets) { delete(s.exports, nhReleased) })},
		"undispatched export": {g: set(func(s *nhSets) { e := s.exports[nhCanceled]; e.PublicationID = nhUndrained; s.exports[nhUndrained] = e })},
		"export without row": {g: set(func(s *nhSets) {
			e := s.exports[nhCanceled]
			e.PublicationID = "20000000000000000000000000000009"
			s.exports[e.PublicationID] = e
		})},
		"abort missing": {g: set(func(s *nhSets) { delete(s.aborts, nhRestore) })},
		"abort digest":  {g: set(func(s *nhSets) { a := s.aborts[nhRestore]; a.AbortSHA256 = nhDigest('0'); s.aborts[nhRestore] = a })},
		"abort receipt": {g: set(func(s *nhSets) { a := s.aborts[nhRestore]; a.ReceiptSHA256 = nhDigest('0'); s.aborts[nhRestore] = a })},
		"abort operation": {g: set(func(s *nhSets) {
			a := s.aborts[nhRestore]
			a.AbortOperationID = strings.Repeat("7", 32)
			s.aborts[nhRestore] = a
		})},
		"abort unfinished": {g: f.g, statements: []string{`UPDATE publication_restore_aborts SET receipt=NULL,receipt_sha256=NULL,released_at=NULL WHERE operation_id='` + nhRestore + `'`}},
		"abort superseded": {g: f.g, statements: []string{`UPDATE publication_restore_aborts SET receipt=NULL,receipt_sha256=NULL,released_at=NULL,superseded_at=clock_timestamp() WHERE operation_id='` + nhRestore + `'`}},
		"abort without row": {g: set(func(s *nhSets) {
			a := s.aborts[nhRestore]
			a.OperationID = strings.Repeat("8", 32)
			s.aborts[a.OperationID] = a
		})},
		// The owner's ready snapshot on another node is not bound here.
		"snapshot on another node": {g: f.g, statements: []string{
			`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node-z','lab','serial-z',decode(repeat('cd',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`,
			`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('40000000000000000000000000000009','` + execProject + `','snapshot.create','nh-z',decode(repeat('a',64),'hex'),'{}')`,
			`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,ready_at) SELECT '10000000000000000000000000000009',project_id,source_machine_id,'node-z',template_id,'40000000000000000000000000000009','ready','{}','{}',repeat('a',64),clock_timestamp() FROM disk_snapshots WHERE id='` + nhReady + `'`,
		}},
	}
	names := make([]string, 0, len(cases))
	for name := range cases {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		c := cases[name]
		t.Run(name, func(t *testing.T) {
			if _, e := f.validate(t, c.g, c.statements...); !errors.Is(e, ErrConflict) {
				t.Fatal("accepted", e)
			}
		})
	}
	// Control: the unchanged fixture is accepted, so each refusal above is
	// its own change.
	if _, e := f.validate(t, f.g); e != nil {
		t.Fatal(e)
	}
	// The fixture itself shows what is out of scope: snapshot 4 (deleted,
	// host tombstone gone) and the publication canceled before dispatch
	// carry no host set and are accepted.
}

// The scope rule reads only this node's rows (review of #806): another
// node's ready snapshot of a machine that is no graph owner, its pending
// publication and a requested import abort of a restore on that node are
// neither bound nor refused here.
func TestRebootRegistrationNodeHeldScopeIgnoresOtherNodes(t *testing.T) {
	f := newRebootNodeHeldCP(t)
	var template string
	if e := f.db.QueryRowContext(f.ctx, `SELECT template_id FROM machines WHERE id=$1`, f.start.MachineID).Scan(&template); e != nil {
		t.Fatal(e)
	}
	op := func(id, action string) string {
		return fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('%s','%s','%s','%s',decode(repeat('a',64),'hex'),'{}')`, id, execProject, action, "nh-z-"+id)
	}
	const snap, publication, restore, abort = "1000000000000000000000000000000a", "2000000000000000000000000000000a", "3000000000000000000000000000000a", "3000000000000000000000000000000b"
	other := []string{
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node-z','lab','serial-z',decode(repeat('cd',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`,
		op("4"+snap[1:], "snapshot.create"),
		fmt.Sprintf(`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,ready_at) VALUES('%s','%s','restored','node-z','%s','%s','ready','{}','{}',repeat('a',64),clock_timestamp())`, snap, execProject, template, "4"+snap[1:]),
		fmt.Sprintf(`INSERT INTO snapshot_reservations(snapshot_id,project_id,node_id,disk_mib) VALUES('%s','%s','node-z',1)`, snap, execProject),
		op("5"+publication[1:], "snapshot.publish"),
		fmt.Sprintf(`INSERT INTO snapshot_publications(id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,state,issuer_user_id) VALUES('%s','%s','%s','%s','node-z','backend',repeat('a',64),'local',repeat('a',64),'{}',1,40,'pending','admin')`, publication, "5"+publication[1:], execProject, snap),
		op(restore, "machine.restore"), op(abort, "machine.restore.abort"),
		fmt.Sprintf(`INSERT INTO machines(id,project_id,template_id,operation_id,current_operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state) VALUES('restored-z','%s','%s','%s','%s','assignment-restored-z','node-z',repeat('d',64),1,1,'deleted','deleted')`, execProject, template, restore, restore),
		fmt.Sprintf(`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES('%s','restored-z','node-z','assignment-restored-z',1,1,repeat('d',64))`, restore),
		fmt.Sprintf(`INSERT INTO publication_restore_references(operation_id,publication_id,machine_id,node_id,project_id,issuer_user_id,staging_mib) VALUES('%s','%s','restored-z','node-z','%s','admin',40)`, restore, nhReleased, execProject),
		fmt.Sprintf(`INSERT INTO publication_restore_aborts(operation_id,abort_operation_id,machine_id,abort,abort_sha256,requested_at) VALUES('%s','%s','restored-z','{}','%s',clock_timestamp())`, restore, abort, nhDigest('2')),
	}
	closure, e := f.validate(t, f.g, other...)
	if e != nil {
		t.Fatal("another node's rows refused this node", e)
	}
	if len(closure.Snapshots) != 2 {
		t.Fatalf("closure %+v", closure.Snapshots)
	}
}

// The scope rule reads its rows FOR SHARE (§3.1 b, concurrent change; review
// of #806): a writer holding a scoped row blocks the registration, which then
// reads the committed change and refuses. It never binds the stale state.
//
// The snapshot and publication are of a machine that is no graph owner. A
// write of an owner's snapshot or publication row already waits for the
// registration's machine lock through the 0047 and 0084 fence triggers
// (PERFORM ... FROM machines ... FOR SHARE), which would hide a missing FOR
// SHARE here.
func TestRebootRegistrationNodeHeldScopeWaitsForWriters(t *testing.T) {
	f := newRebootNodeHeldCP(t)
	var template string
	if e := f.db.QueryRowContext(f.ctx, `SELECT template_id FROM machines WHERE id=$1`, f.start.MachineID).Scan(&template); e != nil {
		t.Fatal(e)
	}
	machine, creation := strings.Repeat("e", 32), "3000000000000000000000000000000e"
	const snap, publication = "1000000000000000000000000000000b", "2000000000000000000000000000000b"
	op := func(id, action string) string {
		return fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('%s','%s','%s','%s',decode(repeat('a',64),'hex'),'{}')`, id, execProject, action, "nh-w-"+id)
	}
	seed := []string{`BEGIN`, op(creation, "machine.create"),
		fmt.Sprintf(`INSERT INTO machines(id,project_id,template_id,operation_id,current_operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state) VALUES('%s','%s','%s','%s','%s','assignment-w','%s',repeat('d',64),1,1,'deleted','deleted')`, machine, execProject, template, creation, creation, f.node),
		fmt.Sprintf(`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES('%s','%s','%s','assignment-w',1,1,repeat('d',64))`, creation, machine, f.node),
		op("4"+snap[1:], "snapshot.create"),
		fmt.Sprintf(`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,ready_at) VALUES('%s','%s','%s','%s','%s','%s','ready','{}','{}','%s',clock_timestamp())`, snap, execProject, machine, f.node, template, "4"+snap[1:], nhDigest('7')),
		fmt.Sprintf(`INSERT INTO snapshot_reservations(snapshot_id,project_id,node_id,disk_mib) VALUES('%s','%s','%s',1)`, snap, execProject, f.node),
		op("5"+publication[1:], "snapshot.publish"),
		fmt.Sprintf(`INSERT INTO snapshot_publications(id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,state,dispatch_started_at,issuer_user_id) VALUES('%s','%s','%s','%s','%s','backend',repeat('a',64),'local',repeat('a',64),'{}',1,40,'released',clock_timestamp(),'admin')`, publication, "5"+publication[1:], execProject, snap, f.node),
		fmt.Sprintf(`INSERT INTO snapshot_publication_dispatch(publication_id,command,command_sha256,result,result_sha256,completion,release_receipt,release_sha256,released_completion) VALUES('%s','{}','%s','{}',decode(repeat('ab',32),'hex'),'{}','{}',decode('%s','hex'),'{}')`, publication, nhDigest('6'), nhDigest('8')),
		`COMMIT`}
	if _, e := f.db.ExecContext(f.ctx, strings.Join(seed, ";\n")); e != nil {
		t.Fatal("seed", e)
	}
	g := f.graph(func(s *nhSets) {
		s.snapshots[snap] = hostruntime.RecoverySnapshotBinding{SnapshotID: snap, ProjectID: execProject, SourceMachineID: machine, ManifestSHA256: nhDigest('7'), State: hostruntime.RecoverySnapshotReady, DiskMiB: 1}
		s.exports[publication] = hostruntime.RecoverySnapshotExportBinding{PublicationID: publication, SnapshotID: snap, SnapshotManifestSHA256: nhDigest('7'), CommandSHA256: nhDigest('6'), Outcome: "verified", ReleaseSHA256: nhDigest('8')}
	})
	cases := []struct{ name, write, undo string }{
		{"snapshot", `UPDATE disk_snapshots SET state='deleting' WHERE id='` + snap + `'`, `UPDATE disk_snapshots SET state='ready' WHERE id='` + snap + `'`},
		{"publication", `UPDATE snapshot_publications SET state='verified' WHERE id='` + publication + `'`, `UPDATE snapshot_publications SET state='released' WHERE id='` + publication + `'`},
		{"abort", `UPDATE publication_restore_aborts SET receipt=NULL,receipt_sha256=NULL,released_at=NULL WHERE operation_id='` + nhRestore + `'`, `UPDATE publication_restore_aborts SET receipt='{}',receipt_sha256=decode('` + nhDigest('3') + `','hex'),released_at=clock_timestamp() WHERE operation_id='` + nhRestore + `'`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, e := f.validate(t, g); e != nil {
				t.Fatal("fixture refused", e)
			}
			writer, e := f.db.BeginTx(f.ctx, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer writer.Rollback()
			if _, e = writer.ExecContext(f.ctx, c.write); e != nil {
				t.Fatal(e)
			}
			in := f.registration(t, g)
			done := make(chan error, 1)
			go func() {
				tx, e := f.db.BeginTx(f.ctx, nil)
				if e != nil {
					done <- e
					return
				}
				defer tx.Rollback()
				_, e = validateRebootOwnership(f.ctx, tx, in.Registration, in.Graph)
				done <- e
			}()
			select {
			case e = <-done:
				t.Fatal("registration did not wait for the row writer", e)
			case <-time.After(750 * time.Millisecond):
			}
			if e = writer.Commit(); e != nil {
				t.Fatal(e)
			}
			select {
			case e = <-done:
				if !errors.Is(e, ErrConflict) {
					t.Fatal("stale state bound", e)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("registration never finished")
			}
			if _, e = f.db.ExecContext(f.ctx, c.undo); e != nil {
				t.Fatal(e)
			}
		})
	}
	if _, e := f.validate(t, g); e != nil {
		t.Fatal("fixture refused after the writers", e)
	}
}

// Lock order (review of #806): CompleteSnapshot locks the disk_snapshots row
// FOR UPDATE and then its source machine FOR SHARE (rebootUnfenced). The scope
// rule reads the snapshot rows before it locks the node's machines FOR UPDATE,
// so the two wait in one order and neither is aborted as a deadlock (SQLSTATE
// 40P01, which the machine-first order produced).
func TestRebootRegistrationNodeHeldLockOrderWithSnapshotCompletion(t *testing.T) {
	f := newRebootNodeHeldCP(t)
	writer, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer writer.Rollback()
	if _, e = writer.ExecContext(f.ctx, `SELECT id FROM disk_snapshots WHERE id=$1 FOR UPDATE`, nhReady); e != nil {
		t.Fatal(e)
	}
	in := f.registration(t, f.g)
	done := make(chan error, 1)
	go func() {
		tx, e := f.db.BeginTx(f.ctx, nil)
		if e != nil {
			done <- e
			return
		}
		defer tx.Rollback()
		_, e = validateRebootOwnership(f.ctx, tx, in.Registration, in.Graph)
		done <- e
	}()
	select {
	case e = <-done:
		t.Fatal("registration did not wait for the snapshot writer", e)
	case <-time.After(750 * time.Millisecond):
	}
	// The writer's next lock is the source machine, as CompleteSnapshot's.
	if e = rebootUnfenced(f.ctx, writer, f.start.MachineID); e != nil {
		t.Fatal("snapshot writer refused", e)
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
