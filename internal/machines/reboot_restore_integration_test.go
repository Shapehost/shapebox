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

	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// rebootRestoreCP is the reboot fixture with its one graph owner turned into
// a restored machine (CKP-06 R1): its start command is a version 3 snapshot
// restore or a version 4 publication import, with the restore reference row
// its admission writes, and the graph carries the owner's restore records
// with the binding the inventory derives from them.
type rebootRestoreCP struct {
	s       *Store
	db      *sql.DB
	ctx     context.Context
	cert    *x509.Certificate
	start   Command
	input   RebootRegistration
	node    string
	plain   hostruntime.RecoveryGraph // the graph without restore records
	g       hostruntime.RecoveryGraph
	binding hostruntime.RecoveryRestoreBinding
}

const (
	rrSnapshot, rrPublication = "70000000000000000000000000000001", "70000000000000000000000000000002"
	rrOtherPublication        = "70000000000000000000000000000003"
	rrOtherOperation          = "70000000000000000000000000000004"
)

func newRebootRestoreCP(t *testing.T, version int) *rebootRestoreCP {
	t.Helper()
	s, db, ctx, cert, start, input := rebootCPFixture(t)
	f := &rebootRestoreCP{s: s, db: db, ctx: ctx, cert: cert, input: input, node: start.NodeID}
	var template string
	if e := db.QueryRowContext(ctx, `SELECT template_id FROM machines WHERE id=$1`, start.MachineID).Scan(&template); e != nil {
		t.Fatal(e)
	}
	// The restore command, as RestoreSnapshot or the publication restore
	// admits it: generation 1, a fresh restore identity, an initrd pin.
	c := start
	var artifacts hostruntime.RuntimeArtifacts
	if e := json.Unmarshal(c.Artifacts, &artifacts); e != nil {
		t.Fatal(e)
	}
	artifacts.Initrd = strings.Repeat("9", 64)
	c.Artifacts, _ = json.Marshal(artifacts)
	c.Version, c.Action = 3, "machine.restore"
	c.RestoreProjectID, c.SnapshotID, c.SnapshotManifestSHA256 = execProject, rrSnapshot, nhDigest('7')
	c.RestoreIdentity = &guestbootstrap.RestoreIdentity{Version: guestbootstrap.Version, SnapshotID: rrSnapshot, MachineID: c.MachineID, OperationID: c.OperationID, Nonce: nhDigest('1')}
	if version == 4 {
		c.Version, c.Action = 4, "machine.restore.publication"
		c.PublicationRestore = &hostruntime.PublicationRestoreSource{PublicationID: rrPublication, PublicationManifestSHA256: nhDigest('3'), BackendID: "backend", BackendConfigSHA256: nhDigest('a'), BackendScope: "local", Snapshot: rrManifest(c)}
		c.SnapshotManifestSHA256 = c.PublicationRestore.Snapshot.SHA256()
	}
	if !c.Valid() {
		t.Fatal("restore command fixture")
	}
	raw, _ := json.Marshal(c)
	op := func(id, action string) string {
		return fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('%s','%s','%s','%s',decode(repeat('a',64),'hex'),'{}')`, id, execProject, action, "rr-"+id)
	}
	// The restored snapshot is deleted and its host tombstone gone, so the
	// node-held scope (S1) leaves it, and its publication, out.
	seed := []string{`BEGIN`,
		fmt.Sprintf(`UPDATE outbox_events SET payload='%s' WHERE operation_id='%s' AND event_type='operation.requested' AND operation_revision=0`, strings.ReplaceAll(string(raw), "'", "''"), c.OperationID),
		op("4"+rrSnapshot[1:], "snapshot.create"),
		fmt.Sprintf(`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,ready_at,deleted_at) VALUES('%s','%s','%s','%s','%s','%s','deleted','{}','{}','%s',clock_timestamp(),clock_timestamp())`, rrSnapshot, execProject, c.MachineID, f.node, template, "4"+rrSnapshot[1:], c.SnapshotManifestSHA256),
		fmt.Sprintf(`INSERT INTO snapshot_reservations(snapshot_id,project_id,node_id,disk_mib,released_at) VALUES('%s','%s','%s',1,clock_timestamp())`, rrSnapshot, execProject, f.node),
	}
	publication := func(id string) []string {
		operation := "5" + id[1:]
		return []string{op(operation, "snapshot.publish"),
			fmt.Sprintf(`INSERT INTO snapshot_publications(id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,state,dispatch_started_at,issuer_user_id) VALUES('%s','%s','%s','%s','%s','backend',repeat('a',64),'local',repeat('a',64),'{}',1,40,'released',clock_timestamp(),'admin')`, id, operation, execProject, rrSnapshot, f.node),
			fmt.Sprintf(`INSERT INTO snapshot_publication_dispatch(publication_id,command,command_sha256,result,result_sha256,completion,release_receipt,release_sha256,released_completion) VALUES('%s','{}','%s','{}',decode(repeat('ab',32),'hex'),'{}','{}',decode('%s','hex'),'{}')`, id, nhDigest('4'), nhDigest('5'))}
	}
	if version == 4 {
		seed = append(seed, publication(rrPublication)...)
		seed = append(seed, publication(rrOtherPublication)...)
		seed = append(seed, fmt.Sprintf(`INSERT INTO publication_restore_references(operation_id,publication_id,machine_id,node_id,project_id,issuer_user_id,staging_mib) VALUES('%s','%s','%s','%s','%s','admin',40)`, c.OperationID, rrPublication, c.MachineID, f.node, execProject))
	} else {
		seed = append(seed, fmt.Sprintf(`INSERT INTO snapshot_restore_references(operation_id,snapshot_id,machine_id) VALUES('%s','%s','%s')`, c.OperationID, rrSnapshot, c.MachineID))
	}
	seed = append(seed, `COMMIT`)
	if _, e := db.ExecContext(ctx, strings.Join(seed, ";\n")); e != nil {
		t.Fatal("seed", e)
	}
	f.start = c
	// The graph: the owner's route names the restore command and manifest.
	g := input.Graph
	g.Nodes = append([]hostruntime.RecoveryGraphNode{}, g.Nodes...)
	route := *g.Nodes[0].Route
	route.CommandSHA256, route.RestoreManifestSHA256 = c.SHA256(), c.SnapshotManifestSHA256
	g.Nodes[0].Route = &route
	f.plain = g
	f.binding = hostruntime.RecoveryRestoreBinding{OperationID: c.OperationID, CommandSHA256: c.SHA256(), SnapshotID: c.SnapshotID, ManifestSHA256: c.SnapshotManifestSHA256}
	if version == 4 {
		spec, e := c.PublicationRestoreSpec()
		if e != nil {
			t.Fatal(e)
		}
		f.binding.SpecSHA256, f.binding.PublicationID, f.binding.ImportSpecSHA256 = spec.Restore.SHA256(), spec.Source.PublicationID, spec.SHA256()
	} else {
		spec, e := c.SnapshotRestoreSpec()
		if e != nil {
			t.Fatal(e)
		}
		f.binding.SpecSHA256 = spec.SHA256()
	}
	f.g = f.graph(f.binding)
	return f
}

// rrManifest is the snapshot manifest a publication carries for c. The
// publication restore admission requires its boot artifacts, artifact policy
// and runtime profile to be the command's (validRestoreOrigin).
func rrManifest(c Command) hostruntime.SnapshotManifest {
	hash := nhDigest('b')
	var a hostruntime.RuntimeArtifacts
	_ = json.Unmarshal(c.Artifacts, &a)
	sc := hostruntime.SnapshotCommand{Version: 1, Action: "create", OperationID: "4" + rrSnapshot[1:], SnapshotID: rrSnapshot, ProjectID: execProject, SourceMachineID: c.MachineID, SourceGeneration: 1, SourceAssignmentID: c.MachineID, SourceAssignmentEpoch: 1, SourceStartOperationID: c.OperationID, SourceStartCommandSHA256: hash, DiskOwnerOperationID: c.OperationID, SourceNodeID: c.NodeID, SourceNodeGenerationSHA256: hash, StopOperationID: nhDigest('c')[:32], ShutdownEvidenceSHA256: hash, QualifiedProfileSHA256: hash, ArtifactPolicyID: c.Template.ArtifactPolicyID, KernelSHA256: a.Kernel, RootFSSHA256: a.RootFS, DataDiskSHA256: a.DataDisk, InitrdSHA256: a.Initrd, RuntimeProfile: c.Template.RuntimeProfile, IssuedAt: time.Unix(100, 0).UTC()}
	if c.Template.RuntimeProfile != nil {
		sc.RuntimeProfileSHA256 = c.Template.RuntimeProfile.SHA256()
	}
	return hostruntime.SnapshotManifest{Version: 1, Command: sc, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 1 << 20, SHA256: hash}, Data: hostruntime.SnapshotDisk{Bytes: 1 << 20, SHA256: hash}, CreatedAt: sc.IssuedAt}
}

// graph returns the restore graph whose restore.json carries b.
func (f *rebootRestoreCP) graph(b hostruntime.RecoveryRestoreBinding) hostruntime.RecoveryGraph {
	g := f.plain
	g.Nodes = append([]hostruntime.RecoveryGraphNode{}, f.plain.Nodes...)
	owner := f.start.OperationID
	base := "fleet/" + owner + "/"
	inode := uint64(200)
	add := func(kind, p string, binding *hostruntime.RecoveryRestoreBinding) {
		inode++
		g.Nodes = append(g.Nodes, hostruntime.RecoveryGraphNode{Kind: kind, OwnerOperationID: owner, Path: p, Identity: hostruntime.ObjectIdentity{Device: 1, Inode: inode}, Mode: 0600, Links: 1, Size: 300, ContentSHA256: nhDigest('9'), Restore: binding})
	}
	add("intent", base+"restore.json", &b)
	add("result", base+"restore-prepared.json", nil)
	if b.Import() {
		add("intent", base+"publication-import.json", nil)
		add("result", base+"publication-import-prepared.json", nil)
		add("ownership", base+"publication-import-disks.json", nil)
		add("ownership", base+"publication-import-allocation/01.intent.json", nil)
		add("ownership", base+"publication-import-allocation/01.complete.json", nil)
	} else {
		add("intent", "snapshot-restores/"+owner+".json", nil)
	}
	sort.Slice(g.Nodes, func(i, j int) bool {
		a, b := g.Nodes[i], g.Nodes[j]
		return a.Kind+"\x00"+a.OwnerOperationID+"\x00"+a.Path < b.Kind+"\x00"+b.OwnerOperationID+"\x00"+b.Path
	})
	return g
}

func (f *rebootRestoreCP) registration(t *testing.T, g hostruntime.RecoveryGraph) RebootRegistration {
	t.Helper()
	r := f.input.Registration
	r.GraphSHA256 = g.SHA256()
	if r.GraphSHA256 == "" || !r.ValidFor(g) {
		t.Fatal("invalid restore graph")
	}
	return RebootRegistration{Registration: r, Graph: g}
}

func (f *rebootRestoreCP) validate(t *testing.T, g hostruntime.RecoveryGraph, statements ...string) error {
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
	_, e = validateRebootOwnership(f.ctx, tx, in.Registration, in.Graph)
	return e
}

func TestRebootRegistrationBindsSnapshotRestore(t *testing.T) {
	f := newRebootRestoreCP(t, 3)
	if e := f.validate(t, f.g); e != nil {
		t.Fatal("restored owner refused", e)
	}
	// Both before and after the restored runtime released its reference.
	if e := f.validate(t, f.g, `UPDATE snapshot_restore_references SET released_at=clock_timestamp() WHERE machine_id='`+f.start.MachineID+`'`); e != nil {
		t.Fatal("released reference refused", e)
	}
	ref := func(q string) string { return q + ` WHERE machine_id='` + f.start.MachineID + `'` }
	bad := func(change func(*hostruntime.RecoveryRestoreBinding)) hostruntime.RecoveryGraph {
		b := f.binding
		change(&b)
		return f.graph(b)
	}
	for name, c := range map[string]struct {
		g          hostruntime.RecoveryGraph
		statements []string
	}{
		"graph without restore records": {f.plain, nil},
		"spec of another restore":       {bad(func(b *hostruntime.RecoveryRestoreBinding) { b.SpecSHA256 = nhDigest('c') }), nil},
		"another snapshot":              {bad(func(b *hostruntime.RecoveryRestoreBinding) { b.SnapshotID = rrPublication }), nil},
		// An import-shaped binding (and the import records) on a snapshot
		// restore command, with the command's own restore spec.
		"bound as an import": {bad(func(b *hostruntime.RecoveryRestoreBinding) {
			b.PublicationID, b.ImportSpecSHA256 = rrPublication, nhDigest('c')
		}), nil},
		"reference row missing":         {f.g, []string{ref(`DELETE FROM snapshot_restore_references`)}},
		"reference of another snapshot": {f.g, []string{op4(rrPublication), snapshotRow(f, rrPublication), ref(`UPDATE snapshot_restore_references SET snapshot_id='` + rrPublication + `'`)}},
		// The machine's reference row names another restore operation.
		"reference of another operation": {f.g, []string{op4(rrOtherOperation), ref(`UPDATE snapshot_restore_references SET operation_id='` + rrOtherOperation + `'`)}},
		"publication reference beside it": {f.g, []string{
			op4("5" + rrPublication[1:]),
			fmt.Sprintf(`INSERT INTO snapshot_publications(id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,state,dispatch_started_at,issuer_user_id) VALUES('%s','%s','%s','%s','%s','backend',repeat('a',64),'local',repeat('a',64),'{}',1,40,'released',clock_timestamp(),'admin')`, rrPublication, "5"+rrPublication[1:], execProject, rrSnapshot, f.node),
			fmt.Sprintf(`INSERT INTO snapshot_publication_dispatch(publication_id,command,command_sha256,result,result_sha256,completion,release_receipt,release_sha256,released_completion) VALUES('%s','{}','%s','{}',decode(repeat('ab',32),'hex'),'{}','{}',decode('%s','hex'),'{}')`, rrPublication, nhDigest('4'), nhDigest('5')),
			fmt.Sprintf(`INSERT INTO publication_restore_references(operation_id,publication_id,machine_id,node_id,project_id,issuer_user_id,staging_mib) VALUES('%s','%s','%s','%s','%s','admin',40)`, f.start.OperationID, rrPublication, f.start.MachineID, f.node, execProject)}},
	} {
		if e := f.validate(t, c.g, c.statements...); !errors.Is(e, ErrConflict) {
			t.Errorf("%s: accepted, err=%v", name, e)
		}
	}
	// The store's registration path, end to end.
	if e := f.s.RegisterRebootRoot(f.ctx, "admin", f.registration(t, f.g)); e != nil {
		t.Fatal("register", e)
	}
}

func op4(id string) string {
	return fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('%s','%s','snapshot.create','%s',decode(repeat('a',64),'hex'),'{}')`, id, execProject, "rr-x-"+id)
}

func snapshotRowSQL(f *rebootRestoreCP, id, create string) string {
	return fmt.Sprintf(`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,ready_at,deleted_at) SELECT '%s',project_id,id,'%s',template_id,'%s','deleted','{}','{}',repeat('7',64),clock_timestamp(),clock_timestamp() FROM machines WHERE id='%s'`, id, f.node, create, f.start.MachineID)
}

func snapshotRow(f *rebootRestoreCP, id string) string { return snapshotRowSQL(f, id, id) }

func TestRebootRegistrationBindsPublicationImport(t *testing.T) {
	f := newRebootRestoreCP(t, 4)
	if e := f.validate(t, f.g); e != nil {
		t.Fatal("imported owner refused", e)
	}
	ref := func(q string) string { return q + ` WHERE machine_id='` + f.start.MachineID + `'` }
	// A started import released its reference (ObserveRuntime).
	if e := f.validate(t, f.g, ref(`UPDATE publication_restore_references SET released_at=clock_timestamp()`)); e != nil {
		t.Fatal("released import reference refused", e)
	}
	bad := func(change func(*hostruntime.RecoveryRestoreBinding)) hostruntime.RecoveryGraph {
		b := f.binding
		change(&b)
		return f.graph(b)
	}
	for name, c := range map[string]struct {
		g          hostruntime.RecoveryGraph
		statements []string
	}{
		"graph without restore records":   {f.plain, nil},
		"import spec of another source":   {bad(func(b *hostruntime.RecoveryRestoreBinding) { b.ImportSpecSHA256 = nhDigest('c') }), nil},
		"restore spec of another restore": {bad(func(b *hostruntime.RecoveryRestoreBinding) { b.SpecSHA256 = nhDigest('c') }), nil},
		"another publication":             {bad(func(b *hostruntime.RecoveryRestoreBinding) { b.PublicationID = rrOtherPublication }), nil},
		"bound as a snapshot restore": {func() hostruntime.RecoveryGraph {
			b := f.binding
			b.PublicationID, b.ImportSpecSHA256 = "", ""
			return f.graph(b)
		}(), nil},
		"reference row missing": {f.g, []string{ref(`DELETE FROM publication_restore_references`)}},
		"reference on another node": {f.g, []string{
			`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node-z','lab','serial-z',decode(repeat('cd',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`,
			ref(`UPDATE publication_restore_references SET node_id='node-z'`)}},
		"reference of another publication": {f.g, []string{ref(`UPDATE publication_restore_references SET publication_id='` + rrOtherPublication + `'`)}},
		// The machine's reference row names another restore operation: an
		// incarnation of the same machine on another node, so this node's
		// incarnation and route walk is unchanged.
		"reference of another operation": {f.g, []string{
			`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node-z','lab','serial-z',decode(repeat('cd',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`,
			op4(rrOtherOperation),
			fmt.Sprintf(`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES('%s','%s','node-z','%s',2,1,repeat('e',64))`, rrOtherOperation, f.start.MachineID, rrOtherOperation),
			ref(`UPDATE publication_restore_references SET operation_id='` + rrOtherOperation + `'`)}},
		"snapshot reference beside it": {f.g, []string{fmt.Sprintf(`INSERT INTO snapshot_restore_references(operation_id,snapshot_id,machine_id) VALUES('%s','%s','%s')`, f.start.OperationID, rrSnapshot, f.start.MachineID)}},
	} {
		if e := f.validate(t, c.g, c.statements...); !errors.Is(e, ErrConflict) {
			t.Errorf("%s: accepted, err=%v", name, e)
		}
	}
	if e := f.s.RegisterRebootRoot(f.ctx, "admin", f.registration(t, f.g)); e != nil {
		t.Fatal("register", e)
	}
}

// An ordinary owner never carries a restore reference row: one is refused,
// whatever the graph says.
func TestRebootRegistrationRefusesStrayRestoreReference(t *testing.T) {
	_, db, ctx, _, start, input := rebootCPFixture(t)
	var template string
	if e := db.QueryRowContext(ctx, `SELECT template_id FROM machines WHERE id=$1`, start.MachineID).Scan(&template); e != nil {
		t.Fatal(e)
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	for _, q := range []string{
		fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('%s','%s','snapshot.create','rr-stray',decode(repeat('a',64),'hex'),'{}')`, "4"+rrSnapshot[1:], execProject),
		fmt.Sprintf(`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,ready_at,deleted_at) VALUES('%s','%s','%s','%s','%s','%s','deleted','{}','{}',repeat('7',64),clock_timestamp(),clock_timestamp())`, rrSnapshot, execProject, start.MachineID, start.NodeID, template, "4"+rrSnapshot[1:]),
		fmt.Sprintf(`INSERT INTO snapshot_restore_references(operation_id,snapshot_id,machine_id) VALUES('%s','%s','%s')`, start.OperationID, rrSnapshot, start.MachineID),
	} {
		if _, e = tx.ExecContext(ctx, q); e != nil {
			t.Fatal(q, e)
		}
	}
	if _, e = validateRebootOwnership(ctx, tx, input.Registration, input.Graph); !errors.Is(e, ErrConflict) {
		t.Fatal("stray restore reference accepted", e)
	}
}

// An ordinary (version 1) owner never carries a restore binding: a graph
// whose restore.json binds a restore for it is refused, with or without the
// restore records the binding implies, and with no reference row.
func TestRebootRegistrationRefusesRestoreBindingOnOrdinaryOwner(t *testing.T) {
	_, db, ctx, _, start, input := rebootCPFixture(t)
	if start.Version != 1 {
		t.Fatal("fixture owner is not ordinary", start.Version)
	}
	// The binding names the owner's own operation and command, as the host
	// graph rule requires of any binding (restoreNodeValid, restoreSetsValid).
	f := &rebootRestoreCP{db: db, ctx: ctx, start: start, input: input, node: start.NodeID, plain: input.Graph}
	for name, b := range map[string]hostruntime.RecoveryRestoreBinding{
		"snapshot restore": {OperationID: start.OperationID, CommandSHA256: start.SHA256(), SnapshotID: rrSnapshot, ManifestSHA256: nhDigest('7'), SpecSHA256: nhDigest('8')},
		"import":           {OperationID: start.OperationID, CommandSHA256: start.SHA256(), SnapshotID: rrSnapshot, ManifestSHA256: nhDigest('7'), SpecSHA256: nhDigest('8'), PublicationID: rrPublication, ImportSpecSHA256: nhDigest('9')},
	} {
		g := f.graph(b)
		// The route must name the binding's manifest for the graph to be
		// well formed; the command digest is the ordinary command's.
		for i, n := range g.Nodes {
			if n.Route != nil && n.Route.Owner == start.OperationID {
				route := *n.Route
				route.RestoreManifestSHA256 = b.ManifestSHA256
				g.Nodes[i].Route = &route
			}
		}
		r := input.Registration
		r.GraphSHA256 = g.SHA256()
		if r.GraphSHA256 == "" || !r.ValidFor(g) {
			t.Fatal(name, "invalid graph fixture")
		}
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		_, e = validateRebootOwnership(ctx, tx, r, g)
		tx.Rollback()
		if !errors.Is(e, ErrConflict) {
			t.Errorf("%s: restore binding on an ordinary owner accepted, err=%v", name, e)
		}
	}
}

// Lock order (rebootRestoreBound): every writer of a restore reference row
// locks the restored machine first, then the row (the 0084 trigger locks the
// machine FOR SHARE again). The registration reads the rows after its
// machine locks, so it waits for the writer instead of deadlocking with it.
// Reading them before the machine locks deadlocks: the registration holds
// the row FOR SHARE and waits for the machine, the writer holds the machine
// and waits for the row.
func TestRebootRegistrationRestoreLockOrderWithReferenceWriters(t *testing.T) {
	for name, c := range map[string]struct {
		version int
		update  string
	}{
		// ObserveRuntime of a started restore (observations.go).
		"observe snapshot restore": {3, `UPDATE snapshot_restore_references SET released_at=COALESCE(released_at,$2) WHERE operation_id=$1`},
		"observe import":           {4, `UPDATE publication_restore_references SET released_at=COALESCE(released_at,$2) WHERE operation_id=$1`},
		// CompleteDelete (deletion.go) and the import abort release
		// (publication_restore_abort.go), keyed by machine.
		"delete snapshot restore": {3, `UPDATE snapshot_restore_references SET released_at=COALESCE(released_at,$2) WHERE machine_id=(SELECT machine_id FROM machine_incarnations WHERE operation_id=$1)`},
		"release import":          {4, `UPDATE publication_restore_references SET released_at=$2 WHERE machine_id=(SELECT machine_id FROM machine_incarnations WHERE operation_id=$1) AND released_at IS NULL`},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRebootRestoreCP(t, c.version)
			writer, e := f.db.BeginTx(f.ctx, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer writer.Rollback()
			// The writer's first lock: the machine, as each writer's.
			if _, e = writer.ExecContext(f.ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, f.start.MachineID); e != nil {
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
				t.Fatal("registration did not wait for the machine writer", e)
			case <-time.After(750 * time.Millisecond):
			}
			// The writer's next lock: the reference row.
			if _, e = writer.ExecContext(f.ctx, c.update, f.start.OperationID, time.Now().UTC()); e != nil {
				t.Fatal("reference writer refused", e)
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
		})
	}
}
