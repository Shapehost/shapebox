//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// rebootCleanedCP is a reboot registration fixture whose root holds a cleaned
// ordinary owner next to a live peer. The cleaned machine went through the
// real control-plane paths: suspend, a launched resume that never
// acknowledged, ordinary terminal recovery, failed-copy disposal and ordinary
// source cleanup, whose acceptance deleted the machine and released every
// hold. The registered graph is the one the reboot inventory records for that
// owner: its routes, the checkpoint's manifest on the store's ordinary
// terminal collection record, and the cleanup receipt.
type rebootCleanedCP struct {
	*rebootCollectionCP
	owner   hostruntime.RecoveryOwnerProfile
	peer    hostruntime.RecoveryOwnerProfile
	machine string
	result  hostruntime.OrdinaryResumeCleanupResult
	graph   hostruntime.RecoveryGraph
}

func (f *rebootCleanedCP) receiptPath() string {
	return hostruntime.RebootCleanedOwnerRecordPath(f.owner.OwnerOperationID, f.result.Command.OperationID)
}

// reg is an unregistered registration of graph g under id.
func (f *rebootCleanedCP) reg(t *testing.T, id string, g hostruntime.RecoveryGraph) RebootRegistration {
	t.Helper()
	r := f.input.Registration
	r.RegistrationID = id
	r.GraphSHA256 = g.SHA256()
	r.IssuedAt = time.Now().UTC()
	r.ExpiresAt = r.IssuedAt.Add(10 * time.Minute)
	if !r.ValidFor(g) {
		t.Fatal("cleaned registration fixture invalid")
	}
	return RebootRegistration{Registration: r, Graph: g}
}

// with returns f.graph changed by change, re-sorted.
func (f *rebootCleanedCP) with(change func(*hostruntime.RecoveryGraph)) hostruntime.RecoveryGraph {
	g := f.graph
	g.Owners = append([]hostruntime.RecoveryOwnerProfile(nil), g.Owners...)
	g.Nodes = append([]hostruntime.RecoveryGraphNode(nil), g.Nodes...)
	change(&g)
	sort.Slice(g.Owners, func(i, j int) bool { return g.Owners[i].OwnerOperationID < g.Owners[j].OwnerOperationID })
	sort.Slice(g.Nodes, func(i, j int) bool {
		a, b := g.Nodes[i], g.Nodes[j]
		return a.Kind+"\x00"+a.OwnerOperationID+"\x00"+a.Path < b.Kind+"\x00"+b.OwnerOperationID+"\x00"+b.Path
	})
	return g
}

// tamper changes rows with triggers (and so foreign keys) disabled.
func (f *rebootCleanedCP) tamper(t *testing.T, statements ...string) {
	t.Helper()
	tx, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(f.ctx, `SET LOCAL session_replication_role=replica`); e != nil {
		t.Fatal(e)
	}
	for _, statement := range statements {
		if _, e = tx.ExecContext(f.ctx, statement); e != nil {
			t.Fatal(statement, e)
		}
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
}

// newRebootCleanedCP drives the cleaned machine through the real ordinary
// flow. beforeAccept, when set, runs once the cleanup receipt exists but
// before the control plane accepts it.
func newRebootCleanedCP(t *testing.T, beforeAccept func(*rebootCleanedCP)) *rebootCleanedCP {
	t.Helper()
	s, db, _, cert, start, input := rebootCPFixture(t, true)
	ctx := ordinaryDrainContext(t)
	f := &rebootCleanedCP{rebootCollectionCP: &rebootCollectionCP{s: s, db: db, ctx: ctx, cert: cert, start: start, input: input}, machine: start.MachineID}
	for _, o := range input.Graph.Owners {
		if o.MachineID == start.MachineID {
			f.owner = o
		} else {
			f.peer = o
		}
	}
	if e := s.ConfigureCapacity(ctx, "admin", start.NodeID, Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE machine_runtime_observations SET report=jsonb_set(report,'{status,profile_sha256}',to_jsonb($2::text)) WHERE operation_id=$1`, start.OperationID, f.owner.ProfileSHA256); e != nil {
		t.Fatal(e)
	}
	current, _ := collectionResumeAttempt(t, s, ctx, cert, start, "failed-current", nil)
	in := ordinaryRecoveryAdmissionFor(t, db, ctx, current)
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
	o, _, e := s.RequestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "recover", in)
	if e != nil {
		t.Fatal("recovery admission", e)
	}
	time.Sleep(time.Until(o.Command.NotBefore) + 10*time.Millisecond)
	q, _, e := s.PrepareOrdinaryResumeRecovery(ctx, cert, o.Command.OperationID, o.Command.SHA256())
	if e != nil {
		t.Fatal("recovery prepare", e)
	}
	p := hostruntime.OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: o.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("a", 32), InventorySHA256: strings.Repeat("b", 64), SourceEvidenceSHA256: strings.Repeat("c", 64), Executor: hostruntime.OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: o.Command.Prepared.BootID, Process: hostruntime.ProcessIdentity{PID: 300, StartTicks: 3000}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 9}, HelperSHA256: o.Command.RecoveryHelperSHA256, ObservedAt: q.IssuedAt}, PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	re := hostruntime.OrdinaryResumeRecoveryExecution{Command: o.Command, Preparation: p}
	rg, e := s.AuthorizeOrdinaryResumeRecovery(ctx, cert, re)
	if e != nil {
		t.Fatal("recovery authorize", e)
	}
	recovered := hostruntime.OrdinaryResumeRecoveryResult{Version: 1, Command: o.Command, Preparation: p, ExecutionSHA256: re.SHA256(), FenceSHA256: o.Command.FenceSHA256(), ProcessInventorySHA256: strings.Repeat("d", 64), ResourceInventorySHA256: strings.Repeat("e", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: rg.Payload.IssuedAt}
	if _, _, e = s.CompleteOrdinaryResumeRecovery(ctx, cert, recovered); e != nil {
		t.Fatal("recovery complete", e)
	}
	d, _, e := s.DisposeOrdinaryResume(ctx, "admin", execProject, current.MachineID, "dispose", o.Command.OperationID, in.RecoveryHelperSHA256)
	if e != nil {
		t.Fatal("disposal admission", e)
	}
	dq, _, e := s.PrepareOrdinaryResumeDisposal(ctx, cert, d.Command.OperationID, d.Command.SHA256())
	if e != nil {
		t.Fatal("disposal prepare", e)
	}
	executor := p.Executor
	executor.ObservedAt = dq.IssuedAt
	dp := hostruntime.OrdinaryResumeDisposalPreparation{Version: 1, CommandSHA256: d.Command.SHA256(), RequestSHA256: dq.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("b", 64), QuarantineSHA256: strings.Repeat("c", 64), Executor: executor, RootBytes: o.Command.Prepared.RootSize, DataBytes: o.Command.Prepared.DataSize, PreparedAt: dq.IssuedAt, ExpiresAt: dq.ExpiresAt}
	de := hostruntime.OrdinaryResumeDisposalExecution{Command: d.Command, Preparation: dp}
	dg, e := s.AuthorizeOrdinaryResumeDisposal(ctx, cert, de)
	if e != nil {
		t.Fatal("disposal authorize", e)
	}
	dr := hostruntime.OrdinaryResumeDisposalResult{Version: 1, Command: d.Command, Preparation: dp, ExecutionSHA256: de.SHA256(), TerminalFenceSHA256: o.Command.FenceSHA256(), QuarantineSHA256: dp.QuarantineSHA256, ObjectsRemoved: true, SourcePayloadPreserved: true, CheckpointPayloadPreserved: true, RemovedRootBytes: dp.RootBytes, RemovedDataBytes: dp.DataBytes, ReleasedCopyDiskMiB: d.CopyDiskMiB, CompletedAt: dg.Payload.IssuedAt}
	if _, _, e = s.CompleteOrdinaryResumeDisposal(ctx, cert, dr); e != nil {
		t.Fatal("disposal complete", e)
	}
	cleanup, _, e := s.CleanupOrdinaryResume(ctx, "admin", execProject, current.MachineID, "cleanup", d.Command.OperationID, in.RecoveryHelperSHA256)
	if e != nil {
		t.Fatal("cleanup admission", e)
	}
	cq, _, e := s.PrepareOrdinaryResumeCleanup(ctx, cert, cleanup.Command.OperationID, cleanup.Command.SHA256())
	if e != nil {
		t.Fatal("cleanup prepare", e)
	}
	cx := executor
	cx.HelperSHA256 = cleanup.Command.HelperSHA256
	cx.ObservedAt = cq.IssuedAt
	cp := hostruntime.OrdinaryResumeCleanupPreparation{Version: 1, CommandSHA256: cleanup.Command.SHA256(), RequestSHA256: cq.SHA256(), SessionID: strings.Repeat("bc", 16), PlanSHA256: strings.Repeat("d", 64), RemainingInventorySHA256: strings.Repeat("e", 64), Executor: cx, Amounts: cleanup.Amounts, PreparedAt: cq.IssuedAt, ExpiresAt: cq.ExpiresAt}
	ce := hostruntime.OrdinaryResumeCleanupExecution{Command: cleanup.Command, Preparation: cp}
	cg, e := s.AuthorizeOrdinaryResumeCleanup(ctx, cert, ce)
	if e != nil {
		t.Fatal("cleanup authorize", e)
	}
	f.result = hostruntime.OrdinaryResumeCleanupResult{Version: 1, Command: cleanup.Command, Preparation: cp, ExecutionSHA256: ce.SHA256(), PlanSHA256: cp.PlanSHA256, ChainSHA256: cleanup.Command.ChainSHA256, CheckpointArtifactsRemoved: true, SourceCopiesRemoved: true, OriginalOwnerRemoved: true, Removed: cleanup.Amounts, CompletedAt: cg.Payload.IssuedAt}
	f.graph = f.cleanedGraph(t)
	if beforeAccept != nil {
		beforeAccept(f)
	}
	if _, _, e = s.CompleteOrdinaryResumeCleanup(ctx, cert, f.result); e != nil {
		t.Fatal("cleanup complete", e)
	}
	var desired string
	var released bool
	if e = db.QueryRowContext(ctx, `SELECT m.desired_state,r.released_at IS NOT NULL FROM machines m JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1`, f.machine).Scan(&desired, &released); e != nil || desired != "deleted" || !released {
		t.Fatal("cleanup did not delete and release the machine", desired, released, e)
	}
	return f
}

// cleanedGraph registers the cleaned owner exactly as the reboot inventory
// records it.
func (f *rebootCleanedCP) cleanedGraph(t *testing.T) hostruntime.RecoveryGraph {
	t.Helper()
	g := f.input.Graph
	g.Nodes = append([]hostruntime.RecoveryGraphNode(nil), g.Nodes...)
	owner := f.owner.OwnerOperationID
	base := "fleet/" + owner + "/"
	var ownerRoute hostruntime.RecoveryFleetRoute
	for _, n := range g.Nodes {
		if n.Route != nil && n.Route.OperationID == owner {
			ownerRoute = *n.Route
		}
	}
	inode := uint64(100)
	add := func(n hostruntime.RecoveryGraphNode) {
		inode++
		n.OwnerOperationID = owner
		n.Identity = hostruntime.ObjectIdentity{Device: 1, Inode: inode}
		n.Mode, n.Links, n.Size = 0600, 1, 512
		if n.ContentSHA256 == "" {
			n.ContentSHA256 = strings.Repeat("d", 64)
		}
		g.Nodes = append(g.Nodes, n)
	}
	tx, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	rows, e := tx.QueryContext(f.ctx, `SELECT operation_id FROM machine_incarnations WHERE machine_id=$1 ORDER BY generation`, f.machine)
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
		if op == owner {
			continue
		}
		c, e := loadCommand(f.ctx, tx, f.start.NodeID, op)
		if e != nil {
			t.Fatal("incarnation command", op, e)
		}
		route := ownerRoute
		route.OperationID = op
		route.CommandSHA256 = c.SHA256()
		add(hostruntime.RecoveryGraphNode{Kind: "fleet", Route: &route, Path: "fleet/" + op + ".json"})
	}
	checkpoints, e := tx.QueryContext(f.ctx, `SELECT id,suspend_receipt FROM machine_checkpoints WHERE machine_id=$1 ORDER BY id`, f.machine)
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
		add(hostruntime.RecoveryGraphNode{Kind: "collection", Path: base + "checkpoint-artifacts/" + id + ".ordinary-collected.json", Manifest: &manifest})
	}
	checkpoints.Close()
	add(hostruntime.RecoveryGraphNode{Kind: "result", Path: hostruntime.RebootCleanedOwnerRecordPath(owner, f.result.Command.OperationID), ContentSHA256: rebootRecordSHA256(f.result)})
	f.graph = g
	return f.with(func(*hostruntime.RecoveryGraph) {})
}

func (f *rebootCleanedCP) closure(t *testing.T, id string) RebootOwnershipClosure {
	t.Helper()
	var raw []byte
	var closure RebootOwnershipClosure
	if e := f.db.QueryRowContext(f.ctx, `SELECT ownership_closure FROM node_recovery_registrations WHERE id=$1`, id).Scan(&raw); e != nil || json.Unmarshal(raw, &closure) != nil {
		t.Fatal("closure", e)
	}
	return closure
}

// TestRebootRegistrationAcceptsCleanedOrdinaryOwner drives the real
// registration path (RegisterRebootRoot -> validateRebootOwnership ->
// rebootCleanedOwner) over a root holding a cleaned ordinary owner and a live
// peer. Before acceptance the reserved owner's cleanup record refuses; after,
// the owner is storage-only (no reservation, never retirable) and each
// tampered fact refuses on its own, the untampered baseline registering both
// before and after the matrix.
func TestRebootRegistrationAcceptsCleanedOrdinaryOwner(t *testing.T) {
	f := newRebootCleanedCP(t, func(f *rebootCleanedCP) {
		if e := f.s.RegisterRebootRoot(f.ctx, "admin", f.reg(t, strings.Repeat("1", 32), f.graph)); !errors.Is(e, ErrConflict) {
			t.Fatal("cleanup record of a reserved owner registered before acceptance", e)
		}
	})
	s, ctx := f.s, f.ctx
	baseline := strings.Repeat("2", 32)
	f.register(t, f.reg(t, baseline, f.graph))
	closure := f.closure(t, baseline)
	binding := hostruntime.RebootCleanedOwnerBinding{OwnerOperationID: f.owner.OwnerOperationID, CleanupOperationID: f.result.Command.OperationID, ResultSHA256: f.result.SHA256(), RecordSHA256: rebootRecordSHA256(f.result)}
	if len(closure.Cleaned) != 1 || closure.Cleaned[0].Binding != binding || closure.Cleaned[0].MachineID != f.machine || len(closure.Reservations) != 1 || closure.Reservations[0].MachineID != f.peer.MachineID {
		t.Fatal("closure does not hold the cleaned owner as storage only", closure)
	}
	// A cleaned owner is never retired: it has no reservation to fence.
	if _, e := s.AdmitRebootRetirement(ctx, "operator", execProject, f.machine, baseline, "retire-cleaned", true); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("cleaned machine admitted to retirement", e)
	}
	var cleanupResult string
	if e := f.db.QueryRowContext(ctx, `SELECT result::text FROM checkpoint_ordinary_resume_cleanups WHERE operation_id=$1`, f.result.Command.OperationID).Scan(&cleanupResult); e != nil {
		t.Fatal(e)
	}
	substitute := f.result
	substitute.CompletedAt = substitute.CompletedAt.Add(time.Microsecond)
	if substitute.SHA256() == "" || substitute.SHA256() == f.result.SHA256() {
		t.Fatal("substitute cleanup receipt must be another self-valid receipt")
	}
	var holdReceipt string
	if e := f.db.QueryRowContext(ctx, `SELECT h.release_receipt::text FROM machine_checkpoint_reservations h JOIN machine_checkpoints c ON c.id=h.checkpoint_id WHERE c.machine_id=$1`, f.machine).Scan(&holdReceipt); e != nil {
		t.Fatal(e)
	}
	ghost := f.owner
	ghost.OwnerOperationID, ghost.MachineID = strings.Repeat("9", 32), strings.Repeat("8", 32)
	ghost.Directory.Path = f.input.Graph.FleetProfile.Workspace + "/fleet/" + ghost.OwnerOperationID
	ghost.Directory.Identity.Inode = 90
	ghost.RuntimeUID, ghost.RuntimeGID = 65540, 65540
	derived := f.input.Graph.FleetProfile
	derived.Workspace, derived.UID, derived.GID, derived.PersistentNetworkMode = ghost.Directory.Path, 65540, 65540, "isolated_no_nic"
	ghost.ProfileSHA256 = rebootTestHash(derived)
	ghost.RouteSHA256 = strings.Repeat("9", 64)
	machine := strings.ReplaceAll(f.machine, "'", "")
	var currentOperation string
	if e := f.db.QueryRowContext(ctx, `SELECT current_operation_id FROM machines WHERE id=$1`, f.machine).Scan(&currentOperation); e != nil || currentOperation == f.owner.OwnerOperationID {
		t.Fatal("cleaned machine current operation must be the failed resume", currentOperation, e)
	}
	for _, tc := range []struct {
		name            string
		graph           hostruntime.RecoveryGraph
		tamper, restore []string
	}{
		// Each of these violates exactly one rebootCleanedOwner fact that
		// no other check of the registration path reads.
		{name: "storage-receipt-recorded", graph: f.graph, tamper: []string{`UPDATE machine_reservations SET reboot_storage_release_receipt='{}'::jsonb WHERE machine_id='` + machine + `'`}, restore: []string{`UPDATE machine_reservations SET reboot_storage_release_receipt=NULL WHERE machine_id='` + machine + `'`}},
		{name: "current-operation-not-failed-resume", graph: f.graph, tamper: []string{`UPDATE machines SET current_operation_id=operation_id WHERE id='` + machine + `'`}, restore: []string{`UPDATE machines SET current_operation_id='` + currentOperation + `' WHERE id='` + machine + `'`}},
		{name: "machine-project-differs", graph: f.graph, tamper: []string{`UPDATE machines SET project_id='other-project' WHERE id='` + machine + `'`}, restore: []string{`UPDATE machines SET project_id='` + execProject + `' WHERE id='` + machine + `'`}},
		{name: "machine-reboot-fenced", graph: f.graph, tamper: []string{rebootCleanedFenceTamper(machine)}, restore: []string{`DELETE FROM machine_reboot_retirements WHERE operation_id=repeat('f',32)`}},
		{name: "receipt-missing", graph: f.with(func(g *hostruntime.RecoveryGraph) {
			for i, n := range g.Nodes {
				if n.Path == f.receiptPath() {
					g.Nodes = append(g.Nodes[:i], g.Nodes[i+1:]...)
					return
				}
			}
		})},
		{name: "receipt-digest-differs", graph: f.with(func(g *hostruntime.RecoveryGraph) {
			for i, n := range g.Nodes {
				if n.Path == f.receiptPath() {
					g.Nodes[i].ContentSHA256 = strings.Repeat("e", 64)
				}
			}
		})},
		{name: "receipt-kind-differs", graph: f.with(func(g *hostruntime.RecoveryGraph) {
			for i, n := range g.Nodes {
				if n.Path == f.receiptPath() {
					g.Nodes[i].Kind = "intent"
				}
			}
		})},
		{name: "unknown-owner", graph: f.with(func(g *hostruntime.RecoveryGraph) {
			var route hostruntime.RecoveryFleetRoute
			for _, n := range g.Nodes {
				if n.Route != nil && n.Route.OperationID == f.owner.OwnerOperationID {
					route = *n.Route
				}
			}
			route.Owner, route.OperationID, route.RuntimeUID, route.RuntimeGID = ghost.OwnerOperationID, ghost.OwnerOperationID, ghost.RuntimeUID, ghost.RuntimeGID
			g.Owners = append(g.Owners, ghost)
			g.Nodes = append(g.Nodes, hostruntime.RecoveryGraphNode{Kind: "fleet", OwnerOperationID: ghost.OwnerOperationID, Route: &route, Path: "fleet/" + ghost.OwnerOperationID + ".json", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 91}, Mode: 0600, Links: 1, Size: 300, ContentSHA256: ghost.RouteSHA256})
		})},
		{name: "live-owner-holds-cleanup-record", graph: f.with(func(g *hostruntime.RecoveryGraph) {
			g.Nodes = append(g.Nodes, hostruntime.RecoveryGraphNode{Kind: "result", OwnerOperationID: f.peer.OwnerOperationID, Path: hostruntime.RebootCleanedOwnerRecordPath(f.peer.OwnerOperationID, strings.Repeat("3c", 16)), Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 92}, Mode: 0600, Links: 1, Size: 512, ContentSHA256: strings.Repeat("d", 64)})
		})},
		{name: "cleanup-not-accepted", graph: f.graph, tamper: []string{`UPDATE checkpoint_ordinary_resume_cleanups SET result=NULL,completed_at=NULL WHERE operation_id='` + f.result.Command.OperationID + `'`}, restore: []string{`UPDATE checkpoint_ordinary_resume_cleanups SET result='` + strings.ReplaceAll(cleanupResult, "'", "''") + `'::jsonb,completed_at=clock_timestamp() WHERE operation_id='` + f.result.Command.OperationID + `'`}},
		{name: "cleanup-receipt-substituted", graph: f.graph, tamper: []string{`UPDATE checkpoint_ordinary_resume_cleanups SET result=` + sqlJSON(t, substitute) + ` WHERE operation_id='` + f.result.Command.OperationID + `'`}, restore: []string{`UPDATE checkpoint_ordinary_resume_cleanups SET result='` + strings.ReplaceAll(cleanupResult, "'", "''") + `'::jsonb WHERE operation_id='` + f.result.Command.OperationID + `'`}},
		{name: "other-node", graph: f.graph, tamper: []string{`UPDATE machine_reservations SET node_id='node-b' WHERE machine_id='` + machine + `'`}, restore: []string{`UPDATE machine_reservations SET node_id='node-a' WHERE machine_id='` + machine + `'`}},
		{name: "machine-not-deleted", graph: f.graph, tamper: []string{`UPDATE machines SET desired_state='running' WHERE id='` + machine + `'`}, restore: []string{`UPDATE machines SET desired_state='deleted' WHERE id='` + machine + `'`}},
		{name: "reservation-not-fully-released", graph: f.graph, tamper: []string{`UPDATE machine_reservations SET disk_released_at=NULL WHERE machine_id='` + machine + `'`}, restore: []string{`UPDATE machine_reservations SET disk_released_at=released_at WHERE machine_id='` + machine + `'`}},
		{name: "checkpoint-hold-unreleased", graph: f.graph, tamper: []string{`UPDATE machine_checkpoint_reservations SET released_at=NULL,release_receipt=NULL WHERE checkpoint_id IN (SELECT id FROM machine_checkpoints WHERE machine_id='` + machine + `')`}, restore: []string{`UPDATE machine_checkpoint_reservations SET released_at=clock_timestamp(),release_receipt='` + strings.ReplaceAll(holdReceipt, "'", "''") + `'::jsonb WHERE checkpoint_id IN (SELECT id FROM machine_checkpoints WHERE machine_id='` + machine + `')`}},
		{name: "old-generation-differs", graph: f.graph, tamper: []string{`UPDATE machine_incarnations SET node_generation_sha256=repeat('0',64) WHERE machine_id='` + machine + `'`}, restore: []string{`UPDATE machine_incarnations SET node_generation_sha256='` + f.input.Registration.OldGenerationSHA256 + `' WHERE machine_id='` + machine + `'`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.tamper) > 0 {
				f.tamper(t, tc.tamper...)
				defer f.tamper(t, tc.restore...)
			}
			// A refused registration stores nothing, so one id serves all.
			if e := s.RegisterRebootRoot(ctx, "admin", f.reg(t, strings.Repeat("4", 32), tc.graph)); !errors.Is(e, ErrConflict) {
				t.Fatal("tampered cleaned owner registered", e)
			}
		})
	}
	// Every refusal above was caused by its own tamper alone.
	f.register(t, f.reg(t, strings.Repeat("5", 32), f.graph))
}

func addStorageOnlyViewer(t *testing.T, f *rebootCollectionCP) {
	t.Helper()
	if _, err := f.db.ExecContext(f.ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'viewer','viewer')`, execProject); err != nil {
		t.Fatal(err)
	}
}

// A storage-only collection has a distinct operation from its completed
// cleanup or deletion. A live peer shares the root and project, but cannot
// stand in for the collected machine in a status read.
func storageOnlyStatusCheck(t *testing.T, f *rebootCollectionCP, machine, peer, prior, operation string) func(string) {
	t.Helper()
	return func(want string) {
		t.Helper()
		got, err := f.s.RebootCollectionStatus(f.ctx, "viewer", execProject, machine, operation)
		if err != nil || got != (RebootCollectionStatus{ProjectID: execProject, MachineID: machine, OperationID: operation, Status: want}) {
			t.Fatalf("collection status = %+v, %v, want %s", got, err, want)
		}
		for _, scope := range [][2]string{{machine, prior}, {peer, operation}} {
			out, err := f.s.RebootCollectionStatus(f.ctx, "viewer", execProject, scope[0], scope[1])
			if !errors.Is(err, ErrUnauthorized) || out != (RebootCollectionStatus{}) {
				t.Fatalf("mismatched machine or operation %v returned %+v, %v", scope, out, err)
			}
		}
	}
}

// TestRebootCleanedOwnerCollectionReleasesNothing drives version 2 typed
// collection of a cleaned owner through the real CP paths: admission binds
// the accepted cleanup and no hold, every grant and the completion recheck
// that binding (revert-sensitive at both call sites), the receipt is recorded
// once and releases nothing, a stale graph still showing the collected owner
// is refused, and the live peer is then retired from a fresh registration.
func TestRebootCleanedOwnerCollectionReleasesNothing(t *testing.T) {
	f := newRebootCleanedCP(t, nil)
	addStorageOnlyViewer(t, f.rebootCollectionCP)
	s, ctx, cert := f.s, f.ctx, f.cert
	next := f.fresh(t, strings.Repeat("c", 32), f.graph, 10*time.Minute)
	id := next.Registration.RegistrationID
	// The migration admits a cleaned-owner row only for an accepted cleanup
	// of that machine, and exactly one authority per row.
	for name, insert := range map[string]string{
		"peer-machine": `INSERT INTO machine_reboot_collections(operation_id,cleanup_operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,command_sha256,command) VALUES($1,$2,$3,'node-a',$4,$5,'operator','direct',repeat('a',64),'{}')`,
		"no-authority": `INSERT INTO machine_reboot_collections(operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,command_sha256,command) VALUES($1,$3,'node-a',$4,$5,'operator','direct',repeat('a',64),'{}') RETURNING $2::text IS NOT NULL`,
	} {
		tx, e := f.db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		target := f.peer.MachineID
		if name == "no-authority" {
			target = f.machine
		}
		_, e = tx.ExecContext(ctx, insert, strings.Repeat("6", 32), f.result.Command.OperationID, id, target, execProject)
		tx.Rollback()
		var pg *pgconn.PgError
		if !errors.As(e, &pg) || pg.Code != "23514" {
			t.Fatal("direct cleaned collection row not refused", name, e)
		}
	}
	// The same trigger refuses the cleaned machine's own accepted cleanup
	// once the machine is not fully released or was ever reboot-fenced.
	cleaned := strings.ReplaceAll(f.machine, "'", "")
	for _, tc := range []struct{ name, tamper, restore string }{
		{"reservation-not-released", `UPDATE machine_reservations SET disk_released_at=NULL WHERE machine_id='` + cleaned + `'`, `UPDATE machine_reservations SET disk_released_at=released_at WHERE machine_id='` + cleaned + `'`},
		{"machine-reboot-fenced", rebootCleanedFenceTamper(cleaned), `DELETE FROM machine_reboot_retirements WHERE operation_id=repeat('f',32)`},
	} {
		f.tamper(t, tc.tamper)
		tx, e := f.db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		_, e = tx.ExecContext(ctx, `INSERT INTO machine_reboot_collections(operation_id,cleanup_operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,command_sha256,command) VALUES($1,$2,$3,'node-a',$4,$5,'operator','direct',repeat('a',64),'{}')`, strings.Repeat("6", 32), f.result.Command.OperationID, id, f.machine, execProject)
		tx.Rollback()
		f.tamper(t, tc.restore)
		var pg *pgconn.PgError
		if !errors.As(e, &pg) || pg.Code != "23514" {
			t.Fatal("direct cleaned collection row not refused", tc.name, e)
		}
	}
	before := projectUsage(t, f.rebootCollectionCP)
	held := f.cleanedHolds(t)
	if _, e := s.AdmitRebootCollection(ctx, "viewer", execProject, f.machine, id, "collect-cleaned", true); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer admitted cleaned collection", e)
	}
	// Only the failed resume's own (never finalized) operation is ignored:
	// any other unfinished operation on the machine still refuses.
	stray := strings.Repeat("7d", 16)
	execAll(t, f.db, ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES('`+stray+`','`+execProject+`','machine.stop','stray',decode(repeat('a',64),'hex'),jsonb_build_object('machine_id','`+strings.ReplaceAll(f.machine, "'", "")+`'),'pending')`)
	if _, e := s.AdmitRebootCollection(ctx, "operator", execProject, f.machine, id, "collect-stray", true); !errors.Is(e, ErrConflict) {
		t.Fatal("cleaned collection admitted beside another pending operation", e)
	}
	execAll(t, f.db, ctx, `UPDATE operations SET status='succeeded' WHERE id='`+stray+`'`)
	command, e := s.AdmitRebootCollection(ctx, "operator", execProject, f.machine, id, "collect-cleaned", true)
	if e != nil {
		t.Fatal("cleaned collection admission", e)
	}
	checkStatus := storageOnlyStatusCheck(t, f.rebootCollectionCP, f.machine, f.peer.MachineID, f.result.Command.OperationID, command.OperationID)
	checkStatus("running")
	binding := hostruntime.RebootCleanedOwnerBinding{OwnerOperationID: f.owner.OwnerOperationID, CleanupOperationID: f.result.Command.OperationID, ResultSHA256: f.result.SHA256(), RecordSHA256: rebootRecordSHA256(f.result)}
	if command.Version != 2 || command.CleanedOwner == nil || *command.CleanedOwner != binding || command.RetirementOperationID != "" || command.Reservations.MachineDiskMiB != 0 || len(command.Reservations.Checkpoints) != 0 || len(command.Reservations.ResumeCopies) != 0 || len(command.SelectedOwnerIDs) != 1 || command.SelectedOwnerIDs[0] != f.owner.OwnerOperationID {
		t.Fatal("cleaned collection does not bind the accepted cleanup alone", command)
	}
	replay, e := s.AdmitRebootCollection(ctx, "operator", execProject, f.machine, id, "collect-cleaned", true)
	if e != nil || replay.SHA256For(next.Graph) != command.SHA256For(next.Graph) {
		t.Fatal("unstable cleaned admission replay", e)
	}
	wantOperatorAdmissions(t, ctx, f.db, "machine.reboot.collect", "operator", false)
	if _, e = s.AdmitRebootCollection(ctx, "operator", execProject, f.machine, id, "second", true); !errors.Is(e, ErrConflict) {
		t.Fatal("second collection of one cleaned machine", e)
	}
	var retirement, cleanupOp string
	if e = f.db.QueryRowContext(ctx, `SELECT COALESCE(retirement_operation_id,''),cleanup_operation_id FROM machine_reboot_collections WHERE operation_id=$1`, command.OperationID).Scan(&retirement, &cleanupOp); e != nil || retirement != "" || cleanupOp != f.result.Command.OperationID {
		t.Fatal("cleaned collection row authority", retirement, cleanupOp, e)
	}
	current := rebootObservation(f.input.Registration.CurrentGeneration)
	if _, e = s.AuthorizeRebootCollection(ctx, cert, command.OperationID, rebootObservation(f.input.Registration.OldGeneration)); !errors.Is(e, ErrConflict) {
		t.Fatal("old boot authorized", e)
	}
	var cleanupResult string
	if e = f.db.QueryRowContext(ctx, `SELECT result::text FROM checkpoint_ordinary_resume_cleanups WHERE operation_id=$1`, f.result.Command.OperationID).Scan(&cleanupResult); e != nil {
		t.Fatal(e)
	}
	substitute := f.result
	substitute.CompletedAt = substitute.CompletedAt.Add(time.Microsecond)
	swap := `UPDATE checkpoint_ordinary_resume_cleanups SET result=` + sqlJSON(t, substitute) + ` WHERE operation_id='` + f.result.Command.OperationID + `'`
	restore := `UPDATE checkpoint_ordinary_resume_cleanups SET result='` + strings.ReplaceAll(cleanupResult, "'", "''") + `'::jsonb WHERE operation_id='` + f.result.Command.OperationID + `'`
	f.tamper(t, swap)
	if _, e = s.AuthorizeRebootCollection(ctx, cert, command.OperationID, current); !errors.Is(e, ErrConflict) {
		t.Fatal("grant issued over a substituted cleanup receipt", e)
	}
	f.tamper(t, restore)
	// Every grant rechecks the cleaned preconditions on its own: each fact
	// below is read at grant time only by rebootCleanedCollectionPreconditions
	// (registration is not re-validated by a grant).
	cleanedMachine := strings.ReplaceAll(f.machine, "'", "")
	var holdReceipt, holdReleased string
	if e = f.db.QueryRowContext(ctx, `SELECT h.release_receipt::text,h.released_at::text FROM machine_checkpoint_reservations h JOIN machine_checkpoints c ON c.id=h.checkpoint_id WHERE c.machine_id=$1`, f.machine).Scan(&holdReceipt, &holdReleased); e != nil {
		t.Fatal(e)
	}
	stray = strings.Repeat("7e", 16)
	for _, tc := range []struct{ name, tamper, restore string }{
		{"storage-receipt-recorded", `UPDATE machine_reservations SET reboot_storage_release_receipt='{}'::jsonb WHERE machine_id='` + cleanedMachine + `'`, `UPDATE machine_reservations SET reboot_storage_release_receipt=NULL WHERE machine_id='` + cleanedMachine + `'`},
		{"machine-reboot-fenced", rebootCleanedFenceTamper(cleanedMachine), `DELETE FROM machine_reboot_retirements WHERE operation_id=repeat('f',32)`},
		{"checkpoint-hold-unreleased", `UPDATE machine_checkpoint_reservations SET released_at=NULL,release_receipt=NULL WHERE checkpoint_id IN (SELECT id FROM machine_checkpoints WHERE machine_id='` + cleanedMachine + `')`, `UPDATE machine_checkpoint_reservations SET released_at='` + holdReleased + `'::timestamptz,release_receipt='` + strings.ReplaceAll(holdReceipt, "'", "''") + `'::jsonb WHERE checkpoint_id IN (SELECT id FROM machine_checkpoints WHERE machine_id='` + cleanedMachine + `')`},
		{"other-pending-operation", `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES('` + stray + `','` + execProject + `','machine.stop','stray-grant',decode(repeat('a',64),'hex'),jsonb_build_object('machine_id','` + cleanedMachine + `'),'pending')`, `UPDATE operations SET status='succeeded' WHERE id='` + stray + `'`},
	} {
		f.tamper(t, tc.tamper)
		_, e = s.AuthorizeRebootCollection(ctx, cert, command.OperationID, current)
		f.tamper(t, tc.restore)
		if !errors.Is(e, ErrConflict) {
			t.Fatal("cleaned collection grant issued despite", tc.name, e)
		}
	}
	execution, e := s.AuthorizeRebootCollection(ctx, cert, command.OperationID, current)
	if e != nil || !execution.Valid() || execution.Command.Version != 2 {
		t.Fatal("cleaned collection grant", e)
	}
	receipt := collectionReceipt(command, next.Graph, f.input.Registration.CurrentGeneration)
	forged := receipt
	forged.Resources = append(append([]hostruntime.RebootCollectionResource(nil), receipt.Resources...), hostruntime.RebootCollectionResource{Path: "fleet/" + f.peer.OwnerOperationID + "/zz-peer", Type: "file", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 4243}, Mode: 0600, Links: 1, Size: 1, ContentSHA256: strings.Repeat("1", 64)})
	if e = s.CompleteRebootCollection(ctx, cert, command.OperationID, forged); !errors.Is(e, ErrConflict) {
		t.Fatal("receipt removing a peer object accepted", e)
	}
	machine := strings.ReplaceAll(f.machine, "'", "")
	f.tamper(t, `UPDATE machines SET desired_state='running' WHERE id='`+machine+`'`)
	if e = s.CompleteRebootCollection(ctx, cert, command.OperationID, receipt); !errors.Is(e, ErrConflict) {
		t.Fatal("completion accepted for a machine no longer cleaned", e)
	}
	f.tamper(t, `UPDATE machines SET desired_state='deleted' WHERE id='`+machine+`'`)
	checkStatus("running")
	if e = s.CompleteRebootCollection(ctx, cert, command.OperationID, receipt); e != nil {
		t.Fatal("cleaned collection completion", e)
	}
	checkStatus("succeeded")
	if e = s.CompleteRebootCollection(ctx, cert, command.OperationID, receipt); e != nil {
		t.Fatal("exact replay", e)
	}
	later := receipt
	later.CompletedAt = later.CompletedAt.Add(time.Second)
	if e = s.CompleteRebootCollection(ctx, cert, command.OperationID, later); !errors.Is(e, ErrConflict) {
		t.Fatal("second receipt accepted", e)
	}
	checkStatus("succeeded")
	if after := projectUsage(t, f.rebootCollectionCP); after != before {
		t.Fatal("cleaned collection changed accounting", before, after)
	}
	if f.cleanedHolds(t) != held {
		t.Fatal("cleaned collection touched a hold")
	}
	var status, observed string
	if e = f.db.QueryRowContext(ctx, `SELECT status,observed_state::text FROM operations WHERE id=$1`, command.OperationID).Scan(&status, &observed); e != nil || status != "succeeded" || !strings.Contains(observed, "reboot_cleaned_owner_collection") {
		t.Fatal("cleaned collection operation", status, observed, e)
	}
	if stored, e := s.RebootCollectionReceipt(ctx, cert, command.OperationID); e != nil || stored.CommandSHA256 != receipt.CommandSHA256 {
		t.Fatal("cleaned collection receipt lookup", e)
	}
	// The directory is gone: a graph still showing the owner is stale.
	if e = s.RegisterRebootRoot(ctx, "admin", f.reg(t, strings.Repeat("d", 32), f.graph)); !errors.Is(e, ErrConflict) {
		t.Fatal("collected cleaned owner registered again", e)
	}
	// The peer is unaffected: a fresh registration of the remaining root
	// admits its retirement.
	peerOnly := f.with(func(g *hostruntime.RecoveryGraph) {
		var owners []hostruntime.RecoveryOwnerProfile
		for _, o := range g.Owners {
			if o.OwnerOperationID != f.owner.OwnerOperationID {
				owners = append(owners, o)
			}
		}
		var nodes []hostruntime.RecoveryGraphNode
		for _, n := range g.Nodes {
			if n.OwnerOperationID != f.owner.OwnerOperationID {
				nodes = append(nodes, n)
			}
		}
		g.Owners, g.Nodes = owners, nodes
	})
	remaining := f.reg(t, strings.Repeat("e", 32), peerOnly)
	f.register(t, remaining)
	if _, e = s.AdmitRebootRetirement(ctx, "operator", execProject, f.peer.MachineID, remaining.Registration.RegistrationID, "retire-peer", true); e != nil {
		t.Fatal("peer retirement after cleaned collection", e)
	}
}

func (f *rebootCleanedCP) cleanedHolds(t *testing.T) string {
	t.Helper()
	var raw string
	if e := f.db.QueryRowContext(f.ctx, `SELECT jsonb_build_object('machine',(SELECT to_jsonb(m)-'observed_revision'-'observed_at' FROM machines m WHERE id=$1),'reservation',(SELECT to_jsonb(r) FROM machine_reservations r WHERE machine_id=$1),'checkpoints',(SELECT jsonb_agg(to_jsonb(x) ORDER BY checkpoint_id) FROM machine_checkpoint_reservations x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1),'copies',(SELECT jsonb_agg(to_jsonb(x) ORDER BY resume_operation_id) FROM machine_reboot_collection_copy_releases x))::text`, f.machine).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	return raw
}

// rebootCleanedFenceTamper records a (fabricated) completed reboot
// retirement of machine, so the machine counts as reboot-fenced while no
// unfinished retirement makes it busy: only the fence checks read it. Only
// for tamper(), which disables triggers and foreign keys; undone by deleting
// operation ff..ff.
func rebootCleanedFenceTamper(machine string) string {
	return `INSERT INTO machine_reboot_retirements(operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,fence_epoch,fence_sha256,fence,command,result,completed_at) VALUES(repeat('f',32),repeat('f',32),'node-a','` + machine + `','` + execProject + `','admin','tamper-fence',987654,repeat('a',64),'{}','{}','{}',clock_timestamp())`
}
