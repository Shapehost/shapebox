//go:build integration

package machines

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// rebootDeletedCP is a reboot registration fixture whose root holds a deleted
// owner next to a live peer. The deleted machine went through the real
// control-plane paths: create, (optionally) stop and restart, a stopped
// report, Delete, AuthorizeDelete and CompleteDelete. The registered graph is
// the one the reboot inventory records for that owner: its routes and the
// byte-equal delete intent and receipt (CKP-99, CKP-06 D1).
type rebootDeletedCP struct {
	*rebootCollectionCP
	owner    hostruntime.RecoveryOwnerProfile
	peer     hostruntime.RecoveryOwnerProfile
	machine  string
	head     Command
	deletion Deletion
	receipt  hostruntime.DeleteReceipt
	graph    hostruntime.RecoveryGraph
}

func (f *rebootDeletedCP) path(phase string) string {
	return hostruntime.RebootDeletedOwnerRecordPath(f.owner.OwnerOperationID, f.head.OperationID, phase)
}

func (f *rebootDeletedCP) digest() string {
	raw, _ := json.Marshal(f.receipt)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (f *rebootDeletedCP) binding() hostruntime.RebootDeletedOwnerBinding {
	return hostruntime.RebootDeletedOwnerBinding{OwnerOperationID: f.owner.OwnerOperationID, HeadOperationID: f.head.OperationID, DeleteOperationID: f.deletion.OperationID, CommandSHA256: f.head.SHA256(), ReceiptSHA256: f.digest()}
}

func (f *rebootDeletedCP) reg(t *testing.T, id string, g hostruntime.RecoveryGraph) RebootRegistration {
	t.Helper()
	r := f.input.Registration
	r.RegistrationID = id
	r.GraphSHA256 = g.SHA256()
	r.IssuedAt = time.Now().UTC()
	r.ExpiresAt = r.IssuedAt.Add(10 * time.Minute)
	if !r.ValidFor(g) {
		t.Fatal("deleted registration fixture invalid")
	}
	return RebootRegistration{Registration: r, Graph: g}
}

func (f *rebootDeletedCP) with(change func(*hostruntime.RecoveryGraph)) hostruntime.RecoveryGraph {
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

// tamper changes rows with user triggers and foreign keys off.
func (f *rebootDeletedCP) tamper(t *testing.T, statements ...string) {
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

// newRebootDeletedCP drives the deleted machine through the real paths. With
// restart, the machine is stopped and restarted first, so the delete is keyed
// by the restart (head != owner). beforeComplete, when set, runs once the
// delete is authorized but before the control plane completes it.
func newRebootDeletedCP(t *testing.T, restart bool, beforeComplete func(*rebootDeletedCP)) *rebootDeletedCP {
	t.Helper()
	return newRebootDeletedCPWith(t, restart, nil, beforeComplete)
}

// newRebootDeletedCPWith also runs running, when set, while the head still
// runs, before its stop (CKP-06 D2: guest exec retention and guest files are
// admitted only for a running machine).
func newRebootDeletedCPWith(t *testing.T, restart bool, running, beforeComplete func(*rebootDeletedCP)) *rebootDeletedCP {
	t.Helper()
	s, db, ctx, cert, start, input := rebootCPFixture(t, true)
	f := &rebootDeletedCP{rebootCollectionCP: &rebootCollectionCP{s: s, db: db, ctx: ctx, cert: cert, start: start, input: input}, machine: start.MachineID, head: start}
	for _, o := range input.Graph.Owners {
		if o.MachineID == start.MachineID {
			f.owner = o
		} else {
			f.peer = o
		}
	}
	// stoppedReport derives the stop of c from its last applied report, as
	// the lifecycle tests do, with the owner's profile digest (the delete
	// receipt and the graph owner carry it).
	stoppedReport := func(c Command, key string) RuntimeObservation {
		if _, e := db.ExecContext(ctx, `UPDATE machine_runtime_observations SET report=jsonb_set(report,'{status,profile_sha256}',to_jsonb($2::text)) WHERE operation_id=$1`, c.OperationID, f.owner.ProfileSHA256); e != nil {
			t.Fatal(e)
		}
		var raw []byte
		var r RuntimeObservation
		if e := db.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE operation_id=$1 ORDER BY applied_revision DESC LIMIT 1`, c.OperationID).Scan(&raw); e != nil || json.Unmarshal(raw, &r) != nil {
			t.Fatal("running report", e)
		}
		r.ReportKey = strings.Repeat(key, 32)
		r.Status.State = "stopped"
		end := time.Now().UTC()
		r.Status.StoppedAt = &end
		r.Status.Evidence.CleanupVerified = true
		r.ObservedAt = end
		return r
	}
	if restart {
		stop, _, e := s.Stop(ctx, "operator", execProject, f.machine, "d1-stop")
		if e != nil {
			t.Fatal("stop", e)
		}
		stopped := stoppedReport(start, "4")
		if _, _, e = s.ObserveRuntime(ctx, cert, stopped); e != nil {
			t.Fatal(e)
		}
		if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: start.SHA256(), Status: stopped.Status}); e != nil {
			t.Fatal("complete stop", e)
		}
		if _, _, e = s.Start(ctx, "operator", execProject, f.machine, "d1-start"); e != nil {
			t.Fatal("restart", e)
		}
		next, e := s.NextCommand(ctx, cert)
		if e != nil || next == nil || next.MachineID != f.machine {
			t.Fatal("restart command", next, e)
		}
		if _, e = s.AckCommand(ctx, cert, next.OperationID, next.SHA256()); e != nil {
			t.Fatal(e)
		}
		if _, _, e = s.ObserveRuntime(ctx, cert, runtimeReport(*next, "running", true)); e != nil {
			t.Fatal(e)
		}
		f.head = *next
	}
	if running != nil {
		running(f)
	}
	if _, _, e := s.ObserveRuntime(ctx, cert, stoppedReport(f.head, "5")); e != nil {
		t.Fatal("stopped report", e)
	}
	d, _, e := s.Delete(ctx, "operator", execProject, f.machine, "d1-delete")
	if e != nil || d.CreateOperationID != f.head.OperationID {
		t.Fatal("delete admission", d, e)
	}
	f.deletion = d
	if _, e = s.AuthorizeDelete(ctx, cert, f.head.OperationID, f.head.SHA256()); e != nil {
		t.Fatal("delete authorization", e)
	}
	f.receipt = hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: f.head.OperationID, CommandSHA256: f.head.SHA256(), DeleteOperationID: d.OperationID, ProfileSHA256: f.owner.ProfileSHA256, DeletedAt: time.Now().UTC(), RuntimeStopped: true, DisksRemoved: true}
	f.graph = f.deletedGraph(t)
	if beforeComplete != nil {
		beforeComplete(f)
	}
	if _, _, e = s.CompleteDelete(ctx, cert, f.receipt); e != nil {
		t.Fatal("delete completion", e)
	}
	return f
}

// deletedGraph registers the deleted owner exactly as the reboot inventory
// records it: its restart route, if any, and the delete pair.
func (f *rebootDeletedCP) deletedGraph(t *testing.T) hostruntime.RecoveryGraph {
	t.Helper()
	g := f.input.Graph
	g.Nodes = append([]hostruntime.RecoveryGraphNode(nil), g.Nodes...)
	owner := f.owner.OwnerOperationID
	var ownerRoute hostruntime.RecoveryFleetRoute
	for _, n := range g.Nodes {
		if n.Route != nil && n.Route.OperationID == owner {
			ownerRoute = *n.Route
		}
	}
	if f.head.OperationID != owner {
		route := ownerRoute
		route.OperationID = f.head.OperationID
		route.CommandSHA256 = f.head.SHA256()
		g.Nodes = append(g.Nodes, hostruntime.RecoveryGraphNode{Kind: "fleet", OwnerOperationID: owner, Route: &route, Path: "fleet/" + f.head.OperationID + ".json", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 120}, Mode: 0600, Links: 1, Size: 300, ContentSHA256: strings.Repeat("7", 64)})
	}
	raw, _ := json.Marshal(f.receipt)
	for i, phase := range []string{"intent", "receipt"} {
		kind := map[string]string{"intent": "intent", "receipt": "result"}[phase]
		g.Nodes = append(g.Nodes, hostruntime.RecoveryGraphNode{Kind: kind, OwnerOperationID: owner, Path: f.path(phase), Identity: hostruntime.ObjectIdentity{Device: 1, Inode: uint64(130 + i)}, Mode: 0600, Links: 1, Size: int64(len(raw)), ContentSHA256: f.digest()})
	}
	f.graph = g
	return f.with(func(*hostruntime.RecoveryGraph) {})
}

func (f *rebootDeletedCP) closure(t *testing.T, id string) RebootOwnershipClosure {
	t.Helper()
	var raw []byte
	var closure RebootOwnershipClosure
	if e := f.db.QueryRowContext(f.ctx, `SELECT ownership_closure FROM node_recovery_registrations WHERE id=$1`, id).Scan(&raw); e != nil || json.Unmarshal(raw, &closure) != nil {
		t.Fatal("closure", e)
	}
	return closure
}

func deletedRefusalReason(e error) string {
	var refusal *RebootDeletedOwnerRefusal
	if errors.As(e, &refusal) {
		return refusal.Reason
	}
	return ""
}

// TestRebootRegistrationAcceptsDeletedOwner drives the real registration path
// over a root holding a deleted owner and a live peer, for a delete keyed by
// the owner and by a restart. Before completion the reserved owner's delete
// records refuse deletion_pending; after, the owner is storage only (no
// reservation, never retirable), independent of disk_released_at (CKP-38),
// and each tampered fact refuses on its own, the untampered baseline
// registering before and after the matrix.
func TestRebootRegistrationAcceptsDeletedOwner(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(map[bool]string{false: "head-is-owner", true: "head-is-restart"}[restart], func(t *testing.T) {
			f := newRebootDeletedCP(t, restart, func(f *rebootDeletedCP) {
				e := f.s.RegisterRebootRoot(f.ctx, "admin", f.reg(t, strings.Repeat("1", 32), f.graph))
				if !errors.Is(e, ErrConflict) || deletedRefusalReason(e) != RebootRefusalDeletionPending {
					t.Fatal("delete records of a reserved owner registered before completion", e)
				}
			})
			testDeletedOwnerRegistration(t, f)
		})
	}
}

func testDeletedOwnerRegistration(t *testing.T, f *rebootDeletedCP) {
	s, ctx := f.s, f.ctx
	baseline := strings.Repeat("2", 32)
	f.register(t, f.reg(t, baseline, f.graph))
	closure := f.closure(t, baseline)
	if len(closure.Deleted) != 1 || closure.Deleted[0].Binding != f.binding() || closure.Deleted[0].MachineID != f.machine || closure.Deleted[0].ProjectID != execProject || closure.Deleted[0].NodeID != f.start.NodeID || len(closure.Cleaned) != 0 || len(closure.Reservations) != 1 || closure.Reservations[0].MachineID != f.peer.MachineID || closure.Version != 1 {
		t.Fatal("closure does not hold the deleted owner as storage only", closure)
	}
	if _, e := s.AdmitRebootRetirement(ctx, "operator", execProject, f.machine, baseline, "retire-deleted", true); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("deleted machine admitted to retirement", e)
	}
	machine := f.machine
	deletion := f.deletion.OperationID
	var runtimeReceipt string
	if e := f.db.QueryRowContext(ctx, `SELECT runtime_receipt::text FROM machine_deletions WHERE machine_id=$1`, machine).Scan(&runtimeReceipt); e != nil {
		t.Fatal(e)
	}
	restoreReceipt := `UPDATE machine_deletions SET runtime_receipt='` + strings.ReplaceAll(runtimeReceipt, "'", "''") + `'::jsonb,receipt_sha256=decode('` + f.digest() + `','hex') WHERE machine_id='` + machine + `'`
	substitute := f.receipt
	substitute.DeletedAt = substitute.DeletedAt.Add(time.Microsecond)
	// A self-consistent receipt naming another profile: stored digest and
	// graph both follow it, so only the profile comparison refuses.
	profiled := f.receipt
	profiled.ProfileSHA256 = strings.Repeat("e", 64)
	profiledRaw, _ := json.Marshal(profiled)
	profiledSum := sha256.Sum256(profiledRaw)
	profiledDigest := hex.EncodeToString(profiledSum[:])
	digestGraph := func(digest string) hostruntime.RecoveryGraph {
		return f.with(func(g *hostruntime.RecoveryGraph) {
			for i, n := range g.Nodes {
				if n.Path == f.path("intent") || n.Path == f.path("receipt") {
					g.Nodes[i].ContentSHA256 = digest
				}
			}
		})
	}
	drop := func(path string) hostruntime.RecoveryGraph {
		return f.with(func(g *hostruntime.RecoveryGraph) {
			for i, n := range g.Nodes {
				if n.Path == path {
					g.Nodes = append(g.Nodes[:i], g.Nodes[i+1:]...)
					return
				}
			}
		})
	}
	extra := func(owner, path, kind string) hostruntime.RecoveryGraph {
		return f.with(func(g *hostruntime.RecoveryGraph) {
			g.Nodes = append(g.Nodes, hostruntime.RecoveryGraphNode{Kind: kind, OwnerOperationID: owner, Path: path, Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 140}, Mode: 0600, Links: 1, Size: 512, ContentSHA256: f.digest()})
		})
	}
	type tamperCase struct {
		name            string
		graph           hostruntime.RecoveryGraph
		tamper, restore []string
		reason          string
	}
	payload := func(set string) string {
		return `UPDATE outbox_events SET payload=jsonb_set(payload,` + set + `) WHERE operation_id='` + f.head.OperationID + `' AND event_type='operation.requested' AND operation_revision=0`
	}
	consistent := func(name string, change func(*hostruntime.DeleteReceipt)) tamperCase {
		r := f.receipt
		change(&r)
		raw, _ := json.Marshal(r)
		sum := sha256.Sum256(raw)
		digest := hex.EncodeToString(sum[:])
		return tamperCase{name: name, graph: digestGraph(digest), tamper: []string{`UPDATE machine_deletions SET runtime_receipt=` + sqlJSON(t, r) + `,receipt_sha256=decode('` + digest + `','hex') WHERE machine_id='` + machine + `'`}, restore: []string{restoreReceipt}, reason: RebootRefusalDeletionReceiptMismatch}
	}
	cases := []tamperCase{
		{name: "deletion-not-completed", graph: f.graph, tamper: []string{`UPDATE machine_deletions SET completed_at=NULL,receipt_sha256=NULL,runtime_receipt=NULL,completion=NULL WHERE machine_id='` + machine + `'`}, restore: []string{`UPDATE machine_deletions SET completed_at=clock_timestamp(),completion='{}',runtime_receipt='` + strings.ReplaceAll(runtimeReceipt, "'", "''") + `'::jsonb,receipt_sha256=decode('` + f.digest() + `','hex') WHERE machine_id='` + machine + `'`}, reason: RebootRefusalDeletionPending},
		{name: "machine-not-deleted", graph: f.graph, tamper: []string{`UPDATE machines SET observed_state='stopped' WHERE id='` + machine + `'`}, restore: []string{`UPDATE machines SET observed_state='deleted' WHERE id='` + machine + `'`}, reason: RebootRefusalDeletionPending},
		{name: "compute-not-released", graph: f.graph, tamper: []string{`UPDATE machine_reservations SET compute_released_at=NULL WHERE machine_id='` + machine + `'`}, restore: []string{`UPDATE machine_reservations SET compute_released_at=released_at WHERE machine_id='` + machine + `'`}, reason: RebootRefusalDeletionPending},
		{name: "reservation-held", graph: f.graph, tamper: []string{`UPDATE machine_reservations SET released_at=NULL WHERE machine_id='` + machine + `'`}, restore: []string{`UPDATE machine_reservations SET released_at=compute_released_at WHERE machine_id='` + machine + `'`}, reason: RebootRefusalDeletionPending},
		{name: "receipt-digest-off-by-one-byte", graph: f.graph, tamper: []string{`UPDATE machine_deletions SET receipt_sha256=set_byte(receipt_sha256,0,(get_byte(receipt_sha256,0)+1)%256) WHERE machine_id='` + machine + `'`}, restore: []string{restoreReceipt}, reason: RebootRefusalDeletionReceiptMismatch},
		{name: "runtime-receipt-substituted", graph: f.graph, tamper: []string{`UPDATE machine_deletions SET runtime_receipt=` + sqlJSON(t, substitute) + ` WHERE machine_id='` + machine + `'`}, restore: []string{restoreReceipt}, reason: RebootRefusalDeletionReceiptMismatch},
		{name: "runtime-receipt-unknown-field", graph: f.graph, tamper: []string{`UPDATE machine_deletions SET runtime_receipt=runtime_receipt||'{"extra":1}'::jsonb WHERE machine_id='` + machine + `'`}, restore: []string{restoreReceipt}, reason: RebootRefusalDeletionReceiptMismatch},
		{name: "runtime-receipt-other-head", graph: f.graph, tamper: []string{`UPDATE machine_deletions SET runtime_receipt=jsonb_set(runtime_receipt,'{original_operation_id}','"` + strings.Repeat("9", 32) + `"') WHERE machine_id='` + machine + `'`}, restore: []string{restoreReceipt}, reason: RebootRefusalDeletionReceiptMismatch},
		{name: "runtime-receipt-other-delete", graph: f.graph, tamper: []string{`UPDATE machine_deletions SET runtime_receipt=jsonb_set(runtime_receipt,'{delete_operation_id}','"` + strings.Repeat("9", 32) + `"') WHERE machine_id='` + machine + `'`}, restore: []string{restoreReceipt}, reason: RebootRefusalDeletionReceiptMismatch},
		{name: "runtime-receipt-other-command", graph: f.graph, tamper: []string{`UPDATE machine_deletions SET runtime_receipt=jsonb_set(runtime_receipt,'{command_sha256}','"` + strings.Repeat("9", 64) + `"') WHERE machine_id='` + machine + `'`}, restore: []string{restoreReceipt}, reason: RebootRefusalDeletionReceiptMismatch},
		{name: "receipt-profile-differs", graph: digestGraph(profiledDigest), tamper: []string{`UPDATE machine_deletions SET runtime_receipt=` + sqlJSON(t, profiled) + `,receipt_sha256=decode('` + profiledDigest + `','hex') WHERE machine_id='` + machine + `'`}, restore: []string{restoreReceipt}, reason: RebootRefusalDeletionReceiptMismatch},
		{name: "deletion-command-differs", graph: f.graph, tamper: []string{`UPDATE machine_deletions SET command_sha256=repeat('9',64) WHERE machine_id='` + machine + `'`}, restore: []string{`UPDATE machine_deletions SET command_sha256='` + f.head.SHA256() + `' WHERE machine_id='` + machine + `'`}, reason: RebootRefusalDeletionReceiptMismatch},
		{name: "head-not-current", graph: f.graph, tamper: []string{`UPDATE machines SET current_operation_id=repeat('9',32) WHERE id='` + machine + `'`}, restore: []string{`UPDATE machines SET current_operation_id='` + f.head.OperationID + `' WHERE id='` + machine + `'`}, reason: RebootRefusalDeletionReceiptMismatch},
		{name: "delete-operation-not-succeeded", graph: f.graph, tamper: []string{`UPDATE operations SET status='running' WHERE id='` + deletion + `'`}, restore: []string{`UPDATE operations SET status='succeeded' WHERE id='` + deletion + `'`}, reason: RebootRefusalDeletionReceiptMismatch},
		{name: "delete-operation-other-action", graph: f.graph, tamper: []string{`UPDATE operations SET action='machine.stop' WHERE id='` + deletion + `'`}, restore: []string{`UPDATE operations SET action='machine.delete' WHERE id='` + deletion + `'`}, reason: RebootRefusalDeletionReceiptMismatch},
		{name: "delete-operation-other-project", graph: f.graph, tamper: []string{`UPDATE operations SET project_id='other-project' WHERE id='` + deletion + `'`}, restore: []string{`UPDATE operations SET project_id='` + execProject + `' WHERE id='` + deletion + `'`}, reason: RebootRefusalDeletionReceiptMismatch},
		{name: "deletion-other-node", graph: f.graph, tamper: []string{`UPDATE machine_deletions SET node_id='node-b' WHERE machine_id='` + machine + `'`}, restore: []string{`UPDATE machine_deletions SET node_id='node-a' WHERE machine_id='` + machine + `'`}, reason: RebootRefusalDeletedOwnerGeneration},
		{name: "reservation-other-node", graph: f.graph, tamper: []string{`UPDATE machine_reservations SET node_id='node-b' WHERE machine_id='` + machine + `'`}, restore: []string{`UPDATE machine_reservations SET node_id='node-a' WHERE machine_id='` + machine + `'`}, reason: RebootRefusalDeletedOwnerGeneration},
		{name: "machine-other-node", graph: f.graph, tamper: []string{`UPDATE machines SET node_id='node-b' WHERE id='` + machine + `'`}, restore: []string{`UPDATE machines SET node_id='node-a' WHERE id='` + machine + `'`}, reason: RebootRefusalDeletedOwnerGeneration},
		{name: "head-command-other-generation", graph: f.graph, tamper: []string{`UPDATE outbox_events SET payload=jsonb_set(payload,'{node_generation_sha256}','"` + strings.Repeat("0", 64) + `"') WHERE operation_id='` + f.head.OperationID + `' AND event_type='operation.requested' AND operation_revision=0`}, restore: []string{`UPDATE outbox_events SET payload=jsonb_set(payload,'{node_generation_sha256}','"` + f.head.NodeGeneration + `"') WHERE operation_id='` + f.head.OperationID + `' AND event_type='operation.requested' AND operation_revision=0`}, reason: RebootRefusalDeletedOwnerGeneration},
		{name: "head-command-other-machine", graph: f.graph, tamper: []string{payload(`'{machine_id}','"` + strings.Repeat("9", 32) + `"'`)}, restore: []string{payload(`'{machine_id}','"` + machine + `"'`)}, reason: RebootRefusalDeletedOwnerGeneration},
		{name: "head-command-differs", graph: f.graph, tamper: []string{payload(`'{template,name}','"tampered"'`)}, restore: []string{payload(`'{template,name}','"` + f.head.Template.Name + `"'`)}, reason: RebootRefusalDeletionReceiptMismatch},
		{name: "machine-owner-operation-differs", graph: f.graph, tamper: []string{`UPDATE machines SET operation_id=repeat('9',32) WHERE id='` + machine + `'`}, restore: []string{`UPDATE machines SET operation_id='` + f.owner.OwnerOperationID + `' WHERE id='` + machine + `'`}},
		// Self-consistent stored receipts: the digest and the graph follow
		// each one, so only the field comparison refuses.
		consistent("receipt-other-head", func(r *hostruntime.DeleteReceipt) { r.OriginalOperationID = strings.Repeat("9", 32) }),
		consistent("receipt-other-delete", func(r *hostruntime.DeleteReceipt) { r.DeleteOperationID = strings.Repeat("9", 32) }),
		consistent("receipt-other-command", func(r *hostruntime.DeleteReceipt) { r.CommandSHA256 = strings.Repeat("9", 64) }),
		consistent("receipt-invalid", func(r *hostruntime.DeleteReceipt) { r.DisksRemoved = false }),
		{name: "never-on-old-generation", graph: f.graph, tamper: []string{`UPDATE machine_incarnations SET node_generation_sha256=repeat('0',64) WHERE machine_id='` + machine + `'`}, restore: []string{`UPDATE machine_incarnations SET node_generation_sha256='` + f.input.Registration.OldGenerationSHA256 + `' WHERE machine_id='` + machine + `'`}, reason: RebootRefusalDeletedOwnerGeneration},
		{name: "storage-receipt-recorded", graph: f.graph, tamper: []string{`UPDATE machine_reservations SET disk_released_at=released_at,reboot_storage_release_receipt='{}'::jsonb WHERE machine_id='` + machine + `'`}, restore: []string{`UPDATE machine_reservations SET disk_released_at=NULL,reboot_storage_release_receipt=NULL WHERE machine_id='` + machine + `'`}, reason: RebootRefusalDeletedOwnerCollected},
		{name: "machine-reboot-fenced", graph: f.graph, tamper: []string{rebootCleanedFenceTamper(machine)}, restore: []string{`DELETE FROM machine_reboot_retirements WHERE operation_id=repeat('f',32)`}, reason: RebootRefusalDeletedOwnerCollected},
		{name: "machine-collected", graph: f.graph, tamper: []string{`INSERT INTO machine_reboot_collections(operation_id,deletion_operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,command_sha256,command,result,result_sha256,completed_at) VALUES(repeat('e',32),'` + deletion + `','` + baseline + `','node-a','` + machine + `','` + execProject + `','admin','tamper-collected',repeat('a',64),'{}','{}',repeat('a',64),clock_timestamp())`}, restore: []string{`DELETE FROM machine_reboot_collections WHERE operation_id=repeat('e',32)`}, reason: RebootRefusalDeletedOwnerCollected},
		{name: "checkpoint-history", graph: f.graph, tamper: []string{`INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at) VALUES(repeat('e',32),'` + execProject + `','` + machine + `','node-a','admin','` + f.head.OperationID + `',repeat('e',32),'retired','{}',clock_timestamp())`}, restore: []string{`DELETE FROM machine_checkpoints WHERE id=repeat('e',32)`}, reason: RebootRefusalDeletedOwnerScope},
		{name: "machine-project-differs", graph: f.graph, tamper: []string{`UPDATE machines SET project_id='other-project' WHERE id='` + machine + `'`}, restore: []string{`UPDATE machines SET project_id='` + execProject + `' WHERE id='` + machine + `'`}},
		{name: "receipt-node-missing", graph: drop(f.path("receipt")), reason: RebootRefusalDeletionReceiptMismatch},
		{name: "intent-node-missing", graph: drop(f.path("intent")), reason: RebootRefusalDeletionReceiptMismatch},
		{name: "graph-digest-differs", graph: digestGraph(strings.Repeat("e", 64)), reason: RebootRefusalDeletionReceiptMismatch},
		{name: "receipt-kind-differs", graph: f.with(func(g *hostruntime.RecoveryGraph) {
			for i, n := range g.Nodes {
				if n.Path == f.path("receipt") {
					g.Nodes[i].Kind = "intent"
				}
			}
		}), reason: RebootRefusalDeletionReceiptMismatch},
		{name: "intent-kind-differs", graph: f.with(func(g *hostruntime.RecoveryGraph) {
			for i, n := range g.Nodes {
				if n.Path == f.path("intent") {
					g.Nodes[i].Kind = "result"
				}
			}
		}), reason: RebootRefusalDeletionReceiptMismatch},
		{name: "second-pair", graph: extra(f.owner.OwnerOperationID, hostruntime.RebootDeletedOwnerRecordPath(f.owner.OwnerOperationID, strings.Repeat("9", 32), "receipt"), "result"), reason: RebootRefusalDeletionReceiptMismatch},
		{name: "cleanup-record-beside", graph: extra(f.owner.OwnerOperationID, hostruntime.RebootCleanedOwnerRecordPath(f.owner.OwnerOperationID, strings.Repeat("3c", 16)), "result"), reason: RebootRefusalDeletedOwnerScope},
		{name: "live-owner-holds-delete-record", graph: extra(f.peer.OwnerOperationID, hostruntime.RebootDeletedOwnerRecordPath(f.peer.OwnerOperationID, f.peer.OwnerOperationID, "receipt"), "result"), reason: RebootRefusalDeletionPending},
	}
	if f.head.OperationID != f.owner.OwnerOperationID {
		cases = append(cases, tamperCase{name: "head-command-other-disk-owner", graph: f.graph, tamper: []string{payload(`'{disk_owner_operation_id}','"` + strings.Repeat("9", 32) + `"'`)}, restore: []string{payload(`'{disk_owner_operation_id}','"` + f.owner.OwnerOperationID + `"'`)}, reason: RebootRefusalDeletedOwnerGeneration})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.tamper) > 0 {
				f.tamper(t, tc.tamper...)
				defer f.tamper(t, tc.restore...)
			}
			e := s.RegisterRebootRoot(ctx, "admin", f.reg(t, strings.Repeat("4", 32), tc.graph))
			if !errors.Is(e, ErrConflict) {
				t.Fatal("tampered deleted owner registered", e)
			}
			if tc.reason != "" && deletedRefusalReason(e) != tc.reason {
				t.Fatalf("refusal %v, want %s", e, tc.reason)
			}
		})
	}
	// CKP-38: the class reads no disk_released_at, either way.
	f.tamper(t, `UPDATE machine_reservations SET disk_released_at=released_at WHERE machine_id='`+machine+`'`)
	f.register(t, f.reg(t, strings.Repeat("6", 32), f.graph))
	f.tamper(t, `UPDATE machine_reservations SET disk_released_at=NULL WHERE machine_id='`+machine+`'`)
	// Every refusal above was caused by its own tamper alone.
	f.register(t, f.reg(t, strings.Repeat("5", 32), f.graph))
	if c := f.closure(t, strings.Repeat("5", 32)); len(c.Deleted) != 1 || c.Deleted[0].Binding != f.binding() {
		t.Fatal("baseline closure changed", c)
	}
}

// TestRebootDeletedOwnerClosureProgress: retiring the live peer within the
// registration leaves the deleted owner's binding equal, and a stored
// closure whose Deleted differs refuses every later use.
func TestRebootDeletedOwnerClosureProgress(t *testing.T) {
	f := newRebootDeletedCP(t, false, nil)
	f.input = f.reg(t, strings.Repeat("2", 32), f.graph)
	f.register(t, f.input)
	f.retire(t, f.peer.MachineID, true)
	next := f.fresh(t, strings.Repeat("3", 32), f.graph, 10*time.Minute)
	if _, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, f.machine, next.Registration.RegistrationID, "collect-after-peer", true); e != nil {
		t.Fatal("deleted owner collection after peer retirement", e)
	}
	stale := f.fresh(t, strings.Repeat("4", 32), f.graph, 10*time.Minute)
	f.tamper(t, `UPDATE node_recovery_registrations SET ownership_closure=jsonb_set(ownership_closure,'{deleted,0,binding,receipt_sha256}','"`+strings.Repeat("e", 64)+`"') WHERE id='`+stale.Registration.RegistrationID+`'`)
	if _, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, f.peer.MachineID, stale.Registration.RegistrationID, "collect-stale", true); !errors.Is(e, ErrConflict) {
		t.Fatal("stored closure with a different deleted binding used", e)
	}
}

// TestRebootDeletedOwnerCollectionReleasesNothing drives version 2
// DeletedOwner collection through the real CP paths: admission binds the
// completed deletion and no hold, every grant and the completion recheck that
// binding, the receipt is recorded once and releases nothing, a stale graph
// still showing the collected owner is refused, and the live peer is then
// retired from a fresh registration.
func TestRebootDeletedOwnerCollectionReleasesNothing(t *testing.T) {
	f := newRebootDeletedCP(t, true, nil)
	addStorageOnlyViewer(t, f.rebootCollectionCP)
	s, ctx, cert := f.s, f.ctx, f.cert
	f.input = f.reg(t, strings.Repeat("b", 32), f.graph)
	f.register(t, f.input)
	next := f.fresh(t, strings.Repeat("c", 32), f.graph, 10*time.Minute)
	id := next.Registration.RegistrationID
	holds := func() string {
		var raw string
		if e := f.db.QueryRowContext(ctx, `SELECT jsonb_build_object('machine',(SELECT to_jsonb(m)-'observed_revision'-'observed_at' FROM machines m WHERE id=$1),'reservation',(SELECT to_jsonb(r) FROM machine_reservations r WHERE machine_id=$1),'deletion',(SELECT to_jsonb(d) FROM machine_deletions d WHERE machine_id=$1))::text`, f.machine).Scan(&raw); e != nil {
			t.Fatal(e)
		}
		return raw
	}
	before, held := projectUsage(t, f.rebootCollectionCP), holds()
	if _, e := s.AdmitRebootCollection(ctx, "viewer", execProject, f.machine, id, "collect-deleted", true); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer admitted deleted collection", e)
	}
	stray := strings.Repeat("7d", 16)
	execAll(t, f.db, ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES('`+stray+`','`+execProject+`','machine.stop','stray',decode(repeat('a',64),'hex'),jsonb_build_object('machine_id','`+f.machine+`'),'pending')`)
	if _, e := s.AdmitRebootCollection(ctx, "operator", execProject, f.machine, id, "collect-stray", true); !errors.Is(e, ErrConflict) {
		t.Fatal("deleted collection admitted beside a pending operation", e)
	}
	execAll(t, f.db, ctx, `UPDATE operations SET status='succeeded' WHERE id='`+stray+`'`)
	command, e := s.AdmitRebootCollection(ctx, "operator", execProject, f.machine, id, "collect-deleted", true)
	if e != nil {
		t.Fatal("deleted collection admission", e)
	}
	checkStatus := storageOnlyStatusCheck(t, f.rebootCollectionCP, f.machine, f.peer.MachineID, f.deletion.OperationID, command.OperationID)
	checkStatus("running")
	if command.Version != 2 || command.DeletedOwner == nil || *command.DeletedOwner != f.binding() || command.CleanedOwner != nil || command.RetirementOperationID != "" || command.Reservations.MachineDiskMiB != 0 || len(command.Reservations.Checkpoints) != 0 || len(command.Reservations.ResumeCopies) != 0 || len(command.SelectedOwnerIDs) != 1 || command.SelectedOwnerIDs[0] != f.owner.OwnerOperationID || len(command.SelectedOperationIDs) != 2 {
		t.Fatal("deleted collection does not bind the completed deletion alone", command)
	}
	replay, e := s.AdmitRebootCollection(ctx, "operator", execProject, f.machine, id, "collect-deleted", true)
	if e != nil || replay.SHA256For(next.Graph) != command.SHA256For(next.Graph) {
		t.Fatal("unstable deleted admission replay", e)
	}
	if _, e = s.AdmitRebootCollection(ctx, "operator", execProject, f.machine, id, "second", true); !errors.Is(e, ErrConflict) {
		t.Fatal("second collection of one deleted machine", e)
	}
	var retirement, cleanup, deletionOp string
	if e = f.db.QueryRowContext(ctx, `SELECT COALESCE(retirement_operation_id,''),COALESCE(cleanup_operation_id,''),deletion_operation_id FROM machine_reboot_collections WHERE operation_id=$1`, command.OperationID).Scan(&retirement, &cleanup, &deletionOp); e != nil || retirement != "" || cleanup != "" || deletionOp != f.deletion.OperationID {
		t.Fatal("deleted collection row authority", retirement, cleanup, deletionOp, e)
	}
	// A version 2 command must carry exactly one variant.
	both := command
	cleanedBinding := hostruntime.RebootCleanedOwnerBinding{OwnerOperationID: f.owner.OwnerOperationID, CleanupOperationID: strings.Repeat("3c", 16), ResultSHA256: strings.Repeat("a", 64), RecordSHA256: strings.Repeat("b", 64)}
	both.CleanedOwner = &cleanedBinding
	if both.ValidFor(next.Graph) {
		t.Fatal("version 2 command with both variants valid")
	}
	current := rebootObservation(f.input.Registration.CurrentGeneration)
	machine := f.machine
	var runtimeReceipt string
	if e = f.db.QueryRowContext(ctx, `SELECT runtime_receipt::text FROM machine_deletions WHERE machine_id=$1`, machine).Scan(&runtimeReceipt); e != nil {
		t.Fatal(e)
	}
	substitute := f.receipt
	substitute.DeletedAt = substitute.DeletedAt.Add(time.Microsecond)
	stray = strings.Repeat("7e", 16)
	substituteRaw, _ := json.Marshal(substitute)
	substituteSum := sha256.Sum256(substituteRaw)
	// Every grant rechecks the deleted-owner preconditions on its own.
	for _, tc := range []struct{ name, tamper, restore string }{
		// A self-consistent stored receipt: the deletion still validates, but
		// its binding is no longer the admitted one.
		{"receipt-consistently-substituted", `UPDATE machine_deletions SET runtime_receipt=` + sqlJSON(t, substitute) + `,receipt_sha256=decode('` + hex.EncodeToString(substituteSum[:]) + `','hex') WHERE machine_id='` + machine + `'`, `UPDATE machine_deletions SET runtime_receipt='` + strings.ReplaceAll(runtimeReceipt, "'", "''") + `'::jsonb,receipt_sha256=decode('` + f.digest() + `','hex') WHERE machine_id='` + machine + `'`},
		{"receipt-substituted", `UPDATE machine_deletions SET runtime_receipt=` + sqlJSON(t, substitute) + ` WHERE machine_id='` + machine + `'`, `UPDATE machine_deletions SET runtime_receipt='` + strings.ReplaceAll(runtimeReceipt, "'", "''") + `'::jsonb WHERE machine_id='` + machine + `'`},
		{"storage-receipt-recorded", `UPDATE machine_reservations SET disk_released_at=released_at,reboot_storage_release_receipt='{}'::jsonb WHERE machine_id='` + machine + `'`, `UPDATE machine_reservations SET disk_released_at=NULL,reboot_storage_release_receipt=NULL WHERE machine_id='` + machine + `'`},
		{"machine-reboot-fenced", rebootCleanedFenceTamper(machine), `DELETE FROM machine_reboot_retirements WHERE operation_id=repeat('f',32)`},
		{"checkpoint-history", `INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at) VALUES(repeat('e',32),'` + execProject + `','` + machine + `','node-a','admin','` + f.head.OperationID + `',repeat('e',32),'retired','{}',clock_timestamp())`, `DELETE FROM machine_checkpoints WHERE id=repeat('e',32)`},
		{"other-pending-operation", `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES('` + stray + `','` + execProject + `','machine.stop','stray-grant',decode(repeat('a',64),'hex'),jsonb_build_object('machine_id','` + machine + `'),'pending')`, `UPDATE operations SET status='succeeded' WHERE id='` + stray + `'`},
		{"snapshot-live", `INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256) SELECT repeat('5',32),project_id,id,node_id,template_id,repeat('5',32),'capturing','{}','{}',repeat('a',64) FROM machines WHERE id='` + machine + `'`, `DELETE FROM disk_snapshots WHERE id=repeat('5',32)`},
	} {
		f.tamper(t, tc.tamper)
		_, e = s.AuthorizeRebootCollection(ctx, cert, command.OperationID, current)
		f.tamper(t, tc.restore)
		if !errors.Is(e, ErrConflict) {
			t.Fatal("deleted collection grant issued despite", tc.name, e)
		}
	}
	execution, e := s.AuthorizeRebootCollection(ctx, cert, command.OperationID, current)
	if e != nil || !execution.Valid() || execution.Command.Version != 2 || execution.Command.DeletedOwner == nil {
		t.Fatal("deleted collection grant", e)
	}
	receipt := collectionReceipt(command, next.Graph, f.input.Registration.CurrentGeneration)
	f.tamper(t, `UPDATE machines SET desired_state='running' WHERE id='`+machine+`'`)
	if e = s.CompleteRebootCollection(ctx, cert, command.OperationID, receipt); !errors.Is(e, ErrConflict) {
		t.Fatal("completion accepted for a machine no longer deleted", e)
	}
	f.tamper(t, `UPDATE machines SET desired_state='deleted' WHERE id='`+machine+`'`)
	checkStatus("running")
	if e = s.CompleteRebootCollection(ctx, cert, command.OperationID, receipt); e != nil {
		t.Fatal("deleted collection completion", e)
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
		t.Fatal("deleted collection changed accounting", before, after)
	}
	if holds() != held {
		t.Fatal("deleted collection touched the machine, reservation or deletion")
	}
	var status, observed string
	if e = f.db.QueryRowContext(ctx, `SELECT status,observed_state::text FROM operations WHERE id=$1`, command.OperationID).Scan(&status, &observed); e != nil || status != "succeeded" || !strings.Contains(observed, "reboot_deleted_owner_collection") {
		t.Fatal("deleted collection operation", status, observed, e)
	}
	if stored, e := s.RebootCollectionReceipt(ctx, cert, command.OperationID); e != nil || stored.CommandSHA256 != receipt.CommandSHA256 {
		t.Fatal("deleted collection receipt lookup", e)
	}
	// The directory is gone: a graph still showing the owner is stale.
	if e = s.RegisterRebootRoot(ctx, "admin", f.reg(t, strings.Repeat("d", 32), f.graph)); !errors.Is(e, ErrConflict) || deletedRefusalReason(e) != RebootRefusalDeletedOwnerCollected {
		t.Fatal("collected deleted owner registered again", e)
	}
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
		t.Fatal("peer retirement after deleted collection", e)
	}
}

// Lock order (CKP-06 D1, the S1/R1 rule): every writer of a deleted owner's
// rows locks the machine FOR UPDATE first. CompleteDelete then locks the
// delete operation FOR UPDATE and writes the reservation and the deletion;
// AuthorizeDelete locks the machine and then the operation. Registration
// reads the machine and reservation FOR SHARE, then the deletion and the
// operation FOR SHARE, after the node's held machines. So a registration
// that meets a writer's machine lock waits and then succeeds, and neither is
// aborted as a deadlock (SQLSTATE 40P01), which a deletion-first read order
// would produce against the writer's later row locks.
func TestRebootRegistrationDeletedOwnerLockOrderWithDeletionWriters(t *testing.T) {
	f := newRebootDeletedCP(t, false, nil)
	in := f.reg(t, strings.Repeat("2", 32), f.graph)
	for _, writer := range []struct {
		name string
		rows []string
	}{
		// CompleteDelete (replay or first completion): operation, then the
		// reservation, then the deletion row.
		{"complete-delete", []string{
			`SELECT status FROM operations WHERE id='` + f.deletion.OperationID + `' FOR UPDATE`,
			`UPDATE machine_reservations SET released_at=released_at WHERE machine_id='` + f.machine + `'`,
			`SELECT receipt_sha256 FROM machine_deletions WHERE machine_id='` + f.machine + `' FOR UPDATE`,
		}},
		// AuthorizeDelete: the deletion read and the operation lock.
		{"authorize-delete", []string{
			`SELECT operation_id FROM machine_deletions WHERE machine_id='` + f.machine + `' FOR UPDATE`,
			`SELECT status FROM operations WHERE id='` + f.deletion.OperationID + `' FOR UPDATE`,
		}},
	} {
		t.Run(writer.name, func(t *testing.T) {
			tx, e := f.db.BeginTx(f.ctx, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer tx.Rollback()
			if _, e = tx.ExecContext(f.ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, f.machine); e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() {
				reg, e := f.db.BeginTx(f.ctx, nil)
				if e != nil {
					done <- e
					return
				}
				defer reg.Rollback()
				_, e = validateRebootOwnership(f.ctx, reg, in.Registration, in.Graph)
				done <- e
			}()
			select {
			case e = <-done:
				t.Fatal("registration did not wait for the deletion writer", e)
			case <-time.After(750 * time.Millisecond):
			}
			for _, q := range writer.rows {
				if _, e = tx.ExecContext(f.ctx, q); e != nil {
					t.Fatal("writer", q, e)
				}
			}
			if e = tx.Commit(); e != nil {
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
