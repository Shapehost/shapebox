//go:build integration

package machines

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// rebootCheckpointDeletedCP is a reboot registration fixture whose root holds
// a checkpoint-deleted owner next to a live peer (CKP-102, design
// docs/design/reboot-checkpoint-deleted-owner.md §7.3). The machine went
// through the real control-plane paths: suspend, (for the abort variants) a
// warm resume refused before its claim with the incompatible or the D1
// integrity refusal and its completed abort, then DeleteCheckpointMachine,
// AuthorizeCheckpointCleanup and CompleteCheckpointCleanup. The registered
// graph is the one the reboot inventory records for that owner: its routes,
// each pin's store collection receipt with its manifest, and the delete's
// canonical intent.json and completed.json.
type rebootCheckpointDeletedCP struct {
	*rebootCollectionCP
	owner   hostruntime.RecoveryOwnerProfile
	peer    hostruntime.RecoveryOwnerProfile
	machine string
	anchor  string
	resume  *Command
	command hostruntime.CheckpointCleanupCommand
	result  hostruntime.CheckpointCleanupResult
	graph   hostruntime.RecoveryGraph
}

func (f *rebootCheckpointDeletedCP) path(name string) string {
	return hostruntime.RebootCheckpointDeletedOwnerRecordPath(f.owner.OwnerOperationID, name)
}

func checkpointDeletedDigest(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (f *rebootCheckpointDeletedCP) binding() hostruntime.RebootCheckpointDeletedOwnerBinding {
	return hostruntime.RebootCheckpointDeletedOwnerBinding{OwnerOperationID: f.owner.OwnerOperationID, CleanupOperationID: f.command.OperationID, CheckpointID: f.anchor, StartOperationID: f.command.StartOperationID, CommandSHA256: f.command.SHA256(), ResultSHA256: checkpointDeletedDigest(f.result)}
}

func (f *rebootCheckpointDeletedCP) reg(t *testing.T, id string, g hostruntime.RecoveryGraph) RebootRegistration {
	t.Helper()
	r := f.input.Registration
	r.RegistrationID = id
	r.GraphSHA256 = g.SHA256()
	r.IssuedAt = time.Now().UTC()
	r.ExpiresAt = r.IssuedAt.Add(10 * time.Minute)
	if !r.ValidFor(g) {
		t.Fatal("checkpoint-deleted registration fixture invalid")
	}
	return RebootRegistration{Registration: r, Graph: g}
}

func (f *rebootCheckpointDeletedCP) with(change func(*hostruntime.RecoveryGraph)) hostruntime.RecoveryGraph {
	g := f.graph
	g.Owners = append([]hostruntime.RecoveryOwnerProfile(nil), g.Owners...)
	g.Nodes = append([]hostruntime.RecoveryGraphNode(nil), g.Nodes...)
	change(&g)
	sort.Slice(g.Nodes, func(i, j int) bool {
		a, b := g.Nodes[i], g.Nodes[j]
		return a.Kind+"\x00"+a.OwnerOperationID+"\x00"+a.Path < b.Kind+"\x00"+b.OwnerOperationID+"\x00"+b.Path
	})
	return g
}

// tamper changes rows with user triggers and foreign keys off.
func (f *rebootCheckpointDeletedCP) tamper(t *testing.T, statements ...string) {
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

func (f *rebootCheckpointDeletedCP) closure(t *testing.T, id string) RebootOwnershipClosure {
	t.Helper()
	var raw []byte
	var closure RebootOwnershipClosure
	if e := f.db.QueryRowContext(f.ctx, `SELECT ownership_closure FROM node_recovery_registrations WHERE id=$1`, id).Scan(&raw); e != nil || json.Unmarshal(raw, &closure) != nil {
		t.Fatal("closure", e)
	}
	return closure
}

// newRebootCheckpointDeletedCP drives the machine through the real paths.
// variant is "suspended", "incompatible", "integrity", "resuspended" (the
// first checkpoint consumed by a resume whose runtime a second suspend ended)
// or "collected" (resuspended, then the consumed checkpoint collected by its
// typed collection before the delete). beforeComplete,
// when set, runs once the delete is authorized but before the control plane
// completes it.
func newRebootCheckpointDeletedCP(t *testing.T, variant string, beforeComplete func(*rebootCheckpointDeletedCP)) *rebootCheckpointDeletedCP {
	t.Helper()
	s, db, ctx, cert, start, input := rebootCPFixture(t, true)
	f := &rebootCheckpointDeletedCP{rebootCollectionCP: &rebootCollectionCP{s: s, db: db, ctx: ctx, cert: cert, start: start, input: input}, machine: start.MachineID}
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
	// The suspend source carries the owner's profile digest, as the helper
	// reports it.
	if _, e := db.ExecContext(ctx, `UPDATE machine_runtime_observations SET report=jsonb_set(report,'{status,profile_sha256}',to_jsonb($2::text)) WHERE operation_id=$1`, start.OperationID, f.owner.ProfileSHA256); e != nil {
		t.Fatal(e)
	}
	var manifests []checkpoint.Manifest
	switch variant {
	case "suspended":
		anchor, manifest := checkpointDeletedSuspend(t, f)
		f.anchor, manifests = anchor, []checkpoint.Manifest{manifest}
	case "resuspended", "collected":
		manifests = checkpointDeletedResuspend(t, f, variant == "collected")
	case "stopped", "stop-completed", "two-resumes", "no-shutdown", "changed-runtime":
		manifests = checkpointDeletedStopped(t, f, variant)
	default:
		current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "c102-"+variant)
		f.resume = &current
		q, _, e := s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256())
		if e != nil {
			t.Fatal("refusal probe", e)
		}
		r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, q.Resume.Manifest.CheckpointID))
		if e != nil {
			t.Fatal(e)
		}
		f.anchor, manifests = r.ID, []checkpoint.Manifest{r.SuspendReceipt.Manifest}
		refused := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: q.Resume.CurrentCompatibility, SourceExit: r.SuspendReceipt.SourceExit, OwnershipRevision: 1, ObservedAt: q.IssuedAt, Classification: hostruntime.CheckpointResumeRefusalClassification}
		if variant == "incompatible" {
			refused.CurrentCompatibility.CPUFingerprintSHA256 = strings.Repeat("f", 64)
		} else {
			m := q.Resume.Manifest
			refused.Classification = hostruntime.CheckpointIntegrityRefusalClassification
			refused.Integrity = &checkpoint.DiskRecoveryEvidence{Version: 1, CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256(), ProvenanceSHA256: strings.Repeat("c", 64),
				Memory: checkpoint.ArtifactObservation{ExpectedSHA256: m.Artifacts.Memory.SHA256, ObservedSHA256: strings.Repeat("0", 64), Bytes: m.Artifacts.Memory.Bytes, Device: 1, Inode: 31},
				State:  checkpoint.ArtifactObservation{ExpectedSHA256: m.Artifacts.State.SHA256, ObservedSHA256: m.Artifacts.State.SHA256, Bytes: m.Artifacts.State.Bytes, Device: 1, Inode: 32}}
		}
		if _, _, e = s.ObserveCheckpointRefusal(ctx, cert, refused); e != nil {
			t.Fatal("refusal", e)
		}
		r, _, e = s.AbortCheckpointResume(ctx, "operator", execProject, f.machine, "c102-abort")
		if e != nil {
			t.Fatal("abort admission", e)
		}
		if _, e = s.AuthorizeCheckpointAbort(ctx, cert, r.ID, r.AbortCommand.SHA256()); e != nil {
			t.Fatal(e)
		}
		aborted := hostruntime.CheckpointAbortResult{Version: 1, Command: *r.AbortCommand, FenceSHA256: r.AbortCommand.FenceSHA256(), SourceExit: refused.SourceExit, OwnershipRevision: 1, CompletedAt: r.AbortCommand.IssuedAt}
		if _, _, e = s.CompleteCheckpointAbort(ctx, cert, aborted); e != nil {
			t.Fatal("abort", e)
		}
	}
	r, _, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, f.machine, "c102-delete")
	if e != nil || (f.anchor != "" && r.ID != f.anchor) {
		t.Fatal("checkpoint delete admission", r.ID, e)
	}
	f.anchor = r.ID
	f.command = *r.CleanupCommand
	if len(f.command.Checkpoints) != len(manifests) || (f.command.Abort != nil) != (variant == "incompatible" || variant == "integrity") || (variant == "integrity") != (f.command.Abort != nil && f.command.Abort.Command.Refusal.Integrity != nil) {
		t.Fatal("checkpoint delete variant")
	}
	if _, e = s.AuthorizeCheckpointCleanup(ctx, cert, r.ID, f.command.SHA256()); e != nil {
		t.Fatal("checkpoint delete authorization", e)
	}
	now := time.Now().UTC()
	c := f.command
	f.result = hostruntime.CheckpointCleanupResult{Version: 1, Command: c, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.StartOperationID, CommandSHA256: c.StartCommandSHA256, DeleteOperationID: c.OperationID, ProfileSHA256: c.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}, CompletedAt: now, ArtifactsRemoved: true}
	f.graph = f.deletedGraph(t, manifests...)
	if beforeComplete != nil {
		beforeComplete(f)
	}
	if _, _, e = s.CompleteCheckpointCleanup(ctx, cert, f.result); e != nil {
		t.Fatal("checkpoint delete completion", e)
	}
	return f
}

// checkpointDeletedSuspend suspends the machine through the real paths, as
// rebootSuspendIntoGraph does, without a resume copy.
func checkpointDeletedSuspend(t *testing.T, f *rebootCheckpointDeletedCP) (string, checkpoint.Manifest) {
	t.Helper()
	s, ctx, cert, c := f.s, f.ctx, f.cert, f.start
	r, _, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "c102-checkpoint")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeCheckpointDiscovery(ctx, cert, r.ID, r.Discovery.SHA256()); e != nil {
		t.Fatal(e)
	}
	h := strings.Repeat("e", 64)
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: f.input.Registration.OldGeneration.BootID, HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
	d := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: r.Discovery, RequestSHA256: r.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: r.Discovery.Source.ProfileSHA256, GuestBootID: r.Discovery.Source.GuestBootID, ObservedAt: r.Discovery.IssuedAt}
	if r, _, e = s.CompleteCheckpointDiscovery(ctx, cert, d); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeSuspend(ctx, cert, r.ID, r.SuspendCommand.SHA256()); e != nil {
		t.Fatal(e)
	}
	sc := *r.SuspendCommand
	now := sc.IssuedAt.Add(time.Microsecond)
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: r.ID, Source: sc.ManifestSource(), Compatibility: compat, Resources: sc.Resources, CreatedAt: now, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
	result := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: now}, CompletedAt: now}
	if _, _, e = s.CompleteSuspend(ctx, cert, result); e != nil {
		t.Fatal(e)
	}
	return r.ID, manifest
}

// checkpointDeletedResuspend suspends the machine, resumes it, and suspends
// the resumed runtime again, through the real paths (collectionResumeAttempt).
// With collect set, the consumed first checkpoint is then collected by its
// typed collection (CollectCheckpoint) before the delete, so its hold carries
// the collect receipt. It returns both manifests; f.resume is the resume.
func checkpointDeletedResuspend(t *testing.T, f *rebootCheckpointDeletedCP, collect bool) []checkpoint.Manifest {
	t.Helper()
	s, ctx, cert := f.s, f.ctx, f.cert
	first, receipt := collectionResumeAttempt(t, s, ctx, cert, f.start, "c102-first", nil)
	if _, _, e := s.CompleteResume(ctx, cert, receipt); e != nil {
		t.Fatal("resume completion", e)
	}
	f.resume = &first
	collectionResumeAttempt(t, s, ctx, cert, first, "c102-second", &receipt, true)
	target := receipt.Command.Manifest
	if collect {
		collected, _, e := s.CollectCheckpoint(ctx, "operator", execProject, target.CheckpointID, "c102-collect")
		if e != nil || collected.CollectCommand == nil {
			t.Fatal("collect admission", e)
		}
		if _, e = s.AuthorizeCheckpointCollect(ctx, cert, target.CheckpointID, collected.CollectCommand.SHA256()); e != nil {
			t.Fatal("collect grant", e)
		}
		c := *collected.CollectCommand
		resumeID := c.Resume.Command.ResumeIdentity()
		now := time.Now().UTC()
		ownership := checkpoint.Ownership{Version: 1, CheckpointID: target.CheckpointID, ManifestSHA256: c.Target.Manifest.SHA256(), Revision: 5, Phase: "retired", SourceExit: &c.Target.SourceExit, Resume: &resumeID, Runtime: &c.Resume.Runtime, ResumeExit: &c.Successor.SourceExit}
		result := hostruntime.CheckpointCollectResult{Version: 1, Command: c, Collection: checkpoint.CollectionReceipt{Version: 1, Manifest: c.Target.Manifest, Ownership: ownership, CollectedAt: now}, CompletedAt: now, ArtifactsRemoved: true, BackingRemoved: true}
		if _, _, e = s.CompleteCheckpointCollect(ctx, cert, result); e != nil {
			t.Fatal("collect completion", e)
		}
	}
	var raw []byte
	if e := f.db.QueryRowContext(ctx, `SELECT suspend_receipt FROM machine_checkpoints WHERE machine_id=$1 AND id<>$2 AND suspend_receipt IS NOT NULL`, f.machine, target.CheckpointID).Scan(&raw); e != nil {
		t.Fatal("successor checkpoint", e)
	}
	var successor hostruntime.SuspendResult
	if e := json.Unmarshal(raw, &successor); e != nil {
		t.Fatal(e)
	}
	return []checkpoint.Manifest{target, successor.Manifest}
}

// checkpointDeletedStopped suspends the machine, resumes it and stops the
// resumed runtime (no second suspend), through the real paths. Its delete
// starts from a runtime no pinned suspend ended: outside version 1 on both
// sides.
func checkpointDeletedStopped(t *testing.T, f *rebootCheckpointDeletedCP, variant string) []checkpoint.Manifest {
	t.Helper()
	s, ctx, cert := f.s, f.ctx, f.cert
	current, receipt := collectionResumeAttempt(t, s, ctx, cert, f.start, "c102-first", nil)
	if _, _, e := s.CompleteResume(ctx, cert, receipt); e != nil {
		t.Fatal("resume completion", e)
	}
	var manifests []checkpoint.Manifest
	if variant == "two-resumes" {
		manifests = append(manifests, receipt.Command.Manifest)
		current, receipt = collectionResumeAttempt(t, s, ctx, cert, current, "c102-second", &receipt)
		if _, _, e := s.CompleteResume(ctx, cert, receipt); e != nil {
			t.Fatal(e)
		}
	}
	f.resume = &current
	request, _, e := s.Stop(ctx, "operator", execProject, current.MachineID, "c102-stop")
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	stopped := receipt.Status
	stopped.State = "stopped"
	stopped.StoppedAt = &now
	stopped.Evidence.CleanupVerified = true
	if variant != "stopped" && variant != "no-shutdown" {
		code := 0
		stopped.Shutdown = &hostruntime.ShutdownEvidence{Version: 1, StopOperationID: request.OperationID,
			StartOperationID: current.OperationID, StartCommandSHA256: current.SHA256(),
			GuestBootID: stopped.GuestBootID, ProcessExited: true, ExitCode: &code, Outcome: "unconfirmed_exit"}
	}
	if variant == "changed-runtime" {
		stopped.Evidence.RuntimeUID++
	}
	if _, _, e := s.ObserveRuntime(ctx, cert, RuntimeObservation{ReportKey: strings.Repeat("8", 32), OperationID: current.OperationID, CommandSHA256: current.SHA256(), ObservedAt: now, Status: stopped}); e != nil {
		t.Fatal("stop observation", e)
	}
	if variant != "stopped" {
		if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: request.OperationID, CommandSHA256: current.SHA256(), Status: stopped}); e != nil {
			t.Fatal(e)
		}
	}
	return append(manifests, receipt.Command.Manifest)
}

// TestRebootRegistrationRefusesStoppedAfterResumeCheckpointDeletedOwner: a
// machine stopped after a resume and then checkpoint-deleted refuses
// checkpoint_deleted_owner_scope on the CP as on the host (design §10).
func TestRebootRegistrationRefusesStoppedAfterResumeCheckpointDeletedOwner(t *testing.T) {
	f := newRebootCheckpointDeletedCP(t, "stopped", nil)
	if f.command.StartOperationID != f.resume.OperationID {
		t.Fatal("delete does not start from the resumed runtime")
	}
	e := f.s.RegisterRebootRoot(f.ctx, "admin", f.reg(t, strings.Repeat("1", 32), f.graph))
	if !errors.Is(e, ErrConflict) || deletedRefusalReason(e) != RebootRefusalCheckpointDeletedOwnerScope {
		t.Fatal("stopped-after-resume checkpoint-deleted owner registered or wrong reason", e)
	}
	// Each half of the rule alone. Without the resume receipt only the
	// delete's start (the stopped resume) names an unended runtime; with the
	// delete restarted, consistently, from the first runtime only the resume
	// receipt does.
	anchor := `WHERE id='` + f.anchor + `'`
	var resumeReceipt, command, receipt, hold string
	if e = f.db.QueryRowContext(f.ctx, `SELECT resume_receipt::text,cleanup_command::text,cleanup_receipt::text,(SELECT release_receipt::text FROM machine_checkpoint_reservations WHERE checkpoint_id=$1) FROM machine_checkpoints WHERE id=$1`, f.anchor).Scan(&resumeReceipt, &command, &receipt, &hold); e != nil {
		t.Fatal(e)
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'::jsonb" }
	c := f.command
	c.StartOperationID, c.StartCommandSHA256 = f.start.OperationID, f.start.SHA256()
	z := f.result
	z.Command = c
	z.Deleted.OriginalOperationID, z.Deleted.CommandSHA256 = c.StartOperationID, c.StartCommandSHA256
	if !z.ValidFor(c) {
		t.Fatal("restarted delete invalid")
	}
	for _, row := range []struct {
		name            string
		tamper, restore []string
	}{
		{"resume receipt cleared", []string{`UPDATE machine_checkpoints SET resume_receipt=NULL ` + anchor}, []string{`UPDATE machine_checkpoints SET resume_receipt=` + quote(resumeReceipt) + ` ` + anchor}},
		{"delete from the first runtime", []string{
			`UPDATE machine_checkpoints SET cleanup_command=` + sqlJSON(t, c) + `,cleanup_receipt=` + sqlJSON(t, z) + ` ` + anchor,
			`UPDATE machine_checkpoint_reservations SET release_receipt=` + sqlJSON(t, z) + ` WHERE checkpoint_id='` + f.anchor + `'`,
			`UPDATE machines SET current_operation_id=operation_id WHERE id='` + f.machine + `'`,
		}, []string{
			`UPDATE machine_checkpoints SET cleanup_command=` + quote(command) + `,cleanup_receipt=` + quote(receipt) + ` ` + anchor,
			`UPDATE machine_checkpoint_reservations SET release_receipt=` + quote(hold) + ` WHERE checkpoint_id='` + f.anchor + `'`,
			`UPDATE machines SET current_operation_id='` + f.resume.OperationID + `' WHERE id='` + f.machine + `'`,
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			f.tamper(t, row.tamper...)
			e := f.s.RegisterRebootRoot(f.ctx, "admin", f.reg(t, strings.Repeat("2", 32), f.graph))
			f.tamper(t, row.restore...)
			if !errors.Is(e, ErrConflict) || deletedRefusalReason(e) != RebootRefusalCheckpointDeletedOwnerScope {
				t.Fatalf("registered or wrong reason: %v", e)
			}
		})
	}
}

// deletedGraph registers the owner exactly as the reboot inventory records
// it after the delete: its routes, the pin's store collection receipt with
// its manifest, and the delete's canonical records.
func (f *rebootCheckpointDeletedCP) deletedGraph(t *testing.T, ms ...checkpoint.Manifest) hostruntime.RecoveryGraph {
	t.Helper()
	g := f.input.Graph
	g.Nodes = append([]hostruntime.RecoveryGraphNode(nil), g.Nodes...)
	owner := f.owner.OwnerOperationID
	if f.resume != nil {
		var ownerRoute hostruntime.RecoveryFleetRoute
		for _, n := range g.Nodes {
			if n.Route != nil && n.Route.OperationID == owner {
				ownerRoute = *n.Route
			}
		}
		route := ownerRoute
		route.OperationID = f.resume.OperationID
		route.CommandSHA256 = f.resume.SHA256()
		g.Nodes = append(g.Nodes, hostruntime.RecoveryGraphNode{Kind: "fleet", OwnerOperationID: owner, Route: &route, Path: "fleet/" + f.resume.OperationID + ".json", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 120}, Mode: 0600, Links: 1, Size: 300, ContentSHA256: strings.Repeat("7", 64)})
	}
	for i, m := range ms {
		manifest := m
		g.Nodes = append(g.Nodes, hostruntime.RecoveryGraphNode{Kind: "collection", OwnerOperationID: owner, Path: "fleet/" + owner + "/checkpoint-artifacts/" + m.CheckpointID + ".collected.json", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: uint64(121 + 20*i)}, Mode: 0600, Links: 1, Size: 900, ContentSHA256: strings.Repeat("8", 64), Manifest: &manifest})
	}
	for i, item := range []struct {
		name, kind string
		value      any
	}{{"intent.json", "intent", f.command}, {"completed.json", "result", f.result}} {
		raw, _ := json.Marshal(item.value)
		g.Nodes = append(g.Nodes, hostruntime.RecoveryGraphNode{Kind: item.kind, OwnerOperationID: owner, Path: f.path(item.name), Identity: hostruntime.ObjectIdentity{Device: 1, Inode: uint64(130 + i)}, Mode: 0600, Links: 1, Size: int64(len(raw)), ContentSHA256: checkpointDeletedDigest(item.value)})
	}
	f.graph = g
	return f.with(func(*hostruntime.RecoveryGraph) {})
}

// TestRebootRegistrationAcceptsCheckpointDeletedOwner drives the real
// registration path over a root holding a checkpoint-deleted owner and a
// live peer, for the plain, incompatible-abort and D1 integrity-abort
// deletes. Before completion the reserved owner's records refuse
// checkpoint_deletion_pending; after, the owner is storage only (no
// reservation, never retirable), and its typed collection (CD2) releases
// nothing and completes once.
func TestRebootRegistrationAcceptsCheckpointDeletedOwner(t *testing.T) {
	for _, variant := range []string{"suspended", "incompatible", "integrity", "resuspended", "collected"} {
		t.Run(variant, func(t *testing.T) {
			f := newRebootCheckpointDeletedCP(t, variant, func(f *rebootCheckpointDeletedCP) {
				e := f.s.RegisterRebootRoot(f.ctx, "admin", f.reg(t, strings.Repeat("1", 32), f.graph))
				if !errors.Is(e, ErrConflict) || deletedRefusalReason(e) != RebootRefusalCheckpointDeletionPending {
					t.Fatal("checkpoint delete records of a reserved owner registered before completion", e)
				}
			})
			baseline := strings.Repeat("2", 32)
			f.register(t, f.reg(t, baseline, f.graph))
			closure := f.closure(t, baseline)
			if len(closure.CheckpointDeleted) != 1 || closure.CheckpointDeleted[0].Binding != f.binding() || closure.CheckpointDeleted[0].MachineID != f.machine || closure.CheckpointDeleted[0].NodeID != f.start.NodeID || len(closure.Deleted) != 0 || len(closure.Cleaned) != 0 || len(closure.Reservations) != 1 || closure.Reservations[0].MachineID != f.peer.MachineID || closure.Version != 1 {
				t.Fatal("closure does not hold the checkpoint-deleted owner as storage only", closure)
			}
			if _, e := f.s.AdmitRebootRetirement(f.ctx, "operator", execProject, f.machine, baseline, "retire-checkpoint-deleted", true); !errors.Is(e, ErrUnauthorized) {
				t.Fatal("checkpoint-deleted machine admitted to retirement", e)
			}
			if variant == "resuspended" || variant == "collected" {
				// Each pin's hold is released by exactly the receipt that
				// released it: the collect receipt of a pin collected
				// before the delete, the delete's receipt otherwise.
				target := f.command.Checkpoints[0].CheckpointID
				if target == f.anchor {
					target = f.command.Checkpoints[1].CheckpointID
				}
				var cleanup, other string
				if e := f.db.QueryRowContext(f.ctx, `SELECT a.cleanup_receipt::text,COALESCE(o.collect_receipt::text,'') FROM machine_checkpoints a, machine_checkpoints o WHERE a.id=$1 AND o.id=$2`, f.anchor, target).Scan(&cleanup, &other); e != nil || (other != "") != (variant == "collected") {
					t.Fatal("pinned rows", other, e)
				}
				var held string
				if e := f.db.QueryRowContext(f.ctx, `SELECT release_receipt::text FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, target).Scan(&held); e != nil {
					t.Fatal(e)
				}
				swap := cleanup
				if variant == "resuspended" {
					// The delete released it: substitute a collect-shaped
					// receipt of another command.
					swap = `{"version":1}`
				}
				f.tamper(t, `UPDATE machine_checkpoint_reservations SET release_receipt='`+strings.ReplaceAll(swap, "'", "''")+`'::jsonb WHERE checkpoint_id='`+target+`'`)
				e := f.s.RegisterRebootRoot(f.ctx, "admin", f.reg(t, strings.Repeat("6", 32), f.graph))
				f.tamper(t, `UPDATE machine_checkpoint_reservations SET release_receipt='`+strings.ReplaceAll(held, "'", "''")+`'::jsonb WHERE checkpoint_id='`+target+`'`)
				if !errors.Is(e, ErrConflict) || deletedRefusalReason(e) != RebootRefusalCheckpointDeletionReceiptMismatch {
					t.Fatal("pin hold released by the wrong receipt registered", e)
				}
				// Migration 0098: the non-anchor pin and its released hold
				// are retained history too.
				for statement, constraint := range map[string]string{
					`UPDATE machine_checkpoints SET state='suspended' WHERE id='` + target + `'`:                           "machine_checkpoint_cleanup_history",
					`DELETE FROM machine_checkpoints WHERE id='` + target + `'`:                                            "machine_checkpoint_cleanup_history",
					`UPDATE machine_checkpoint_reservations SET release_receipt='{}' WHERE checkpoint_id='` + target + `'`: "machine_checkpoint_cleanup_release_history",
				} {
					var pg *pgconn.PgError
					if _, e := f.db.ExecContext(f.ctx, statement); e == nil || !errors.As(e, &pg) || pg.ConstraintName != constraint {
						t.Fatalf("%s: %v (want %s)", statement, e, constraint)
					}
				}
			}
			addStorageOnlyViewer(t, f.rebootCollectionCP)
			// CD2: storage-only collection, nothing released.
			before := holdState(t, f.rebootCollectionCP)
			next := f.fresh(t, strings.Repeat("3", 32), f.graph, 10*time.Minute)
			command, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, f.machine, next.Registration.RegistrationID, "collect-checkpoint-deleted", true)
			if e != nil || command.CheckpointDeletedOwner == nil || *command.CheckpointDeletedOwner != f.binding() || command.Version != 2 || command.DeletedOwner != nil || command.CleanedOwner != nil {
				t.Fatal("checkpoint-deleted collection admission", e)
			}
			checkStatus := storageOnlyStatusCheck(t, f.rebootCollectionCP, f.machine, f.peer.MachineID, f.command.OperationID, command.OperationID)
			checkStatus("running")
			// The admission's operations row carries exactly one
			// reboot.collect event, written in its transaction.
			wantOperatorAdmissions(t, f.ctx, f.db, "machine.reboot.collect", "operator", false)
			if variant == "suspended" {
				// The grant re-derives the binding: a delete receipt
				// rewritten past the 0098 guard, consistently with its
				// hold, no longer names the admitted binding.
				var receipt string
				if e = f.db.QueryRowContext(f.ctx, `SELECT cleanup_receipt::text FROM machine_checkpoints WHERE id=$1`, f.anchor).Scan(&receipt); e != nil {
					t.Fatal(e)
				}
				z := f.result
				z.CompletedAt = z.CompletedAt.Add(time.Second)
				quote := "'" + strings.ReplaceAll(receipt, "'", "''") + "'::jsonb"
				f.tamper(t, `UPDATE machine_checkpoints SET cleanup_receipt=`+sqlJSON(t, z)+` WHERE id='`+f.anchor+`'`, `UPDATE machine_checkpoint_reservations SET release_receipt=`+sqlJSON(t, z)+` WHERE checkpoint_id='`+f.anchor+`'`)
				_, e = f.s.AuthorizeRebootCollection(f.ctx, f.cert, command.OperationID, rebootObservation(next.Registration.CurrentGeneration))
				f.tamper(t, `UPDATE machine_checkpoints SET cleanup_receipt=`+quote+` WHERE id='`+f.anchor+`'`, `UPDATE machine_checkpoint_reservations SET release_receipt=`+quote+` WHERE checkpoint_id='`+f.anchor+`'`)
				if !errors.Is(e, ErrConflict) || deletedRefusalReason(e) != RebootRefusalCheckpointDeletionReceiptMismatch {
					t.Fatal("grant for a changed checkpoint delete", e)
				}
			}
			if _, e = f.s.AuthorizeRebootCollection(f.ctx, f.cert, command.OperationID, rebootObservation(next.Registration.CurrentGeneration)); e != nil {
				t.Fatal("checkpoint-deleted collection grant", e)
			}
			receipt := collectionReceipt(command, f.graph, next.Registration.CurrentGeneration)
			checkStatus("running")
			if e = f.s.CompleteRebootCollection(f.ctx, f.cert, command.OperationID, receipt); e != nil {
				t.Fatal("checkpoint-deleted collection completion", e)
			}
			checkStatus("succeeded")
			if e = f.s.CompleteRebootCollection(f.ctx, f.cert, command.OperationID, receipt); e != nil {
				t.Fatal("checkpoint-deleted collection replay", e)
			}
			checkStatus("succeeded")
			var status, kind string
			if e = f.db.QueryRowContext(f.ctx, `SELECT status,observed_state->>'kind' FROM operations WHERE id=$1`, command.OperationID).Scan(&status, &kind); e != nil || status != "succeeded" || kind != "reboot_checkpoint_deleted_owner_collection" {
				t.Fatal("collection operation", status, kind, e)
			}
			after := holdState(t, f.rebootCollectionCP)
			var released int
			if e = f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM machine_reservations WHERE machine_id=$1 AND reboot_storage_release_receipt IS NOT NULL`, f.machine).Scan(&released); e != nil || released != 0 {
				t.Fatal("checkpoint-deleted collection released a hold", released, e)
			}
			if strings.Count(after, `"result"`) != strings.Count(before, `"result"`)+1 {
				t.Fatal("collection row not completed exactly once")
			}
		})
	}
}

// TestRebootRegistrationRefusesTamperedCheckpointDeletedOwner changes one
// fact at a time (design §4.1 rules 1-10). Each refuses with its typed
// reason, and the untampered baseline registers after the matrix.
func TestRebootRegistrationRefusesTamperedCheckpointDeletedOwner(t *testing.T) {
	for _, variant := range []string{"suspended", "integrity"} {
		t.Run(variant, func(t *testing.T) { testTamperedCheckpointDeletedOwner(t, variant) })
	}
}

func testTamperedCheckpointDeletedOwner(t *testing.T, variant string) {
	f := newRebootCheckpointDeletedCP(t, variant, nil)
	machine, anchor := f.machine, f.anchor
	aborted := f.resume != nil
	digestGraph := func(name, digest string) hostruntime.RecoveryGraph {
		return f.with(func(g *hostruntime.RecoveryGraph) {
			for i, n := range g.Nodes {
				if n.Path == f.path(name) {
					g.Nodes[i].ContentSHA256 = digest
				}
			}
		})
	}
	extra := func(path, kind string) hostruntime.RecoveryGraph {
		return f.with(func(g *hostruntime.RecoveryGraph) {
			g.Nodes = append(g.Nodes, hostruntime.RecoveryGraphNode{Kind: kind, OwnerOperationID: f.owner.OwnerOperationID, Path: path, Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 140}, Mode: 0600, Links: 1, Size: 512, ContentSHA256: strings.Repeat("9", 64)})
		})
	}
	var command, receipt string
	if e := f.db.QueryRowContext(f.ctx, `SELECT cleanup_command::text,cleanup_receipt::text FROM machine_checkpoints WHERE id=$1`, anchor).Scan(&command, &receipt); e != nil {
		t.Fatal(e)
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'::jsonb" }
	restoreAnchor := `UPDATE machine_checkpoints SET cleanup_command=` + quote(command) + `,cleanup_receipt=` + quote(receipt) + ` WHERE id='` + anchor + `'`
	// A receipt valid for its own, changed command: the stored command and
	// receipt follow it consistently, so only the binding rules refuse.
	consistent := func(change func(*hostruntime.CheckpointCleanupCommand)) []string {
		c := f.command
		change(&c)
		z := f.result
		z.Command = c
		if !z.ValidFor(c) {
			t.Fatal("forged receipt invalid")
		}
		return []string{`UPDATE machine_checkpoints SET cleanup_command=` + sqlJSON(t, c) + `,cleanup_receipt=` + sqlJSON(t, z) + ` WHERE id='` + anchor + `'`}
	}
	type tamperCase struct {
		name            string
		graph           hostruntime.RecoveryGraph
		tamper, restore []string
		reason          string
	}
	cases := []tamperCase{
		{"receipt digest", digestGraph("completed.json", strings.Repeat("9", 64)), nil, nil, RebootRefusalCheckpointDeletionReceiptMismatch},
		{"command digest", digestGraph("intent.json", strings.Repeat("9", 64)), nil, nil, RebootRefusalCheckpointDeletionReceiptMismatch},
		{"extra delete record", extra(f.path("other.json"), "intent"), nil, nil, RebootRefusalCheckpointDeletionReceiptMismatch},
		{"machine delete records beside", extra(hostruntime.RebootDeletedOwnerRecordPath(f.owner.OwnerOperationID, f.owner.OwnerOperationID, "intent"), "intent"), nil, nil, RebootRefusalCheckpointDeletedOwnerScope},
		{"receipt of another command", f.graph, []string{`UPDATE machine_checkpoints SET cleanup_receipt=jsonb_set(cleanup_receipt,'{command,node_generation_sha256}','"` + strings.Repeat("6", 64) + `"') WHERE id='` + anchor + `'`}, []string{restoreAnchor}, RebootRefusalCheckpointDeletionReceiptMismatch},
		{"receipt unknown field", f.graph, []string{`UPDATE machine_checkpoints SET cleanup_receipt=cleanup_receipt||'{"extra":1}' WHERE id='` + anchor + `'`}, []string{restoreAnchor}, RebootRefusalCheckpointDeletionReceiptMismatch},
		{"delete not completed", f.graph, []string{`UPDATE machine_checkpoints SET cleanup_receipt=NULL WHERE id='` + anchor + `'`}, []string{restoreAnchor}, RebootRefusalCheckpointDeletionPending},
		{"operation not succeeded", f.graph, []string{`UPDATE operations SET status='running' WHERE id='` + f.command.OperationID + `'`}, []string{`UPDATE operations SET status='succeeded' WHERE id='` + f.command.OperationID + `'`}, RebootRefusalCheckpointDeletionReceiptMismatch},
		{"machine not deleted", f.graph, []string{`UPDATE machines SET observed_state='suspended' WHERE id='` + machine + `'`}, []string{`UPDATE machines SET observed_state='deleted' WHERE id='` + machine + `'`}, RebootRefusalCheckpointDeletionPending},
		{"checkpoint not retired", f.graph, []string{`UPDATE machine_checkpoints SET state='aborted' WHERE id='` + anchor + `'`}, []string{`UPDATE machine_checkpoints SET state='retired' WHERE id='` + anchor + `'`}, RebootRefusalCheckpointDeletedOwnerScope},
		{"checkpoint hold held", f.graph, []string{`UPDATE machine_checkpoint_reservations SET released_at=NULL,release_receipt=NULL WHERE checkpoint_id='` + anchor + `'`}, []string{`UPDATE machine_checkpoint_reservations SET released_at=clock_timestamp(),release_receipt=` + quote(receipt) + ` WHERE checkpoint_id='` + anchor + `'`}, RebootRefusalCheckpointDeletionReceiptMismatch},
		{"hold released by another receipt", f.graph, []string{`UPDATE machine_checkpoint_reservations SET release_receipt=jsonb_set(release_receipt,'{completed_at}','"2020-01-01T00:00:00Z"') WHERE checkpoint_id='` + anchor + `'`}, []string{`UPDATE machine_checkpoint_reservations SET release_receipt=` + quote(receipt) + ` WHERE checkpoint_id='` + anchor + `'`}, RebootRefusalCheckpointDeletionReceiptMismatch},
		{"reboot released", f.graph, []string{`UPDATE machine_reservations SET reboot_storage_release_receipt='{}',disk_released_at=clock_timestamp() WHERE machine_id='` + machine + `'`}, []string{`UPDATE machine_reservations SET reboot_storage_release_receipt=NULL,disk_released_at=NULL WHERE machine_id='` + machine + `'`}, RebootRefusalDeletedOwnerCollected},
		{"machine delete row", f.graph, []string{`INSERT INTO machine_deletions(operation_id,machine_id,create_operation_id,node_id,command_sha256) VALUES(repeat('5',32),'` + machine + `','` + f.start.OperationID + `','node-a',repeat('5',64))`}, []string{`DELETE FROM machine_deletions WHERE machine_id='` + machine + `'`}, RebootRefusalCheckpointDeletedOwnerScope},
		{"cold row", f.graph, []string{`INSERT INTO machine_checkpoint_cold_recoveries(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,source_disk_mib) VALUES(repeat('7',32),'` + anchor + `','` + execProject + `','` + machine + `','node-a','operator','{}',3072)`}, []string{`DELETE FROM machine_checkpoint_cold_recoveries WHERE machine_id='` + machine + `'`}, RebootRefusalCheckpointDeletedOwnerScope},
		{"open file outcome", f.graph, []string{`INSERT INTO machine_files(id,project_id,machine_id,requester_user_id,request_key,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,issued_at,expires_at,private_until,status) SELECT repeat('4',32),project_id,id,'operator','c102-file',decode(repeat('ab',32),'hex'),node_id,operation_id,assignment_id,repeat('a',64),now(),now()+interval '1 minute',now()+interval '16 minutes','pending' FROM machines WHERE id='` + machine + `'`}, []string{`DELETE FROM machine_files WHERE id=repeat('4',32)`}, RebootRefusalDeletedOwnerFileOutcome},
	}
	if aborted {
		cases = append(cases,
			tamperCase{"current operation", f.graph, []string{`UPDATE machines SET current_operation_id=operation_id WHERE id='` + machine + `'`}, []string{`UPDATE machines SET current_operation_id='` + f.resume.OperationID + `' WHERE id='` + machine + `'`}, RebootRefusalCheckpointDeletionPending},
			tamperCase{"abort receipt differs", f.graph, []string{`UPDATE machine_checkpoints SET abort_receipt=jsonb_set(abort_receipt,'{ownership_revision}','2') WHERE id='` + anchor + `'`}, []string{`UPDATE machine_checkpoints SET abort_receipt=jsonb_set(abort_receipt,'{ownership_revision}','1') WHERE id='` + anchor + `'`}, RebootRefusalCheckpointDeletionReceiptMismatch},
		)
	} else {
		// The abort variant binds the generation inside Valid itself.
		cases = append(cases,
			tamperCase{"forged generation", f.graph, consistent(func(c *hostruntime.CheckpointCleanupCommand) { c.NodeGenerationSHA256 = strings.Repeat("6", 64) }), []string{restoreAnchor}, RebootRefusalCheckpointDeletionReceiptMismatch},
			// The retryable variant's version 2 command is outside version 1.
			tamperCase{"resume disposals", f.graph, consistent(func(c *hostruntime.CheckpointCleanupCommand) {
				c.Version = 2
				c.ResumeDisposals = []checkpoint.ResumeRetirementDisposalReference{{Version: 1, OperationID: strings.Repeat("6", 32), RetirementSHA256: strings.Repeat("6", 64), ReceiptSHA256: strings.Repeat("6", 64), DisposedAt: f.result.CompletedAt}}
			}), []string{restoreAnchor}, RebootRefusalCheckpointDeletedOwnerScope},
		)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if len(c.tamper) > 0 {
				f.tamper(t, c.tamper...)
			}
			e := f.s.RegisterRebootRoot(f.ctx, "admin", f.reg(t, strings.Repeat("4", 32), c.graph))
			if len(c.restore) > 0 {
				f.tamper(t, c.restore...)
			}
			if !errors.Is(e, ErrConflict) || deletedRefusalReason(e) != c.reason {
				t.Fatalf("registered or wrong reason: %v (want %s)", e, c.reason)
			}
		})
	}
	f.register(t, f.reg(t, strings.Repeat("5", 32), f.graph))
}

// TestCheckpointDeletedAnchorIsImmutable pins migration 0098: once a
// checkpoint delete completed, its anchor, every checkpoint it pinned and
// their released holds refuse UPDATE of the bound columns and DELETE, and
// both tables refuse TRUNCATE. The collection trigger refuses a
// checkpoint-deleted collection row without that authority.
func TestCheckpointDeletedAnchorIsImmutable(t *testing.T) {
	f := newRebootCheckpointDeletedCP(t, "integrity", nil)
	refused := func(statement, constraint string) {
		t.Helper()
		_, e := f.db.ExecContext(f.ctx, statement)
		var pg *pgconn.PgError
		if e == nil || !errors.As(e, &pg) || pg.ConstraintName != constraint {
			t.Fatalf("%s: %v (want %s)", statement, e, constraint)
		}
	}
	anchor := `WHERE id='` + f.anchor + `'`
	for _, set := range []string{`cleanup_receipt=jsonb_set(cleanup_receipt,'{completed_at}','"2020-01-01T00:00:00Z"')`, `cleanup_command=jsonb_set(cleanup_command,'{node_id}','"x"')`, `cleanup_operation_id=NULL,cleanup_command=NULL,cleanup_receipt=NULL`, `abort_receipt=jsonb_set(abort_receipt,'{ownership_revision}','2')`, `suspend_receipt=jsonb_set(suspend_receipt,'{completed_at}','"2020-01-01T00:00:00Z"')`, `state='aborted'`} {
		refused(`UPDATE machine_checkpoints SET `+set+` `+anchor, "machine_checkpoint_cleanup_history")
	}
	refused(`DELETE FROM machine_checkpoints `+anchor, "machine_checkpoint_cleanup_history")
	refused(`UPDATE machine_checkpoint_reservations SET release_receipt='{}' WHERE checkpoint_id='`+f.anchor+`'`, "machine_checkpoint_cleanup_release_history")
	refused(`DELETE FROM machine_checkpoint_reservations WHERE checkpoint_id='`+f.anchor+`'`, "machine_checkpoint_cleanup_release_history")
	for _, table := range []string{"machine_checkpoints", "machine_checkpoint_reservations"} {
		refused(`TRUNCATE `+table+` CASCADE`, "retained_history_truncate")
	}
	// The peer's rows stay writable: nothing pins them.
	var peer string
	if e := f.db.QueryRowContext(f.ctx, `SELECT id FROM machines WHERE id<>$1 AND project_id=$2 LIMIT 1`, f.machine, execProject).Scan(&peer); e != nil {
		t.Fatal(e)
	}
	// The collection trigger: an authority row for a machine that is not
	// the anchor's.
	refused(`INSERT INTO machine_reboot_collections(operation_id,checkpoint_cleanup_operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,command_sha256,command) VALUES(repeat('c',32),'`+f.command.OperationID+`',repeat('f',32),'node-a','`+peer+`','`+execProject+`','admin','k',repeat('f',64),'{}')`, "reboot_checkpoint_deleted_collection_authority")
}

// TestCheckpointDeletedRecordsRoundTripJSONB is the cross-package digest
// test (design §4.1 "Digest choice", §7.3): the exact intent.json and
// completed.json bytes the real helper writer produced (hostruntime
// TestRebootInventoryAcceptsCheckpointDeletedOwner, printed with
// SHAPEBOX_C102_FIXTURE) survive PostgreSQL jsonb, a strict decode and
// a canonical re-encoding byte for byte, for every accepted variant
// including the D1 integrity evidence. So the control plane's derived
// digests equal the content digests the inventory records.
func TestCheckpointDeletedRecordsRoundTripJSONB(t *testing.T) {
	_, db, ctx, _, _, _ := rebootCPFixture(t)
	for _, variant := range []string{"suspended", "incompatible", "memory.bin", "state.bin"} {
		t.Run(variant, func(t *testing.T) {
			var intent hostruntime.CheckpointCleanupCommand
			var completed hostruntime.CheckpointCleanupResult
			for _, item := range []struct {
				name string
				out  any
			}{{"intent.json", &intent}, {"completed.json", &completed}} {
				raw := checkpointDeletedFixture(t, variant, item.name)
				var stored []byte
				if e := db.QueryRowContext(ctx, `SELECT $1::jsonb::text`, string(raw)).Scan(&stored); e != nil {
					t.Fatal(e)
				}
				if decodeStrictJSON(stored, item.out) != nil {
					t.Fatal("strict decode of the stored record", item.name)
				}
				canonical, _ := json.Marshal(item.out)
				if string(canonical) != string(raw) {
					t.Fatalf("%s does not round-trip:\n%s\n%s", item.name, canonical, raw)
				}
			}
			if !completed.ValidFor(intent) || intent.SHA256() != checkpointDeletedDigest(intent) {
				t.Fatal("writer records invalid")
			}
			if (variant == "memory.bin" || variant == "state.bin") != (intent.Abort != nil && intent.Abort.Command.Refusal.Integrity != nil) {
				t.Fatal("fixture variant")
			}
		})
	}
}

// checkpointDeletedFixture reads the helper writer's exact record bytes for
// variant (testdata/reboot_checkpoint_deleted, produced by the hostruntime
// test with SHAPEBOX_C102_FIXTURE set).
func checkpointDeletedFixture(t *testing.T, variant, name string) []byte {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join("testdata", "reboot_checkpoint_deleted", variant+"."+name))
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

// Hold only the anchor so the real completion replay parks after locking the
// machine. Exercise the registration ownership reader directly because the
// outer RegisterRebootRoot also serializes on the node. Observe both lock
// waits in PostgreSQL before letting the replay finish (CKP-102 §7.3).
func TestRebootRegistrationCheckpointDeletedOwnerLockOrderWithCleanupReplay(t *testing.T) {
	f := newRebootCheckpointDeletedCP(t, "integrity", nil)
	in := f.reg(t, strings.Repeat("2", 32), f.graph)
	gate, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback()
	var gatePID int
	if err := gate.QueryRowContext(f.ctx, `SELECT pg_backend_pid() FROM machine_checkpoints WHERE id=$1 FOR UPDATE`, f.anchor).Scan(&gatePID); err != nil {
		t.Fatal(err)
	}

	waiter := func(blocker int, relation string, done <-chan error) int {
		t.Helper()
		for {
			var pid int
			err := f.db.QueryRowContext(f.ctx, `SELECT COALESCE(max(pid),0) FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND wait_event_type='Lock'
 AND $1=ANY(pg_blocking_pids(pid)) AND EXISTS (
 SELECT 1 FROM pg_locks l WHERE l.pid=pg_stat_activity.pid AND l.locktype='tuple' AND l.relation=$2::regclass)`, blocker, relation).Scan(&pid)
			if err != nil {
				t.Fatal(err)
			}
			if pid != 0 {
				return pid
			}
			select {
			case err := <-done:
				t.Fatal("did not wait for blocking backend", blocker, err)
			case <-f.ctx.Done():
				t.Fatal("lock wait never observed", blocker)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	replay := make(chan error, 1)
	go func() {
		result, repeated, err := f.s.CompleteCheckpointCleanup(f.ctx, f.cert, f.result)
		if err == nil && (!repeated || result.ID != f.anchor) {
			err = errors.New("cleanup did not replay the completed anchor")
		}
		replay <- err
	}()
	replayPID := waiter(gatePID, "machine_checkpoints", replay)

	registered := make(chan error, 1)
	go func() {
		tx, err := f.db.BeginTx(f.ctx, nil)
		if err != nil {
			registered <- err
			return
		}
		defer tx.Rollback()
		closure, err := validateRebootOwnership(f.ctx, tx, in.Registration, in.Graph)
		if err == nil && (len(closure.CheckpointDeleted) != 1 || closure.CheckpointDeleted[0].Binding != f.binding()) {
			err = errors.New("registration lost the checkpoint deletion binding")
		}
		registered <- err
	}()
	waiter(replayPID, "machines", registered)
	if err := gate.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-replay; err != nil {
		t.Fatal("cleanup replay", err)
	}
	if err := <-registered; err != nil {
		t.Fatal("registration after cleanup replay", err)
	}
}
