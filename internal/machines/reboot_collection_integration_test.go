//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"path"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type rebootCollectionCP struct {
	s       *Store
	db      *sql.DB
	ctx     context.Context
	cert    *x509.Certificate
	start   Command
	input   RebootRegistration
	retired hostruntime.RebootRetirementCommand
	copyOp  string
	cpID    string
}

func rebootObservation(g hostruntime.HostGeneration) hostruntime.GenerationObservation {
	return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: rebootTestHash(g)}
}

// rebootSuspendIntoGraph suspends the machine through the real CP checkpoint
// path, adds an unrelated-free resume-copy hold, and records the manifest in
// the retained graph exactly where the inventory would place it.
func rebootSuspendIntoGraph(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, c Command, input *RebootRegistration) (string, string) {
	t.Helper()
	owner := input.Graph.Owners[0]
	if e := s.ConfigureCapacity(ctx, "admin", c.NodeID, Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE machine_runtime_observations SET report=jsonb_set(report,'{status,profile_sha256}',to_jsonb($2::text)) WHERE operation_id=$1`, c.OperationID, owner.ProfileSHA256); e != nil {
		t.Fatal(e)
	}
	r, _, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "reboot-checkpoint")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeCheckpointDiscovery(ctx, cert, r.ID, r.Discovery.SHA256()); e != nil {
		t.Fatal(e)
	}
	h := strings.Repeat("e", 64)
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: input.Registration.OldGeneration.BootID, HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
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
	// An additional resume copy is an independent storage hold.
	copyOp := strings.Repeat("7", 32)
	if _, e = db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES($1,$2,'machine.resume','reboot-copy',decode(repeat('ab',32),'hex'),'{}','succeeded')`, copyOp, execProject); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,additional_disk_mib) VALUES($1,$2,$3,$4,$5,'operator','{}',64)`, copyOp, r.ID, execProject, c.MachineID, c.NodeID); e != nil {
		t.Fatal(e)
	}
	stored := manifest
	node := hostruntime.RecoveryGraphNode{Kind: "manifest", OwnerOperationID: owner.OwnerOperationID, Path: "fleet/" + owner.OwnerOperationID + "/checkpoint-artifacts/" + r.ID + "/manifest.json", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 20}, Mode: 0600, Links: 1, Size: 512, ContentSHA256: strings.Repeat("d", 64), Manifest: &stored}
	input.Graph.Nodes = append(input.Graph.Nodes, node)
	sort.Slice(input.Graph.Nodes, func(i, j int) bool {
		a, b := input.Graph.Nodes[i], input.Graph.Nodes[j]
		return a.Kind+"\x00"+a.OwnerOperationID+"\x00"+a.Path < b.Kind+"\x00"+b.OwnerOperationID+"\x00"+b.Path
	})
	input.Registration.GraphSHA256 = input.Graph.SHA256()
	if !input.Registration.ValidFor(input.Graph) {
		t.Fatal("checkpoint graph fixture invalid")
	}
	return r.ID, copyOp
}

func (f *rebootCollectionCP) register(t *testing.T, in RebootRegistration) {
	t.Helper()
	if e := f.s.RegisterRebootRoot(f.ctx, "admin", in); e != nil {
		t.Fatal("register", e)
	}
	r := in.Registration
	if e := f.s.ConfirmRebootRoot(f.ctx, f.cert, r.RegistrationID, r.SHA256(), rebootObservation(r.CurrentGeneration)); e != nil {
		t.Fatal("confirm", e)
	}
}

func (f *rebootCollectionCP) retire(t *testing.T, machine string, complete bool) hostruntime.RebootRetirementCommand {
	t.Helper()
	r := f.input.Registration
	command, e := f.s.AdmitRebootRetirement(f.ctx, "operator", execProject, machine, r.RegistrationID, "retire-"+machine, true)
	if e != nil {
		t.Fatal("retire", e)
	}
	if complete {
		result := hostruntime.RebootRetirementResult{Version: command.Version, CommandSHA256: command.SHA256For(f.input.Graph), RetirementJournalSHA256: command.RetirementJournalSHA256For(f.input.Graph), CurrentGeneration: r.CurrentGeneration, TerminationBasis: "authenticated_same_node_boot_transition", ProcessStateLost: true, CompletedAt: time.Now().UTC()}
		if e = f.s.CompleteRebootRetirement(f.ctx, f.cert, command.OperationID, result); e != nil {
			t.Fatal("complete retirement", e)
		}
	}
	return command
}

// fresh registers and confirms a new observation of the same root and old
// boot, as required before collection authority can be admitted.
func (f *rebootCollectionCP) fresh(t *testing.T, id string, graph hostruntime.RecoveryGraph, lifetime time.Duration) RebootRegistration {
	t.Helper()
	next := RebootRegistration{Registration: f.input.Registration, Graph: graph}
	next.Registration.RegistrationID = id
	next.Registration.GraphSHA256 = graph.SHA256()
	next.Registration.IssuedAt = time.Now().UTC()
	next.Registration.ExpiresAt = next.Registration.IssuedAt.Add(lifetime)
	if !next.Registration.ValidFor(graph) {
		t.Fatal("fresh registration fixture invalid")
	}
	f.register(t, next)
	return next
}

func newRebootCollectionCP(t *testing.T, withCheckpoint, secondOwner bool) *rebootCollectionCP {
	t.Helper()
	s, db, ctx, cert, start, input := rebootCPFixture(t, secondOwner)
	f := &rebootCollectionCP{s: s, db: db, ctx: ctx, cert: cert, start: start, input: input}
	if withCheckpoint {
		f.cpID, f.copyOp = rebootSuspendIntoGraph(t, s, db, ctx, cert, start, &f.input)
	}
	f.register(t, f.input)
	return f
}

// newRebootRestoredCollectionCP is newRebootCollectionCP (no checkpoint, one
// owner) whose owner is a snapshot-restored (version 3) or imported (version
// 4) machine, as newRebootRestoreCP builds it. released releases the
// machine's restore reference first, as ObserveRuntime of the started
// restore does.
func newRebootRestoredCollectionCP(t *testing.T, version int, released bool) *rebootCollectionCP {
	t.Helper()
	r := newRebootRestoreCP(t, version)
	if released {
		table := "snapshot_restore_references"
		if version == 4 {
			table = "publication_restore_references"
		}
		if _, e := r.db.ExecContext(r.ctx, `UPDATE `+table+` SET released_at=clock_timestamp() WHERE machine_id=$1`, r.start.MachineID); e != nil {
			t.Fatal(e)
		}
	}
	f := &rebootCollectionCP{s: r.s, db: r.db, ctx: r.ctx, cert: r.cert, start: r.start, input: r.registration(t, r.g)}
	f.register(t, f.input)
	return f
}

// collectionResources is the exact plan a helper would observe for the
// selected owner: every registered node, the owner directory and the
// intermediate root-owned directories.
func collectionResources(g hostruntime.RecoveryGraph, machine string) []hostruntime.RebootCollectionResource {
	var owner hostruntime.RecoveryOwnerProfile
	for _, o := range g.Owners {
		if o.MachineID == machine {
			owner = o
		}
	}
	base := "fleet/" + owner.OwnerOperationID
	out := []hostruntime.RebootCollectionResource{{Path: base, Type: "directory", Identity: owner.Directory.Identity, UID: owner.Directory.UID, GID: owner.Directory.GID, Mode: owner.Directory.Mode}}
	dirs := map[string]bool{}
	inode := uint64(1000)
	for _, n := range g.Nodes {
		if n.OwnerOperationID != owner.OwnerOperationID {
			continue
		}
		out = append(out, hostruntime.RebootCollectionResource{Path: n.Path, Type: "file", Identity: n.Identity, UID: n.UID, GID: n.GID, Mode: n.Mode, Links: n.Links, Size: n.Size, ContentSHA256: n.ContentSHA256, ModifiedUnixNano: 1})
		for dir := path.Dir(n.Path); strings.HasPrefix(dir, base+"/"); dir = path.Dir(dir) {
			if !dirs[dir] {
				dirs[dir] = true
				inode++
				out = append(out, hostruntime.RebootCollectionResource{Path: dir, Type: "directory", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: inode}, Mode: 0700})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func collectionReceipt(c hostruntime.RebootCollectionCommand, g hostruntime.RecoveryGraph, current hostruntime.HostGeneration) hostruntime.RebootCollectionResult {
	return hostruntime.NewRebootCollectionResult(c, g, collectionResources(g, c.MachineID), hostruntime.ObjectIdentity{Device: 1, Inode: 999}, current, time.Now().UTC())
}

func projectUsage(t *testing.T, f *rebootCollectionCP) Quota {
	t.Helper()
	tx, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	q, e := usageWhere(f.ctx, tx, `project_id=$1`, execProject)
	if e != nil {
		t.Fatal(e)
	}
	return q
}

func holdState(t *testing.T, f *rebootCollectionCP) string {
	t.Helper()
	var raw string
	if e := f.db.QueryRowContext(f.ctx, `SELECT jsonb_build_object('reservation',(SELECT to_jsonb(r) FROM machine_reservations r WHERE machine_id=$1),'checkpoints',(SELECT jsonb_agg(to_jsonb(x) ORDER BY checkpoint_id) FROM machine_checkpoint_reservations x WHERE project_id=$2),'copies',(SELECT jsonb_agg(to_jsonb(x) ORDER BY resume_operation_id) FROM machine_reboot_collection_copy_releases x),'collections',(SELECT jsonb_agg(to_jsonb(x)) FROM machine_reboot_collections x))::text`, f.start.MachineID, execProject).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	return raw
}

// A transaction that loses its final acknowledgement cannot report an
// execution, command, repair or receipt, even on an otherwise exact replay.
func checkRebootCommit[T any](t *testing.T, f *rebootCollectionCP, label string, read func(*Store) (T, error)) {
	t.Helper()
	var zero T
	for _, committed := range []bool{false, true} {
		got, err := read(unconfirmedRelease(t, f.ctx, f.s, committed))
		if !errors.Is(err, errReleaseCommit) {
			t.Fatalf("%s missed commit: %v", label, err)
		}
		if !reflect.DeepEqual(got, zero) {
			t.Errorf("%s returned a value with commit error (committed=%t)", label, committed)
		}
	}
}

func TestRebootCollectionReleasesExactHoldsOnce(t *testing.T) {
	f := newRebootCollectionCP(t, true, false)
	machine := f.start.MachineID
	if _, err := f.db.ExecContext(f.ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'viewer','viewer')`, execProject); err != nil {
		t.Fatal(err)
	}
	// Collection requires a completed retirement, not merely a fence.
	f.retire(t, machine, false)
	next := f.fresh(t, strings.Repeat("c", 32), f.input.Graph, 10*time.Minute)
	if _, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, next.Registration.RegistrationID, "early", true); !errors.Is(e, ErrConflict) {
		t.Fatal("collection before retirement receipt", e)
	}
	var retirement string
	if e := f.db.QueryRowContext(f.ctx, `SELECT operation_id FROM machine_reboot_retirements WHERE machine_id=$1`, machine).Scan(&retirement); e != nil {
		t.Fatal(e)
	}
	var retirementCommand hostruntime.RebootRetirementCommand
	{
		tx, _ := f.db.BeginTx(f.ctx, nil)
		row, e := loadCompletedRebootRetirement(f.ctx, tx, machine, execProject)
		tx.Rollback()
		if !errors.Is(e, ErrConflict) {
			t.Fatal("incomplete retirement loaded", e)
		}
		_ = row
	}
	checkRebootCommit(t, f, "retirement replay", func(s *Store) (hostruntime.RebootRetirementCommand, error) {
		return s.AdmitRebootRetirement(f.ctx, "operator", execProject, machine, f.input.Registration.RegistrationID, "retire-"+machine, true)
	})
	checkRebootCommit(t, f, "retirement", func(s *Store) (hostruntime.RebootRetirementExecution, error) {
		return s.AuthorizeRebootRetirement(f.ctx, f.cert, retirement)
	})
	checkRebootCommit(t, f, "preparation", func(s *Store) (hostruntime.RebootRetirementExecution, error) {
		return s.AuthorizeRebootPreparation(f.ctx, f.cert, retirement)
	})
	authority, e := f.s.AuthorizeRebootRetirement(f.ctx, f.cert, retirement)
	if e != nil {
		t.Fatal(e)
	}
	retirementCommand = authority.Command
	result := hostruntime.RebootRetirementResult{Version: 1, CommandSHA256: retirementCommand.SHA256For(f.input.Graph), RetirementJournalSHA256: retirementCommand.RetirementJournalSHA256For(f.input.Graph), CurrentGeneration: f.input.Registration.CurrentGeneration, TerminationBasis: "authenticated_same_node_boot_transition", ProcessStateLost: true, CompletedAt: time.Now().UTC()}
	if e = f.s.CompleteRebootRetirement(f.ctx, f.cert, retirement, result); e != nil {
		t.Fatal(e)
	}
	next = f.fresh(t, strings.Repeat("d", 32), f.input.Graph, 10*time.Minute)
	id := next.Registration.RegistrationID
	if _, e = f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, id, "collect", false); !errors.Is(e, ErrInvalid) {
		t.Fatal("storage loss not acknowledged", e)
	}
	if _, e = f.s.AdmitRebootCollection(f.ctx, "viewer", execProject, machine, id, "collect", true); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer admitted collection", e)
	}
	if _, e = f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, strings.Repeat("9", 32), "collect", true); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("unknown registration", e)
	}
	before := projectUsage(t, f)
	command, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, id, "collect", true)
	if e != nil {
		t.Fatal("admit", e)
	}
	checkStatus := func(want string) {
		t.Helper()
		read := func(s *Store) (RebootCollectionStatus, error) {
			return s.RebootCollectionStatus(f.ctx, "viewer", execProject, machine, command.OperationID)
		}
		checkRebootCommit(t, f, "status", read)
		got, err := read(f.s)
		if err != nil || got != (RebootCollectionStatus{ProjectID: execProject, MachineID: machine, OperationID: command.OperationID, Status: want}) {
			t.Fatalf("status: %+v %v", got, err)
		}
		for _, scope := range [][4]string{
			{"foreign", execProject, machine, command.OperationID},
			{"viewer", "project", machine, command.OperationID},
			{"viewer", execProject, strings.Repeat("4", 32), command.OperationID},
			{"viewer", execProject, machine, retirement},
		} {
			out, err := f.s.RebootCollectionStatus(f.ctx, scope[0], scope[1], scope[2], scope[3])
			if !errors.Is(err, ErrUnauthorized) || out != (RebootCollectionStatus{}) {
				t.Fatal("mismatched scope", out, err)
			}
		}
	}
	checkStatus("running")
	if len(command.Reservations.Checkpoints) != 1 || command.Reservations.Checkpoints[0].CheckpointID != f.cpID || len(command.Reservations.ResumeCopies) != 1 || command.Reservations.ResumeCopies[0].ResumeOperationID != f.copyOp {
		t.Fatal("admission did not bind every storage hold", command.Reservations)
	}
	replay, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, id, "collect", true)
	if e != nil || replay.SHA256For(next.Graph) != command.SHA256For(next.Graph) {
		t.Fatal("unstable admission replay", e)
	}
	if _, e = f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, id, "second", true); !errors.Is(e, ErrConflict) {
		t.Fatal("second collection of one machine", e)
	}
	if after := projectUsage(t, f); after != before {
		t.Fatal("admission released a hold", before, after)
	}
	// Grants: original node, exact generation, dedicated scope.
	if _, e = f.s.AuthorizeRebootCollection(f.ctx, f.cert, command.OperationID, rebootObservation(f.input.Registration.OldGeneration)); !errors.Is(e, ErrConflict) {
		t.Fatal("old boot authorized", e)
	}
	other := f.input.Registration.CurrentGeneration
	other.BootID = "31234567-89ab-cdef-0123-456789abcdef"
	if _, e = f.s.AuthorizeRebootCollection(f.ctx, f.cert, command.OperationID, rebootObservation(other)); !errors.Is(e, ErrConflict) {
		t.Fatal("unregistered generation authorized without repair", e)
	}
	execution, e := f.s.AuthorizeRebootCollection(f.ctx, f.cert, command.OperationID, rebootObservation(f.input.Registration.CurrentGeneration))
	if e != nil || !execution.Valid() || execution.Repair != nil {
		t.Fatal("authorize", e)
	}
	if executiongrant.VerifyCheckpointFor(f.s.signer.PublicKey(), execution.Grant, executiongrant.RebootCollectionScope, execution.Authority.SHA256(), f.start.NodeID, f.input.Registration.CurrentGenerationSHA256, command.OperationID, time.Now().UTC()) != nil {
		t.Fatal("grant does not verify for the exact authority")
	}
	if executiongrant.VerifyCheckpointFor(f.s.signer.PublicKey(), execution.Grant, executiongrant.RebootRetirementScope, execution.Authority.SHA256(), f.start.NodeID, f.input.Registration.CurrentGenerationSHA256, command.OperationID, time.Now().UTC()) == nil {
		t.Fatal("collection grant accepted as retirement")
	}
	// Forged or tampered receipts release nothing.
	held := holdState(t, f)
	receipt := collectionReceipt(command, next.Graph, f.input.Registration.CurrentGeneration)
	forged := receipt
	forged.Resources = append(append([]hostruntime.RebootCollectionResource(nil), receipt.Resources...), hostruntime.RebootCollectionResource{Path: "fleet/" + f.start.OperationID + "/zz-foreign", Type: "file", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 4242}, Mode: 0600, Links: 1, Size: 1, ContentSHA256: strings.Repeat("1", 64)})
	if e = f.s.CompleteRebootCollection(f.ctx, f.cert, command.OperationID, forged); !errors.Is(e, ErrConflict) {
		t.Fatal("foreign resource accepted", e)
	}
	if e = f.s.CompleteRebootCollection(f.ctx, nil, command.OperationID, receipt); e == nil {
		t.Fatal("unauthenticated completion")
	}
	// A well-formed receipt for a later boot the CP never granted (no repair
	// was issued for it) releases nothing.
	if e = f.s.CompleteRebootCollection(f.ctx, f.cert, command.OperationID, collectionReceipt(command, next.Graph, other)); !errors.Is(e, ErrConflict) {
		t.Fatal("ungranted generation receipt accepted", e)
	}
	if holdState(t, f) != held {
		t.Fatal("refused receipt changed holds")
	}
	if e = f.s.CompleteRebootCollection(f.ctx, f.cert, command.OperationID, receipt); e != nil {
		t.Fatal("complete", e)
	}
	after := projectUsage(t, f)
	freed := command.Reservations.MachineDiskMiB + command.Reservations.Checkpoints[0].DiskMiB + command.Reservations.ResumeCopies[0].DiskMiB
	if after.Machines != before.Machines-1 || after.DiskMiB != before.DiskMiB-freed || after.VCPUs != before.VCPUs || after.MemoryMiB != before.MemoryMiB {
		t.Fatal("inexact release", before, after, freed)
	}
	var storage, checkpointReceipt, copyReceipt, status string
	if e = f.db.QueryRowContext(f.ctx, `SELECT r.reboot_storage_release_receipt::text,(SELECT release_receipt::text FROM machine_checkpoint_reservations WHERE checkpoint_id=$2),(SELECT receipt::text FROM machine_reboot_collection_copy_releases WHERE resume_operation_id=$3 AND collection_operation_id=$4),(SELECT status FROM operations WHERE id=$4) FROM machine_reservations r WHERE r.machine_id=$1 AND r.released_at IS NOT NULL AND r.disk_released_at IS NOT NULL`, machine, f.cpID, f.copyOp, command.OperationID).Scan(&storage, &checkpointReceipt, &copyReceipt, &status); e != nil {
		t.Fatal("release receipts", e)
	}
	if storage != checkpointReceipt || storage != copyReceipt || status != "succeeded" || !strings.Contains(storage, command.OperationID) {
		t.Fatal("release receipts differ", storage, checkpointReceipt, copyReceipt, status)
	}
	checkStatus("succeeded")
	released := holdState(t, f)
	if e = f.s.CompleteRebootCollection(f.ctx, f.cert, command.OperationID, receipt); e != nil {
		t.Fatal("exact replay", e)
	}
	later := receipt
	later.CompletedAt = later.CompletedAt.Add(time.Second)
	if e = f.s.CompleteRebootCollection(f.ctx, f.cert, command.OperationID, later); !errors.Is(e, ErrConflict) {
		t.Fatal("second receipt accepted", e)
	}
	if holdState(t, f) != released || projectUsage(t, f) != after {
		t.Fatal("replay double released")
	}
	if _, e = f.s.AuthorizeRebootCollection(f.ctx, f.cert, command.OperationID, rebootObservation(f.input.Registration.CurrentGeneration)); !errors.Is(e, ErrConflict) {
		t.Fatal("grant after completion", e)
	}
	if _, e = f.s.AdmitRebootCollectionRepair(f.ctx, "admin", command.OperationID, 1); !errors.Is(e, ErrConflict) {
		t.Fatal("repair after completion", e)
	}
	checkRebootCommit(t, f, "receipt", func(s *Store) (hostruntime.RebootCollectionResult, error) {
		return s.RebootCollectionReceipt(f.ctx, f.cert, command.OperationID)
	})
	stored, e := f.s.RebootCollectionReceipt(f.ctx, f.cert, command.OperationID)
	if e != nil || rebootTestHash(stored) != rebootTestHash(receipt) {
		t.Fatal("receipt lookup", e)
	}
	// The fence is permanent; history is immutable.
	var desired string
	if e = f.db.QueryRowContext(f.ctx, `SELECT desired_state FROM machines WHERE id=$1`, machine).Scan(&desired); e != nil || desired != "reboot_fenced" {
		t.Fatal("collection changed fence", desired, e)
	}
	if _, e = f.s.AuthorizeStart(f.ctx, f.cert, f.start.OperationID, f.start.SHA256()); e == nil {
		t.Fatal("ordinary grant after collection")
	}
	for _, q := range []string{
		`UPDATE machine_reservations SET reboot_storage_release_receipt='{}' WHERE machine_id=$1`,
		`UPDATE machine_reboot_collections SET result='{}' WHERE machine_id=$1`,
		`DELETE FROM machine_reboot_collections WHERE machine_id=$1`,
		`DELETE FROM machine_reboot_collection_copy_releases WHERE collection_operation_id IN (SELECT operation_id FROM machine_reboot_collections WHERE machine_id=$1)`,
		`DELETE FROM machine_reboot_collection_grants WHERE operation_id IN (SELECT operation_id FROM machine_reboot_collections WHERE machine_id=$1)`,
	} {
		if _, e = f.db.ExecContext(f.ctx, q, machine); e == nil {
			t.Fatal("immutable history changed", q)
		}
	}
}

func TestRebootCollectionRepairGenerationsAndSecondBoot(t *testing.T) {
	f := newRebootCollectionCP(t, false, false)
	machine := f.start.MachineID
	f.retire(t, machine, true)
	next := f.fresh(t, strings.Repeat("c", 32), f.input.Graph, 3*time.Second)
	command, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, next.Registration.RegistrationID, "collect", true)
	if e != nil {
		t.Fatal(e)
	}
	checkRebootCommit(t, f, "collection replay", func(s *Store) (hostruntime.RebootCollectionCommand, error) {
		return s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, next.Registration.RegistrationID, "collect", true)
	})
	time.Sleep(time.Until(next.Registration.ExpiresAt) + 10*time.Millisecond)
	current := rebootObservation(f.input.Registration.CurrentGeneration)
	if _, e = f.s.AuthorizeRebootCollection(f.ctx, f.cert, command.OperationID, current); !errors.Is(e, ErrConflict) {
		t.Fatal("expired original window authorized", e)
	}
	if _, e = f.s.AdmitRebootCollectionRepair(f.ctx, "operator", command.OperationID, 1); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("project operator issued repair", e)
	}
	if _, e = f.s.AdmitRebootCollectionRepair(f.ctx, "admin", command.OperationID, 2); !errors.Is(e, ErrConflict) {
		t.Fatal("skipped repair generation", e)
	}
	repair, e := f.s.AdmitRebootCollectionRepair(f.ctx, "admin", command.OperationID, 1)
	if e != nil {
		t.Fatal("repair", e)
	}
	checkRebootCommit(t, f, "repair replay", func(s *Store) (hostruntime.RebootCollectionRepair, error) {
		return s.AdmitRebootCollectionRepair(f.ctx, "admin", command.OperationID, 1)
	})
	again, e := f.s.AdmitRebootCollectionRepair(f.ctx, "admin", command.OperationID, 1)
	if e != nil || again.SHA256() != repair.SHA256() {
		t.Fatal("unstable repair replay", e)
	}
	// After a second reboot of the same machine identity, the repair window
	// authorizes the node's new generation; the old boot never.
	second := f.input.Registration.CurrentGeneration
	second.BootID = "21234567-89ab-cdef-0123-456789abcdef"
	if _, e = f.s.AuthorizeRebootCollection(f.ctx, f.cert, command.OperationID, rebootObservation(f.input.Registration.OldGeneration)); !errors.Is(e, ErrConflict) {
		t.Fatal("old boot authorized by repair", e)
	}
	execution, e := f.s.AuthorizeRebootCollection(f.ctx, f.cert, command.OperationID, rebootObservation(second))
	if e != nil || execution.Repair == nil || execution.Authority.Generation != 1 || !execution.Valid() {
		t.Fatal("repair authority", e)
	}
	if execution.Grant.Payload.NodeGenerationSHA256 != rebootTestHash(second) {
		t.Fatal("grant not bound to the current generation")
	}
	if e = f.s.CompleteRebootCollection(f.ctx, f.cert, command.OperationID, collectionReceipt(command, next.Graph, second)); e != nil {
		t.Fatal("complete after repair", e)
	}
	var grants, repairs int
	if e = f.db.QueryRowContext(f.ctx, `SELECT (SELECT count(*) FROM machine_reboot_collection_grants WHERE operation_id=$1),(SELECT count(*) FROM machine_reboot_collection_repairs WHERE operation_id=$1)`, command.OperationID).Scan(&grants, &repairs); e != nil || grants != 1 || repairs != 1 {
		t.Fatal("authority history", grants, repairs, e)
	}
}

func TestRebootCollectionRefusesBusyChangedOrDriftedState(t *testing.T) {
	t.Run("in-flight-operation", func(t *testing.T) {
		f := newRebootCollectionCP(t, false, false)
		f.retire(t, f.start.MachineID, true)
		next := f.fresh(t, strings.Repeat("c", 32), f.input.Graph, 10*time.Minute)
		if _, e := f.db.ExecContext(f.ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.other','busy',decode(repeat('cd',32),'hex'),jsonb_build_object('machine_id',$3::text))`, strings.Repeat("8", 32), execProject, f.start.MachineID); e != nil {
			t.Fatal(e)
		}
		if _, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, f.start.MachineID, next.Registration.RegistrationID, "collect", true); !errors.Is(e, ErrConflict) {
			t.Fatal("busy machine admitted", e)
		}
	})
	t.Run("unreleased-restore-reference", func(t *testing.T) {
		// The machine's own restore reference, unreleased before the fence
		// (the fence forbids releasing it after), keeps every hold.
		//
		// This subtest used to seed a snapshot_restore_references row for the
		// fixture's ordinary version 1 machine. No product path makes that
		// state: RestoreSnapshot and the publication restore admission insert
		// the reference row in the same transaction as the restored machine,
		// whose owner operation is the version 3 or 4 restore command. Since
		// CKP-06 R1 the ownership check (rebootRestoreBound) refuses a
		// reference row on an ordinary owner, so that fixture is now refused
		// at retirement admission, before collection is reached. The subtest
		// is therefore built on an imported owner (newRebootRestoreCP, version
		// 4): its start command, publication restore reference and owner
		// records are the ones the admission and the helper leave. An import,
		// not a snapshot restore, because a snapshot-restored owner keeps its
		// root reference outside fleet/<owner>/ and so is never collectable
		// (checked below); the collection busy-set reference check
		// (rebootCollectionPreconditions) is only reachable through an import.
		imported := func(released bool) (*rebootCollectionCP, string) {
			f := newRebootRestoredCollectionCP(t, 4, released)
			f.retire(t, f.start.MachineID, true)
			return f, f.start.MachineID
		}
		f, machine := imported(false)
		next := f.fresh(t, strings.Repeat("c", 32), f.input.Graph, 10*time.Minute)
		if _, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, next.Registration.RegistrationID, "collect", true); !errors.Is(e, ErrConflict) {
			t.Fatal("machine holding an import restore reference admitted", e)
		}
		// The 0084 fence keeps the reference of the fenced machine as it is.
		var pg *pgconn.PgError
		if _, e := f.db.ExecContext(f.ctx, `UPDATE publication_restore_references SET released_at=clock_timestamp() WHERE machine_id=$1`, machine); !errors.As(e, &pg) || pg.Code != "23514" || pg.ConstraintName != "machine_reboot_recovery_fence" {
			t.Fatal("fenced restore reference released", e)
		}
		// The refusal is exactly the reference: released before the fence
		// (ObserveRuntime of the started import), collection is admitted.
		f, machine = imported(true)
		next = f.fresh(t, strings.Repeat("c", 32), f.input.Graph, 10*time.Minute)
		if _, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, next.Registration.RegistrationID, "collect", true); e != nil {
			t.Fatal("released reference still refused", e)
		}
		// A snapshot-restored owner registers and retires, but its root
		// reference record (snapshot-restores/<op>.json) is outside its owner
		// subgraph, so collection fails closed even with the reference
		// released.
		f = newRebootRestoredCollectionCP(t, 3, true)
		machine = f.start.MachineID
		f.retire(t, machine, true)
		next = f.fresh(t, strings.Repeat("c", 32), f.input.Graph, 10*time.Minute)
		if _, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, next.Registration.RegistrationID, "collect", true); !errors.Is(e, ErrConflict) {
			t.Fatal("snapshot-restored owner admitted for collection", e)
		}
	})
	t.Run("changed-owner-storage", func(t *testing.T) {
		f := newRebootCollectionCP(t, false, false)
		f.retire(t, f.start.MachineID, true)
		changed := f.input.Graph
		changed.Owners = append([]hostruntime.RecoveryOwnerProfile(nil), changed.Owners...)
		changed.Nodes = append([]hostruntime.RecoveryGraphNode(nil), changed.Nodes...)
		changed.Nodes[0].Identity.Inode = 77
		next := f.fresh(t, strings.Repeat("c", 32), changed, 10*time.Minute)
		if _, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, f.start.MachineID, next.Registration.RegistrationID, "collect", true); !errors.Is(e, ErrConflict) {
			t.Fatal("storage different from the retired graph admitted", e)
		}
	})
	t.Run("hold-drift-before-completion", func(t *testing.T) {
		f := newRebootCollectionCP(t, true, false)
		f.retire(t, f.start.MachineID, true)
		next := f.fresh(t, strings.Repeat("c", 32), f.input.Graph, 10*time.Minute)
		command, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, f.start.MachineID, next.Registration.RegistrationID, "collect", true)
		if e != nil {
			t.Fatal(e)
		}
		// Granted before the drift, so only the drift can refuse completion.
		if _, e = f.s.AuthorizeRebootCollection(f.ctx, f.cert, command.OperationID, rebootObservation(f.input.Registration.CurrentGeneration)); e != nil {
			t.Fatal("authorize", e)
		}
		if _, e = f.db.ExecContext(f.ctx, `UPDATE machine_checkpoint_reservations SET disk_mib=disk_mib+1 WHERE checkpoint_id=$1`, f.cpID); e != nil {
			t.Fatal(e)
		}
		held := holdState(t, f)
		if e = f.s.CompleteRebootCollection(f.ctx, f.cert, command.OperationID, collectionReceipt(command, next.Graph, f.input.Registration.CurrentGeneration)); !errors.Is(e, ErrConflict) {
			t.Fatal("drifted holds released", e)
		}
		if holdState(t, f) != held {
			t.Fatal("refusal changed holds")
		}
		if _, e = f.s.AuthorizeRebootCollection(f.ctx, f.cert, command.OperationID, rebootObservation(f.input.Registration.CurrentGeneration)); !errors.Is(e, ErrConflict) {
			t.Fatal("drifted holds authorized", e)
		}
	})
}

func TestRebootCollectionSharedRootSequential(t *testing.T) {
	f := newRebootCollectionCP(t, false, true)
	owners := f.input.Graph.Owners
	for _, o := range owners {
		f.retire(t, o.MachineID, true)
	}
	first, second := owners[0], owners[1]
	next := f.fresh(t, strings.Repeat("c", 32), f.input.Graph, 10*time.Minute)
	command, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, first.MachineID, next.Registration.RegistrationID, "first", true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.s.AuthorizeRebootCollection(f.ctx, f.cert, command.OperationID, rebootObservation(f.input.Registration.CurrentGeneration)); e != nil {
		t.Fatal("authorize first", e)
	}
	if e = f.s.CompleteRebootCollection(f.ctx, f.cert, command.OperationID, collectionReceipt(command, next.Graph, f.input.Registration.CurrentGeneration)); e != nil {
		t.Fatal(e)
	}
	// The remaining owner needs a fresh observation of the root without the
	// collected owner; its selected storage is unchanged from its retirement.
	remaining := f.input.Graph
	remaining.Owners = []hostruntime.RecoveryOwnerProfile{second}
	remaining.Nodes = nil
	for _, n := range f.input.Graph.Nodes {
		if n.OwnerOperationID == second.OwnerOperationID {
			remaining.Nodes = append(remaining.Nodes, n)
		}
	}
	// The old full graph can no longer be registered: its collected owner
	// holds nothing, so the original closure is not reproducible.
	full := RebootRegistration{Registration: f.input.Registration, Graph: f.input.Graph}
	full.Registration.RegistrationID = strings.Repeat("e", 32)
	full.Registration.IssuedAt = time.Now().UTC()
	full.Registration.ExpiresAt = full.Registration.IssuedAt.Add(time.Minute)
	if e = f.s.RegisterRebootRoot(f.ctx, "admin", full); e == nil {
		t.Fatal("collected owner re-registered")
	}
	after := f.fresh(t, strings.Repeat("f", 32), remaining, 10*time.Minute)
	command2, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, second.MachineID, after.Registration.RegistrationID, "second", true)
	if e != nil {
		t.Fatal("remaining owner collection", e)
	}
	if _, e = f.s.AuthorizeRebootCollection(f.ctx, f.cert, command2.OperationID, rebootObservation(f.input.Registration.CurrentGeneration)); e != nil {
		t.Fatal("authorize second", e)
	}
	if e = f.s.CompleteRebootCollection(f.ctx, f.cert, command2.OperationID, collectionReceipt(command2, after.Graph, f.input.Registration.CurrentGeneration)); e != nil {
		t.Fatal(e)
	}
	var held int
	if e = f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM machine_reservations WHERE project_id=$1 AND released_at IS NULL`, execProject).Scan(&held); e != nil || held != 0 {
		t.Fatal("holds remain", held, e)
	}
}

func rebootCollectionBusyFor(t *testing.T, db *sql.DB, ctx context.Context, project, machine string) bool {
	t.Helper()
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	busy, e := rebootCollectionBusy(ctx, tx, project, machine, "")
	if e != nil {
		t.Fatal(e)
	}
	return busy
}

// TestRebootCollectionBusyCoversRetirementBusySet pins that collection never
// refuses less than retirement admission: every per-clause fixture of the
// retirement busy set, including a started publication collection, marks the
// machine busy for collection too, and only its durable result clears it.
func TestRebootCollectionBusyCoversRetirementBusySet(t *testing.T) {
	probe := rebootBusyClauses("m", "p", "n", "o")
	for i := range append(probe, rebootBusyClause{name: "publication_collection"}) {
		name := "publication_collection"
		if i < len(probe) {
			name = probe[i].name
		}
		t.Run(name, func(t *testing.T) {
			_, db, ctx, _, start, input := rebootCPFixture(t, true)
			peer := input.Graph.Owners[0].MachineID
			if peer == start.MachineID {
				peer = input.Graph.Owners[1].MachineID
			}
			var seed []string
			var complete string
			if i < len(probe) {
				clause := rebootBusyClauses(peer, execProject, start.NodeID, start.OperationID)[i]
				seed, complete = clause.seed, clause.complete
			} else {
				var template string
				if e := db.QueryRowContext(ctx, `SELECT template_id FROM machines WHERE id=$1`, peer).Scan(&template); e != nil {
					t.Fatal(e)
				}
				seed, complete = startedCollection(peer, execProject, start.NodeID, template)
			}
			if rebootCollectionBusyFor(t, db, ctx, execProject, peer) {
				t.Fatal("fixture already busy")
			}
			execAll(t, db, ctx, seed...)
			if !rebootBusy(t, db, ctx, execProject, peer) || !rebootCollectionBusyFor(t, db, ctx, execProject, peer) {
				t.Fatal("retirement-busy authority not busy for collection")
			}
			if rebootCollectionBusyFor(t, db, ctx, execProject, start.MachineID) {
				t.Fatal("peer authority made another machine busy")
			}
			execAll(t, db, ctx, complete)
			if rebootCollectionBusyFor(t, db, ctx, execProject, peer) {
				t.Fatal("durable result still busy")
			}
		})
	}
}

// CKP-49: isolate the reference check from the separate graph restriction.
// A snapshot restore has a root reference outside the owner's subgraph,
// so full collection admission must refuse even the released control.
func TestRebootCollectionSnapshotRestoreReferencePrecondition(t *testing.T) {
	for _, tc := range []struct {
		name     string
		released bool
		want     error
	}{
		{"held", false, ErrConflict},
		{"released-before-fence", true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRebootRestoredCollectionCP(t, 3, tc.released)
			machine := f.start.MachineID
			f.retire(t, machine, true)
			tx, err := f.db.BeginTx(f.ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			var released bool
			if err := tx.QueryRowContext(f.ctx, `SELECT released_at IS NOT NULL
				FROM snapshot_restore_references WHERE machine_id=$1`, machine).Scan(&released); err != nil || released != tc.released {
				t.Fatal("snapshot restore reference", released, err)
			}
			err = rebootCollectionPreconditions(f.ctx, tx, machine, execProject, f.input.Registration.NodeID, "")
			if !errors.Is(err, tc.want) {
				t.Fatalf("collection preconditions: got %v, want %v", err, tc.want)
			}
		})
	}
}
