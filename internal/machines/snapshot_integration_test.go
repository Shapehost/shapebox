//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"strings"
	"sync"
	"testing"
	"time"
)

func snapshotFixture(t *testing.T, gate, clean bool) (*Store, *sql.DB, context.Context, *x509.Certificate, Command) {
	t.Helper()
	return snapshotFixtureForPair(t, gate, clean, nil)
}

func snapshotFixtureForPair(t *testing.T, gate, clean bool, guest *recoveryGuest) (*Store, *sql.DB, context.Context, *x509.Certificate, Command) {
	t.Helper()
	s, db, ctx, policy := admissionFixture(t)
	// The base qualification profile differs from each fleet owner's profile.
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Receipt: `jsonb_set(q.receipt,'{host_generation,profile_sha256}',to_jsonb(repeat('7',64)))`})
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s.signer, e = executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); e != nil {
		t.Fatal(e)
	}
	if guest != nil {
		raw, err := json.Marshal(guest.pins)
		if err != nil || !gate || !clean {
			t.Fatal("invalid recovery fixture")
		}
		if _, err := db.ExecContext(ctx, `UPDATE node_artifact_policies SET manifest=$1::jsonb,manifest_sha256=$2 WHERE id=$3`, string(raw), guest.pin, policy); err != nil {
			t.Fatal(err)
		}
		requalify(t, ctx, db, "node-a", qualificationtest.Requalification{
			Receipt: `jsonb_set(q.receipt,'{host_generation,artifacts}',$2::jsonb)`, Args: []any{string(raw)},
		})
	} else if gate {
		if _, e := db.ExecContext(ctx, `UPDATE node_artifact_policies SET manifest=manifest||jsonb_build_object('initrd',repeat('9',64))`); e != nil {
			t.Fatal(e)
		}
		requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Receipt: `jsonb_set(q.receipt,'{host_generation,artifacts,initrd}',to_jsonb(repeat('9',64)))`})
	}
	template := admissionTemplate(t, s, ctx, policy)
	cert := deliveryCert(t, db, ctx, "node-a")
	if _, _, e := s.Create(ctx, "operator", "project", "source", template.ID); e != nil {
		t.Fatal(e)
	}
	c, e := s.NextCommand(ctx, cert)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	snapshotStopForPair(t, s, ctx, cert, c, "operator", "project", clean, guest)
	return s, db, ctx, cert, *c
}
func snapshotStopFixture(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, c *Command, actor, project string, clean bool) {
	t.Helper()
	snapshotStopForPair(t, s, ctx, cert, c, actor, project, clean, nil)
}

func snapshotStopForPair(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, c *Command, actor, project string, clean bool, guest *recoveryGuest) {
	t.Helper()
	var e error
	running := runtimeReport(*c, "running", true)
	if c.Action == "machine.restore" || c.Action == "machine.restore.publication" {
		// A fork cannot start before its snapshot was captured.
		running.Status.StartedAt = running.ObservedAt
	}
	if _, _, e = s.ObserveRuntime(ctx, cert, running); e != nil {
		t.Fatal(e)
	}
	stop, _, e := s.Stop(ctx, actor, project, c.MachineID, "stop-"+c.MachineID)
	if e != nil {
		t.Fatal(e)
	}
	completeSnapshotStopForPair(t, s, ctx, cert, c, running, stop, clean, guest)
}

func completeSnapshotStop(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, c *Command, running RuntimeObservation, stop StopRequest, clean bool) StopResult {
	t.Helper()
	return completeSnapshotStopForPair(t, s, ctx, cert, c, running, stop, clean, nil)
}

func completeSnapshotStopForPair(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, c *Command, running RuntimeObservation, stop StopRequest, clean bool, guest *recoveryGuest) StopResult {
	t.Helper()
	stopped := running
	stopped.ReportKey = strings.Repeat("4", 32)
	stopped.ObservedAt = time.Now().UTC()
	stopped.Status.State = "stopped"
	stopped.Status.StoppedAt = &stopped.ObservedAt
	stopped.Status.Evidence.CleanupVerified = true
	if clean {
		q := guestprotocol.ShutdownRequest{Version: 1, StopOperationID: stop.OperationID, StartOperationID: c.OperationID, StartCommandSHA256: c.SHA256(), GuestBootID: running.Status.GuestBootID, AgentEpoch: strings.Repeat("d", 32)}
		exit := 0
		fs := hostruntime.FilesystemCleanEvidence{Version: 1, Scope: "ext4_superblock_clean_v1", UUID: strings.Repeat("b", 32), FilesystemBytes: 128 << 20, BlockSize: 4096, SuperblockSHA256: strings.Repeat("a", 64), CleanlyUnmounted: true, ChecksumVerified: true, OrphansAbsent: true, ErrorsAbsent: true}
		other := fs
		other.UUID = strings.Repeat("c", 32)
		if guest != nil {
			fs, other = guest.clean[0], guest.clean[1]
		}
		stopped.Status.Shutdown = &hostruntime.ShutdownEvidence{Version: 1, StopOperationID: q.StopOperationID, StartOperationID: q.StartOperationID, StartCommandSHA256: q.StartCommandSHA256, GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, RequestSHA256: q.SHA256(), GuestAccepted: true, GuestDrained: true, GuestSynced: true, ProcessExited: true, ExitCode: &exit, Outcome: "guest_shutdown_observed", RootFilesystem: &fs, DataFilesystem: &other}
	}
	if _, _, e := s.ObserveRuntime(ctx, cert, stopped); e != nil {
		t.Fatal(e)
	}
	result := StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: stopped.Status}
	if _, replay, e := s.CompleteStop(ctx, cert, result); e != nil || replay {
		t.Fatal("complete snapshot source stop", replay, e)
	}
	return result
}
func snapshotReady(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, c Command, key string) Snapshot {
	t.Helper()
	r, replay, e := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, key)
	if e != nil || replay {
		t.Fatal("create", r, e)
	}
	return completeAdmittedSnapshot(t, s, ctx, cert, r)
}

func completeAdmittedSnapshot(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, r Snapshot) Snapshot {
	t.Helper()
	result := admittedSnapshotResult(t, r)
	if _, _, e := s.CompleteSnapshot(ctx, cert, result); e != nil {
		t.Fatal("completion", e)
	}
	r, e := s.GetSnapshot(ctx, "operator", "project", r.ID)
	if e != nil {
		t.Fatal(e)
	}
	return r
}

func admittedSnapshotResult(t *testing.T, r Snapshot) hostruntime.SnapshotResult {
	t.Helper()
	// The command timestamp comes from PostgreSQL, which may run in a VM with
	// a different wall clock than this test process. This synthetic completion
	// must follow its issued command, independent of the caller's clock.
	m := hostruntime.SnapshotManifest{Version: 1, Command: r.Command, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}, CreatedAt: r.Command.IssuedAt.Add(time.Millisecond)}
	result := hostruntime.SnapshotResult{Version: 1, OperationID: r.CreateOperationID, CommandSHA256: r.Command.SHA256(), SnapshotID: r.ID, State: "ready", Manifest: &m, ManifestSHA256: m.SHA256()}
	if e := result.ValidateFor(r.Command); e != nil {
		t.Fatal("invalid synthetic snapshot completion", e)
	}
	return result
}

func TestSnapshotCaptureLocksQuotaReplayAndDeletion(t *testing.T) {
	s, db, ctx, cert, c := snapshotFixture(t, false, true)
	r, replay, e := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "snap")
	if e != nil || replay {
		t.Fatal(e)
	}
	// The Android driver correlates the stopped inventory with this admission.
	inventory, err := s.List(ctx, "operator", "project")
	if err != nil {
		t.Fatal(err)
	}
	matched := false
	for _, source := range inventory {
		if source.ID != r.SourceMachineID {
			continue
		}
		cmd := r.Command
		matched = source.ObservedState == "stopped" && source.TemplateID == r.TemplateID && source.ProjectID == r.ProjectID &&
			source.NodeID == cmd.SourceNodeID && source.NodeGenerationSHA256 == cmd.SourceNodeGenerationSHA256 &&
			source.Generation == cmd.SourceGeneration && source.AssignmentID == cmd.SourceAssignmentID && source.AssignmentEpoch == cmd.SourceAssignmentEpoch &&
			source.CurrentOperationID == cmd.SourceStartOperationID && source.LifecycleOperationID == cmd.StopOperationID
	}
	if !matched {
		t.Fatal("capture not bound to stopped machine inventory")
	}
	again, replay, e := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "snap")
	if e != nil || !replay || again.ID != r.ID {
		t.Fatal("replay", e)
	}
	if _, _, e = s.Start(ctx, "operator", "project", c.MachineID, "blocked-start"); !errors.Is(e, ErrConflict) {
		t.Fatal("capture permitted start", e)
	}
	if _, _, e = s.Delete(ctx, "operator", "project", c.MachineID, "blocked-delete"); !errors.Is(e, ErrConflict) {
		t.Fatal("capture permitted source deletion", e)
	}
	for _, actor := range []string{"viewer", "foreign"} {
		if _, e = s.GetSnapshot(ctx, actor, "project", r.ID); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("snapshot metadata role", actor, e)
		}
	}
	// Another node's valid certificate naming this pending capture gets the
	// unknown-operation answer and no grant (SEC-05).
	other := crossNodeCert(t, db, ctx)
	if _, e = s.AuthorizeSnapshot(ctx, other, r.CreateOperationID, r.Command.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("other node's pending capture", e)
	}
	if _, e = s.AuthorizeSnapshot(ctx, other, strings.Repeat("e", 32), r.Command.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("unknown capture", e)
	}
	grant, e := s.AuthorizeSnapshot(ctx, cert, r.CreateOperationID, r.Command.SHA256())
	if e != nil {
		t.Fatal("authorize", e)
	}
	if e = executiongrant.VerifySnapshotFor(s.signer.PublicKey(), grant.Grant, executiongrant.SnapshotCreateScope, r.Command.SHA256(), c.NodeID, c.NodeGeneration, r.CreateOperationID, time.Now()); e != nil {
		t.Fatal("scope grant", e)
	}
	next, e := s.NextSnapshot(ctx, cert)
	if e != nil || next == nil || next.CommandSHA256 != r.Command.SHA256() {
		t.Fatal("delivery", e)
	}
	m := hostruntime.SnapshotManifest{Version: 1, Command: r.Command, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}, CreatedAt: r.Command.IssuedAt.Add(time.Millisecond)}
	result := hostruntime.SnapshotResult{Version: 1, OperationID: r.CreateOperationID, CommandSHA256: r.Command.SHA256(), SnapshotID: r.ID, State: "ready", Manifest: &m, ManifestSHA256: m.SHA256()}
	bad := result
	bad.ManifestSHA256 = strings.Repeat("f", 64)
	if _, _, e = s.CompleteSnapshot(ctx, cert, bad); !errors.Is(e, ErrInvalid) {
		t.Fatal("unbound manifest accepted", e)
	}
	completed, replay, e := s.CompleteSnapshot(ctx, cert, result)
	if e != nil || replay || !completed.DiskReservationHeld {
		t.Fatal(e)
	}
	if _, replay, e = s.CompleteSnapshot(ctx, cert, result); e != nil || !replay {
		t.Fatal("complete replay", e)
	}
	var reserved int64
	if e = db.QueryRowContext(ctx, `SELECT disk_mib FROM snapshot_reservations WHERE snapshot_id=$1 AND released_at IS NULL`, r.ID).Scan(&reserved); e != nil || reserved != 256 {
		t.Fatal("logical pair charge", reserved, e)
	}
	if _, _, e = s.RestoreSnapshot(ctx, "operator", "project", r.ID, "no-gate"); !errors.Is(e, ErrNoCapacity) || !errors.Is(e, ErrSnapshotInitramfsRequired) {
		t.Fatal("restore without immutable gate", e)
	}
	if _, _, e = s.RestoreSnapshot(ctx, "foreign", "project", r.ID, "foreign"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("cross-project caller learned restore prerequisite", e)
	}
	view, err := s.SnapshotRecovery(ctx, "operator", "project", PublicationBackend{})
	if err != nil || len(view.Snapshots) != 1 {
		t.Fatal("snapshot recovery", err)
	}
	actions := view.Snapshots[0].Actions
	if actions["restore"].Eligible || !strings.Contains(actions["restore"].Reason, "immutable initramfs") || !actions["delete"].Eligible {
		t.Fatal("restore advisory", actions)
	}
	var refs int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_restore_references WHERE snapshot_id=$1`, r.ID).Scan(&refs); e != nil || refs != 0 {
		t.Fatal("refusal created a restore reference", refs, e)
	}
	// Source deletion admission does not release the independent snapshot charge.
	sourceDelete, _, e := s.Delete(ctx, "operator", "project", c.MachineID, "delete-source")
	if e != nil {
		t.Fatal(e)
	}
	var priorBytes []byte
	if e = db.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE machine_id=$1 AND applied_revision=(SELECT observed_revision FROM machines WHERE id=$1)`, c.MachineID).Scan(&priorBytes); e != nil {
		t.Fatal(e)
	}
	var prior RuntimeObservation
	if e = json.Unmarshal(priorBytes, &prior); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteDelete(ctx, cert, deleteReceipt(c, sourceDelete, prior)); e != nil {
		t.Fatal(e)
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	remaining, e := usage(ctx, tx, "project_id", "project")
	if rollback := tx.Rollback(); rollback != nil {
		t.Fatal(rollback)
	}
	if e != nil || remaining.DiskMiB != 256 || remaining.Machines != 0 {
		t.Fatal("snapshot charge lost with source", remaining, e)
	}
	if e = s.ConfigureQuota(ctx, "admin", "project", Quota{Pool: "other", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); !errors.Is(e, ErrConflict) {
		t.Fatal("retained snapshot allowed pool change", e)
	}
	d, _, e := s.DeleteSnapshot(ctx, "operator", "project", r.ID, "delete-snapshot")
	if e != nil {
		t.Fatal(e)
	}
	deleted := hostruntime.SnapshotResult{Version: 1, OperationID: d.OperationID, CommandSHA256: d.CommandSHA256, SnapshotID: r.ID, State: "deleted", Manifest: &m, ManifestSHA256: m.SHA256()}
	if _, _, e = s.CompleteSnapshot(ctx, cert, deleted); e != nil {
		t.Fatal("snapshot independent delete", e)
	}
	retired, err := s.GetSnapshot(ctx, "operator", "project", r.ID)
	if err != nil || retired.State != "deleted" || retired.Command.SHA256() != r.Command.SHA256() || retired.TemplateID != r.TemplateID {
		t.Fatal("deleted snapshot lost its original capture identity", err)
	}
	var released bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NOT NULL FROM snapshot_reservations WHERE snapshot_id=$1`, r.ID).Scan(&released); e != nil || !released {
		t.Fatal("delete release", e)
	}
}
func TestSnapshotRejectsUnconfirmedShutdown(t *testing.T) {
	s, _, ctx, _, c := snapshotFixture(t, false, false)
	if _, _, e := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "unclean"); !errors.Is(e, ErrConflict) {
		t.Fatal("unclean source", e)
	}
}
func TestSnapshotConcurrentQuotaAndIdempotency(t *testing.T) {
	s, db, ctx, cert, c := snapshotFixture(t, false, true)
	snapshotReady(t, s, ctx, cert, c, "first")
	if e := s.ConfigureQuota(ctx, "admin", "project", Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 1280}); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, key := range []string{"parallel-a", "parallel-b"} {
		wg.Add(1)
		go func(key string) {
			defer wg.Done()
			_, _, e := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, key)
			results <- e
		}(key)
	}
	wg.Wait()
	close(results)
	success := 0
	for e := range results {
		if e == nil {
			success++
		} else if !errors.Is(e, ErrConflict) && !errors.Is(e, ErrQuotaExceeded) {
			t.Fatal(e)
		}
	}
	if success != 1 {
		t.Fatal("capture/quota serialization", success)
	}
	var charged int64
	if e := db.QueryRowContext(ctx, `SELECT sum(disk_mib) FROM snapshot_reservations WHERE released_at IS NULL`).Scan(&charged); e != nil || charged != 512 {
		t.Fatal(charged, e)
	}
}
func TestSnapshotRestoreFreshIdentityReferenceAndColdStart(t *testing.T) {
	s, db, ctx, cert, c := snapshotFixture(t, true, true)
	r := snapshotReady(t, s, ctx, cert, c, "source-pair")
	m, replay, e := s.RestoreSnapshot(ctx, "operator", "project", r.ID, "restore")
	if e != nil || replay || m.ID == c.MachineID {
		t.Fatal("restore admission", e)
	}
	again, replay, e := s.RestoreSnapshot(ctx, "operator", "project", r.ID, "restore")
	if e != nil || !replay || again.ID != m.ID {
		t.Fatal("restore retry", e)
	}
	// SEC-07: snapshot create and restore name their actor; the replay adds
	// no event.
	wantAudit(t, ctx, db, "snapshot.create", "operator", "project", r.ID, r.CreateOperationID)
	if ev := wantAudit(t, ctx, db, "snapshot.restore", "operator", "project", r.ID, m.CurrentOperationID); detail(ev, "machine_id") != m.ID {
		t.Fatal("restore event", ev)
	}
	if _, _, e = s.DeleteSnapshot(ctx, "operator", "project", r.ID, "inflight-delete"); !errors.Is(e, ErrConflict) {
		t.Fatal("deleted referenced snapshot", e)
	}
	restored, e := s.NextCommand(ctx, cert)
	if e != nil || restored == nil || restored.Version != 3 || restored.RestoreIdentity == nil || restored.RestoreIdentity.MachineID != m.ID || restored.RestoreIdentity.OperationID != m.OperationID {
		t.Fatal("restore command", e)
	}
	if _, e = s.AckCommand(ctx, cert, restored.OperationID, restored.SHA256()); e != nil {
		t.Fatal(e)
	}
	running := runtimeReport(*restored, "running", true)
	if _, _, e = s.ObserveRuntime(ctx, cert, running); e != nil {
		t.Fatal(e)
	}
	var released bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NOT NULL FROM snapshot_restore_references WHERE machine_id=$1`, m.ID).Scan(&released); e != nil || !released {
		t.Fatal("durable private pair reference", e)
	}
	if _, _, e = s.DeleteSnapshot(ctx, "operator", "project", r.ID, "after-restore"); e != nil {
		t.Fatal(e)
	}
	// Source identity never changes as a side effect of admitting the fork.
	var sourceOp string
	if e = db.QueryRowContext(ctx, `SELECT current_operation_id FROM machines WHERE id=$1`, c.MachineID).Scan(&sourceOp); e != nil || sourceOp != c.OperationID {
		t.Fatal("source mutated", e)
	}
	raw, _ := json.Marshal(restored)
	if strings.Contains(string(raw), "/var/") {
		t.Fatal("host path exposed")
	}
}

func TestSnapshotCurrentAuthorityAndCleanupAfterRevocation(t *testing.T) {
	s, db, ctx, cert, c := snapshotFixture(t, true, true)
	r := snapshotReady(t, s, ctx, cert, c, "ready")
	d, _, e := s.DeleteSnapshot(ctx, "operator", "project", r.ID, "cleanup")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp()`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeSnapshot(ctx, cert, d.OperationID, d.CommandSHA256); e != nil {
		t.Fatal("historical cleanup requires Ready", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp()`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeSnapshot(ctx, cert, d.OperationID, d.CommandSHA256); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked node cleanup granted", e)
	}
}

// Publication is historical ownership evidence, not renewed execution authority.
func TestSnapshotPublishedResultSurvivesQualificationDrift(t *testing.T) {
	s, db, ctx, cert, c := snapshotFixture(t, false, true)
	r, _, e := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "published-before-restart")
	if e != nil {
		t.Fatal(e)
	}
	m := hostruntime.SnapshotManifest{Version: 1, Command: r.Command, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}, CreatedAt: r.Command.IssuedAt.Add(time.Millisecond)}
	result := hostruntime.SnapshotResult{Version: 1, OperationID: r.CreateOperationID, CommandSHA256: r.Command.SHA256(), SnapshotID: r.ID, State: "ready", Manifest: &m, ManifestSHA256: m.SHA256()}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=repeat('8',64)`); e != nil {
		t.Fatal(e)
	}
	next, e := s.NextSnapshot(ctx, cert)
	if e != nil || next == nil || next.OperationID != r.CreateOperationID {
		t.Fatal("lost-inbox reconciliation denied", e)
	}
	if _, e = s.AuthorizeSnapshot(ctx, cert, r.CreateOperationID, r.Command.SHA256()); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("new execution accepted stale generation", e)
	}
	if _, replay, e := s.CompleteSnapshot(ctx, cert, result); e != nil || replay {
		t.Fatal("published result denied after drift", e)
	}
	if _, replay, e := s.CompleteSnapshot(ctx, cert, result); e != nil || !replay {
		t.Fatal("historical completion replay", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp()`); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteSnapshot(ctx, cert, result); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked historical receipt accepted", e)
	}
}

func TestSnapshotNodeLifetimeCapIncludesDeletedAndAllProjects(t *testing.T) {
	s, db, ctx, cert, c := snapshotFixture(t, false, true)
	first := snapshotReady(t, s, ctx, cert, c, "baseline")
	if e := s.ConfigureQuota(ctx, "admin", "foreign-project", Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	var template string
	if e := db.QueryRowContext(ctx, `SELECT template_id FROM machines WHERE id=$1`, c.MachineID).Scan(&template); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.Create(ctx, "foreign", "foreign-project", "other-source", template); e != nil {
		t.Fatal(e)
	}
	other, e := s.NextCommand(ctx, cert)
	if e != nil || other == nil {
		t.Fatal(e)
	}
	if _, e = s.AckCommand(ctx, cert, other.OperationID, other.SHA256()); e != nil {
		t.Fatal(e)
	}
	snapshotStopFixture(t, s, ctx, cert, other, "foreign", "foreign-project", true)
	// Seed historical deleted identities without hundreds of filesystem operations.
	// These rows deliberately have no active reservation. Their lifetime identities
	// still consume the host journal bound, regardless of owning project.
	if _, e = db.ExecContext(ctx, `WITH seeded AS (
 INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state)
 SELECT md5('snapshot-cap-operation-'||n),'foreign-project','snapshot.create','historical-'||n,decode(repeat('a',64),'hex'),'{}'::jsonb FROM generate_series(1,510) n RETURNING id
 ) INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,deleted_at)
 SELECT md5('snapshot-cap-id-'||id),'foreign-project',$1,$2,$3,id,'deleted','{}'::jsonb,'{}'::jsonb,repeat('b',64),clock_timestamp() FROM seeded`, other.MachineID, c.NodeID, template); e != nil {
		t.Fatal(e)
	}
	var before int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM operations`).Scan(&before); e != nil {
		t.Fatal(e)
	}
	type attempt struct {
		record Snapshot
		err    error
	}
	results := make(chan attempt, 2)
	var wg sync.WaitGroup
	for _, scope := range []struct{ actor, project, machine string }{{"operator", "project", c.MachineID}, {"foreign", "foreign-project", other.MachineID}} {
		wg.Add(1)
		go func(actor, project, machine string) {
			defer wg.Done()
			r, _, e := s.CreateSnapshot(ctx, actor, project, machine, "last-slot")
			results <- attempt{r, e}
		}(scope.actor, scope.project, scope.machine)
	}
	wg.Wait()
	close(results)
	var winner Snapshot
	success, denied := 0, 0
	for result := range results {
		if result.err == nil {
			success++
			winner = result.record
		} else if errors.Is(result.err, ErrNoCapacity) {
			denied++
		} else {
			t.Fatal(result.err)
		}
	}
	if success != 1 || denied != 1 {
		t.Fatal("node lifetime bound race", success, denied)
	}
	var total, after, captures, reservations int
	if e = db.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE state='capturing') FROM disk_snapshots WHERE node_id=$1`, c.NodeID).Scan(&total, &captures); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM operations`).Scan(&after); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_reservations WHERE released_at IS NULL`).Scan(&reservations); e != nil {
		t.Fatal(e)
	}
	if total != 512 || captures != 1 || after != before+1 || reservations != 2 {
		t.Fatal("denied capture allocated ownership or charges", total, captures, after-before, reservations)
	}
	if _, e = s.AuthorizeSnapshot(ctx, cert, winner.CreateOperationID, winner.Command.SHA256()); e != nil {
		t.Fatal("admitted last slot cannot execute", e)
	}
	actor := "operator"
	if winner.ProjectID == "foreign-project" {
		actor = "foreign"
	}
	replay, replayed, e := s.CreateSnapshot(ctx, actor, winner.ProjectID, winner.SourceMachineID, "last-slot")
	if e != nil || !replayed || replay.ID != winner.ID {
		t.Fatal("admitted last slot cannot replay at lifetime cap", replay.ID, replayed, e)
	}
	if first.ID == winner.ID {
		t.Fatal("new admission reused prior snapshot")
	}
}

func TestSnapshotPinsQualifiedBaseProfileNotOwnerProfile(t *testing.T) {
	s, db, ctx, cert, c := snapshotFixture(t, false, true)
	r, _, e := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "base-profile")
	if e != nil {
		t.Fatal(e)
	}
	if r.Command.QualifiedProfileSHA256 != strings.Repeat("7", 64) || r.Command.QualifiedProfileSHA256 == runtimeReport(c, "running", true).Status.ProfileSHA256 {
		t.Fatal("snapshot authority copied owner profile", r.Command.QualifiedProfileSHA256)
	}
	if _, e = s.AuthorizeSnapshot(ctx, cert, r.CreateOperationID, r.Command.SHA256()); e != nil {
		t.Fatal("base-profile capture not authorized", e)
	}
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Receipt: `jsonb_set(q.receipt,'{host_generation,profile_sha256}',to_jsonb(repeat('8',64)))`})
	if _, e = s.AuthorizeSnapshot(ctx, cert, r.CreateOperationID, r.Command.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("changed qualification profile authorized", e)
	}
}
func TestSnapshotRejectsMissingQualifiedBaseProfile(t *testing.T) {
	s, db, ctx, _, c := snapshotFixture(t, false, true)
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Receipt: `q.receipt #- '{host_generation,profile_sha256}'`})

	if _, _, e := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "missing-base-profile"); !errors.Is(e, ErrConflict) {
		t.Fatal("missing base profile admitted", e)
	}
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM disk_snapshots`).Scan(&n); e != nil || n != 0 {
		t.Fatal("invalid profile allocated snapshot", n, e)
	}
}

func TestSnapshotNextIndependentSourcePreservesPendingCapture(t *testing.T) {
	s, db, ctx, cert, first := snapshotFixture(t, true, true)
	one, _, err := s.CreateSnapshot(ctx, "operator", "project", first.MachineID, "first")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.Create(ctx, "operator", "project", "other-source", one.TemplateID); err != nil {
		t.Fatal(err)
	}
	second, err := s.NextCommand(ctx, cert)
	if err != nil || second == nil || second.MachineID == first.MachineID {
		t.Fatal("second source", err)
	}
	if _, err = s.AckCommand(ctx, cert, second.OperationID, second.SHA256()); err != nil {
		t.Fatal(err)
	}
	snapshotStopFixture(t, s, ctx, cert, second, "operator", "project", true)
	two, _, err := s.CreateSnapshot(ctx, "operator", "project", second.MachineID, "second")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		busy []string
		want string
	}{
		{nil, one.CreateOperationID},
		{[]string{first.MachineID}, two.CreateOperationID},
		{[]string{first.MachineID, second.MachineID}, ""},
		{nil, one.CreateOperationID},
	} {
		got, err := s.NextSnapshotOutside(ctx, cert, test.busy)
		if err != nil || (test.want == "") != (got == nil) || got != nil && got.OperationID != test.want {
			t.Fatalf("busy=%v want=%q got=%v err=%v", test.busy, test.want, got, err)
		}
	}
	for _, ids := range [][]string{{"invalid"}, make([]string, 1025)} {
		if _, err = s.NextSnapshotOutside(ctx, cert, ids); !errors.Is(err, ErrInvalid) {
			t.Fatal("bad hint", err)
		}
	}
	for _, pair := range []Snapshot{one, two} {
		if _, err = s.AuthorizeSnapshot(ctx, cert, pair.CreateOperationID, pair.Command.SHA256()); err != nil {
			t.Fatal("original grant unavailable", err)
		}
	}
	// Lose the second source's reply and deliver its exact result again.
	result := admittedSnapshotResult(t, two)
	receipt, replay, err := s.CompleteSnapshot(ctx, cert, result)
	if err != nil || replay || receipt.State != "ready" || !receipt.DiskReservationHeld {
		t.Fatal("independent completion", replay, err)
	}
	if got, replay, err := s.CompleteSnapshot(ctx, cert, result); err != nil || !replay || got != receipt {
		t.Fatal("independent completion replay", replay, err)
	}
	next, err := s.NextSnapshotOutside(ctx, cert, nil)
	if err != nil || next == nil || next.OperationID != one.CreateOperationID || next.CommandSHA256 != one.Command.SHA256() {
		t.Fatal("original capture lost after independent completion", err)
	}
	if _, err := s.AuthorizeSnapshot(ctx, cert, next.OperationID, next.CommandSHA256); err != nil {
		t.Fatal("original capture no longer retryable", err)
	}
	for _, snapshot := range []Snapshot{one, two} {
		var held bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT FROM snapshot_reservations r JOIN snapshot_operations o USING(snapshot_id)
 WHERE r.snapshot_id=$1 AND r.project_id=$2 AND r.node_id=$3 AND r.disk_mib=256 AND r.released_at IS NULL
 AND o.operation_id=$4 AND (o.completed_at IS NOT NULL)=$5)`,
			snapshot.ID, snapshot.ProjectID, snapshot.NodeID, snapshot.CreateOperationID, snapshot.ID == two.ID).Scan(&held)
		if err != nil || !held {
			t.Fatal("snapshot reservation or completion changed", snapshot.ID, err)
		}
	}
}

func TestSnapshotRestoreMaintenanceKeepsGenericCapacityError(t *testing.T) {
	s, db, ctx, cert, c := snapshotFixture(t, true, true)
	r := snapshotReady(t, s, ctx, cert, c, "pinned-pair")
	if r.Command.InitrdSHA256 == "" {
		t.Fatal("expected pinned initramfs")
	}
	if _, err := db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true WHERE node_id=$1`, c.NodeID); err != nil {
		t.Fatal(err)
	}
	_, _, err := s.RestoreSnapshot(ctx, "operator", "project", r.ID, "maintenance")
	if !errors.Is(err, ErrNoCapacity) || errors.Is(err, ErrSnapshotInitramfsRequired) {
		t.Fatal("wrong placement refusal", err)
	}
}
