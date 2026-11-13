//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestprotocol"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"strings"
	"sync"
	"testing"
	"time"
)

func snapshotFixture(t *testing.T, gate, clean bool) (*Store, *sql.DB, context.Context, *x509.Certificate, Command) {
	t.Helper()
	s, db, ctx, policy := admissionFixture(t)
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
	if gate {
		for _, q := range []string{`UPDATE node_artifact_policies SET manifest=manifest||jsonb_build_object('initrd',repeat('9',64))`, `UPDATE node_qualifications SET receipt=jsonb_set(receipt,'{host_generation,artifacts,initrd}',to_jsonb(repeat('9',64)))`} {
			if _, e := db.ExecContext(ctx, q); e != nil {
				t.Fatal(e)
			}
		}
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
	running := runtimeReport(*c, "running", true)
	if _, _, e = s.ObserveRuntime(ctx, cert, running); e != nil {
		t.Fatal(e)
	}
	stop, _, e := s.Stop(ctx, "operator", "project", c.MachineID, "stop")
	if e != nil {
		t.Fatal(e)
	}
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
		stopped.Status.Shutdown = &hostruntime.ShutdownEvidence{Version: 1, StopOperationID: q.StopOperationID, StartOperationID: q.StartOperationID, StartCommandSHA256: q.StartCommandSHA256, GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, RequestSHA256: q.SHA256(), GuestAccepted: true, GuestDrained: true, GuestSynced: true, ProcessExited: true, ExitCode: &exit, Outcome: "guest_shutdown_observed", RootFilesystem: &fs, DataFilesystem: &other}
	}
	if _, _, e = s.ObserveRuntime(ctx, cert, stopped); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: stopped.Status}); e != nil {
		t.Fatal(e)
	}
	return s, db, ctx, cert, *c
}
func snapshotReady(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, c Command, key string) Snapshot {
	t.Helper()
	r, replay, e := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, key)
	if e != nil || replay {
		t.Fatal("create", r, e)
	}
	m := hostruntime.SnapshotManifest{Version: 1, Command: r.Command, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}, CreatedAt: time.Now().UTC()}
	result := hostruntime.SnapshotResult{Version: 1, OperationID: r.CreateOperationID, CommandSHA256: r.Command.SHA256(), SnapshotID: r.ID, State: "ready", Manifest: &m, ManifestSHA256: m.SHA256()}
	if _, _, e = s.CompleteSnapshot(ctx, cert, result); e != nil {
		t.Fatal("completion", e)
	}
	r, e = s.GetSnapshot(ctx, "operator", "project", r.ID)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func TestSnapshotCaptureLocksQuotaReplayAndDeletion(t *testing.T) {
	s, db, ctx, cert, c := snapshotFixture(t, false, true)
	r, replay, e := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "snap")
	if e != nil || replay {
		t.Fatal(e)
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
	m := hostruntime.SnapshotManifest{Version: 1, Command: r.Command, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}, CreatedAt: time.Now().UTC()}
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
	if _, _, e = s.RestoreSnapshot(ctx, "operator", "project", r.ID, "no-gate"); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("restore without immutable gate", e)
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
	m := hostruntime.SnapshotManifest{Version: 1, Command: r.Command, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}, CreatedAt: time.Now().UTC()}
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
