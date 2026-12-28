//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// A verified publication survives the source disappearing before its export
// release receipt. Only the target's staging charge belongs to this restore.
func TestPublicationRestoreSourceLostBeforeRelease(t *testing.T) {
	for _, class := range []string{"control", "store_missing", "integrity_mismatch"} {
		t.Run(class, func(t *testing.T) { checkSourceLostBeforeRelease(t, class) })
	}
}

func checkSourceLostBeforeRelease(t *testing.T, class string) {
	t.Helper()
	s, db, ctx, source, start := snapshotFixture(t, true, true)
	snap := snapshotReady(t, s, ctx, source, start, "source-snapshot")
	if err := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}); err != nil {
		t.Fatal(err)
	}
	backend := PublicationBackend{ID: "lab-store", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	p, _, err := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
	if err != nil {
		t.Fatal(err)
	}
	export, err := s.NextPublication(ctx, source, backend)
	if err != nil || export == nil || export.PublicationID != p.ID {
		t.Fatal("source dispatch", err)
	}
	target := addRestoreTarget(t, s, db, ctx, snap, "node-b", "bb")
	if _, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend); !errors.Is(err, ErrConflict) || replay {
		t.Fatal("expected refusal before verification", err, replay)
	}
	if operations, refs := restoreRows(t, db, ctx); operations != 0 || refs != 0 {
		t.Fatal("premature restore", operations, refs)
	}
	digest := strings.Repeat("e", 64)
	completion, replay, err := s.CompletePublication(ctx, source, PublicationResult{Command: *export, ManifestSHA256: digest})
	if err != nil || replay || completion.State != "verified" {
		t.Fatal("source verification", err, replay, completion.State)
	}

	// Do not send CompletePublicationRelease. Keep the stale source row
	// locked throughout admission, authorization and runtime observation.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, p.NodeID); err != nil {
		t.Fatal(err)
	}
	locked := holdRow(t, db, ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, p.NodeID)
	defer locked.Rollback()
	// The controller sees target reports only. This fixture simulates the
	// object fault and subsequent repair, without contacting the source.
	var failed *Command
	if class != "control" {
		bad, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, "fault", backend)
		if err != nil || replay || bad.NodeID != "node-b" {
			t.Fatal("fault admission", err, replay)
		}
		failed, err = s.NextCommand(ctx, target)
		if err != nil || failed == nil || failed.OperationID != bad.OperationID || failed.MachineID != bad.ID ||
			failed.PublicationRestore == nil || failed.PublicationRestore.PublicationID != p.ID || failed.PublicationRestore.PublicationManifestSHA256 != digest {
			t.Fatal("fault dispatch", err)
		}
		if _, err = s.AckCommand(ctx, target, failed.OperationID, failed.SHA256()); err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= 5; i++ {
			v := reportRestoreFailure(t, s, target, failed, i, class)
			if v.TerminalFailures != i || v.Terminal != (i == 5) || (i == 5 && v.TerminalClass != class) || !restoreHoldsHeld(t, db, bad.ID) {
				t.Fatalf("failure %d: %+v", i, v)
			}
		}
		if restoreAbortCount(t, db, bad.OperationID) != 1 {
			t.Fatal("expected one automatic abort")
		}
		released, _ := releaseRestoreAbort(t, s, target, failed)
		var settled bool
		err = db.QueryRowContext(ctx, `SELECT m.observed_state='deleted' AND o.status='failed'
 AND b.released_at=$3 AND b.compute_released_at=$3 AND t.released_at=$3
 AND r.staging_released_at IS NULL AND r.remote_released_at IS NULL AND f.released_at IS NULL
 FROM machines m JOIN machine_reservations b ON b.machine_id=m.id
 JOIN publication_restore_references t ON t.machine_id=m.id
 JOIN operations o ON o.id=t.operation_id
 JOIN snapshot_publication_reservations r ON r.publication_id=t.publication_id
 JOIN snapshot_transfer_references f ON f.publication_id=t.publication_id
 WHERE m.id=$1 AND t.operation_id=$2 AND t.publication_id=$4`, bad.ID, bad.OperationID, released.ReleasedAt, p.ID).Scan(&settled)
		if err != nil || !settled {
			t.Fatal("failed target or source accounting", err)
		}
		same, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, "fault", backend)
		if err != nil || !replay || same.ID != bad.ID || same.OperationID != bad.OperationID {
			t.Fatal("failed key redispatched", err, replay)
		}
	}
	m, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
	if err != nil || replay || m.NodeID != "node-b" || m.ID == snap.SourceMachineID {
		t.Fatal("independent target admission", err, replay, m.NodeID)
	}
	if failed != nil && (failed.MachineID == m.ID || failed.OperationID == m.OperationID) {
		t.Fatal("control reused failed admission")
	}
	c, err := s.NextCommand(ctx, target)
	if err != nil || c == nil || c.MachineID != m.ID || c.NodeID != m.NodeID || c.PublicationRestore == nil ||
		c.PublicationRestore.PublicationID != p.ID || c.PublicationRestore.PublicationManifestSHA256 != digest {
		t.Fatal("target command did not bind the verified publication", err)
	}
	if _, err := s.AckCommand(ctx, target, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{executiongrant.PublicationRestoreBeginScope, executiongrant.PublicationRestoreWriteScope, executiongrant.PublicationRestoreSealScope} {
		grant, err := s.AuthorizePublicationRestore(ctx, target, c.OperationID, c.SHA256(), scope, backend)
		if err != nil {
			t.Fatal(scope, err)
		}
		if err := executiongrant.VerifyPublicationRestoreFor(s.signer.PublicKey(), grant, scope, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now()); err != nil {
			t.Fatal(scope, err)
		}
	}
	checkHolds := func() sql.NullTime {
		t.Helper()
		var released sql.NullTime
		if err := db.QueryRowContext(ctx, `SELECT t.released_at
 FROM snapshot_publications p
 JOIN snapshot_publication_reservations r ON r.publication_id=p.id
 JOIN snapshot_transfer_references f ON f.publication_id=p.id
 JOIN publication_restore_references t ON t.publication_id=p.id
 WHERE p.id=$1 AND p.state='verified' AND p.node_id='node-a'
 AND r.staging_released_at IS NULL AND r.remote_released_at IS NULL AND f.released_at IS NULL
 AND t.operation_id=$2 AND t.node_id='node-b' AND t.machine_id=$3 AND t.staging_mib=$4`,
			p.ID, c.OperationID, m.ID, PublicationStagingMiB).Scan(&released); err != nil {
			t.Fatal("lost source holds or target reference", err)
		}
		return released
	}
	if checkHolds().Valid {
		t.Fatal("target staging released before runtime observation")
	}
	running := runtimeReport(*c, "running", true)
	running.Status.StartedAt = running.ObservedAt
	if _, replay, err := s.ObserveRuntime(ctx, target, running); err != nil || replay {
		t.Fatal("target runtime", err, replay)
	}
	release := checkHolds()
	if !release.Valid {
		t.Fatal("target staging still held")
	}
	if _, replay, err := s.ObserveRuntime(ctx, target, running); err != nil || !replay {
		t.Fatal("target runtime replay", err, replay)
	}
	if again := checkHolds(); !again.Valid || !again.Time.Equal(release.Time) {
		t.Fatal("target staging release changed on replay")
	}

	if failed != nil {
		grant, err := s.AuthorizePublicationRestore(ctx, target, failed.OperationID, failed.SHA256(), executiongrant.PublicationRestoreWriteScope, backend)
		if !errors.Is(err, ErrConflict) || grant.Signature != "" {
			t.Fatal("failed import reopened after control", err)
		}
	}
	// The source reconnects after target startup. Its historical release
	// must not reopen the target import or free the remote publication.
	if err := locked.Rollback(); err != nil {
		t.Fatal(err)
	}
	next, err := s.NextPublication(ctx, source, backend)
	if err != nil || next == nil || next.SHA256() != export.SHA256() {
		t.Fatal("missing original verified export", err)
	}
	const scope = executiongrant.SnapshotExportReleaseScope
	auth, err := s.AuthorizePublication(ctx, source, p.ID, next.SHA256(), scope, backend)
	if err != nil {
		t.Fatal(err)
	}
	if err := executiongrant.VerifySnapshotExportFor(s.signer.PublicKey(), auth.Grant, scope, completion.Decision.SHA256(), next.NodeID, next.NodeGenerationSHA256, next.OperationID, time.Now()); err != nil {
		t.Fatal("late source release authorization", err)
	}
	receipt := hostruntime.ExportStatus{Version: 1, Command: *next, CommandSHA256: next.SHA256(), State: "released", Decision: &completion.Decision}
	refused := func(cert *x509.Certificate, status hostruntime.ExportStatus, want error) {
		t.Helper()
		got, replay, err := s.CompletePublicationRelease(ctx, cert, status)
		if !errors.Is(err, want) || replay || got.State != "" || got.ReleasedAt != nil {
			t.Fatal("unexpected release result", err, replay, got.State)
		}
	}
	refused(target, receipt, ErrUnauthorized)
	changed := receipt
	decision := completion.Decision
	decision.ManifestSHA256 = strings.Repeat("f", 64)
	changed.Decision = &decision
	refused(source, changed, ErrConflict)
	if again := checkHolds(); !again.Valid || !again.Time.Equal(release.Time) {
		t.Fatal("refusal changed the target release")
	}

	// Lose the first reply after commit. Check the persisted state before
	// retrying so a second release cannot mask a missing first commit.
	lost, replay, err := unconfirmedRelease(t, ctx, s, true).CompletePublicationRelease(ctx, source, receipt)
	if !errors.Is(err, errReleaseCommit) || replay || lost.State != "" || lost.ReleasedAt != nil {
		t.Fatal("unconfirmed release returned a decision", err, replay)
	}
	sourceRelease := func() time.Time {
		t.Helper()
		var at time.Time
		if err := db.QueryRowContext(ctx, `SELECT r.staging_released_at
 FROM snapshot_publications p
 JOIN snapshot_publication_reservations r ON r.publication_id=p.id
 JOIN snapshot_transfer_references f ON f.publication_id=p.id
 JOIN publication_restore_references t ON t.publication_id=p.id
 JOIN machines m ON m.id=t.machine_id AND m.node_id=t.node_id
 JOIN machine_reservations b ON b.machine_id=m.id AND b.node_id=m.node_id
 WHERE p.id=$1 AND p.state='released' AND r.remote_released_at IS NULL
 AND r.staging_released_at=f.released_at AND t.operation_id=$2 AND t.released_at=$3
 AND m.id=$4 AND m.node_id='node-b' AND m.current_operation_id=t.operation_id AND m.observed_state='running'
 AND b.released_at IS NULL AND b.compute_released_at IS NULL AND b.disk_released_at IS NULL`,
			p.ID, c.OperationID, release.Time, m.ID).Scan(&at); err != nil {
			t.Fatal("late release changed target or remote holds", err)
		}
		return at
	}
	at := sourceRelease()
	refused(source, changed, ErrConflict)
	final, replay, err := s.CompletePublicationRelease(ctx, source, receipt)
	if err != nil || !replay || !final.ValidFor(*export) || final.State != "released" || final.ReleasedAt == nil ||
		!final.ReleasedAt.Equal(at) || !final.CompletedAt.Equal(completion.CompletedAt) || final.Decision.SHA256() != completion.Decision.SHA256() || !sourceRelease().Equal(at) {
		t.Fatal("late release replay changed the original completion", err, replay)
	}
	if next, err := s.NextPublication(ctx, source, backend); err != nil || next != nil {
		t.Fatal("released export redispatched", err)
	}
	grant, err := s.AuthorizePublicationRestore(ctx, target, c.OperationID, c.SHA256(), executiongrant.PublicationRestoreWriteScope, backend)
	if !errors.Is(err, ErrConflict) || grant.Signature != "" {
		t.Fatal("target import reopened", err)
	}
}
