//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// A verified publication survives the source disappearing before its export
// release receipt. Only the target's staging charge belongs to this restore.
func TestPublicationRestoreSourceLostBeforeRelease(t *testing.T) {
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
	m, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
	if err != nil || replay || m.NodeID != "node-b" || m.ID == snap.SourceMachineID {
		t.Fatal("independent target admission", err, replay, m.NodeID)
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
}
