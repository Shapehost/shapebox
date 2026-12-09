//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

// withHeldHead runs fn while another transaction holds the audit chain head
// past a 200 ms lock timeout, and returns fn's error.
func withHeldHead(t *testing.T, ctx context.Context, db *sql.DB, fn func() error) error {
	t.Helper()
	holder, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer holder.Rollback()
	if _, e = holder.ExecContext(ctx, `SELECT 1 FROM audit_chain_head FOR UPDATE`); e != nil {
		t.Fatal(e)
	}
	audit.Configure(audit.Recorder{LockTimeout: 200 * time.Millisecond})
	defer audit.Configure(audit.Recorder{})
	return fn()
}

// unchanged fails when an action that should have recorded nothing wrote an
// audit event.
func unchanged(t *testing.T, ctx context.Context, db *sql.DB, before int, what string) {
	t.Helper()
	if n := auditCount(t, ctx, db); n != before {
		t.Fatalf("%s recorded %d events", what, n-before)
	}
}

// SEC-07 S4 (design §1.4): a publication tombstone and its revoke record the
// user who requested them, each with its operation; the revoke names the
// tombstone it ended. A collection reassignment records the platform
// administrator, the disposition as the reason, both collectors and whether
// collection had started. Replays, refusals and conflicts record nothing.
func TestAuditPublicationTombstoneRevokeAndReassign(t *testing.T) {
	s, db, ctx, _, _, p, backend := publicationRestoreFixture(t)
	var state string
	if e := db.QueryRowContext(ctx, `SELECT state FROM snapshot_publications WHERE id=$1`, p.ID).Scan(&state); e != nil {
		t.Fatal(e)
	}
	before := auditCount(t, ctx, db)
	if _, _, e := s.TombstonePublication(ctx, "viewer", "project", p.ID, "delete", time.Hour); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer tombstone", e)
	}
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Minute); !errors.Is(e, ErrInvalid) {
		t.Fatal("short grace", e)
	}
	unchanged(t, ctx, db, before, "a refused tombstone")
	tomb, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", 2*time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	ev := wantAudit(t, ctx, db, "publication.tombstone", "operator", "project", p.ID, tomb.OperationID)
	if ev.Outcome != "succeeded" || ev.Admin || ev.Reason != "" || detail(ev, "grace_seconds") != "7200" || detail(ev, "publication_state") != state || len(ev.Details) != 2 {
		t.Fatal("tombstone event", ev)
	}
	before = auditCount(t, ctx, db)
	if _, replay, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", 2*time.Hour); e != nil || !replay {
		t.Fatal("tombstone replay", e)
	}
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", p.ID, "delete-twice", time.Hour); !errors.Is(e, ErrConflict) {
		t.Fatal("second live tombstone", e)
	}
	if _, _, e = s.RestorePublication(ctx, "operator", "project", p.ID, "restore-tombstoned", backend); !errors.Is(e, ErrConflict) {
		t.Fatal("restore of a tombstoned publication", e)
	}
	if _, _, e = s.RevokePublicationTombstone(ctx, "viewer", "project", p.ID, "undo"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer revoke", e)
	}
	unchanged(t, ctx, db, before, "a tombstone replay, conflict or refusal")

	revoked, _, e := s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo")
	if e != nil {
		t.Fatal(e)
	}
	ev = wantAudit(t, ctx, db, "publication.tombstone_revoke", "operator", "project", p.ID, revoked.RevokeOperationID)
	if ev.Outcome != "succeeded" || revoked.RevokeOperationID == tomb.OperationID || detail(ev, "tombstone_operation_id") != tomb.OperationID || len(ev.Details) != 1 {
		t.Fatal("revoke event", ev)
	}
	before = auditCount(t, ctx, db)
	if _, replay, e := s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo"); e != nil || !replay {
		t.Fatal("revoke replay", e)
	}
	if _, _, e = s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo-again"); !errors.Is(e, ErrConflict) {
		t.Fatal("revoke without a live tombstone", e)
	}
	unchanged(t, ctx, db, before, "a revoke replay or conflict")

	again, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete-again", time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	if got := auditEvents(t, ctx, db, "publication.tombstone", p.ID); len(got) != 2 || got[1].Operation != again.OperationID || detail(got[1], "grace_seconds") != "3600" {
		t.Fatal("second tombstone", got)
	}

	certB := reassignmentFixture(t, db, ctx)
	before = auditCount(t, ctx, db)
	if _, _, e = s.ReassignPublicationCollection(ctx, "operator", "project", p.ID, "move", "node-b", CollectionSourceDeclaredLost, backend); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("project operator reassigned", e)
	}
	if _, _, e = s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceRevoked, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("source_revoked for a live source", e)
	}
	unchanged(t, ctx, db, before, "a refused reassignment")
	a, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceDeclaredLost, backend)
	if e != nil {
		t.Fatal(e)
	}
	ev = wantAudit(t, ctx, db, "publication.collection.reassign", "admin", "project", p.ID, a.OperationID)
	if ev.Outcome != "succeeded" || !ev.Admin || ev.Reason != "source_declared_lost" || detail(ev, "tombstone_operation_id") != again.OperationID || detail(ev, "from_node_id") != "node-a" || detail(ev, "to_node_id") != "node-b" || detail(ev, "collection_started") != "false" || len(ev.Details) != 4 {
		t.Fatal("reassign event", ev)
	}
	before = auditCount(t, ctx, db)
	if _, replay, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceDeclaredLost, backend); e != nil || !replay {
		t.Fatal("reassign replay", e)
	}
	unchanged(t, ctx, db, before, "a reassignment replay")

	// node-b starts collection, its lease ends and it is revoked: the move
	// back is a checked source_revoked of a started collection.
	expireGrace(t, db, ctx, p.ID)
	if c, e := s.NextPublicationCollectionFor(ctx, certB, backend, &backend); e != nil || c == nil || c.NodeID != "node-b" {
		t.Fatal("node-b collection", c, e)
	}
	expireLease(t, db, ctx, p.ID)
	revokeNode(t, db, ctx, "node-b")
	back, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move-back", "node-a", CollectionSourceRevoked, backend)
	if e != nil {
		t.Fatal(e)
	}
	moves := auditEvents(t, ctx, db, "publication.collection.reassign", p.ID)
	if len(moves) != 2 {
		t.Fatal("reassign events", moves)
	}
	if m := moves[1]; m.Operation != back.OperationID || m.Reason != "source_revoked" || detail(m, "from_node_id") != "node-b" || detail(m, "to_node_id") != "node-a" || detail(m, "collection_started") != "true" || detail(m, "tombstone_operation_id") != again.OperationID {
		t.Fatal("move back event", m)
	}
	auditChainVerifies(t, ctx, db)
}

// SEC-07 S4 (design §1.4): a publication restore records the user's
// admission of the new machine, with its operation; a replay or a refusal
// records nothing.
func TestAuditPublicationRestore(t *testing.T) {
	s, db, ctx, _, snap, p, backend := publicationRestoreFixture(t)
	restoreTarget(t, s, db, ctx, snap)
	before := auditCount(t, ctx, db)
	if _, _, e := s.RestorePublication(ctx, "viewer", "project", p.ID, "restore", backend); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer restore", e)
	}
	disabled := backend
	disabled.Enabled = false
	if _, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "restore-disabled", disabled); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("restore through a disabled backend", e)
	}
	unchanged(t, ctx, db, before, "a refused restore")
	m, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
	if e != nil {
		t.Fatal(e)
	}
	ev := wantAudit(t, ctx, db, "publication.restore", "operator", "project", p.ID, m.CurrentOperationID)
	if ev.Outcome != "accepted" || ev.Admin || detail(ev, "machine_id") != m.ID || len(ev.Details) != 1 {
		t.Fatal("restore event", ev)
	}
	var issuer string
	if e = db.QueryRowContext(ctx, `SELECT issuer_user_id FROM publication_restore_references WHERE operation_id=$1`, ev.Operation).Scan(&issuer); e != nil || issuer != "operator" {
		t.Fatal("event operation is not the restore", issuer, e)
	}
	before = auditCount(t, ctx, db)
	if _, replay, e := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend); e != nil || !replay {
		t.Fatal("restore replay", e)
	}
	unchanged(t, ctx, db, before, "a restore replay")
	if n := len(auditEvents(t, ctx, db, "snapshot.restore", snap.ID)); n != 0 {
		t.Fatal("publication restore recorded as a snapshot restore", n)
	}
}

// restoreTarget adds node-b as an independent qualified restore target and
// makes node-a ineligible, as the publication restore tests do.
func restoreTarget(t *testing.T, s *Store, db *sql.DB, ctx context.Context, snap Snapshot) {
	t.Helper()
	var artifacts []byte
	if e := db.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies WHERE id=$1`, snap.Command.ArtifactPolicyID).Scan(&artifacts); e != nil {
		t.Fatal(e)
	}
	addQualifiedNode(t, db, ctx, "node-b", strings.Repeat("b", 32), "bb", string(artifacts))
	if e := s.ConfigureCapacity(ctx, "admin", "node-b", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); e != nil {
		t.Fatal(e)
	}
	deliveryCert(t, db, ctx, "node-b")
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '1 hour',reported_generation=repeat('8',64) WHERE id='node-a'`); e != nil {
		t.Fatal(e)
	}
}

// With the chain head held, each publication producer fails with the
// retryable audit.ErrHeadBusy and commits nothing (fail closed, design
// §4.1). The exact retry then commits once with one event.
func TestAuditPublicationProducersRollBackOnHeldHead(t *testing.T) {
	s, db, ctx, _, snap, p, backend := publicationRestoreFixture(t)
	restoreTarget(t, s, db, ctx, snap)
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES('project','admin','owner')`); e != nil {
		t.Fatal(e)
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if e := db.QueryRowContext(ctx, q, args...).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	keyed := func(key string) int {
		return count(`SELECT count(*) FROM operations WHERE project_id='project' AND idempotency_key=$1`, key)
	}

	restore := func() error {
		_, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "busy-restore", backend)
		return e
	}
	if e := withHeldHead(t, ctx, db, restore); !errors.Is(e, audit.ErrHeadBusy) || keyed("busy-restore") != 0 || count(`SELECT count(*) FROM publication_restore_references WHERE publication_id=$1`, p.ID) != 0 {
		t.Fatal("restore without its event", e)
	}
	if e := restore(); e != nil {
		t.Fatal(e)
	}

	tombstone := func() error {
		_, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "busy-delete", time.Hour)
		return e
	}
	if e := withHeldHead(t, ctx, db, tombstone); !errors.Is(e, audit.ErrHeadBusy) || keyed("busy-delete") != 0 || count(`SELECT count(*) FROM snapshot_publication_tombstones WHERE publication_id=$1`, p.ID) != 0 {
		t.Fatal("tombstone without its event", e)
	}
	if e := tombstone(); e != nil {
		t.Fatal(e)
	}

	reassign := func() error {
		_, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "busy-move", "node-b", CollectionSourceDeclaredLost, backend)
		return e
	}
	if e := withHeldHead(t, ctx, db, reassign); !errors.Is(e, audit.ErrHeadBusy) || keyed("busy-move") != 0 || count(`SELECT count(*) FROM snapshot_publication_tombstones WHERE publication_id=$1 AND collector_node_id='node-a'`, p.ID) != 1 {
		t.Fatal("reassignment without its event", e)
	}
	if e := reassign(); e != nil {
		t.Fatal(e)
	}

	revoke := func() error {
		_, _, e := s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "busy-undo")
		return e
	}
	if e := withHeldHead(t, ctx, db, revoke); !errors.Is(e, audit.ErrHeadBusy) || keyed("busy-undo") != 0 || count(`SELECT count(*) FROM snapshot_publication_tombstones WHERE publication_id=$1 AND revoked_at IS NULL`, p.ID) != 1 {
		t.Fatal("revoke without its event", e)
	}
	if e := revoke(); e != nil {
		t.Fatal(e)
	}

	for _, action := range []string{"publication.restore", "publication.tombstone", "publication.collection.reassign", "publication.tombstone_revoke"} {
		if n := len(auditEvents(t, ctx, db, action, p.ID)); n != 1 {
			t.Fatal(action, n)
		}
	}
	auditChainVerifies(t, ctx, db)
}
