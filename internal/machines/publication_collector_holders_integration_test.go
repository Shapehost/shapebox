//go:build integration

package machines

import (
	"crypto/x509"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/snapshotpublication"
)

// SNP-06/SNP-13 S3 (design §3.2): under publication_collector_holders
// "enforce", collection is handed out, kept and reassigned only to an
// eligible collector holder, ineligible due tombstones are skipped without a
// write and show a holder stranded reason, and nothing falls back to a node
// that is not a holder. "off" leaves selection unchanged (every other
// publication retention test runs with "off").
func TestPublicationCollectorHoldersEnforced(t *testing.T) {
	s, db, ctx, certA, _, p, backend := publicationRestoreFixture(t)
	certB := reassignmentFixture(t, db, ctx)
	var artifacts []byte
	if e := db.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies LIMIT 1`).Scan(&artifacts); e != nil {
		t.Fatal(e)
	}
	addQualifiedNode(t, db, ctx, "node-c", strings.Repeat("c", 32), "cc", string(artifacts))
	deliveryCert(t, db, ctx, "node-c")
	for _, bad := range []string{"on", "Enforce", "true"} {
		if e := s.SetPublicationCollectorHolders(bad); !errors.Is(e, ErrInvalid) {
			t.Fatal("mode accepted", bad, e)
		}
	}
	if e := s.SetPublicationCollectorHolders(PublicationCollectorHoldersEnforce); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, p.ID)

	stranded := func() string {
		t.Helper()
		tomb, e := s.GetPublicationTombstone(ctx, "operator", "project", p.ID)
		if e != nil || tomb == nil {
			t.Fatal(tomb, e)
		}
		return tomb.StrandedReason
	}
	gauge := func(reason string) int64 {
		t.Helper()
		counts, e := s.ObservabilitySnapshot(ctx)
		if e != nil {
			t.Fatal(e)
		}
		for _, c := range counts.PublicationTombstonesStranded {
			if c.State == reason {
				return c.Count
			}
		}
		return 0
	}
	untouched := func(step string) {
		t.Helper()
		var started bool
		var deferred sql.NullString
		if e := db.QueryRowContext(ctx, `SELECT collection_started_at IS NOT NULL,deferred_reason FROM snapshot_publication_tombstones WHERE publication_id=$1 AND revoked_at IS NULL`, p.ID).Scan(&started, &deferred); e != nil || started || deferred.Valid {
			t.Fatal(step, "wrote the tombstone", started, deferred, e)
		}
	}
	handOut := func(cert *x509.Certificate, reported *PublicationBackend, role string) *PublicationCollection {
		t.Helper()
		c, e := s.NextPublicationCollectionSinglePageWithRole(ctx, cert, backend, reported, role)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	grant := func(node, role string) PublicationCredentialHolder {
		t.Helper()
		h, _, e := s.GrantPublicationCredentialHolder(ctx, "admin", node, backend, role)
		if e != nil {
			t.Fatal(e)
		}
		return h
	}
	withdraw := func(h PublicationCredentialHolder) {
		t.Helper()
		if _, _, e := s.RevokePublicationCredentialHolder(ctx, "admin", h.ID); e != nil {
			t.Fatal(e)
		}
	}

	// No collector holder in the pool: the source reporting collector is not
	// handed its own tombstone, and nothing is written.
	if c := handOut(certA, &backend, PublicationRoleCollector); c != nil {
		t.Fatal("handed out without any holder", c)
	}
	untouched("no holder")
	if got := stranded(); got != StrandedNoCollectorHolder || gauge(StrandedNoCollectorHolder) != 1 {
		t.Fatal("no holder", got, gauge(StrandedNoCollectorHolder))
	}
	// A publisher holder is not a collector holder.
	pub := grant("node-a", PublicationRolePublisher)
	if c := handOut(certA, &backend, PublicationRoleCollector); c != nil || stranded() != StrandedNoCollectorHolder {
		t.Fatal("publisher holder handed collection", c, stranded())
	}
	withdraw(pub)
	// Another node of the pool holds the role; the collector does not.
	c3 := grant("node-c", PublicationRoleCollector)
	if c := handOut(certA, &backend, PublicationRoleCollector); c != nil || stranded() != StrandedCollectorNotHolder {
		t.Fatal("non-holder collector", c, stranded())
	}
	untouched("not holder")
	// Holders of revoked nodes (a fenced restore revokes without
	// withdrawing) and of nodes outside the project's pool do not count.
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET pool='other' WHERE id='node-c'`); e != nil {
		t.Fatal(e)
	}
	if got := stranded(); got != StrandedNoCollectorHolder {
		t.Fatal("holder outside the pool counted", got)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET pool='lab' WHERE id='node-c'`); e != nil {
		t.Fatal(e)
	}
	revokeNode(t, db, ctx, "node-c")
	if got := stranded(); got != StrandedNoCollectorHolder {
		t.Fatal("revoked node's live holder counted", got)
	}
	withdraw(c3)
	if got := stranded(); got != StrandedNoCollectorHolder {
		t.Fatal("withdrawn holder counted", got)
	}

	// The collector holds the role: its own report decides (condition 2).
	a := grant("node-a", PublicationRoleCollector)
	for _, r := range []struct {
		reported *PublicationBackend
		role     string
	}{{&backend, PublicationRolePublisher}, {&backend, ""}, {nil, ""}, {nil, PublicationRoleCollector}} {
		if c := handOut(certA, r.reported, r.role); c != nil {
			t.Fatal("handed out to a collector reporting", r.reported, r.role)
		}
		if got := stranded(); got != StrandedCollectorRoleMismatch {
			t.Fatal("role mismatch", r.reported, r.role, got)
		}
	}
	untouched("role mismatch")
	// The report reasons still come first.
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_collector_reports SET reported_at=clock_timestamp()-interval '2 hours' WHERE node_id='node-a'`); e != nil {
		t.Fatal(e)
	}
	if got := stranded(); got != "collector_not_reporting" {
		t.Fatal("report reason precedence", got)
	}
	// Eligible: handed out.
	c := handOut(certA, &backend, PublicationRoleCollector)
	if c == nil || c.NodeID != "node-a" || stranded() != "" || gauge(StrandedCollectorRoleMismatch) != 0 {
		t.Fatal("eligible collector", c, stranded())
	}

	// A withdrawal mid-run stops the run at its next request: progress and
	// completion are refused, and the tombstone and remote charge are kept.
	withdraw(a)
	progress := PublicationCollectionProgressReport{PublicationID: p.ID, TombstoneOperationID: c.TombstoneOperationID, PlanSHA256: c.PlanSHA256, Attempt: 1, Progress: snapshotpublication.CollectionProgress{}}
	if _, _, e := s.ReportPublicationCollectionProgress(ctx, certA, progress); !errors.Is(e, ErrConflict) {
		t.Fatal("progress after withdrawal", e)
	}
	if _, _, e := s.CompletePublicationCollection(ctx, certA, completedReport(*c)); !errors.Is(e, ErrConflict) {
		t.Fatal("completion after withdrawal", e)
	}
	if !remoteHeld(t, db, ctx, p.ID) || stranded() != StrandedNoCollectorHolder {
		t.Fatal("withdrawal released the charge", stranded())
	}
	if again := handOut(certA, &backend, PublicationRoleCollector); again != nil {
		t.Fatal("started collection handed out after withdrawal", again)
	}

	// Reassignment toward an ineligible target is a typed 409.
	expireLease(t, db, ctx, p.ID)
	reassign := func(key string) (PublicationCollectionAssignment, error) {
		a, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, key, "node-b", CollectionSourceDeclaredLost, backend)
		return a, e
	}
	if _, e := reassign("none"); holderRefusalReason(e) != HolderRefusalNoCollectorHolder || !errors.Is(e, ErrConflict) {
		t.Fatal("reassigned with no holder", e)
	}
	a2 := grant("node-a", PublicationRoleCollector)
	if _, e := reassign("not-holder"); holderRefusalReason(e) != HolderRefusalTargetNotHolder {
		t.Fatal("reassigned to a non-holder", e)
	}
	bPub := grant("node-b", PublicationRolePublisher)
	if _, e := reassign("publisher-holder"); holderRefusalReason(e) != HolderRefusalTargetNotHolder {
		t.Fatal("reassigned to a publisher holder", e)
	}
	withdraw(bPub)
	b := grant("node-b", PublicationRoleCollector)
	if _, e := reassign("unreported"); holderRefusalReason(e) != HolderRefusalTargetRole {
		t.Fatal("reassigned to a holder that never reported", e)
	}
	if handOut(certB, &backend, PublicationRolePublisher) != nil {
		t.Fatal("node-b handed work")
	}
	if _, e := reassign("reports-publisher"); holderRefusalReason(e) != HolderRefusalTargetRole {
		t.Fatal("reassigned to a holder reporting publisher", e)
	}
	other := backend
	other.ConfigSHA256 = strings.Repeat("c", 64)
	if handOut(certB, &other, PublicationRoleCollector) != nil {
		t.Fatal("node-b handed work")
	}
	if _, e := reassign("reports-other"); holderRefusalReason(e) != HolderRefusalTargetRole {
		t.Fatal("reassigned to a holder reporting another identity", e)
	}
	if handOut(certB, &backend, PublicationRoleCollector) != nil {
		t.Fatal("node-b handed work")
	}
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_collector_reports SET reported_at=clock_timestamp()-interval '2 hours' WHERE node_id='node-b'`); e != nil {
		t.Fatal(e)
	}
	if _, e := reassign("stale"); holderRefusalReason(e) != HolderRefusalTargetRole {
		t.Fatal("reassigned to a holder with a stale report", e)
	}
	if handOut(certB, &backend, PublicationRoleCollector) != nil {
		t.Fatal("node-b handed work")
	}
	var refused int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publication_collection_assignments WHERE publication_id=$1`, p.ID).Scan(&refused); e != nil || refused != 0 {
		t.Fatal("refused reassignment recorded", refused, e)
	}
	moved, e := reassign("eligible")
	if e != nil || moved.ToNodeID != "node-b" {
		t.Fatal("reassign to an eligible holder", moved, e)
	}
	done := handOut(certB, &backend, PublicationRoleCollector)
	if done == nil || done.NodeID != "node-b" || done.PlanSHA256 != c.PlanSHA256 {
		t.Fatal("new collector", done)
	}
	if _, replay, e := s.CompletePublicationCollection(ctx, certB, completedReport(*done)); e != nil || replay || remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("completion by the eligible collector", e)
	}
	// A collected tombstone's completion replay needs no holder row.
	withdraw(a2)
	withdraw(b)
	if _, replay, e := s.CompletePublicationCollection(ctx, certB, completedReport(*done)); e != nil || !replay {
		t.Fatal("completion replay", e)
	}
}
