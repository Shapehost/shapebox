//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"
)

func holderRefusalReason(e error) string {
	var r *PublicationHolderRefusal
	if errors.As(e, &r) {
		return r.Reason
	}
	return ""
}

func holderByID(t *testing.T, l PublicationHolderList, id string) PublicationCredentialHolder {
	t.Helper()
	for _, h := range l.Holders {
		if h.ID == id {
			return h
		}
	}
	t.Fatalf("holder %s not listed in %+v", id, l)
	return PublicationCredentialHolder{}
}

// SNP-06/SNP-13 S1/S2: administrators record and withdraw credential holders,
// each change is audited once, the node's own reported role is shown next to
// the record as a mismatch, and neither the record nor the report changes
// which collection the node is handed.
func TestPublicationCredentialHolderRecordAndReport(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	certB := reassignmentFixture(t, db, ctx)
	other := backend
	other.ConfigSHA256 = strings.Repeat("b", 64)

	// Administrators only; validation before any lookup.
	if _, _, e := s.GrantPublicationCredentialHolder(ctx, "operator", "node-a", backend, PublicationRoleCollector); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("non-administrator grant", e)
	}
	if _, e := s.ListPublicationCredentialHolders(ctx, "operator", ""); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("non-administrator list", e)
	}
	if _, _, e := s.RevokePublicationCredentialHolder(ctx, "operator", strings.Repeat("1", 32)); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("non-administrator revoke", e)
	}
	bad := backend
	bad.Scope = "remote"
	for name, call := range map[string]func() error{
		"role": func() error {
			_, _, e := s.GrantPublicationCredentialHolder(ctx, "admin", "node-a", backend, "owner")
			return e
		},
		"empty role": func() error {
			_, _, e := s.GrantPublicationCredentialHolder(ctx, "admin", "node-a", backend, "")
			return e
		},
		"backend": func() error {
			_, _, e := s.GrantPublicationCredentialHolder(ctx, "admin", "node-a", bad, PublicationRoleCollector)
			return e
		},
		"node": func() error {
			_, _, e := s.GrantPublicationCredentialHolder(ctx, "admin", "", backend, PublicationRoleCollector)
			return e
		},
		"holder id": func() error { _, _, e := s.RevokePublicationCredentialHolder(ctx, "admin", "nope"); return e },
	} {
		if e := call(); !errors.Is(e, ErrInvalid) {
			t.Errorf("%s: %v", name, e)
		}
	}
	// No destination named and none configured: refused after the
	// administrator check.
	if _, _, e := s.GrantPublicationCredentialHolder(ctx, "operator", "node-a", PublicationBackend{}, PublicationRoleCollector); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("non-administrator unconfigured grant", e)
	}
	if _, _, e := s.GrantPublicationCredentialHolder(ctx, "admin", "node-a", PublicationBackend{}, PublicationRoleCollector); holderRefusalReason(e) != HolderRefusalBackendUnavailable {
		t.Fatal("unconfigured grant", e)
	}
	if _, _, e := s.GrantPublicationCredentialHolder(ctx, "admin", "missing", backend, PublicationRoleCollector); holderRefusalReason(e) != HolderRefusalNodeUnknown || !errors.Is(e, ErrConflict) {
		t.Fatal("unknown node", e)
	}
	events := auditCount(t, ctx, db)
	a, replay, e := s.GrantPublicationCredentialHolder(ctx, "admin", "node-a", backend, PublicationRoleCollector)
	if e != nil || replay || a.NodeID != "node-a" || a.Role != PublicationRoleCollector || a.Backend.ID != backend.ID || a.GrantedBy != "admin" || a.RevokedAt != nil || a.ReportStatus != HolderReportNotReporting {
		t.Fatalf("grant %+v %v %v", a, replay, e)
	}
	r := wantAudit(t, ctx, db, "publication.holder.grant", "admin", "", a.ID, "")
	if detail(r, "node_id") != "node-a" || detail(r, "role") != "collector" || detail(r, "backend_id") != backend.ID || detail(r, "backend_config_sha256") != backend.ConfigSHA256 || detail(r, "backend_scope") != backend.Scope || !r.Admin {
		t.Fatalf("grant event %+v", r)
	}
	again, replay, e := s.GrantPublicationCredentialHolder(ctx, "admin", "node-a", backend, PublicationRoleCollector)
	if e != nil || !replay || again.ID != a.ID || auditCount(t, ctx, db) != events+1 {
		t.Fatal("repeated grant", again, replay, e)
	}
	if _, _, e = s.GrantPublicationCredentialHolder(ctx, "admin", "node-a", backend, PublicationRolePublisher); holderRefusalReason(e) != HolderRefusalRoleConflict {
		t.Fatal("role change without withdrawal", e)
	}
	o, _, e := s.GrantPublicationCredentialHolder(ctx, "admin", "node-a", other, PublicationRolePublisher)
	if e != nil {
		t.Fatal(e)
	}

	// The node's own report: evidence next to the record.
	status := func(id string) string {
		t.Helper()
		l, e := s.ListPublicationCredentialHolders(ctx, "admin", "node-a")
		if e != nil {
			t.Fatal(e)
		}
		return holderByID(t, l, id).ReportStatus
	}
	report := func(reported *PublicationBackend, role string) {
		t.Helper()
		if _, e := s.NextPublicationCollectionPageWithRole(ctx, cert, backend, reported, role); e != nil {
			t.Fatal(e)
		}
	}
	reportedRole := func() *string {
		t.Helper()
		var role *string
		if e := db.QueryRowContext(ctx, `SELECT credential_role FROM snapshot_publication_collector_reports WHERE node_id='node-a'`).Scan(&role); e != nil {
			t.Fatal(e)
		}
		return role
	}
	report(&backend, PublicationRolePublisher)
	if got := status(a.ID); got != HolderReportRoleMismatch {
		t.Fatal("collector holder reporting publisher", got)
	}
	if got := status(o.ID); got != HolderReportIdentityMismatch {
		t.Fatal("holder of another identity", got)
	}
	// A changed role is written at once, inside the one-minute refresh.
	report(&backend, PublicationRoleCollector)
	if got := status(a.ID); got != HolderReportConsistent {
		t.Fatal("consistent holder", got)
	}
	report(&backend, "")
	if got := status(a.ID); got != HolderReportRoleUnreported || reportedRole() != nil {
		t.Fatal("no role reported", got, reportedRole())
	}
	// A role without an identity is not recorded.
	report(nil, PublicationRoleCollector)
	if got := status(a.ID); got != HolderReportIdentityUnreported || reportedRole() != nil {
		t.Fatal("role without identity", got, reportedRole())
	}
	if _, e = s.NextPublicationCollectionPageWithRole(ctx, cert, backend, &backend, "owner"); !errors.Is(e, ErrInvalid) {
		t.Fatal("unknown role", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE snapshot_publication_collector_reports SET backend_id=$1,backend_config_sha256=$2,backend_scope=$3,credential_role='collector',reported_at=clock_timestamp()-interval '2 hours' WHERE node_id='node-a'`, backend.ID, backend.ConfigSHA256, backend.Scope); e != nil {
		t.Fatal(e)
	}
	if got := status(a.ID); got != HolderReportNotReporting {
		t.Fatal("stale report", got)
	}

	// Never a grant: node-b reports collector with no holder row; node-a
	// reports publisher against its collector row. Selection is unchanged:
	// node-a is still handed its own source's collection.
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", p.ID, "delete-p", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, p.ID)
	if _, e = s.NextPublicationCollectionPageWithRole(ctx, certB, backend, &backend, PublicationRoleCollector); e != nil {
		t.Fatal(e)
	}
	tomb, e := s.GetPublicationTombstone(ctx, "operator", "project", p.ID)
	if e != nil || tomb.CollectorHolderRole != PublicationRoleCollector || tomb.CollectorReportedRole != PublicationRoleCollector || tomb.CollectorHolders == nil || *tomb.CollectorHolders != 1 {
		t.Fatalf("tombstone holder evidence %+v %v", tomb, e)
	}
	page, e := s.NextPublicationCollectionPageWithRole(ctx, cert, backend, &backend, PublicationRolePublisher)
	if e != nil || page == nil {
		t.Fatal("hand-out changed by the reported role", page, e)
	}
	tomb, _ = s.GetPublicationTombstone(ctx, "operator", "project", p.ID)
	if tomb.CollectorReportedRole != PublicationRolePublisher || tomb.CollectorHolderRole != PublicationRoleCollector {
		t.Fatalf("mismatch not shown %+v", tomb)
	}
	// Pool collector count: a holder of node-b counts until node-b is revoked.
	b, _, e := s.GrantPublicationCredentialHolder(ctx, "admin", "node-b", backend, PublicationRoleCollector)
	if e != nil {
		t.Fatal(e)
	}
	if tomb, _ = s.GetPublicationTombstone(ctx, "operator", "project", p.ID); *tomb.CollectorHolders != 2 {
		t.Fatal("collector holders", *tomb.CollectorHolders)
	}
	if _, _, e = s.GrantPublicationCredentialHolder(ctx, "admin", "node-b", other, PublicationRoleCollector); e != nil {
		t.Fatal(e)
	}
	if tomb, _ = s.GetPublicationTombstone(ctx, "operator", "project", p.ID); *tomb.CollectorHolders != 2 {
		t.Fatal("holder of another identity counted", *tomb.CollectorHolders)
	}
	revokeNode(t, db, ctx, "node-b")
	if tomb, _ = s.GetPublicationTombstone(ctx, "operator", "project", p.ID); *tomb.CollectorHolders != 1 {
		t.Fatal("revoked node counted", *tomb.CollectorHolders)
	}
	l, e := s.ListPublicationCredentialHolders(ctx, "admin", "node-b")
	if e != nil || len(l.Holders) != 2 || holderByID(t, l, b.ID).ReportStatus != HolderReportNodeRevoked || !holderByID(t, l, b.ID).NodeRevoked {
		t.Fatalf("revoked node's holders %+v %v", l, e)
	}
	if _, _, e = s.GrantPublicationCredentialHolder(ctx, "admin", "node-b", backend, PublicationRolePublisher); holderRefusalReason(e) != HolderRefusalNodeRevoked {
		t.Fatal("grant to revoked node", e)
	}

	// Withdrawal.
	if _, _, e = s.RevokePublicationCredentialHolder(ctx, "admin", strings.Repeat("f", 32)); holderRefusalReason(e) != HolderRefusalNotFound {
		t.Fatal("unknown holder", e)
	}
	w, replay, e := s.RevokePublicationCredentialHolder(ctx, "admin", a.ID)
	if e != nil || replay || w.RevokedBy != "admin" || w.RevokedAt == nil || w.ReportStatus != "" {
		t.Fatal("withdraw", w, replay, e)
	}
	wantAudit(t, ctx, db, "publication.holder.revoke", "admin", "", a.ID, "")
	if _, replay, e = s.RevokePublicationCredentialHolder(ctx, "admin", a.ID); e != nil || !replay || len(auditEvents(t, ctx, db, "publication.holder.revoke", a.ID)) != 1 {
		t.Fatal("repeated withdrawal", replay, e)
	}
	if tomb, _ = s.GetPublicationTombstone(ctx, "operator", "project", p.ID); tomb.CollectorHolderRole != "" || *tomb.CollectorHolders != 0 {
		t.Fatalf("withdrawn holder shown %+v", tomb)
	}
	n, _, e := s.GrantPublicationCredentialHolder(ctx, "admin", "node-a", backend, PublicationRolePublisher)
	if e != nil || n.ID == a.ID {
		t.Fatal("grant after withdrawal", n, e)
	}
	l, e = s.ListPublicationCredentialHolders(ctx, "admin", "")
	if e != nil || len(l.Holders) != 5 || l.Truncated {
		t.Fatalf("listing %+v %v", l, e)
	}
	for i, h := range l.Holders {
		if live := h.RevokedAt == nil; i > 0 && live && l.Holders[i-1].RevokedAt != nil {
			t.Fatal("live rows not listed first", l.Holders)
		}
	}
	if withdrawn := holderByID(t, l, a.ID); withdrawn.RevokedAt == nil || withdrawn.ReportStatus != "" {
		t.Fatalf("withdrawn row %+v", withdrawn)
	}
	// The node's report never reaches the audit chain.
	if auditMentions(t, ctx, db, "credential_role") {
		t.Fatal("audit mentions report or secret")
	}
}

// SNP-06/SNP-13 S5 (design §3.3, coordinator decision): every holder row of a
// revoked node whose credential is not recorded as rotated is rotation due,
// whether the row is live or withdrawn. The report is administrator-only:
// the listing's flag and filter and the gauge, never the tenant-readable
// tombstone view. An administrator marks a row rotated once, audited, and
// only for a revoked node. The report blocks nothing.
func TestPublicationCredentialRotationReport(t *testing.T) {
	s, db, ctx, _, _, p, backend := publicationRestoreFixture(t)
	reassignmentFixture(t, db, ctx)
	other := backend
	other.ConfigSHA256 = strings.Repeat("b", 64)
	grant := func(node string, b PublicationBackend, role string) PublicationCredentialHolder {
		t.Helper()
		h, _, e := s.GrantPublicationCredentialHolder(ctx, "admin", node, b, role)
		if e != nil {
			t.Fatal(e)
		}
		return h
	}
	a := grant("node-a", backend, PublicationRoleCollector)
	b := grant("node-b", backend, PublicationRoleCollector)
	b2 := grant("node-b", other, PublicationRolePublisher)
	due := func(node string) []string {
		t.Helper()
		l, e := s.ListPublicationCredentialHoldersFiltered(ctx, "admin", node, true)
		if e != nil {
			t.Fatal(e)
		}
		var ids []string
		for _, h := range l.Holders {
			if !h.RotationDue {
				t.Fatalf("filtered row not due %+v", h)
			}
			ids = append(ids, h.ID)
		}
		sort.Strings(ids)
		return ids
	}
	gauge := func() int64 {
		t.Helper()
		c, e := s.ObservabilitySnapshot(ctx)
		if e != nil {
			t.Fatal(e)
		}
		return c.PublicationCredentialRotationDue
	}
	if got := due(""); len(got) != 0 || gauge() != 0 {
		t.Fatal("rotation due before any revocation", got)
	}
	// Validation and authority before any lookup.
	if _, _, e := s.MarkPublicationCredentialRotated(ctx, "operator", a.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("non-administrator", e)
	}
	if _, e := s.ListPublicationCredentialHoldersFiltered(ctx, "operator", "", true); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("non-administrator report", e)
	}
	if _, _, e := s.MarkPublicationCredentialRotated(ctx, "admin", "nope"); !errors.Is(e, ErrInvalid) {
		t.Fatal("invalid holder id", e)
	}
	if _, _, e := s.MarkPublicationCredentialRotated(ctx, "admin", strings.Repeat("f", 32)); holderRefusalReason(e) != HolderRefusalNotFound {
		t.Fatal("unknown holder", e)
	}
	// A live node's row is refused and nothing is written.
	events := auditCount(t, ctx, db)
	if _, _, e := s.MarkPublicationCredentialRotated(ctx, "admin", a.ID); holderRefusalReason(e) != HolderRefusalNodeNotRevoked || !errors.Is(e, ErrConflict) {
		t.Fatal("live node marked rotated", e)
	}
	var rotated bool
	if e := db.QueryRowContext(ctx, `SELECT rotated_at IS NOT NULL FROM snapshot_publication_credential_holders WHERE id=$1`, a.ID).Scan(&rotated); e != nil || rotated || auditCount(t, ctx, db) != events {
		t.Fatal("refusal wrote", rotated, e)
	}
	// A revoked node's rows are due, live (a fenced restore revokes without
	// withdrawing) and withdrawn alike.
	if _, _, e := s.RevokePublicationCredentialHolder(ctx, "admin", b2.ID); e != nil {
		t.Fatal(e)
	}
	if got := due(""); len(got) != 0 {
		t.Fatal("withdrawn row of a live node due", got)
	}
	revokeNode(t, db, ctx, "node-b")
	want := []string{b.ID, b2.ID}
	sort.Strings(want)
	if got := due(""); strings.Join(got, ",") != strings.Join(want, ",") || gauge() != 2 {
		t.Fatal("rotation due", got, gauge())
	}
	if got := due("node-a"); len(got) != 0 {
		t.Fatal("node filter", got)
	}
	l, e := s.ListPublicationCredentialHolders(ctx, "admin", "")
	if e != nil || len(l.Holders) != 3 || holderByID(t, l, a.ID).RotationDue || !holderByID(t, l, b.ID).RotationDue || !holderByID(t, l, b2.ID).RotationDue {
		t.Fatalf("unfiltered listing %+v %v", l, e)
	}
	// Marking clears one row, once, audited.
	m, replay, e := s.MarkPublicationCredentialRotated(ctx, "admin", b.ID)
	if e != nil || replay || m.RotatedBy != "admin" || m.RotatedAt == nil || m.RotationDue {
		t.Fatal("mark", m, replay, e)
	}
	r := wantAudit(t, ctx, db, "publication.holder.rotated", "admin", "", b.ID, "")
	if detail(r, "node_id") != "node-b" || detail(r, "role") != "collector" || detail(r, "backend_id") != backend.ID || !r.Admin {
		t.Fatalf("rotated event %+v", r)
	}
	if got := due(""); len(got) != 1 || got[0] != b2.ID || gauge() != 1 {
		t.Fatal("after mark", got, gauge())
	}
	again, replay, e := s.MarkPublicationCredentialRotated(ctx, "admin", b.ID)
	if e != nil || !replay || again.RotatedAt == nil || !again.RotatedAt.Equal(*m.RotatedAt) || again.RotationDue || len(auditEvents(t, ctx, db, "publication.holder.rotated", b.ID)) != 1 {
		t.Fatal("repeated mark", again, replay, e)
	}
	if _, _, e = s.MarkPublicationCredentialRotated(ctx, "admin", b2.ID); e != nil || gauge() != 0 || len(due("")) != 0 {
		t.Fatal("withdrawn row mark", e)
	}
	if l, e = s.ListPublicationCredentialHolders(ctx, "admin", "node-b"); e != nil || holderByID(t, l, b.ID).RotationDue || holderByID(t, l, b2.ID).RotationDue || holderByID(t, l, b.ID).RotatedBy != "admin" {
		t.Fatalf("marked rows still due %+v %v", l, e)
	}
	// Tenants never see the report: the tombstone view carries no rotation
	// field and no other node's credential row.
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", p.ID, "delete-rot", time.Hour); e != nil {
		t.Fatal(e)
	}
	tomb, e := s.GetPublicationTombstone(ctx, "operator", "project", p.ID)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(tomb)
	if strings.Contains(string(raw), "rotat") || strings.Contains(string(raw), "node-b") {
		t.Fatal("tenant view shows the rotation report", string(raw))
	}
}

// Ties straddle both page boundaries. Newer withdrawn grants must follow
// every live grant, including the oldest live grant.
func TestPublicationCredentialHolderPages(t *testing.T) {
	s, db, ctx, _, _, _, _ := publicationRestoreFixture(t)
	_, err := db.ExecContext(ctx, `INSERT INTO snapshot_publication_credential_holders
 (id,node_id,backend_id,backend_config_sha256,backend_scope,role,granted_by,granted_at,revoked_by,revoked_at)
 SELECT lpad(to_hex(i),32,'0'),'node-a','backend-'||i,repeat('b',64),'local','collector','admin',
 now()-CASE WHEN i=1 THEN interval '2 hours' ELSE interval '1 hour' END,
 CASE WHEN i>502 THEN 'admin' END,CASE WHEN i>502 THEN now() END FROM generate_series(1,1001) i`)
	if err != nil {
		t.Fatal(err)
	}
	revokeNode(t, db, ctx, "node-a")
	const node = "node-a"
	var after, first string
	total := 0
	for page := 0; page < 3; page++ {
		out, err := s.PublicationCredentialHolderPage(ctx, "admin", node, true, after)
		if err != nil {
			t.Fatal(err)
		}
		more := page < 2
		if out.Truncated != more || (out.Next != "") != more || (more && len(out.Holders) != 500) {
			t.Fatalf("page %d: %d holders, truncated %t", page, len(out.Holders), out.Truncated)
		}
		for _, h := range out.Holders {
			total++
			// The oldest live grant sorts last in that group despite
			// having a lower ID than the cursor from page one.
			want := total
			if total < 502 {
				want++
			} else if total == 502 {
				want = 1
			}
			if !h.RotationDue || h.ID != fmt.Sprintf("%032x", want) || (h.RevokedAt != nil) != (total > 502) {
				t.Fatalf("holder %d out of order: %s", total, h.ID)
			}
		}
		after = out.Next
		if page == 0 {
			first = after
		}
	}
	if total != 1001 {
		t.Fatalf("got %d holders", total)
	}
	refuse := func(actor, filter string, due bool, cursor string, want error) {
		t.Helper()
		out, err := s.PublicationCredentialHolderPage(ctx, actor, filter, due, cursor)
		if !errors.Is(err, want) || out.Holders != nil || out.Next != "" || out.Truncated {
			t.Fatalf("expected empty refusal %v, got %v", want, err)
		}
	}
	refuse("operator", node, true, first, ErrUnauthorized)
	refuse("admin", "", true, first, ErrInvalid)
	refuse("admin", node, false, first, ErrInvalid)
	refuse("admin", node, true, "short", ErrInvalid)
	refuse("admin", node, true, strings.Repeat("f", 96), ErrInvalid)
	if _, _, err = s.RevokePublicationCredentialHolder(ctx, "admin", first[:32]); err != nil {
		t.Fatal(err)
	}
	refuse("admin", node, true, first, ErrInvalid)
	// Filter down to exactly one full page and check for a false next cursor.
	if _, err := db.ExecContext(ctx, `UPDATE snapshot_publication_credential_holders SET rotated_at=now(),rotated_by='admin' WHERE node_id='node-a' AND id<=$1`, fmt.Sprintf("%032x", 501)); err != nil {
		t.Fatal(err)
	}
	exact, err := s.PublicationCredentialHolderPage(ctx, "admin", node, true, "")
	if err != nil || exact.Truncated || exact.Next != "" || len(exact.Holders) != 500 {
		t.Fatalf("exact page: %d holders, truncated %t, %v", len(exact.Holders), exact.Truncated, err)
	}

}
