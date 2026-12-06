//go:build integration

package enrollment

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/audit"
)

type enrollmentAuditRow struct {
	ActorKind, ActorID, Authn, Reason, TargetKind string
	Admin                                         bool
	Fingerprint                                   []byte
	Details                                       map[string]string
}

func enrollmentAudit(t *testing.T, ctx context.Context, db *sql.DB, action, target string) []enrollmentAuditRow {
	t.Helper()
	rows, e := db.QueryContext(ctx, `SELECT actor_kind,actor_id,authn_method,reason_code,target_kind,platform_admin,node_cert_fingerprint,details::text FROM audit_events WHERE action=$1 AND target_id=$2 ORDER BY seq`, action, target)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var out []enrollmentAuditRow
	for rows.Next() {
		var r enrollmentAuditRow
		var details string
		if e = rows.Scan(&r.ActorKind, &r.ActorID, &r.Authn, &r.Reason, &r.TargetKind, &r.Admin, &r.Fingerprint, &details); e != nil {
			t.Fatal(e)
		}
		if e = json.Unmarshal([]byte(details), &r.Details); e != nil {
			t.Fatal(e)
		}
		out = append(out, r)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	receipt, e := audit.VerifyDatabase(ctx, db, 1, true)
	if e != nil || receipt.Result != audit.ResultPassUnanchoredTail {
		t.Fatalf("audit chain: %+v %v", receipt, e)
	}
	return out
}

// SEC-07: node revoke had no actor and no reason (design §1.6, "highest
// value single gap"), artifact policy revoke no revoker, and qualification
// rows are pruned. Each now records an event in its own transaction.
func TestAuditNodeRevokeArtifactRevokeAndQualification(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	cert := leaf(t, identity)
	node := identity.NodeID

	generation := qualificationDigest()
	if _, e := s.Heartbeat(ctx, cert, 1, qualificationCaps(generation)); e != nil {
		t.Fatal(e)
	}
	q, e := s.Challenge(ctx, cert, strings.Repeat("1", 32), generation)
	if e != nil {
		t.Fatal(e)
	}
	r := qualificationReceipt(q)
	accepted, e := s.AcceptQualification(ctx, cert, r)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AcceptQualification(ctx, cert, r); e != nil {
		t.Fatal("replay", e)
	}
	fingerprint := sha256.Sum256(cert.Raw)
	quals := enrollmentAudit(t, ctx, db, "qualification.accept", node)
	if len(quals) != 1 || quals[0].ActorKind != "node" || quals[0].ActorID != node || quals[0].Authn != "node_mtls" || string(quals[0].Fingerprint) != string(fingerprint[:]) || quals[0].Details["challenge_id"] != q.ID || quals[0].Details["receipt_sha256"] != accepted.ReceiptSHA256 || quals[0].Details["generation_sha256"] != generation {
		t.Fatalf("qualification events %+v", quals)
	}

	var previous string
	if e = db.QueryRowContext(ctx, `SELECT state FROM nodes WHERE id=$1`, node).Scan(&previous); e != nil {
		t.Fatal(e)
	}
	if e = s.RevokeWithReason(ctx, "viewer", node, audit.RevokeCompromised); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer revoke", e)
	}
	for _, bad := range []string{"bored", "Compromised", "withdrawn"} {
		if e = s.RevokeWithReason(ctx, "admin", node, bad); !errors.Is(e, ErrInvalid) {
			t.Fatal("reason accepted", bad, e)
		}
	}
	if n := len(enrollmentAudit(t, ctx, db, "node.revoke", node)); n != 0 {
		t.Fatal("refused revoke recorded", n)
	}
	if e = s.RevokeWithReason(ctx, "admin", node, audit.RevokeCompromised); e != nil {
		t.Fatal(e)
	}
	if e = s.Revoke(ctx, "admin", node); e != nil {
		t.Fatal("repeat revoke", e)
	}
	revokes := enrollmentAudit(t, ctx, db, "node.revoke", node)
	if len(revokes) != 1 || revokes[0].ActorKind != "user" || revokes[0].ActorID != "admin" || !revokes[0].Admin || revokes[0].Reason != "compromised" || revokes[0].Details["previous_state"] != previous || previous == "Revoked" || revokes[0].TargetKind != "node" {
		t.Fatalf("revoke events %+v (previous %s)", revokes, previous)
	}
	var state string
	if e = db.QueryRowContext(ctx, `SELECT state FROM nodes WHERE id=$1`, node).Scan(&state); e != nil || state != "Revoked" {
		t.Fatal(state, e)
	}
	if e = s.Revoke(ctx, "admin", strings.Repeat("f", 32)); !errors.Is(e, ErrUnavailable) {
		t.Fatal("unknown node", e)
	}

	a := *qualificationGeneration().Artifacts
	p, e := s.ApproveArtifacts(ctx, "admin", "pool", strings.Repeat("a", 32), a)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.RevokeArtifactPolicy(ctx, "viewer", p.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e = s.RevokeArtifactPolicy(ctx, "admin", p.ID); e != nil {
			t.Fatal(e)
		}
	}
	policies := enrollmentAudit(t, ctx, db, "artifact_policy.revoke", p.ID)
	if len(policies) != 1 || policies[0].ActorID != "admin" || !policies[0].Admin || policies[0].TargetKind != "policy" {
		t.Fatalf("artifact policy events %+v", policies)
	}
	if e = s.RevokeArtifactPolicy(ctx, "admin", strings.Repeat("9", 32)); !errors.Is(e, ErrUnavailable) {
		t.Fatal("unknown policy", e)
	}
}

// A revoke without a reason records an empty reason code.
func TestAuditNodeRevokeWithoutReason(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	if e := s.Revoke(ctx, "admin", identity.NodeID); e != nil {
		t.Fatal(e)
	}
	revokes := enrollmentAudit(t, ctx, db, "node.revoke", identity.NodeID)
	if len(revokes) != 1 || revokes[0].Reason != "" || revokes[0].Details["previous_state"] == "" {
		t.Fatalf("%+v", revokes)
	}
}

// SEC-07: ticket issue, cancel and redeem record events naming IDs and
// public digests only; replays and refusals record none, and no ticket
// token reaches the chain.
func TestAuditEnrollmentTicketsAndRedeem(t *testing.T) {
	s, db, ctx, ticket, request, identity := enrolled(t)
	cert := leaf(t, identity)
	fingerprint := sha256.Sum256(cert.Raw)
	count := func(action, target string) int {
		t.Helper()
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action=$1 AND target_id=$2`, action, target).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	var actor, ttl, reserved string
	var admin bool
	if e := db.QueryRowContext(ctx, `SELECT actor_id,platform_admin,details->>'ttl_seconds',details->>'reserved_node_id' FROM audit_events WHERE action='enrollment.ticket.issue' AND target_id=$1`, ticket.ID).Scan(&actor, &admin, &ttl, &reserved); e != nil || actor != "admin" || !admin || ttl != "60" || reserved != identity.NodeID {
		t.Fatal("issue event", actor, admin, ttl, reserved, e)
	}
	redeems := enrollmentAudit(t, ctx, db, "enrollment.redeem", identity.NodeID)
	csrSum := sha256.Sum256(mustCSR(t, request).Raw)
	if len(redeems) != 1 || redeems[0].ActorKind != "node" || redeems[0].ActorID != identity.NodeID || redeems[0].Authn != "ticket" || string(redeems[0].Fingerprint) != string(fingerprint[:]) || redeems[0].Details["ticket_id"] != ticket.ID || redeems[0].Details["csr_sha256"] != hex.EncodeToString(csrSum[:]) {
		t.Fatalf("redeem events %+v", redeems)
	}
	if _, e := s.Redeem(ctx, ticket.Token, request); e != nil {
		t.Fatal("redeem replay", e)
	}
	if _, e := s.Issue(ctx, "admin", "pool", "rotation", time.Minute); e != nil {
		t.Fatal("issue replay", e)
	}
	if count("enrollment.redeem", identity.NodeID) != 1 || count("enrollment.ticket.issue", ticket.ID) != 1 {
		t.Fatal("replay recorded an event")
	}

	other, e := s.Issue(ctx, "admin", "pool", "cancel-me", time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CancelTicket(ctx, "viewer", other.ID, CancelWithdrawn); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer cancel", e)
	}
	if _, e = s.CancelTicket(ctx, "admin", other.ID, CancelWithdrawn); e != nil {
		t.Fatal(e)
	}
	if _, e = s.CancelTicket(ctx, "admin", other.ID, CancelWithdrawn); e != nil {
		t.Fatal("cancel replay", e)
	}
	if _, e = s.CancelTicket(ctx, "admin", ticket.ID, CancelWithdrawn); !errors.Is(e, ErrConflict) {
		t.Fatal("consumed ticket cancelled", e)
	}
	cancels := enrollmentAudit(t, ctx, db, "enrollment.ticket.cancel", other.ID)
	if len(cancels) != 1 || cancels[0].ActorID != "admin" || !cancels[0].Admin || cancels[0].Reason != CancelWithdrawn || cancels[0].TargetKind != "ticket" || count("enrollment.ticket.cancel", ticket.ID) != 0 {
		t.Fatalf("cancel events %+v", cancels)
	}
	var leaked bool
	if e = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events a WHERE strpos(to_jsonb(a)::text,$1)>0 OR strpos(to_jsonb(a)::text,$2)>0)`, ticket.Token, other.Token).Scan(&leaked); e != nil || leaked {
		t.Fatal("ticket token in the audit chain", e)
	}
}

func mustCSR(t *testing.T, request []byte) *x509.CertificateRequest {
	t.Helper()
	c, e := parseCSR(request)
	if e != nil {
		t.Fatal(e)
	}
	return c
}
