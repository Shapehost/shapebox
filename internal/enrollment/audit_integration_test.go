//go:build integration

package enrollment

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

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
