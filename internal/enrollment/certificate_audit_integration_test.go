//go:build integration

package enrollment

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/audit"
)

// certificateAuditRow is one audit event with its details decoded as JSON
// values, so integer details compare exactly.
type certificateAuditRow struct {
	ActorKind, ActorID, Authn, Reason, TargetKind, Outcome, Project, Operation string
	Admin                                                                      bool
	Fingerprint                                                                []byte
	Details                                                                    map[string]any
}

func certificateAudit(t *testing.T, ctx context.Context, db *sql.DB, action, target string) []certificateAuditRow {
	t.Helper()
	rows, e := db.QueryContext(ctx, `SELECT actor_kind,actor_id,authn_method,reason_code,target_kind,outcome,project_id,operation_id,platform_admin,node_cert_fingerprint,details::text FROM audit_events WHERE action=$1 AND target_id=$2 ORDER BY seq`, action, target)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var out []certificateAuditRow
	for rows.Next() {
		var r certificateAuditRow
		var details string
		if e = rows.Scan(&r.ActorKind, &r.ActorID, &r.Authn, &r.Reason, &r.TargetKind, &r.Outcome, &r.Project, &r.Operation, &r.Admin, &r.Fingerprint, &details); e != nil {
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

// oneAuditEvent requires exactly one event and returns it.
func oneAuditEvent(t *testing.T, rows []certificateAuditRow, what string) certificateAuditRow {
	t.Helper()
	if len(rows) != 1 {
		t.Fatalf("%s: %d events %+v", what, len(rows), rows)
	}
	return rows[0]
}

func countAuditAction(t *testing.T, ctx context.Context, db *sql.DB, action string) int {
	t.Helper()
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action=$1`, action).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

func auditIssuerHex(t *testing.T, ctx context.Context, db *sql.DB, fingerprint []byte) string {
	t.Helper()
	var issuer []byte
	if e := db.QueryRowContext(ctx, `SELECT issuer_sha256 FROM node_certificates WHERE fingerprint=$1`, fingerprint).Scan(&issuer); e != nil || len(issuer) != 32 {
		t.Fatal("issuer", issuer, e)
	}
	return hex.EncodeToString(issuer)
}

func csrDigest(t *testing.T, request []byte) string {
	t.Helper()
	b, _ := pem.Decode(request)
	h := sha256.Sum256(b.Bytes)
	return hex.EncodeToString(h[:])
}

func noSecretInChain(t *testing.T, ctx context.Context, db *sql.DB, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		var leaked bool
		if e := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events a WHERE strpos(to_jsonb(a)::text,$1)>0)`, s).Scan(&leaked); e != nil || leaked {
			t.Fatalf("%q in the audit chain (%v)", s, e)
		}
	}
}

// SEC-07 S3: a node certificate rotation records the node, under the
// certificate it presented, with the new certificate's fingerprint, the CSR
// digest and the issuing CA; an exact replay and a refused second rotation
// record nothing, and the rotation key never reaches the chain.
func TestAuditCertificateRotation(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	old := leaf(t, identity)
	oldFP := sha256.Sum256(old.Raw)
	request := csr(t)
	const key = "rotation-key-not-in-chain"
	rotated, e := s.Rotate(ctx, old, key, request)
	if e != nil {
		t.Fatal(e)
	}
	newFP := sha256.Sum256(leaf(t, rotated).Raw)
	if _, e = s.Rotate(ctx, old, key, request); e != nil {
		t.Fatal("replay", e)
	}
	// The predecessor, now in overlap, may not rotate again, and the new
	// certificate may not start a second rotation before acknowledging.
	if _, e = s.Rotate(ctx, old, "second", csr(t)); !errors.Is(e, ErrUnavailable) {
		t.Fatal("overlap rotation", e)
	}
	if _, e = s.Rotate(ctx, leaf(t, rotated), "second", csr(t)); !errors.Is(e, ErrConflict) {
		t.Fatal("pending rotation", e)
	}
	r := oneAuditEvent(t, certificateAudit(t, ctx, db, "certificate.rotate", identity.NodeID), "rotate")
	want := map[string]any{"fingerprint": hex.EncodeToString(newFP[:]), "csr_sha256": csrDigest(t, request), "issuer_sha256": auditIssuerHex(t, ctx, db, newFP[:])}
	if r.ActorKind != "node" || r.ActorID != identity.NodeID || r.Authn != "node_mtls" || r.Admin || string(r.Fingerprint) != string(oldFP[:]) || r.TargetKind != "node" || r.Outcome != "succeeded" || r.Reason != "" || r.Project != "" || r.Operation != "" || !reflect.DeepEqual(r.Details, want) {
		t.Fatalf("rotate event %+v, want details %v", r, want)
	}
	if countAuditAction(t, ctx, db, "certificate.rotate") != 1 {
		t.Fatal("extra rotate events")
	}
	noSecretInChain(t, ctx, db, key)
}

// SEC-07 S3: recovery issue, redeem and cancel each record one event that
// targets the node; replays and refusals record none, and no token reaches
// the chain.
func TestAuditCertificateRecoveryIssueRedeemCancel(t *testing.T) {
	s, db, ctx := fixture(t)
	a := issueExpiredRecovery(t, s, db, ctx, "a")
	priorHex := hex.EncodeToString(a.prior)
	csrHex := csrDigest(t, a.csr)
	replay, e := s.IssueCertificateRecovery(ctx, "admin", a.node, "recover-a", priorHex, csrHex, 5*time.Minute)
	if e != nil || replay.ID != a.ticket.ID || replay.Token != "" {
		t.Fatal("issue replay", e)
	}
	if _, e = s.IssueCertificateRecovery(ctx, "viewer", a.node, "viewer", priorHex, csrHex, 5*time.Minute); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer issue", e)
	}
	if _, e = s.IssueCertificateRecovery(ctx, "admin", a.node, "recover-a", priorHex, csrHex, 4*time.Minute); !errors.Is(e, ErrConflict) {
		t.Fatal("changed replay", e)
	}
	issue := oneAuditEvent(t, certificateAudit(t, ctx, db, "certificate.recovery.issue", a.node), "issue")
	wantIssue := map[string]any{"recovery_id": a.ticket.ID, "prior_fingerprint": priorHex, "csr_sha256": csrHex, "ttl_seconds": float64(300)}
	if issue.ActorKind != "user" || issue.ActorID != "admin" || !issue.Admin || len(issue.Fingerprint) != 0 || issue.TargetKind != "node" || issue.Outcome != "succeeded" || issue.Reason != "" || !reflect.DeepEqual(issue.Details, wantIssue) {
		t.Fatalf("issue event %+v", issue)
	}

	// A redeem refused for a changed CSR records nothing.
	if _, e = s.RedeemCertificateRecovery(ctx, a.ticket.Token, csr(t)); !errors.Is(e, ErrConflict) {
		t.Fatal("changed CSR", e)
	}
	if countAuditAction(t, ctx, db, "certificate.recovery.redeem") != 0 {
		t.Fatal("refused redeem recorded")
	}
	recovered, e := s.RedeemCertificateRecovery(ctx, a.ticket.Token, a.csr)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.RedeemCertificateRecovery(ctx, a.ticket.Token, a.csr); e != nil {
		t.Fatal("redeem replay", e)
	}
	newFP := sha256.Sum256(leaf(t, recovered).Raw)
	redeem := oneAuditEvent(t, certificateAudit(t, ctx, db, "certificate.recovery.redeem", a.node), "redeem")
	wantRedeem := map[string]any{"recovery_id": a.ticket.ID, "prior_fingerprint": priorHex, "fingerprint": hex.EncodeToString(newFP[:]), "csr_sha256": csrHex, "issuer_sha256": auditIssuerHex(t, ctx, db, newFP[:])}
	if redeem.ActorKind != "node" || redeem.ActorID != a.node || redeem.Authn != "ticket" || redeem.Admin || string(redeem.Fingerprint) != string(newFP[:]) || redeem.TargetKind != "node" || redeem.Outcome != "succeeded" || !reflect.DeepEqual(redeem.Details, wantRedeem) {
		t.Fatalf("redeem event %+v", redeem)
	}

	b := issueExpiredRecovery(t, s, db, ctx, "b")
	if _, e = s.CancelCertificateRecovery(ctx, "viewer", b.node, b.ticket.ID, CancelWithdrawn); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer cancel", e)
	}
	if _, e = s.CancelCertificateRecovery(ctx, "admin", a.node, a.ticket.ID, CancelWithdrawn); !errors.Is(e, ErrRecoveryRedeemed) {
		t.Fatal("redeemed cancel", e)
	}
	if _, e = s.CancelCertificateRecovery(ctx, "admin", b.node, b.ticket.ID, CancelCompromised); e != nil {
		t.Fatal(e)
	}
	if _, e = s.CancelCertificateRecovery(ctx, "admin", b.node, b.ticket.ID, CancelCompromised); e != nil {
		t.Fatal("cancel replay", e)
	}
	if _, e = s.CancelCertificateRecovery(ctx, "admin", b.node, b.ticket.ID, CancelWithdrawn); !errors.Is(e, ErrConflict) {
		t.Fatal("changed reason", e)
	}
	cancel := oneAuditEvent(t, certificateAudit(t, ctx, db, "certificate.recovery.cancel", b.node), "cancel")
	if cancel.ActorKind != "user" || cancel.ActorID != "admin" || !cancel.Admin || cancel.Reason != CancelCompromised || cancel.TargetKind != "node" || cancel.Outcome != "succeeded" || !reflect.DeepEqual(cancel.Details, map[string]any{"recovery_id": b.ticket.ID, "ticket_state": RecoveryTicketPending}) {
		t.Fatalf("cancel event %+v", cancel)
	}
	// A ticket cancelled after its expiry records its typed state, expired.
	c := issueExpiredRecovery(t, s, db, ctx, "c")
	if _, e = db.ExecContext(ctx, `UPDATE node_certificate_recoveries SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, c.ticket.ID); e != nil {
		t.Fatal(e)
	}
	if got, e := s.CancelCertificateRecovery(ctx, "admin", c.node, c.ticket.ID, CancelWithdrawn); e != nil || got.TicketState != RecoveryTicketExpired {
		t.Fatal("expired cancel", got, e)
	}
	expired := oneAuditEvent(t, certificateAudit(t, ctx, db, "certificate.recovery.cancel", c.node), "expired cancel")
	if expired.Reason != CancelWithdrawn || !reflect.DeepEqual(expired.Details, map[string]any{"recovery_id": c.ticket.ID, "ticket_state": RecoveryTicketExpired}) {
		t.Fatalf("expired cancel event %+v", expired)
	}
	if countAuditAction(t, ctx, db, "certificate.recovery.cancel") != 2 || countAuditAction(t, ctx, db, "certificate.recovery.issue") != 3 || countAuditAction(t, ctx, db, "certificate.recovery.redeem") != 1 {
		t.Fatal("event counts")
	}
	noSecretInChain(t, ctx, db, a.ticket.Token, b.ticket.Token, c.ticket.Token, "recover-a", "recover-b", "recover-c")
	// Nor the stored token hashes, as hex.
	for _, token := range []string{a.ticket.Token, b.ticket.Token, c.ticket.Token} {
		h, e := recoveryToken(token)
		if e != nil {
			t.Fatal(e)
		}
		noSecretInChain(t, ctx, db, hex.EncodeToString(h))
	}
}

// SEC-07 S3: artifact policy creation records the administrator and the
// manifest digest; a replay and a refused duplicate record nothing, and the
// pool name (free text) never reaches the chain.
func TestAuditArtifactPolicyCreate(t *testing.T) {
	s, db, ctx := fixture(t)
	a := *qualificationGeneration().Artifacts
	const pool = "pool-name-not-in-chain"
	key := strings.Repeat("c", 32)
	if _, e := s.ApproveArtifacts(ctx, "viewer", pool, key, a); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer approve", e)
	}
	p, e := s.ApproveArtifacts(ctx, "admin", pool, key, a)
	if e != nil {
		t.Fatal(e)
	}
	if again, e := s.ApproveArtifacts(ctx, "admin", pool, key, a); e != nil || again.ID != p.ID {
		t.Fatal("replay", e)
	}
	if _, e = s.ApproveArtifacts(ctx, "admin", pool, strings.Repeat("d", 32), a); !errors.Is(e, ErrConflict) {
		t.Fatal("duplicate active policy", e)
	}
	c := oneAuditEvent(t, certificateAudit(t, ctx, db, "artifact_policy.create", p.ID), "create")
	if c.ActorKind != "user" || c.ActorID != "admin" || !c.Admin || c.TargetKind != "policy" || c.Outcome != "succeeded" || !reflect.DeepEqual(c.Details, map[string]any{"manifest_sha256": p.ManifestSHA256}) || len(p.ManifestSHA256) != 64 {
		t.Fatalf("create event %+v", c)
	}
	if countAuditAction(t, ctx, db, "artifact_policy.create") != 1 {
		t.Fatal("extra create events")
	}
	noSecretInChain(t, ctx, db, pool)
}

// SEC-07 S3, fail closed (design Q11): with the chain head held, each
// producer fails with audit.ErrHeadBusy and its action does not commit.
func TestAuditCertificateProducersRollBackWithoutTheirEvent(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	a := issueExpiredRecovery(t, s, db, ctx, "busy-a")
	b := issueExpiredRecovery(t, s, db, ctx, "busy-b")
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
	scalar := func(q string, args ...any) int {
		t.Helper()
		var n int
		if e := db.QueryRowContext(ctx, q, args...).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}

	if _, e = s.Rotate(ctx, leaf(t, identity), "busy", csr(t)); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal("rotate", e)
	}
	if n := scalar(`SELECT count(*) FROM node_rotation_receipts WHERE node_id=$1`, identity.NodeID); n != 0 {
		t.Fatal("rotation committed without its event", n)
	}
	if n := scalar(`SELECT count(*) FROM node_certificates WHERE node_id=$1`, identity.NodeID); n != 1 {
		t.Fatal("certificate committed without its event", n)
	}

	before := scalar(`SELECT count(*) FROM node_certificate_recoveries`)
	priorHex := hex.EncodeToString(a.prior)
	if _, e = s.IssueCertificateRecovery(ctx, "admin", a.node, "busy-issue", priorHex, csrDigest(t, csr(t)), time.Minute); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal("issue", e)
	}
	if n := scalar(`SELECT count(*) FROM node_certificate_recoveries`); n != before {
		t.Fatal("recovery ticket committed without its event", n, before)
	}

	if _, e = s.RedeemCertificateRecovery(ctx, a.ticket.Token, a.csr); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal("redeem", e)
	}
	if n := scalar(`SELECT count(*) FROM node_certificate_recoveries WHERE id=$1 AND consumed_at IS NULL`, a.ticket.ID); n != 1 {
		t.Fatal("redeem committed without its event")
	}
	if n := scalar(`SELECT count(*) FROM node_certificates WHERE node_id=$1`, a.node); n != 1 {
		t.Fatal("replacement certificate committed without its event", n)
	}

	if _, e = s.CancelCertificateRecovery(ctx, "admin", b.node, b.ticket.ID, CancelWithdrawn); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal("cancel", e)
	}
	if n := scalar(`SELECT count(*) FROM node_certificate_recoveries WHERE id=$1 AND cancelled_at IS NULL`, b.ticket.ID) + scalar(`SELECT count(*) FROM node_certificate_recovery_cancellations WHERE recovery_id=$1`, b.ticket.ID); n != 1 {
		t.Fatal("cancel committed without its event")
	}

	policies := scalar(`SELECT count(*) FROM node_artifact_policies`)
	if _, e = s.ApproveArtifacts(ctx, "admin", "pool-busy", strings.Repeat("e", 32), *qualificationGeneration().Artifacts); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal("approve", e)
	}
	if n := scalar(`SELECT count(*) FROM node_artifact_policies`); n != policies {
		t.Fatal("policy committed without its event", n, policies)
	}

	// Released, every action goes through and is recorded once.
	if e = holder.Rollback(); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RedeemCertificateRecovery(ctx, a.ticket.Token, a.csr); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Rotate(ctx, leaf(t, identity), "busy", csr(t)); e != nil {
		t.Fatal(e)
	}
	if countAuditAction(t, ctx, db, "certificate.recovery.redeem") != 1 || countAuditAction(t, ctx, db, "certificate.rotate") != 1 {
		t.Fatal("events after release")
	}
}
