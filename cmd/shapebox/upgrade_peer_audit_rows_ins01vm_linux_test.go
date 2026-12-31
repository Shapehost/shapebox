//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

type ins01AuditScope struct {
	actor, login, node, source string
	certificate                [32]byte
}

func (s ins01AuditScope) matches(r upgradegrant.RollbackHeartbeatRegistration) bool {
	return r.Valid() && r.Node == s.node && r.Certificate == s.certificate && r.SourceGeneration == s.source &&
		ins01ExpectedPin(r.Generation) && ins01ExpectedPin(r.Binding.PlanSHA256) && ins01ExpectedPin(r.Binding.AuthorizationSHA256)
}

type ins01AuditSnapshot struct {
	seq, loginSeq              int64
	hash                       [32]byte
	session, register, confirm string
	logged, registered         time.Time
}

func (h ins01AuditSnapshot) extends(first ins01AuditSnapshot) bool {
	return first.seq >= first.loginSeq && first.loginSeq > 0 && first.session == h.session && h.loginSeq == first.loginSeq && first.logged.Equal(h.logged) &&
		h.seq > first.seq && first.register == "" && first.confirm == "" && h.register != "" && h.confirm != "" && h.register != h.confirm
}

func (h *ins01AuditSnapshot) observe(s ins01AuditScope, e audit.Row, r *upgradegrant.RollbackHeartbeatRegistration, after int64) bool {
	if e.EventID == s.login {
		if h.loginSeq != 0 || e.Action != "auth.login" || e.ActorID != s.actor || e.AuthnMethod != string(audit.AuthnPassword) || e.AuthSessionID != h.session ||
			!e.OccurredAt.Equal(h.logged) {
			return false
		}
		// UpgradeLoginSession has already independently verified this exact ID.
		h.loginSeq = e.Seq
		return true
	}
	const register = "node.upgrade.heartbeat.register"
	const confirm = "node.upgrade.heartbeat.confirm"
	if e.TargetID != s.node || (e.Action != register && e.Action != confirm) {
		return true
	}
	// This fresh installed node cannot have a prior attempt. Do not select
	// only successful rows and thereby conceal a refusal or a supersession.
	if r == nil || !s.matches(*r) || h.loginSeq == 0 || e.Seq <= after || e.Seq <= h.loginSeq || h.confirm != "" ||
		!ins01Actor.MatchString(e.EventID) || e.ActorKind != "user" || e.ActorID != s.actor || !e.PlatformAdmin ||
		e.AuthnMethod != string(audit.AuthnSession) || e.AuthSessionID != h.session || len(e.NodeCertFingerprint) != 0 ||
		e.TargetKind != "node" || e.ProjectID != "" || e.OperationID != "" || e.ReasonCode != "" || e.Outcome != string(audit.OutcomeSucceeded) ||
		e.OccurredAt.Before(h.logged) || e.OccurredAt.Before(r.RollbackIntent) || !e.OccurredAt.Before(r.Expires) {
		return false
	}
	expected := map[string]string{"direction": "rollback", "authorization_sha256": r.Binding.AuthorizationSHA256,
		"generation_sha256": r.Generation, "plan_sha256": r.Binding.PlanSHA256}
	if e.Action == confirm {
		var fields map[string]string
		if h.register == "" || e.EventID == h.register || e.OccurredAt.Before(h.registered) || !e.OccurredAt.Before(h.registered.Add(180*time.Second)) ||
			json.Unmarshal(e.Details, &fields) != nil || !ins01ExpectedPin(fields["confirmation_sha256"]) {
			return false
		}
		expected["confirmation_sha256"] = fields["confirmation_sha256"]
	} else if h.register != "" {
		return false
	}
	got, err := audit.CanonicalJSON(e.Details)
	want, marshalErr := json.Marshal(expected)
	if err != nil || marshalErr != nil || !bytes.Equal(got, want) {
		return false
	}
	if e.Action == register {
		h.register = e.EventID
		h.registered = e.OccurredAt
	} else {
		h.confirm = e.EventID
	}
	return true
}

// The separate credential is a fixed local peer mapping for this disposable
// cluster. Refuse memberships, owner or runtime fallbacks, writable schema,
// alternate search paths, remote sockets and credentials with extra data access.
const ins01ReaderIdentity = `SELECT current_user='sbins_audit' AND session_user=current_user
 AND current_database()='sbins' AND current_schema()='public'
 AND pg_catalog.inet_client_addr() IS NULL AND pg_catalog.inet_server_addr() IS NULL
 AND pg_catalog.current_setting('default_transaction_read_only')='on'
 AND pg_catalog.current_setting('search_path')='public'
 AND r.rolcanlogin AND NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolinherit OR r.rolreplication OR r.rolbypassrls)
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
 AND NOT pg_catalog.has_database_privilege(current_database(),'CREATE,TEMPORARY')
 AND NOT pg_catalog.has_schema_privilege('public','CREATE')
 AND NOT EXISTS (
   SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
   WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','f') AND
   (pg_catalog.has_table_privilege(c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    OR pg_catalog.has_any_column_privilege(c.oid,'INSERT,UPDATE,REFERENCES')
    OR (c.relname NOT IN ('audit_events','audit_chain_head') AND pg_catalog.has_any_column_privilege(c.oid,'SELECT'))))
 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user`

const ins01AuditRows = `SELECT seq,event_id,schema,occurred_at,actor_kind,actor_id,authn_method,
 auth_session_id,node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,
 target_kind,target_id,operation_id,request_id,details::pg_catalog.text,prev_hash,row_hash
 FROM ONLY public.audit_events ORDER BY seq LIMIT 8193`

// Authenticate the login and select the heartbeat pair in the same bounded
// read-only snapshot as the head. The product verifier replays the full
// chain with its own SET/RESET writer checks after each detached signature.
func (a *ins01RollbackAudit) snapshot(ctx context.Context, r *upgradegrant.RollbackHeartbeatRegistration) (ins01AuditSnapshot, error) {
	var zero, h ins01AuditSnapshot
	receipt, err := audit.VerifyDatabase(ctx, a.db, 1, false)
	if err != nil || receipt.WriterRole || receipt.Failure != nil || receipt.Result != audit.ResultPassUnanchoredTail || receipt.HeadSeq < 1 || receipt.HeadSeq > 8192 {
		return zero, errINS01Peer
	}
	tx, err := a.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return zero, errINS01Peer
	}
	defer tx.Rollback()
	var identity bool
	if tx.QueryRowContext(ctx, ins01ReaderIdentity).Scan(&identity) != nil || !identity {
		return zero, errINS01Peer
	}
	h.session, h.logged, err = audit.UpgradeLoginSession(ctx, tx, a.scope.actor, a.scope.login)
	if err != nil || !ins01Actor.MatchString(h.session) || h.session == a.scope.login || h.logged.IsZero() {
		return zero, errINS01Peer
	}
	var hash []byte
	if tx.QueryRowContext(ctx, "SELECT seq,row_hash FROM ONLY public.audit_chain_head WHERE singleton").Scan(&h.seq, &hash) != nil ||
		h.seq < receipt.HeadSeq || h.seq > 8192 || len(hash) != 32 {
		return zero, errINS01Peer
	}
	h.hash = [32]byte(hash)
	rows, err := tx.QueryContext(ctx, ins01AuditRows)
	if err != nil {
		return zero, errINS01Peer
	}
	defer rows.Close()
	v := audit.NewVerifier(1)
	for rows.Next() {
		var e audit.Row
		if rows.Scan(&e.Seq, &e.EventID, &e.Schema, &e.OccurredAt, &e.ActorKind, &e.ActorID, &e.AuthnMethod, &e.AuthSessionID,
			&e.NodeCertFingerprint, &e.PlatformAdmin, &e.Action, &e.Outcome, &e.ReasonCode, &e.ProjectID, &e.TargetKind, &e.TargetID,
			&e.OperationID, &e.RequestID, &e.Details, &e.PrevHash, &e.RowHash) != nil {
			return zero, errINS01Peer
		}
		v.Add(e)
		if v.Failed() || !h.observe(a.scope, e, r, a.baseline.seq) || e.Seq == a.baseline.seq && !bytes.Equal(e.RowHash, a.baseline.hash[:]) {
			return zero, errINS01Peer
		}
	}
	if rows.Err() != nil || rows.Close() != nil || v.Finish(h.seq, hash).Failure != nil || h.loginSeq < 1 || h.loginSeq > h.seq ||
		tx.Commit() != nil || !ins01HealthActive(ctx) || a.guard.proof(ctx) != nil {
		return zero, errINS01Peer
	}
	return h, nil
}
