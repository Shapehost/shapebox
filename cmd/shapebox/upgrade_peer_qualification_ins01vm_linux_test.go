//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && !ins01rollback

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Captured by value at submit, published only after the authenticated reply.
// The UTC wire deadline may be shorter than the original observer's deadline.
type ins01QualificationPin struct {
	reg      upgradegrant.HeartbeatRegistration
	head     machines.UpgradeIssuerHead
	review   time.Time
	deadline time.Time
}

type ins01QualificationWitness struct {
	peer      *ins01Submitter
	approval  ins01ParentApproval
	guard     *ins01GuestGuard
	db        *sql.DB
	schema    string
	used      atomic.Bool
	accepted  atomic.Bool
	qualified atomic.Pointer[ins01QualificationSample]
	failure   atomic.Pointer[string]
}

func (s *ins01Submitter) qualificationMatches(pin ins01QualificationPin, e machines.UpgradeHeartbeatEvidence) bool {
	if s == nil || !s.claimed.Load() || e.Rollback != nil || e.Forward == nil || *e.Forward != pin.reg ||
		e.Head != pin.head || e.ReviewUntil != pin.review || pin.review.IsZero() || !time.Now().Before(pin.deadline) ||
		pin.deadline.After(pin.reg.Expires) || pin.head.Sequence != 1 || pin.head.CanonicalBytes < 1 ||
		pin.head.CanonicalBytes > 16384 || !ins01ExpectedPin(pin.head.HeadSHA256) || !ins01ExpectedPin(pin.head.KeyID) ||
		executiongrant.KeyIDFor(pin.head.PublicKey) != pin.head.KeyID {
		return false
	}
	scope, bundle, done := s.scope.Load(), s.bundle.Load(), s.confirmed.Load()
	if scope == nil || bundle == nil || done == nil {
		return false
	}
	raw, err := scope.review(*bundle, upgradegrant.CoordinationRegistration{Forward: &pin.reg})
	return err == nil && ins01Digest(raw) == done.Confirmed
}

func (w *ins01QualificationWitness) observe(ctx context.Context, e machines.UpgradeHeartbeatEvidence, release func(context.Context) error) error {
	if w == nil || !w.used.CompareAndSwap(false, true) || w.peer == nil || w.db == nil || w.guard == nil || w.schema == "" ||
		ctx == nil || ctx.Err() != nil || release == nil {
		return errINS01Peer
	}
	s, p := w.peer, w.approval
	pin := s.qualification.Load()
	var a struct {
		TargetPolicySHA256 string
		Proposal           machines.UpgradeAuthorizationInput
	}
	// The owner already checked the complete canonical approval. Reuse its
	// policy digest, which is distinct from the signed release manifest.
	if pin == nil || !s.qualificationMatches(*pin, e) || s.actor != p.Actor || s.login != p.Login ||
		pin.head.InstallSHA256 != p.Completion || pin.reg.Node != p.Node || pin.reg.SourceGeneration != p.Generation ||
		pin.reg.Certificate != s.enrolled.Fingerprint || ins01Digest([]byte(p.Approval)) != p.Review ||
		json.Unmarshal([]byte(p.Approval), &a) != nil || !ins01ExpectedPin(a.TargetPolicySHA256) || !ins01Actor.MatchString(a.Proposal.PolicyID) {
		return errINS01Peer
	}
	var latest ins01QualificationSample
	read := func(step context.Context) (ins01QualificationSample, error) {
		q, err := w.sample(step, *pin, a.Proposal.PolicyID, a.TargetPolicySHA256)
		latest = q
		return q, err
	}
	if w.wait(ctx, *pin, a.TargetPolicySHA256, read, release) != nil {
		return errINS01Peer
	}
	if !s.qualificationMatches(*pin, e) ||
		w.guard.proof(ctx) != nil || ctx.Err() != nil || !time.Now().Before(pin.deadline) {
		return w.reject("final")
	}
	// Publish the exact sample accepted by wait. Keep only the metadata.
	latest.receipt = nil
	w.qualified.Store(&latest)
	w.accepted.Store(true)
	return nil
}

type ins01QualificationSample struct {
	at, heartbeat     time.Time
	epoch             int64
	challenge, digest string
	issued, expires   sql.NullTime
	accepted, valid   sql.NullTime
	receipt           []byte
}

func (q ins01QualificationSample) empty() bool {
	return q.challenge == "" && !q.issued.Valid && !q.expires.Valid && q.digest == "" &&
		!q.accepted.Valid && !q.valid.Valid && len(q.receipt) == 0
}

func (q ins01QualificationSample) fresh(pin ins01QualificationPin) bool {
	return q.epoch > 0 && !q.heartbeat.IsZero() && !q.heartbeat.Before(pin.reg.Intent) &&
		!q.at.Before(q.heartbeat) && q.at.Before(q.heartbeat.Add(2*time.Minute)) && q.at.Before(pin.deadline)
}

func (q ins01QualificationSample) complete(r upgradegrant.HeartbeatRegistration, policy string) bool {
	if !q.accepted.Valid || !q.valid.Valid || q.accepted.Time.Before(q.issued.Time) || q.accepted.Time.After(q.at) ||
		!q.accepted.Time.Before(q.expires.Time) || !q.valid.Time.After(q.at) || !ins01ExpectedPin(q.digest) ||
		len(q.receipt) == 0 || len(q.receipt) > 64<<10 {
		return false
	}
	// Receipt order is lost in jsonb. Restore the exact typed encoding the
	// CP digests in enrollment.AcceptQualification before comparing hashes.
	var v hostruntime.Receipt
	if jsonv2.Unmarshal(q.receipt, &v, jsonv2.RejectUnknownMembers(true)) != nil || !v.ValidQualificationEvidence() ||
		v.OperationID != q.challenge || v.GenerationSHA256 != r.Generation || v.HostGeneration.HelperSHA256 != r.TargetHelper ||
		v.StartedAt.Before(q.issued.Time) || v.CompletedAt.After(q.expires.Time) || v.CompletedAt.After(q.accepted.Time.Add(5*time.Second)) ||
		v.CompletedAt.Sub(v.StartedAt) > 2*time.Minute {
		return false
	}
	body, err := json.Marshal(v)
	artifacts, artifactErr := json.Marshal(v.HostGeneration.Artifacts)
	return err == nil && len(body) <= 32768 && ins01Digest(body) == q.digest && artifactErr == nil && ins01Digest(artifacts) == policy
}

// The first sample is taken while the installer still holds the startup
// barrier. Only a fresh, empty target epoch can be released. Then the real
// installer sends release and requests its next turn before any polling.
// Do not issue a challenge, retry a failed operation or probe the helper.
func (w *ins01QualificationWitness) wait(ctx context.Context, pin ins01QualificationPin, policy string,
	read func(context.Context) (ins01QualificationSample, error), release func(context.Context) error) error {
	if ctx == nil || ctx.Err() != nil || read == nil || release == nil || !time.Now().Before(pin.deadline) ||
		!ins01ExpectedPin(policy) || !pin.reg.Valid() || pin.deadline.After(pin.reg.Expires) {
		return errINS01Peer
	}
	if _, ok := ctx.Deadline(); !ok {
		return errINS01Peer
	}
	live, cancel := context.WithDeadline(ctx, pin.deadline)
	defer cancel()
	end, _ := live.Deadline()
	base, err := read(live)
	if err != nil || !base.fresh(pin) || !base.empty() || !base.at.Before(end) || live.Err() != nil ||
		!time.Now().Before(end) {
		return w.reject("baseline")
	}
	if release(live) != nil {
		return w.reject("handoff")
	}
	previous := base
	for live.Err() == nil && time.Now().Before(end) {
		q, err := read(live)
		switch {
		case err != nil:
			return w.reject("sample")
		case live.Err() != nil || !time.Now().Before(end):
			return w.reject("stopped")
		case !q.fresh(pin) || !q.at.Before(end) || q.at.Before(previous.at):
			return w.reject("clock")
		case q.epoch != base.epoch || !q.heartbeat.Equal(base.heartbeat):
			return w.reject("epoch")
		case previous.challenge != "" && (q.challenge != previous.challenge || !q.issued.Time.Equal(previous.issued.Time) || !q.expires.Time.Equal(previous.expires.Time)):
			return w.reject("changed")
		}
		if !q.empty() {
			if !ins01Actor.MatchString(q.challenge) || q.challenge == "00000000000000000000000000000000" ||
				!q.issued.Valid || !q.expires.Valid || !q.issued.Time.After(base.at) || q.issued.Time.After(q.at) ||
				!q.expires.Time.After(q.at) {
				return w.reject("challenge")
			}
			if q.accepted.Valid || q.valid.Valid || q.digest != "" || len(q.receipt) != 0 {
				if !q.complete(pin.reg, policy) {
					return w.reject("receipt")
				}
				if live.Err() != nil || !time.Now().Before(end) {
					return w.reject("stopped")
				}
				return nil
			}
		}
		previous = q
		select {
		case <-live.Done():
			return w.reject("stopped")
		case <-time.After(50 * time.Millisecond):
		}
	}
	return w.reject("stopped")
}

// One read-only snapshot per poll. The heartbeat changes the generation,
// voiding exactly this source grant. Its confirmation clears upgrade_heartbeat.
// Match the same operator session and the enrolled leaf, without selecting
// credentials. A source receipt, an old epoch and Ready alone prove nothing.
const ins01QualificationSQL = `WITH seen AS MATERIALIZED (SELECT clock_timestamp() AS at)
 SELECT seen.at,n.last_heartbeat_at,n.qualification_epoch,COALESCE(q.id,''),COALESCE(q.receipt_sha256,''),
 q.issued_at,q.expires_at,q.accepted_at,q.valid_until,q.receipt::text,count(*) OVER ()
 FROM nodes n CROSS JOIN seen
 JOIN node_certificates c ON c.node_id=n.id AND c.fingerprint=n.cert_fingerprint
 JOIN node_capacities d ON d.node_id=n.id
 JOIN node_upgrade_heads h ON h.node_id=n.id AND h.install_receipt_sha256=decode($8,'hex')
 JOIN node_service_upgrades u ON u.node_id=h.node_id AND u.install_receipt_sha256=h.install_receipt_sha256 AND u.sequence=h.sequence
 JOIN node_upgrade_outcomes o ON o.node_id=u.node_id AND o.install_receipt_sha256=u.install_receipt_sha256 AND o.sequence=u.sequence
 JOIN node_artifact_policies p ON p.pool=n.pool AND p.id=u.policy_id
 JOIN audit_events a ON a.action='node.upgrade.heartbeat.confirm' AND a.target_kind='node' AND a.target_id=n.id
 JOIN audit_events l ON l.event_id=$16 AND l.action='auth.login' AND l.auth_session_id=a.auth_session_id
 JOIN auth_sessions s ON s.id=l.auth_session_id AND s.user_id=l.actor_id
 LEFT JOIN node_qualifications q ON q.node_id=n.id AND q.epoch=n.qualification_epoch
 WHERE current_database()='sbins' AND session_user='root' AND current_user=session_user
 AND current_schema()::text=$1 AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='on'
 AND n.id=$2 AND n.revoked_at IS NULL AND n.state='Validating' AND n.upgrade_heartbeat IS NULL
 AND c.status='active' AND c.fingerprint=$3 AND c.serial=n.cert_serial AND c.not_after=n.cert_not_after
 AND c.not_after=$4 AND c.not_before<=n.last_heartbeat_at AND c.not_after>seen.at
 AND n.last_sequence=$5 AND n.reported_generation=$6 AND n.capabilities->>'host_generation_sha256'=$6
 AND n.capabilities->'service_upgrade'=jsonb_build_object('authorization_sha256',$7::text,'plan_sha256',$17::text)
 AND d.maintenance AND NOT d.drain_only AND NOT EXISTS(SELECT FROM machines) AND NOT EXISTS(SELECT FROM machine_reservations)
 AND h.sequence=1 AND h.key_id=decode($9,'hex') AND h.head_sha256=decode($10,'hex') AND h.canonical_bytes=$11
 AND sha256(u.canonical_entry)=h.head_sha256 AND octet_length(u.canonical_entry)=h.canonical_bytes
 AND u.admin_id=$15 AND u.envelope_sha256=decode($7,'hex') AND u.generation_sha256=decode($12,'hex')
 AND u.manifest_sha256=decode($13,'hex') AND u.issued_at<=$18 AND u.expires_at>seen.at
 AND o.void_reason='generation_changed' AND o.voided_at BETWEEN n.last_heartbeat_at AND seen.at
 AND o.reported_at IS NULL AND o.expired_at IS NULL
 AND p.id=$14 AND p.manifest_sha256=$19 AND p.revoked_at IS NULL AND p.issuer_user_id=$15
 AND a.actor_kind='user' AND a.actor_id=$15 AND a.authn_method='session' AND a.platform_admin AND a.outcome='succeeded'
 AND a.occurred_at BETWEEN n.last_heartbeat_at AND seen.at
 AND a.details=jsonb_build_object('direction','forward','authorization_sha256',$7::text,
 'plan_sha256',$17::text,'generation_sha256',$6::text)
 AND l.actor_id=$15 AND l.seq<a.seq AND l.authn_method='password' AND l.outcome='succeeded'
 AND s.revoked_at IS NULL AND s.expires_at>seen.at
 AND (q.id IS NULL OR (q.generation_sha256=n.reported_generation AND q.retired_at IS NULL
 AND NOT EXISTS(SELECT FROM node_qualifications x WHERE x.node_id=n.id AND x.epoch=q.epoch AND x.id<>q.id)))
 AND ((q.accepted_at IS NULL AND n.qualification_id IS NULL AND n.qualification_valid_until IS NULL)
 OR (q.accepted_at IS NOT NULL AND n.qualification_id=q.id AND n.qualification_valid_until=q.valid_until
 AND octet_length(q.receipt::text)<=65536 AND q.receipt->'host_generation'->'artifacts'=p.manifest
 AND 1=(SELECT count(*) FROM audit_events v WHERE v.action='qualification.accept' AND v.seq>a.seq
 AND v.actor_kind='node' AND v.actor_id=n.id AND v.authn_method='node_mtls' AND v.node_cert_fingerprint=c.fingerprint
 AND v.target_kind='node' AND v.target_id=n.id AND v.outcome='succeeded' AND v.occurred_at BETWEEN q.accepted_at AND seen.at
 AND v.details=jsonb_build_object('challenge_id',q.id,'receipt_sha256',q.receipt_sha256,'generation_sha256',n.reported_generation))))
 LIMIT 1`

func (w *ins01QualificationWitness) sample(ctx context.Context, pin ins01QualificationPin, policy, artifacts string) (ins01QualificationSample, error) {
	step, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var q ins01QualificationSample
	if w.guard.proof(step) != nil {
		return q, w.readFailed(ctx, step, "guard")
	}
	if !w.approval.operatorActive(step, w.db) {
		return q, w.readFailed(ctx, step, "login")
	}
	tx, err := w.db.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return q, w.readFailed(ctx, step, "begin")
	}
	defer tx.Rollback()
	r, h := pin.reg, pin.head
	var count int
	err = tx.QueryRowContext(step, ins01QualificationSQL, w.schema, r.Node, r.Certificate[:], r.Expires, r.Sequence, r.Generation,
		r.Pending.Authorization, h.InstallSHA256, h.KeyID, h.HeadSHA256, h.CanonicalBytes, r.SourceGeneration, r.TargetManifest,
		policy, w.approval.Actor, w.approval.Login, r.Pending.Plan, r.Intent, artifacts).
		Scan(&q.at, &q.heartbeat, &q.epoch, &q.challenge, &q.digest, &q.issued, &q.expires, &q.accepted, &q.valid, &q.receipt, &count)
	var zero ins01QualificationSample
	switch {
	case err == sql.ErrNoRows:
		return zero, w.readFailed(ctx, step, "missing")
	case err != nil:
		return zero, w.readFailed(ctx, step, "query")
	case count != 1:
		return zero, w.readFailed(ctx, step, "count")
	case tx.Commit() != nil:
		return zero, w.readFailed(ctx, step, "commit")
	case w.guard.proof(step) != nil || step.Err() != nil:
		return zero, w.readFailed(ctx, step, "recheck")
	}
	return q, nil
}
