//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && (ins01rollback || (ins01interrupt && ins01crash && !ins01fleet))

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Only the paired launcher uses this reader. The node performs its normal
// authenticated POST and qualification. An observed row only schedules the
// next test probe. It cannot authorize a POST, confirm it or release a peer.
type ins01RestartWitness struct {
	peer     *ins01Submitter
	approval ins01ParentApproval
	guard    *ins01GuestGuard
	db       *sql.DB
	schema   string
	posted   ins01RestartRow
	refusal  string
}

type ins01RestartRow struct {
	at, heartbeat                    time.Time
	sequence, epoch                  int64
	generation, invocation           string
	armed                            bool
	challenge, digest                string
	issued, expires, accepted, valid sql.NullTime
	receipt                          []byte
}

func (q ins01RestartRow) empty() bool {
	return q.challenge == "" && q.digest == "" && !q.issued.Valid && !q.expires.Valid && !q.accepted.Valid && !q.valid.Valid && len(q.receipt) == 0
}

// Keep the original heartbeat, generation and epoch pinned through release.
// A later Ready node cannot satisfy an earlier, lost first heartbeat.
func (q ins01RestartRow) check(reg upgradegrant.RollbackHeartbeatRegistration, posted *ins01RestartRow) (bool, error) {
	if q.epoch <= 0 || q.heartbeat.IsZero() || q.at.Before(q.heartbeat) || !q.at.Before(reg.Expires) ||
		q.at.Before(reg.RollbackIntent) || !q.at.Before(q.heartbeat.Add(2*time.Minute)) {
		return false, errINS01Peer
	}
	if posted == nil && q.armed && q.sequence == reg.Sequence-1 && q.generation == reg.SourceGeneration && q.heartbeat.Before(reg.RollbackIntent) {
		return false, nil
	}
	if q.sequence != reg.Sequence || q.generation != reg.Generation || !upgradegrant.ValidServiceInvocation(q.invocation) ||
		q.heartbeat.Before(reg.RollbackIntent) {
		return false, errINS01Peer
	}
	if posted == nil {
		if q.armed && q.empty() {
			return true, nil
		}
		return false, errINS01Peer
	}
	if q.armed || q.epoch != posted.epoch || q.invocation != posted.invocation || !q.heartbeat.Equal(posted.heartbeat) || q.at.Before(posted.at) {
		return false, errINS01Peer
	}
	if q.empty() {
		return false, nil
	}
	if !ins01Actor.MatchString(q.challenge) || q.challenge == "00000000000000000000000000000000" || !q.issued.Valid || !q.expires.Valid || q.issued.Time.Before(posted.at) ||
		q.issued.Time.After(q.at) || !q.expires.Time.After(q.issued.Time) {
		return false, errINS01Peer
	}
	if !q.accepted.Valid && !q.valid.Valid && q.digest == "" && len(q.receipt) == 0 && q.at.Before(q.expires.Time) {
		return false, nil
	}
	if !q.accepted.Valid || !q.valid.Valid || q.accepted.Time.Before(q.issued.Time) || q.accepted.Time.After(q.at) ||
		!q.accepted.Time.Before(q.expires.Time) || !q.valid.Time.After(q.at) || !ins01ExpectedPin(q.digest) ||
		len(q.receipt) == 0 || len(q.receipt) > 64<<10 {
		return false, errINS01Peer
	}
	source := strings.Split(ins01SourceCycle, ",")
	var v hostruntime.Receipt
	if jsonv2.Unmarshal(q.receipt, &v, jsonv2.RejectUnknownMembers(true)) != nil || !v.ValidQualificationEvidence() ||
		v.OperationID != q.challenge || v.GenerationSHA256 != reg.Generation || len(source) != 3 || v.HostGeneration.HelperSHA256 != source[2] ||
		v.StartedAt.Before(q.issued.Time) || v.CompletedAt.After(q.expires.Time) || v.CompletedAt.After(q.accepted.Time.Add(5*time.Second)) ||
		v.CompletedAt.Sub(v.StartedAt) > 2*time.Minute {
		return false, errINS01Peer
	}
	raw, err := json.Marshal(v)
	if err != nil || len(raw) > 32768 || ins01Digest(raw) != q.digest {
		return false, errINS01Peer
	}
	return true, nil
}

func (w *ins01RestartWitness) observe(ctx context.Context, r upgradegrant.RollbackHeartbeatRegistration, qualified bool) error {
	if w == nil || w.peer == nil || w.guard == nil || w.db == nil || w.schema == "" || !ins01HealthActive(ctx) || !r.Valid() ||
		w.approval.Node != r.Node || w.approval.Generation != r.SourceGeneration || w.approval.Completion != r.Binding.FromReceiptSHA256 ||
		w.peer.enrolled.Fingerprint != r.Certificate || w.peer.actor != w.approval.Actor || w.peer.login != w.approval.Login ||
		qualified != (!w.posted.at.IsZero()) {
		if w != nil {
			w.refusal = "crash-node-request"
		}
		return errINS01Peer
	}
	if !w.peer.restartActive(r) {
		w.refusal = "crash-node-inactive"
		return errINS01Peer
	}
	var posted *ins01RestartRow
	if qualified {
		posted = &w.posted
	}
	step, cancel := context.WithDeadline(ctx, r.Expires)
	defer cancel()
	var previous ins01RestartRow
	for w.peer.restartActive(r) && ins01HealthActive(step) {
		row, err := w.read(step, r)
		if err != nil || step.Err() != nil {
			w.refusal = "crash-node-read"
			return errINS01Peer
		}
		if row.at.Before(previous.at) || previous.challenge != "" && qualified &&
			(previous.challenge != row.challenge || previous.issued != row.issued || previous.expires != row.expires) {
			w.refusal = "crash-node-challenge"
			return errINS01Peer
		}
		done, err := row.check(r, posted)
		if err != nil {
			// Classify a refusal without emitting a database value or
			// replacing the pinned POST with a subsequent heartbeat.
			switch {
			case row.sequence != r.Sequence:
				w.refusal = "crash-node-sequence"
			case posted != nil && (row.invocation != posted.invocation || !row.heartbeat.Equal(posted.heartbeat)):
				w.refusal = "crash-node-first-post"
			case row.accepted.Valid:
				w.refusal = "crash-node-evidence"
			default:
				w.refusal = "crash-node-row"
			}
			return errINS01Peer
		}
		if done {
			if !ins01HealthActive(step) || !w.peer.restartActive(r) || w.guard.proof(step) != nil || !w.approval.operatorActive(step, w.db) {
				w.refusal = "crash-node-observer"
				return errINS01Peer
			}
			if !qualified {
				w.posted = row
			}
			return nil
		}
		previous = row
		select {
		case <-step.Done():
		case <-time.After(50 * time.Millisecond):
		}
	}
	switch {
	case step.Err() == context.Canceled:
		w.refusal = "crash-node-canceled"
	case !ins01HealthActive(step):
		w.refusal = "crash-node-expired"
	default:
		w.refusal = "crash-node-inactive"
	}
	return errINS01Peer
}

// Each sample has an independent read-only transaction. No data or
// operation is replayed on an ambiguous or missing result. The ordinary
// operator confirmation still validates the original registration.
const ins01RestartQuery = `WITH seen AS MATERIALIZED (SELECT clock_timestamp() AS at)
 SELECT seen.at,n.last_heartbeat_at,n.last_sequence,n.qualification_epoch,n.reported_generation,
 COALESCE(n.capabilities->>'service_invocation_id',''),n.upgrade_heartbeat IS NOT NULL,
 COALESCE(q.id,''),COALESCE(q.receipt_sha256,''),q.issued_at,q.expires_at,q.accepted_at,q.valid_until,q.receipt::text,count(*) OVER ()
 FROM nodes n CROSS JOIN seen
 JOIN node_certificates c ON c.node_id=n.id AND c.fingerprint=n.cert_fingerprint
 JOIN node_capacities d ON d.node_id=n.id
 JOIN node_upgrade_heads h ON h.node_id=n.id AND h.install_receipt_sha256=decode($5,'hex')
 LEFT JOIN node_qualifications q ON q.node_id=n.id AND q.epoch=n.qualification_epoch
 WHERE current_database()='sbins' AND session_user='root' AND current_user=session_user
 AND current_schema()::text=$1 AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='on'
 AND n.id=$2 AND n.revoked_at IS NULL AND n.state='Validating'
 AND c.status='active' AND c.fingerprint=$3 AND c.serial=n.cert_serial AND c.not_after=n.cert_not_after
 AND c.not_after=$4 AND c.not_before<=n.last_heartbeat_at AND c.not_after>seen.at
 AND n.capabilities->>'host_generation_sha256'=n.reported_generation
 AND NOT (n.capabilities ? 'service_upgrade') AND h.sequence=1 AND h.head_sha256=decode($6,'hex')
 AND d.maintenance AND NOT d.drain_only AND NOT EXISTS(SELECT FROM machines) AND NOT EXISTS(SELECT FROM machine_reservations)
 AND (q.id IS NULL OR (q.generation_sha256=n.reported_generation AND q.retired_at IS NULL))
 AND ((q.accepted_at IS NULL AND n.qualification_id IS NULL AND n.qualification_valid_until IS NULL)
 OR (q.accepted_at IS NOT NULL AND n.qualification_id=q.id AND n.qualification_valid_until=q.valid_until
 AND octet_length(q.receipt::text)<=65536 AND 1=(SELECT count(*) FROM audit_events a
 WHERE a.action='qualification.accept' AND a.actor_kind='node' AND a.actor_id=n.id
 AND a.authn_method='node_mtls' AND a.node_cert_fingerprint=c.fingerprint
 AND a.target_kind='node' AND a.target_id=n.id AND a.outcome='succeeded' AND a.occurred_at BETWEEN q.accepted_at AND seen.at
 AND a.details=jsonb_build_object('challenge_id',q.id,'receipt_sha256',q.receipt_sha256,'generation_sha256',n.reported_generation))))
 LIMIT 1`

func (w *ins01RestartWitness) read(ctx context.Context, r upgradegrant.RollbackHeartbeatRegistration) (ins01RestartRow, error) {
	var zero, q ins01RestartRow
	step, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if w.guard.proof(step) != nil || !w.approval.operatorActive(step, w.db) {
		return zero, errINS01Peer
	}
	tx, err := w.db.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return zero, errINS01Peer
	}
	defer tx.Rollback()
	var count int
	err = tx.QueryRowContext(step, ins01RestartQuery, w.schema, r.Node, r.Certificate[:], r.Expires, r.Binding.FromReceiptSHA256, r.IssuerHeadSHA256).
		Scan(&q.at, &q.heartbeat, &q.sequence, &q.epoch, &q.generation, &q.invocation, &q.armed, &q.challenge, &q.digest,
			&q.issued, &q.expires, &q.accepted, &q.valid, &q.receipt, &count)
	if err != nil || count != 1 || tx.Commit() != nil || w.guard.proof(step) != nil || step.Err() != nil {
		return zero, errINS01Peer
	}
	return q, nil
}
