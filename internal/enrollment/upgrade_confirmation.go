package enrollment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
)

// One bounded slot per node. The deadline and previous sequence are set
// under the node lock. Include both in the digest so an older writer
// advancing the sequence without clearing this column cannot bridge a gap.
const slotSize = 1 + 8 + 8 + sha256.Size
const (
	waitingPost   byte = 1
	committedPost byte = 2
)

func heartbeatSlot(phase byte, deadline, baseline int64, a upgradegrant.HeartbeatAttempt) []byte {
	b := make([]byte, slotSize)
	b[0] = phase
	binary.BigEndian.PutUint64(b[1:], uint64(deadline))
	binary.BigEndian.PutUint64(b[9:], uint64(baseline))
	h := sha256.New()
	h.Write([]byte("shapebox/upgrade-heartbeat/v1\x00"))
	h.Write(b[:17])
	// Validated identifiers and digests have fixed widths.
	h.Write([]byte(a.Node))
	h.Write(a.Certificate[:])
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(a.Expires.Unix())))
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(a.Sequence)))
	h.Write([]byte(a.Generation))
	h.Write([]byte(a.Pending.Authorization))
	h.Write([]byte(a.Pending.Plan))
	h.Sum(b[:17])
	return b
}

// Called only after lockIdentity. An unrelated first accepted post discards
// the slot without changing the ordinary heartbeat's validation policy.
func confirmPost(slot []byte, previous int64, status string, fingerprint []byte, leaf *x509.Certificate, n Node, raw json.RawMessage, generation *string, field json.RawMessage) []byte {
	if len(slot) != slotSize || status != "active" || generation == nil {
		return nil
	}
	if slot[0] == waitingRollback {
		return confirmRollbackPost(slot, previous, fingerprint, leaf, n, raw, *generation)
	}
	if slot[0] != waitingPost {
		return nil
	}
	deadline := int64(binary.BigEndian.Uint64(slot[1:]))
	if n.LastHeartbeat.UnixMicro() >= deadline {
		return nil
	}
	pending, ok := upgradegrant.ParsePending(field)
	if !ok || !pending.MatchesCapabilities(raw, *generation) || !pending.MatchesCapabilities(n.Capabilities, *generation) {
		return nil
	}
	peer, err := x509.ParseCertificate(leaf.Raw)
	if err != nil || !peer.NotAfter.Equal(n.ExpiresAt) || len(fingerprint) != 32 {
		return nil
	}
	a := upgradegrant.HeartbeatAttempt{Node: n.ID, Certificate: [32]byte(fingerprint), Expires: peer.NotAfter, Sequence: n.Sequence, Generation: *generation, Pending: pending}
	if !a.Valid() || !bytes.Equal(slot, heartbeatSlot(waitingPost, deadline, previous, a)) {
		return nil
	}
	return heartbeatSlot(committedPost, deadline, previous, a)
}

type heartbeatPollKey struct{}

// ErrHeartbeatPending indicates an intact slot at its original sequence
// after one locked observation. No other error permits another poll.
var ErrHeartbeatPending = errors.New("heartbeat observation pending")

// WithHeartbeatPoll limits a waiter to one database transaction. A short
// operator request must never hold the HTTP connection for the startup window.
func WithHeartbeatPoll(ctx context.Context) context.Context {
	return context.WithValue(ctx, heartbeatPollKey{}, true)
}

// PrepareUpgradeHeartbeat is an internal transaction boundary for the
// trusted issuer reviewer. The reviewer must bind this exact attempt to
// independent installer evidence and issuer history under the supplied
// locks. Never select the reviewer or its evidence from an agent request.
func (s *Store) PrepareUpgradeHeartbeat(ctx context.Context, a upgradegrant.HeartbeatAttempt, record HeartbeatCommit, authorize, review func(context.Context, *sql.Tx) error) (func(context.Context) (upgradegrant.HeartbeatConfirmation, error), error) {
	if ctx == nil || !a.Valid() || record == nil || authorize == nil || review == nil {
		return nil, ErrInvalid
	}
	target := heartbeatTarget{a.Node, a.Certificate, a.Expires, a.Sequence, a.Generation}
	wait, err := s.armHeartbeat(ctx, target, record, authorize, review, func(deadline, baseline int64) []byte { return heartbeatSlot(waitingPost, deadline, baseline, a) })
	if err != nil {
		return nil, err
	}
	return func(step context.Context) (upgradegrant.HeartbeatConfirmation, error) {
		at, err := wait(step, func(armed []byte) []byte {
			return heartbeatSlot(committedPost, int64(binary.BigEndian.Uint64(armed[1:])), int64(binary.BigEndian.Uint64(armed[9:])), a)
		}, func(raw []byte) (string, bool) { return "", a.Pending.MatchesCapabilities(raw, a.Generation) })
		if err != nil {
			return upgradegrant.HeartbeatConfirmation{}, err
		}
		return upgradegrant.HeartbeatConfirmation{Attempt: a, AcceptedAt: at}, nil
	}, nil
}

// HeartbeatObservation is empty at registration. Consumption supplies the
// locked heartbeat time and, only for rollback, the invocation compared
// with the independent observation and the original POST commitment.
type HeartbeatObservation struct {
	AcceptedAt time.Time
	Invocation string
}

// HeartbeatCommit atomically records the operator action and commits the
// transaction. The database clock must remain in [from, until) through
// the audit chain update. Pending observations never call this function.
type HeartbeatCommit func(ctx context.Context, tx *sql.Tx, observation HeartbeatObservation, from, until time.Time) error

type heartbeatTarget struct {
	Node        string
	Certificate [32]byte
	Expires     time.Time
	Sequence    int64
	Generation  string
}
type heartbeatMatch func([]byte) (invocation string, ok bool)
type heartbeatWait func(context.Context, func([]byte) []byte, heartbeatMatch) (time.Time, error)

// Both protocols claim the same bounded slot. Authorize locks the user
// and session before the node and rechecks them in the same transaction
// after blocking work. Review binds the journal under those locks.
func (s *Store) armHeartbeat(ctx context.Context, a heartbeatTarget, record HeartbeatCommit, authorize, review func(context.Context, *sql.Tx) error, arm func(int64, int64) []byte) (heartbeatWait, error) {
	limit := time.Now().Add(180 * time.Second)
	ctx, cancel := context.WithDeadline(ctx, limit)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := migrations.LockUpgradeSchema(ctx, tx); err != nil {
		return nil, err
	}
	if err := authorize(ctx, tx); err != nil {
		return nil, err
	}
	var baseline int64
	var prior []byte
	err = tx.QueryRowContext(ctx, "SELECT last_sequence,upgrade_heartbeat FROM nodes WHERE id=$1 FOR UPDATE", a.Node).Scan(&baseline, &prior)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	if baseline >= a.Sequence {
		return nil, ErrConflict
	}
	if err := review(ctx, tx); err != nil {
		return nil, err
	}
	var now time.Time
	err = tx.QueryRowContext(ctx, `SELECT clock_timestamp() FROM nodes n JOIN node_certificates c ON c.node_id=n.id AND c.fingerprint=n.cert_fingerprint
 WHERE n.id=$1 AND n.state='Validating' AND n.revoked_at IS NULL AND c.status='active'
 AND c.fingerprint=$2 AND c.not_after=$3 AND c.not_before<=clock_timestamp() AND c.not_after>clock_timestamp()`, a.Node, a.Certificate[:], a.Expires).Scan(&now)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	if prior != nil && (len(prior) != slotSize || int64(binary.BigEndian.Uint64(prior[1:])) > now.UnixMicro()) {
		return nil, ErrConflict
	}
	deadline := now.Add(180 * time.Second).UnixMicro()
	armed := arm(deadline, baseline)
	if len(armed) != slotSize {
		return nil, ErrInvalid
	}
	if _, err = tx.ExecContext(ctx, "UPDATE nodes SET upgrade_heartbeat=$2 WHERE id=$1", a.Node, armed); err != nil {
		return nil, err
	}
	if err := authorize(ctx, tx); err != nil {
		return nil, err
	}
	if err = record(ctx, tx, HeartbeatObservation{}, now, time.UnixMicro(deadline)); err != nil {
		return nil, err
	}
	// A late commit can leave an orphaned slot. Never grant startup
	// after losing the independently bounded review during commit.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return func(step context.Context, commit func([]byte) []byte, matches heartbeatMatch) (time.Time, error) {
		var zero time.Time
		accepted := commit(armed)
		if len(accepted) != slotSize {
			return zero, ErrInvalid
		}
		if step == nil {
			return zero, ErrInvalid
		}
		step, cancel := context.WithDeadline(step, limit)
		defer cancel()
		for {
			at, err := s.consumeUpgradeHeartbeat(step, a, armed, accepted, baseline, now, time.UnixMicro(deadline), matches, record, authorize)
			if err != nil {
				return zero, err
			}
			if step.Err() != nil {
				return zero, step.Err()
			}
			if !at.IsZero() {
				return at, nil
			}
			if step.Value(heartbeatPollKey{}) == true {
				return zero, ErrHeartbeatPending
			}
			select {
			case <-step.Done():
				return zero, step.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
	}, nil
}

// A zero time with no error means the original registration is still pending.
// Take the row lock before sampling the clock so a blocked reader cannot
// consume a confirmation using a timestamp from before the lock wait.
func (s *Store) consumeUpgradeHeartbeat(ctx context.Context, a heartbeatTarget, armed, accepted []byte, baseline int64, from, until time.Time, matches heartbeatMatch, record HeartbeatCommit, authorize func(context.Context, *sql.Tx) error) (time.Time, error) {
	var zero time.Time
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	// Do not consume a registration on behalf of a former administrator.
	// Preserve the same lock order on each poll, including the final one.
	if err := migrations.LockUpgradeSchema(ctx, tx); err != nil {
		return zero, err
	}
	if err := authorize(ctx, tx); err != nil {
		return zero, err
	}
	var slot []byte
	var sequence int64
	err = tx.QueryRowContext(ctx, `SELECT upgrade_heartbeat,last_sequence FROM nodes
 WHERE id=$1 AND state='Validating' AND revoked_at IS NULL AND cert_fingerprint=$2 FOR UPDATE`, a.Node, a.Certificate[:]).Scan(&slot, &sequence)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return zero, err
	}
	if now.Before(from) || !now.Before(until) || !now.Before(a.Expires) {
		return zero, ErrConflict
	}
	if sequence == baseline && bytes.Equal(slot, armed) {
		return zero, authorize(ctx, tx)
	}
	if sequence != a.Sequence || !bytes.Equal(slot, accepted) {
		return zero, ErrConflict
	}
	var at time.Time
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT n.last_heartbeat_at,n.capabilities FROM nodes n
 JOIN node_certificates c ON c.node_id=n.id AND c.fingerprint=n.cert_fingerprint
 WHERE n.id=$1 AND n.reported_generation=$2 AND n.last_heartbeat_at BETWEEN $3 AND $4
 AND c.status='active' AND c.not_after=$5 AND c.not_before<=n.last_heartbeat_at`, a.Node, a.Generation, from, now, a.Expires).Scan(&at, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	invocation, ok := matches(raw)
	if !ok || at.IsZero() {
		return zero, ErrConflict
	}
	if _, err = tx.ExecContext(ctx, "UPDATE nodes SET upgrade_heartbeat=NULL WHERE id=$1", a.Node); err != nil {
		return zero, err
	}
	if err := authorize(ctx, tx); err != nil {
		return zero, err
	}
	if err = record(ctx, tx, HeartbeatObservation{AcceptedAt: at, Invocation: invocation}, now, until); err != nil {
		return zero, err
	}
	return at, nil
}
