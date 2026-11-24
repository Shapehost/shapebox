package enrollment

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// CP qualification row retention (docs/cp-qualification-row-retention.md
// §6 A.1, migration 0069). Challenge prunes superseded rows of its node in its
// own transaction, under the nodes row lock it already holds, and moves each
// removed row into a body-less tombstone. The prune, the tombstones and the
// new row commit together or not at all.
const (
	// QualificationKeepNewest rows are never pruned. The node only ever holds
	// its newest request key, and scripts/lab/m5_lab02/observe-qualification.sh
	// reads the newest 40 rows (ORDER BY issued_at DESC LIMIT 40).
	QualificationKeepNewest = 40
	// QualificationPruneAge is the diagnosis margin (#557's value): a row
	// whose newest timestamp is younger is kept.
	QualificationPruneAge = 24 * time.Hour
	// QualificationPruneBatch bounds the rows one challenge prunes, so the
	// nodes row lock stays short. Admission takes that lock with SKIP LOCKED
	// and skips the node while it is held. Steady state removes about one
	// row per challenge; the first challenges after an upgrade remove 64.
	QualificationPruneBatch = 64
	// QualificationHistoryCap is the backstop on live rows per node. Pruning
	// keeps a node far below it; reaching it needs hundreds of anchors or
	// retired rows. Tombstones do not count.
	QualificationHistoryCap = 1024
	// QualificationDailyChallenges bounds new challenges per node in any
	// rolling 24 h (design option C, the abuse bound the lifetime cap was
	// standing in for). Normal renewal issues about 100 a day.
	QualificationDailyChallenges = 256
)

// ErrQualificationHistoryFull is the QualificationHistoryCap refusal. It is
// not ErrUnavailable, so the operator can tell it from a stale heartbeat, a
// pending challenge or an expired key (HTTP 409 qualification_history_full).
var ErrQualificationHistoryFull = errors.New("qualification history full")

// ErrQualificationRateLimited is the QualificationDailyChallenges refusal
// (HTTP 409 qualification_rate_limited). Like the cap it is a non-retryable
// 4xx, so the node agent defers on it and repeats the same key later.
var ErrQualificationRateLimited = errors.New("qualification challenge rate limited")

// pruneQualificationsSQL removes at most $4 rows of node $1, oldest first.
// A row is removed only if all hold:
//  1. it is not nodes.qualification_id (the FK would otherwise fail the
//     challenge);
//  2. it is older than the node's $2 newest rows by (issued_at, id): the
//     boundary row is the newest prunable one;
//  3. it is settled: accepted, or unaccepted and expired. A pending row is
//     never removed;
//  4. its newest timestamp is more than $3 seconds old;
//  5. it is not retired (recovery evidence; the 0069 trigger also refuses);
//  6. it is not an anchor: an accepted row is removed only if a newer
//     accepted row of the node has the same generation_sha256 and the same
//     receipt->'host_generation'. Newer is the order of
//     machines/restart_generation.go (accepted_at DESC, id), so its row, both
//     EXISTS checks (reboot_ownership.go, checkpoint_transition_preparation.go)
//     and the multi-generation DISTINCT generation set stay unchanged. The
//     newest row of each pair never has a newer one, so it always stays.
//
// The subqueries read the snapshot before the DELETE, so removing several
// rows of one pair in the same statement still keeps that pair's newest.
const pruneQualificationsSQL = `WITH now AS (SELECT clock_timestamp() AS t),
boundary AS (SELECT issued_at,id FROM node_qualifications WHERE node_id=$1 ORDER BY issued_at DESC,id DESC OFFSET $2 LIMIT 1),
current AS (SELECT qualification_id FROM nodes WHERE id=$1),
victims AS (
 SELECT c.id FROM node_qualifications c CROSS JOIN boundary b CROSS JOIN now CROSS JOIN current
 WHERE c.node_id=$1
  AND (c.issued_at,c.id)<=(b.issued_at,b.id)
  AND c.id IS DISTINCT FROM current.qualification_id
  AND c.retired_at IS NULL
  AND (c.accepted_at IS NOT NULL OR c.expires_at<=now.t)
  AND GREATEST(c.expires_at,c.accepted_at,c.valid_until)<now.t-$3::double precision*interval '1 second'
  AND (c.accepted_at IS NULL OR EXISTS(SELECT 1 FROM node_qualifications n WHERE n.node_id=c.node_id AND n.generation_sha256=c.generation_sha256 AND n.accepted_at IS NOT NULL AND (n.accepted_at>c.accepted_at OR (n.accepted_at=c.accepted_at AND n.id<c.id)) AND n.receipt->'host_generation'=c.receipt->'host_generation'))
 ORDER BY c.issued_at,c.id
 LIMIT $4
),
removed AS (DELETE FROM node_qualifications q USING victims v WHERE q.id=v.id AND q.node_id=$1 RETURNING q.id,q.node_id,q.request_key,q.epoch,q.generation_sha256,q.receipt_sha256,q.issued_at,q.expires_at,q.accepted_at,q.valid_until,q.retired_at)
INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,removed_at)
SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,(SELECT t FROM now) FROM removed`

// pruneQualifications runs the bounded prune for node inside tx. The caller
// holds the node's identity lock (lockIdentity), so no acceptance, retirement
// or other challenge of the node runs concurrently, and the anchor set cannot
// change during the statement.
func pruneQualifications(ctx context.Context, tx *sql.Tx, node string) (int64, error) {
	r, e := tx.ExecContext(ctx, pruneQualificationsSQL, node, QualificationKeepNewest, int64(QualificationPruneAge/time.Second), QualificationPruneBatch)
	if e != nil {
		return 0, e
	}
	return r.RowsAffected()
}

// QualificationTombstone is the body-less record of a pruned challenge: every
// field of the row except the receipt body.
type QualificationTombstone struct {
	ChallengeID      string     `json:"challenge_id"`
	Epoch            int64      `json:"epoch"`
	GenerationSHA256 string     `json:"generation_sha256"`
	ReceiptSHA256    string     `json:"receipt_sha256,omitempty"`
	IssuedAt         time.Time  `json:"issued_at"`
	ExpiresAt        time.Time  `json:"expires_at"`
	AcceptedAt       *time.Time `json:"accepted_at,omitempty"`
	ValidUntil       *time.Time `json:"valid_until,omitempty"`
	RemovedAt        time.Time  `json:"removed_at"`
}

// readQualificationTombstone returns the tombstone of node's request key, or
// nil when the key was never pruned.
func readQualificationTombstone(ctx context.Context, tx *sql.Tx, node, key string) (*QualificationTombstone, error) {
	var t QualificationTombstone
	var digest sql.NullString
	var accepted, valid sql.NullTime
	e := tx.QueryRowContext(ctx, `SELECT id,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,removed_at FROM node_qualification_tombstones WHERE node_id=$1 AND request_key=$2`, node, key).Scan(&t.ChallengeID, &t.Epoch, &t.GenerationSHA256, &digest, &t.IssuedAt, &t.ExpiresAt, &accepted, &valid, &t.RemovedAt)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	t.ReceiptSHA256 = digest.String
	if accepted.Valid {
		t.AcceptedAt = &accepted.Time
		t.ValidUntil = &valid.Time
	}
	return &t, nil
}
