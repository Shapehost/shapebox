package enrollment

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// CP qualification row retention (docs/cp-qualification-row-retention.md
// §6 A.1, migration 0069; docs/qualification-anchor-retention.md, migration
// 0070). Challenge prunes old rows of its node in its own transaction, under
// the nodes row lock it already holds: it copies each removed generation
// anchor into the body-less anchor ledger and moves each removed row into a
// body-less tombstone. The prune, the ledger rows, the tombstones and the new
// row commit together or not at all.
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
	// keeps a node far below it: anchors are compacted after 24 h and retired
	// rows removed after 7 days, so reaching it needs hundreds of operator
	// retirements within a week. Tombstones and ledger rows do not count.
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

// QualificationRetiredPruneAge is the diagnosis margin of a retired row
// (docs/qualification-anchor-retention.md §1.3, rule 5′). Correctness does
// not depend on it: a retired key that recovery can still ask about is among
// the node's 40 newest rows (rule 2). The tombstone keeps retired_at and
// retirement_key for good.
const QualificationRetiredPruneAge = 7 * 24 * time.Hour

// qualificationVictimsSQL selects, once, at most $5 rows of node $1 to
// remove at time $2, oldest first (docs/qualification-anchor-retention.md
// §2.3). A row is a victim only if all hold:
//  1. it is not nodes.qualification_id (the FK would otherwise fail the
//     challenge);
//  2. it is older than the node's $3 newest rows by (issued_at, id): the
//     boundary row is the newest prunable one;
//  3. it is settled: accepted, or unaccepted and expired. A pending row is
//     never removed;
//  4. its newest timestamp, retired_at included, is more than $4 seconds
//     old;
//  5. (5′) it is not retired, or its retirement is more than $6 seconds old
//     (QualificationRetiredPruneAge; the 0070 trigger also refuses a younger
//     one);
//  6. (6′) anchors are no longer kept: an accepted row that is the newest of
//     its (generation_sha256, receipt->'host_generation') pair is compacted
//     into node_qualification_anchors first (qualificationAnchorsSQL). Only
//     an anchor whose host_generation cannot be a ledger row (not a JSON
//     object with a boot_id, which no reader can match) stays live, as under
//     0069.
//
// Both statements below act on exactly this ID list, so a row that turns 24 h
// old between them, or a later edit to one copy of a predicate, cannot give a
// removed anchor without its ledger row. The deferred 0070 trigger is the
// backstop.
const qualificationVictimsSQL = `WITH boundary AS (SELECT issued_at,id FROM node_qualifications WHERE node_id=$1 ORDER BY issued_at DESC,id DESC OFFSET $3 LIMIT 1),
current AS (SELECT qualification_id FROM nodes WHERE id=$1)
SELECT c.id FROM node_qualifications c CROSS JOIN boundary b CROSS JOIN current
WHERE c.node_id=$1
 AND (c.issued_at,c.id)<=(b.issued_at,b.id)
 AND c.id IS DISTINCT FROM current.qualification_id
 AND (c.accepted_at IS NOT NULL OR c.expires_at<=$2::timestamptz)
 AND GREATEST(c.expires_at,c.accepted_at,c.valid_until,c.retired_at)<$2::timestamptz-$4::double precision*interval '1 second'
 AND (c.retired_at IS NULL OR c.retired_at<$2::timestamptz-$6::double precision*interval '1 second')
 AND (c.accepted_at IS NULL OR (jsonb_typeof(c.receipt->'host_generation')='object' AND c.receipt->'host_generation' ? 'boot_id') OR EXISTS(SELECT 1 FROM node_qualifications n WHERE n.node_id=c.node_id AND n.generation_sha256=c.generation_sha256 AND n.accepted_at IS NOT NULL AND (n.accepted_at>c.accepted_at OR (n.accepted_at=c.accepted_at AND n.id<c.id)) AND n.receipt->'host_generation'=c.receipt->'host_generation'))
ORDER BY c.issued_at,c.id
LIMIT $5`

// qualificationAnchorsSQL is statement 1: every victim that is an anchor
// (0069's predicate: no newer accepted live row of its pair, in the order of
// machines/restart_generation.go) gets its ledger row. Newer is evaluated on
// the snapshot before statement 2, so of several victims of one pair only the
// newest is copied, and the pair is in the ledger when all of them leave.
// The conflict target is named: a conflict means the pair is already in the
// ledger (A -> B -> A, A's earlier anchor compacted), which answers the same.
// A bare DO NOTHING would also swallow a duplicate (node_id, challenge_id),
// which must fail.
const qualificationAnchorsSQL = `INSERT INTO node_qualification_anchors(node_id,generation_sha256,host_generation,challenge_id,receipt_sha256,accepted_at)
SELECT c.node_id,c.generation_sha256,c.receipt->'host_generation',c.id,c.receipt_sha256,c.accepted_at FROM node_qualifications c
WHERE c.node_id=$1 AND c.id=ANY($2::text[]) AND c.accepted_at IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM node_qualifications n WHERE n.node_id=c.node_id AND n.generation_sha256=c.generation_sha256 AND n.accepted_at IS NOT NULL AND (n.accepted_at>c.accepted_at OR (n.accepted_at=c.accepted_at AND n.id<c.id)) AND n.receipt->'host_generation'=c.receipt->'host_generation')
ON CONFLICT (node_id,generation_sha256,host_generation_digest) DO NOTHING`

// qualificationTombstonesSQL is statement 2 (#632's move): every victim leaves
// node_qualifications into its body-less tombstone, retirement included.
const qualificationTombstonesSQL = `WITH removed AS (DELETE FROM node_qualifications q WHERE q.node_id=$1 AND q.id=ANY($2::text[]) RETURNING q.id,q.node_id,q.request_key,q.epoch,q.generation_sha256,q.receipt_sha256,q.issued_at,q.expires_at,q.accepted_at,q.valid_until,q.retired_at,q.retirement_key)
INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,retirement_key,removed_at)
SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,retirement_key,$3::timestamptz FROM removed`

// pruneHook, when set by a test, runs after each prune step ("victims",
// "anchors", "tombstones") in the prune's transaction with the victim list. A
// non-nil error fails the challenge there.
var pruneHook func(ctx context.Context, tx *sql.Tx, step string, ids []string) error

func pruneStep(ctx context.Context, tx *sql.Tx, step string, ids []string) error {
	if pruneHook == nil {
		return nil
	}
	return pruneHook(ctx, tx, step, ids)
}

// pruneQualifications runs the bounded prune for node inside tx: one clock
// read, one victim list, the ledger copy, then the move into tombstones. The
// caller holds the node's identity lock (lockIdentity), so no acceptance,
// retirement or other challenge of the node runs concurrently, and the anchor
// set cannot change during the prune. It returns the number of rows removed
// and of ledger rows added.
func pruneQualifications(ctx context.Context, tx *sql.Tx, node string) (int64, int64, error) {
	var now time.Time
	if e := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return 0, 0, e
	}
	rows, e := tx.QueryContext(ctx, qualificationVictimsSQL, node, now, QualificationKeepNewest, int64(QualificationPruneAge/time.Second), QualificationPruneBatch, int64(QualificationRetiredPruneAge/time.Second))
	if e != nil {
		return 0, 0, e
	}
	var ids []string
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			return 0, 0, e
		}
		ids = append(ids, id)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return 0, 0, e
	}
	if e = pruneStep(ctx, tx, "victims", ids); e != nil {
		return 0, 0, e
	}
	if len(ids) == 0 {
		return 0, 0, nil
	}
	r, e := tx.ExecContext(ctx, qualificationAnchorsSQL, node, ids)
	if e != nil {
		return 0, 0, e
	}
	anchors, e := r.RowsAffected()
	if e != nil {
		return 0, 0, e
	}
	if e = pruneStep(ctx, tx, "anchors", ids); e != nil {
		return 0, 0, e
	}
	if r, e = tx.ExecContext(ctx, qualificationTombstonesSQL, node, ids, now); e != nil {
		return 0, 0, e
	}
	removed, e := r.RowsAffected()
	if e != nil {
		return 0, 0, e
	}
	if e = pruneStep(ctx, tx, "tombstones", ids); e != nil {
		return 0, 0, e
	}
	return removed, anchors, nil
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
