package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
)

// Verification results (design §3.6). With no signed checkpoints and no
// exported anchors yet (Q1, Q2, Q4), every verified range is unanchored, so a
// clean chain is pass_unanchored_tail, never pass.
const (
	ResultPass               = "pass"
	ResultPassUnanchoredTail = "pass_unanchored_tail"
	ResultFail               = "fail"
)

// Failure kinds. hash_mismatch: a row's stored row_hash is not the hash of
// its fields and prev_hash. chain_break: a row's prev_hash is not the
// previous row's row_hash. seq_gap: seq is not contiguous. schema_unknown: a
// schema this verifier does not know. row_invalid: a row that cannot be
// canonicalized. head_mismatch: audit_chain_head does not name the last row.
const (
	KindHashMismatch  = "hash_mismatch"
	KindChainBreak    = "chain_break"
	KindSeqGap        = "seq_gap"
	KindSchemaUnknown = "schema_unknown"
	KindRowInvalid    = "row_invalid"
	KindHeadMismatch  = "head_mismatch"
)

// Failure is the first failure found.
type Failure struct {
	Seq  int64  `json:"seq"`
	Kind string `json:"kind"`
}

// Receipt is the typed verification result.
type Receipt struct {
	Result          string   `json:"result"`
	FirstSeq        int64    `json:"first_seq"`
	LastSeq         int64    `json:"last_seq"`
	Events          int64    `json:"events"`
	HeadSeq         int64    `json:"head_seq"`
	LastAnchoredSeq int64    `json:"last_anchored_seq"`
	MAC             string   `json:"mac"`
	Signatures      string   `json:"signatures"`
	Anchor          string   `json:"anchor"`
	WriterRole      bool     `json:"writer_role"`
	Failure         *Failure `json:"failure,omitempty"`
	Limits          []string `json:"limits"`
}

// Limits states what a hash-only verification cannot show.
var Limits = []string{
	"no per-row MAC (design Q1): a database writer who re-hashes every row after an edit is not detected",
	"no signed checkpoint or exported anchor (design Q1, Q2, Q4): a tail deleted together with a reset of audit_chain_head is not detected",
}

// Verifier checks a chain row by row, in seq order.
// Its zero value verifies from genesis, like NewVerifier(1).
type Verifier struct {
	receipt Receipt
	prev    []byte
	last    int64
	started bool
}

// NewVerifier starts a verification at fromSeq (1 for the whole chain).
// When fromSeq is above 1, the first row's prev_hash is taken as given.
func NewVerifier(fromSeq int64) *Verifier {
	if fromSeq < 1 {
		fromSeq = 1
	}
	return &Verifier{last: fromSeq - 1}
}

func (v *Verifier) fail(seq int64, kind string) {
	if v.receipt.Failure == nil {
		v.receipt.Failure = &Failure{Seq: seq, Kind: kind}
	}
}

// Failed reports whether a failure has been recorded.
func (v *Verifier) Failed() bool { return v.receipt.Failure != nil }

// Add checks the next row. Details is the stored JSON; it is canonicalized
// before hashing, so jsonb key order and spacing do not matter.
func (v *Verifier) Add(r Row) {
	if v.Failed() {
		return
	}
	if !v.started {
		if v.last == 0 {
			v.prev = make([]byte, sha256.Size)
		}
		v.receipt.FirstSeq = r.Seq
		v.started = true
	}
	v.receipt.LastSeq = r.Seq
	v.receipt.Events++
	if v.last == math.MaxInt64 {
		v.fail(v.last, KindSeqGap)
		return
	}
	if r.Seq != v.last+1 {
		v.fail(v.last+1, KindSeqGap)
		return
	}
	v.last = r.Seq
	if r.Schema != Schema {
		v.fail(r.Seq, KindSchemaUnknown)
		return
	}
	// Migration 0078 bounds the rendered details::text bytes, including
	// JSONB whitespace. Apply the same limit to offline rows before parsing.
	if len(r.Details) > 2048 || len(r.PrevHash) != sha256.Size {
		v.fail(r.Seq, KindRowInvalid)
		return
	}
	details, err := CanonicalJSON(r.Details)
	if err != nil || len(details) == 0 || details[0] != '{' {
		v.fail(r.Seq, KindRowInvalid)
		return
	}
	if v.prev != nil && !bytes.Equal(r.PrevHash, v.prev) {
		v.fail(r.Seq, KindChainBreak)
		return
	}
	r.Details = details
	calculated := Hash(r, r.PrevHash)
	if !bytes.Equal(calculated, r.RowHash) {
		v.fail(r.Seq, KindHashMismatch)
		return
	}
	// Keep our own digest. The caller may reuse its row buffer after Add.
	v.prev = calculated
}

// Finish checks the chain head and returns the receipt.
func (v *Verifier) Finish(headSeq int64, headHash []byte) Receipt {
	v.receipt.HeadSeq = headSeq
	v.receipt.MAC, v.receipt.Signatures, v.receipt.Anchor = "unchecked", "none", "none"
	v.receipt.Limits = append([]string(nil), Limits...)
	if !v.Failed() {
		last := v.last
		switch {
		case headSeq != last:
			v.fail(min(headSeq, last)+1, KindHeadMismatch)
		case last == 0 && !bytes.Equal(headHash, make([]byte, 32)):
			v.fail(0, KindHeadMismatch)
		case last > 0 && v.prev != nil && !bytes.Equal(headHash, v.prev):
			v.fail(last, KindHeadMismatch)
		}
	}
	if v.Failed() {
		v.receipt.Result = ResultFail
	} else {
		v.receipt.Result = ResultPassUnanchoredTail
	}
	return v.receipt
}

// PageSize is the number of rows VerifyDatabase reads per query.
const PageSize = 1000

// ErrWriterRole is a verifying role that can change audit tables.
var ErrWriterRole = errors.New("audit: verifying role can write audit tables")

// ErrFromSeqBeyondHead is a --from-seq past the chain head with no row at or
// after it: there is nothing to verify. Rows past the head are still
// verified and fail as head_mismatch. It is not reported as a failed chain,
// because a mistyped from-seq looks the same, but it is not a pass either:
// when from-seq came from an earlier receipt (its last_seq + 1), a head
// behind it means the chain lost its tail. The error is a
// *FromSeqBeyondHeadError carrying both numbers.
var ErrFromSeqBeyondHead = errors.New("audit: from-seq is beyond the chain head")

// FromSeqBeyondHeadError is ErrFromSeqBeyondHead with the requested from-seq
// and the head seen in the snapshot.
type FromSeqBeyondHeadError struct{ FromSeq, HeadSeq int64 }

func (e *FromSeqBeyondHeadError) Error() string {
	return fmt.Sprintf("%v: from-seq %d, head seq %d", ErrFromSeqBeyondHead, e.FromSeq, e.HeadSeq)
}

// Is makes errors.Is(err, ErrFromSeqBeyondHead) hold.
func (e *FromSeqBeyondHeadError) Is(target error) bool { return target == ErrFromSeqBeyondHead }

// A reviewer may have column grants invisible to has_table_privilege, or
// regain write access through SET ROLE or RESET ROLE. Test the effective role
// and every role available to the login, including the login itself. Keep
// refusing membership of a table owner even without inherited privileges.
const verifierWriterQuery = `
SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_roles r
 CROSS JOIN pg_catalog.pg_class c
 WHERE c.oid IN (pg_catalog.to_regclass($1::pg_catalog.text),pg_catalog.to_regclass($2::pg_catalog.text))
 AND (r.rolname OPERATOR(pg_catalog.=) current_user OR pg_catalog.pg_has_role(session_user,r.oid,'SET'))
 AND (r.rolsuper OR pg_catalog.pg_has_role(r.oid,c.relowner,'MEMBER')
      OR pg_catalog.has_table_privilege(r.oid,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
      OR pg_catalog.has_any_column_privilege(r.oid,c.oid,'INSERT,UPDATE'))
)`

// VerifyDatabase verifies the chain in db from fromSeq, in one read-only
// REPEATABLE READ snapshot, so concurrent appends do not move the head under
// it. It refuses a role that can write the audit tables unless allowWriter.
func VerifyDatabase(ctx context.Context, db *sql.DB, fromSeq int64, allowWriter bool) (Receipt, error) {
	return verifyDatabase(ctx, db, fromSeq, allowWriter, nil, nil)
}

func verifyDatabase(ctx context.Context, db *sql.DB, fromSeq int64, allowWriter bool, retention *retentionScan, check func(Row) error) (Receipt, error) {
	return verifyDatabaseFrom(ctx, db, NewVerifier(fromSeq), allowWriter, retention, check)
}

// Derive the first page from the verifier itself so a retained replay
// cannot accidentally skip the row following its signed predecessor.
func verifyDatabaseFrom(ctx context.Context, db *sql.DB, v *Verifier, allowWriter bool, retention *retentionScan, check func(Row) error) (Receipt, error) {
	fromSeq := v.last + 1
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return Receipt{}, err
	}
	defer tx.Rollback()
	// The audit tables are named in the session's current schema, never
	// through the search path, so a temporary table cannot stand in for
	// them (SEC-91).
	schema, err := sessionSchema(ctx, tx)
	if err != nil {
		return Receipt{}, err
	}
	t := tablesIn(schema)
	durable, err := durableAuditTables(ctx, tx, t)
	if err != nil {
		return Receipt{}, err
	}
	if !durable {
		return Receipt{}, ErrSchema
	}
	var writer bool
	if err = tx.QueryRowContext(ctx, verifierWriterQuery, t.events, t.head).Scan(&writer); err != nil {
		return Receipt{}, err
	}
	if writer && !allowWriter {
		return Receipt{}, ErrWriterRole
	}
	var headSeq int64
	var headHash []byte
	if err = tx.QueryRowContext(ctx, `SELECT seq,row_hash FROM ONLY `+t.head).Scan(&headSeq, &headHash); err != nil {
		return Receipt{}, err
	}
	if retention != nil {
		// Read the writer's clock after the repeatable-read snapshot was
		// established so a concurrent append cannot appear future-dated.
		if err = tx.QueryRowContext(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&retention.CheckedAt); err != nil {
			return Receipt{}, err
		}
		retention.CheckedAt = retention.CheckedAt.UTC()
		retention.Cutoff = retention.CheckedAt.Add(-eventRetention)
	}
	after := v.last
	for !v.Failed() {
		rows, err := tx.QueryContext(ctx, `SELECT `+rowColumns+` FROM ONLY `+t.events+` WHERE seq>$1 ORDER BY seq LIMIT $2`, after, PageSize)
		if err != nil {
			return Receipt{}, err
		}
		n := 0
		for rows.Next() {
			r, err := scanRow(rows)
			if err != nil {
				rows.Close()
				return Receipt{}, err
			}
			if retention != nil && !v.Failed() && !validRetentionTime(r.OccurredAt) {
				rows.Close()
				return Receipt{}, checkpointError(r.Seq, KindRowInvalid, ErrBrokenChain)
			}
			v.Add(r)
			if retention != nil && !v.Failed() {
				retention.add(r)
			}
			if check != nil && !v.Failed() {
				if err := check(r); err != nil {
					rows.Close()
					return Receipt{}, err
				}
			}
			after = r.Seq
			n++
		}
		if err = rows.Close(); err != nil {
			return Receipt{}, err
		}
		if err = rows.Err(); err != nil {
			return Receipt{}, err
		}
		if n < PageSize {
			break
		}
	}
	// A retained cut starts after a verified signed predecessor. A head
	// behind it is evidence of a mismatch, so let Finish report the first
	// missing sequence. An unsigned --from-seq can simply be a typo.
	signedPrevious := retention != nil && retention.previousBoundary > 0
	if !signedPrevious && headSeq < math.MaxInt64 && fromSeq > headSeq+1 && v.receipt.Events == 0 {
		return Receipt{}, &FromSeqBeyondHeadError{FromSeq: fromSeq, HeadSeq: headSeq}
	}
	receipt := v.Finish(headSeq, headHash)
	receipt.WriterRole = writer
	return receipt, nil
}

// Digest is the SHA-256 of a receipt's JSON encoding, so a filed receipt can
// be referenced.
func Digest(r Receipt) (string, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

const rowColumns = `seq,event_id,schema,occurred_at,actor_kind,actor_id,authn_method,auth_session_id,node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,target_kind,target_id,operation_id,request_id,details::pg_catalog.text,prev_hash,row_hash`

func scanRow(rows *sql.Rows) (Row, error) {
	var r Row
	var details string
	err := rows.Scan(&r.Seq, &r.EventID, &r.Schema, &r.OccurredAt, &r.ActorKind, &r.ActorID, &r.AuthnMethod, &r.AuthSessionID, &r.NodeCertFingerprint, &r.PlatformAdmin, &r.Action, &r.Outcome, &r.ReasonCode, &r.ProjectID, &r.TargetKind, &r.TargetID, &r.OperationID, &r.RequestID, &details, &r.PrevHash, &r.RowHash)
	r.Details = []byte(details)
	return r, err
}
