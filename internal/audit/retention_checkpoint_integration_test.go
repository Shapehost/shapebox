//go:build integration

package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
)

// Run the append synchronously on another connection before the second
// page, after PostgreSQL has fixed the reader's snapshot.
type retentionPageTrace struct {
	pages       int
	appendEvent func()
}

func (tr *retentionPageTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(q.SQL, "SELECT "+rowColumns+" FROM ") {
		tr.pages++
		if tr.pages == 2 {
			tr.appendEvent()
		}
	}
	return ctx
}
func (*retentionPageTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func retentionCheckpointReader(t *testing.T) rolesplittest.Fixture {
	t.Helper()
	f := rolesplittest.New(t)
	ctx := t.Context()
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"REVOKE INSERT ON audit_events FROM ", "REVOKE UPDATE ON audit_chain_head FROM "} {
		if _, err := f.Owner.ExecContext(ctx, q+f.RuntimeRole); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func TestRetentionWithCheckpointsNoExpiredPrefix(t *testing.T) {
	f := retentionCheckpointReader(t)
	ctx := t.Context()
	tx, err := f.Owner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := (Recorder{Schema: f.Schema}).RecordAndCommit(ctx, tx, revokeEvent(1)); err != nil {
		t.Fatal(err)
	}
	seq, hash := head(t, ctx, f.Runtime)
	key := fixtureKey(2)
	c := SignedCheckpoint{Seq: seq, RowHash: [32]byte(hash), CreatedMicros: time.Now().UnixMicro(), MACKeyID: checkpointBytes(4)}
	signFixture(&c, key)
	pin := [32]byte(key.Public().(ed25519.PublicKey))
	r, err := ReviewRetentionWithCheckpoints(ctx, f.Runtime, checkpointBytes(1), pin, []SignedCheckpoint{c})
	if err != nil || r.Events != 1 || r.ExpiredPrefix != 0 || r.Candidate != nil || r.ExactBoundary ||
		r.LastSignedSeq != 1 || r.UnsignedEvents != 0 || r.DeletionAuthorized || r.HoldStatus != "unknown" {
		t.Fatal(r, err)
	}
}

func TestRetentionWithCheckpointsPostgreSQL(t *testing.T) {
	f := retentionCheckpointReader(t)
	ctx := t.Context()
	key := fixtureKey(2)
	id, pin := checkpointBytes(1), [32]byte(key.Public().(ed25519.PublicKey))
	var now time.Time
	if err := f.Owner.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	// Insert known event ages without disabling append-only or link triggers.
	var seq int64
	var prev [32]byte
	appendRows := func(n int, age time.Duration, corrupt bool) SignedCheckpoint {
		t.Helper()
		tx, err := f.Owner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		for range n {
			seq++
			row := Row{Seq: seq, EventID: fmt.Sprintf("%032x", seq), Schema: Schema, OccurredAt: now.Add(-age),
				ActorKind: "user", ActorID: "fixture", AuthnMethod: "session", Action: "node.revoke", Outcome: "succeeded", TargetKind: "node", TargetID: "sample", Details: []byte("{}")}
			hash := [32]byte(Hash(row, prev[:]))
			if corrupt {
				hash[0] ^= 1
			}
			if _, err = tx.ExecContext(ctx, tablesIn(f.Schema).insert, row.Seq, row.EventID, row.Schema, row.OccurredAt,
				row.ActorKind, row.ActorID, row.AuthnMethod, "", []byte{}, false, row.Action, row.Outcome, "", "", row.TargetKind, row.TargetID, "", "", "{}", prev[:], hash[:]); err != nil {
				t.Fatal(err)
			}
			prev = hash
		}
		if _, err = tx.ExecContext(ctx, "UPDATE audit_chain_head SET seq=$1,row_hash=$2", seq, prev[:]); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		c := SignedCheckpoint{Seq: seq, RowHash: prev, CreatedMicros: now.UnixMicro() + seq, MACKeyID: checkpointBytes(4)}
		signFixture(&c, key)
		return c
	}
	review := func(db *sql.DB, want error, cs ...SignedCheckpoint) RetentionCheckpointReview {
		t.Helper()
		r, err := ReviewRetentionWithCheckpoints(ctx, db, id, pin, cs)
		if !errors.Is(err, want) {
			t.Fatalf("expected %v, got %v", want, err)
		}
		if err != nil {
			if r != (RetentionCheckpointReview{}) {
				t.Fatal("failed review returned evidence", r)
			}
			return r
		}
		if r.HoldStatus != "unknown" || r.DeletionAuthorized || r.Chain != ResultPassUnanchoredTail ||
			r.LastSignedSeq != cs[len(cs)-1].Seq || r.UnsignedEvents != r.Events-r.LastSignedSeq ||
			!r.Cutoff.Equal(r.CheckedAt.Add(-eventRetention)) {
			t.Fatal(r)
		}
		return r
	}
	cut := func(db *sql.DB, boundary int64, want error, cs ...SignedCheckpoint) ExpiryReview {
		t.Helper()
		got, err := ReviewDatabaseExpiryBoundary(ctx, db, id, pin, cs, boundary)
		if !errors.Is(err, want) || (err != nil && got != (ExpiryReview{})) {
			t.Fatalf("cut %d: got %+v err %v, want %v", boundary, got, err, want)
		}
		if err == nil && (got.Boundary != boundary || got.Events != cs[len(cs)-1].Seq ||
			got.HoldStatus != "unknown" || got.DeletionAuthorized || !got.Cutoff.Equal(got.CheckedAt.Add(-eventRetention))) {
			t.Fatal("invalid review", got)
		}
		return got
	}
	retained := func(db *sql.DB, previous, proposed int64, want error, cs ...SignedCheckpoint) ExpiryReview {
		t.Helper()
		got, err := ReviewDatabaseRetainedExpiryBoundary(ctx, db, id, pin, cs, previous, proposed)
		if !errors.Is(err, want) || (err != nil && got != (ExpiryReview{})) {
			t.Fatalf("retained %d to %d: got %+v err %v, want %v", previous, proposed, got, err, want)
		}
		if err == nil && (got.PreviousBoundary != previous || got.Boundary != proposed ||
			got.Events != cs[len(cs)-1].Seq-previous || got.HoldStatus != "unknown" || got.DeletionAuthorized ||
			!got.Cutoff.Equal(got.CheckedAt.Add(-eventRetention))) {
			t.Fatal("invalid retained review", got)
		}
		return got
	}
	// Replay a simulated retained export. Only the SELECT lower bound
	// changes. The original rows and head stay intact in PostgreSQL.
	replay := func(c SignedCheckpoint, after int64) Receipt {
		t.Helper()
		v, err := NewVerifierAfterCheckpoint(ctx, id, pin, []SignedCheckpoint{c})
		if err != nil {
			t.Fatal(err)
		}
		tx, err := f.Runtime.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		tables := tablesIn(f.Schema)
		var headSeq int64
		var headHash []byte
		if err := tx.QueryRowContext(ctx, "SELECT seq,row_hash FROM "+tables.head).Scan(&headSeq, &headHash); err != nil {
			t.Fatal(err)
		}
		rows, err := tx.QueryContext(ctx, "SELECT "+rowColumns+" FROM "+tables.events+" WHERE seq>$1 ORDER BY seq", after)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			row, err := scanRow(rows)
			if err != nil {
				t.Fatal(err)
			}
			v.Add(row)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return v.Finish(headSeq, headHash)
	}
	const old = eventRetention + 24*time.Hour
	first := appendRows(1, old, false)
	boundary := appendRows(PageSize-1, old, false)
	// Before the concurrent append the signed prefix covers every row.
	if got := replay(boundary, boundary.Seq); got.Result != ResultPassUnanchoredTail || got.Failure != nil ||
		got.Events != 0 || got.FirstSeq != 0 || got.LastSeq != 0 || got.HeadSeq != boundary.Seq || got.Anchor != "none" {
		t.Fatal("empty suffix at expired head", got)
	}
	if got := retained(f.Runtime, boundary.Seq, boundary.Seq, nil, boundary); got.Expired != 0 || got.WouldKeepExpired != 0 || got.WouldRemoveYounger != 0 {
		t.Fatal("empty retained history", got)
	}
	retained(f.Owner, boundary.Seq, boundary.Seq, ErrWriterRole, boundary)
	review(f.Owner, ErrWriterRole, boundary)
	review(f.Runtime, ErrCheckpointSignature)
	cfg := f.RuntimeConfig()
	var later SignedCheckpoint
	trace := &retentionPageTrace{appendEvent: func() { later = appendRows(1, time.Hour, false) }}
	cfg.Tracer = trace
	traced := stdlib.OpenDB(*cfg)
	defer traced.Close()
	r := review(traced, nil, boundary)
	want := CheckpointCandidate{Seq: PageSize, RowHash: fmt.Sprintf("%x", boundary.RowHash)}
	if trace.pages != 2 || later.Seq != PageSize+1 || r.Events != PageSize || r.ExpiredPrefix != PageSize ||
		!r.ExactBoundary || r.Candidate == nil || *r.Candidate != want {
		t.Fatal("review crossed snapshots", trace.pages, r)
	}
	// A later old event cannot extend the prefix across a fresh row.
	blocked := appendRows(1, old, false)
	want.FirstRetainedSeq = PageSize + 1
	for _, tc := range []struct {
		cs    []SignedCheckpoint
		exact bool
	}{
		{[]SignedCheckpoint{first}, false},
		{[]SignedCheckpoint{later}, false},
		{[]SignedCheckpoint{first, blocked}, false},
		{[]SignedCheckpoint{boundary}, true},
		{[]SignedCheckpoint{first, boundary, blocked}, true},
	} {
		r := review(f.Runtime, nil, tc.cs...)
		if r.Events != PageSize+2 || r.ExpiredPrefix != PageSize || r.BlockedExpired != 1 || r.Expired != PageSize+1 ||
			r.ExactBoundary != tc.exact || r.Candidate == nil || *r.Candidate != want {
			t.Fatal(r)
		}
	}
	if got := replay(boundary, want.Seq); got.Result != ResultPassUnanchoredTail || got.Failure != nil ||
		got.Events != 2 || got.FirstSeq != want.FirstRetainedSeq || got.LastSeq != blocked.Seq || got.HeadSeq != blocked.Seq ||
		got.Anchor != "none" || got.Signatures != "none" || got.MAC != "unchecked" {
		t.Fatal("expected the fresh row and the older row behind it", got)
	}
	if got := replay(boundary, want.FirstRetainedSeq); got.Result != ResultFail || got.Failure == nil ||
		got.Failure.Kind != KindSeqGap || got.Failure.Seq != want.FirstRetainedSeq {
		t.Fatal("missing first retained row", got)
	}
	// Read the actual retained rows, including the blocked older event.
	// Use independent checkpoints for the omitted prefix and the new head.
	stream := func(yield func(Row, error) bool) {
		rows, err := f.Runtime.QueryContext(ctx, "SELECT "+rowColumns+" FROM "+tablesIn(f.Schema).events+" WHERE seq>$1 ORDER BY seq", want.Seq)
		if err != nil {
			yield(Row{}, err)
			return
		}
		defer rows.Close()
		for rows.Next() {
			row, err := scanRow(rows)
			if !yield(row, err) {
				return
			}
		}
		if err := rows.Err(); err != nil {
			yield(Row{}, err)
		}
	}
	for _, history := range [][]SignedCheckpoint{{first, boundary, later}, {first, boundary, later, blocked}} {
		got, err := VerifyRetainedExport(ctx, id, pin, history, want.Seq, blocked.Seq, blocked.RowHash, stream)
		last := history[len(history)-1].Seq
		if err != nil || got.LastSignedSeq != last || got.UnsignedEvents != blocked.Seq-last {
			t.Fatal("retained checkpoint coverage", got, err)
		}
	}
	// The requested cut can differ from the expired prefix. The sequence
	// at the page break is followed by a younger event, then an older one.
	cut(f.Owner, boundary.Seq, ErrWriterRole, boundary, blocked)
	cut(f.Runtime, boundary.Seq, ErrCheckpointMismatch, blocked)
	cut(f.Runtime, boundary.Seq, ErrCheckpointMismatch, boundary, later)
	for _, tc := range []struct{ seq, younger, overdue int64 }{
		{0, 0, PageSize + 1},
		{boundary.Seq, 0, 1},
		{later.Seq, 1, 1},
		{blocked.Seq, 1, 0},
	} {
		got := cut(f.Runtime, tc.seq, nil, boundary, later, blocked)
		if got.WouldRemoveYounger != tc.younger || got.WouldKeepExpired != tc.overdue ||
			got.BlockedExpired != 1 || got.ExpiredPrefix != PageSize || got.Future != 0 {
			t.Fatal("wrong age counts", got)
		}
	}
	// The signer's successor attests the boundary and the latest head.
	next := fixtureKey(3)
	rotate, rotatedCut, rotatedHead := first, later, blocked
	rotate.NextPublicKey = [32]byte(next.Public().(ed25519.PublicKey))
	rotate.NextKeyID = sha256.Sum256(rotate.NextPublicKey[:])
	signFixture(&rotate, key)
	signFixture(&rotatedCut, next)
	signFixture(&rotatedHead, next)
	cut(f.Runtime, later.Seq, ErrCheckpointSignature, rotate, later, rotatedHead)
	if got := cut(f.Runtime, later.Seq, nil, rotate, rotatedCut, rotatedHead); got.WouldKeepExpired != 1 || got.WouldRemoveYounger != 1 {
		t.Fatal("rotated history", got)
	}
	badBoundary := boundary
	badBoundary.RowHash[0] ^= 1
	signFixture(&badBoundary, key)
	// Keep the export valid but give it a different signed predecessor.
	if got := replay(badBoundary, want.Seq); got.Result != ResultFail || got.Failure == nil ||
		got.Failure.Kind != KindChainBreak || got.Failure.Seq != want.FirstRetainedSeq {
		t.Fatal("wrong signed predecessor", got)
	}
	review(f.Runtime, ErrCheckpointMismatch, badBoundary, blocked)
	cut(f.Runtime, boundary.Seq, ErrCheckpointMismatch, badBoundary, blocked)
	retained(f.Runtime, boundary.Seq, later.Seq, ErrBrokenChain, badBoundary, later, blocked)
	retained(f.Runtime, boundary.Seq, later.Seq, ErrCheckpointMismatch, later, blocked)
	retained(f.Runtime, boundary.Seq, later.Seq, ErrCheckpointMismatch, boundary, blocked)
	retained(f.Runtime, boundary.Seq, later.Seq, ErrCheckpointSignature, rotate, boundary, rotatedCut, rotatedHead)
	if got := retained(f.Runtime, first.Seq, later.Seq, nil, rotate, rotatedCut, rotatedHead); got.WouldRemoveYounger != 1 || got.WouldKeepExpired != 1 || got.ExpiredPrefix != PageSize-1 {
		t.Fatal("rotated retained history", got)
	}
	bad := blocked
	bad.RowHash[0] ^= 1
	review(f.Runtime, ErrCheckpointSignature, boundary, bad)
	signFixture(&bad, key)
	review(f.Runtime, ErrCheckpointMismatch, boundary, bad)
	missing := blocked
	missing.Seq++
	signFixture(&missing, key)
	review(f.Runtime, ErrCheckpointMismatch, boundary, missing)
	retained(f.Runtime, missing.Seq, missing.Seq, ErrBrokenChain, boundary, missing)
	if _, err := VerifyDatabase(ctx, f.Runtime, missing.Seq+1, false); !errors.Is(err, ErrFromSeqBeyondHead) {
		t.Fatalf("unsigned start beyond head: %v", err)
	}
	// A concurrent append cannot change the signed head in the current
	// review. The next review must require a signature for the new head.
	var concurrent SignedCheckpoint
	trace.pages = 0
	trace.appendEvent = func() { concurrent = appendRows(1, -time.Hour, false) }
	got := cut(traced, later.Seq, nil, later, blocked)
	if trace.pages != 2 || concurrent.Seq != blocked.Seq+1 || got.Future != 0 || got.WouldKeepExpired != 1 {
		t.Fatal("expiry review crossed snapshots", trace.pages, got)
	}
	cut(f.Runtime, later.Seq, ErrCheckpointMismatch, later, blocked)
	if got := cut(f.Runtime, later.Seq, nil, later, blocked, concurrent); got.Future != 1 {
		t.Fatal("missing future event", got)
	}
	// Start at a signed predecessor and force another append between
	// pages. Only the next snapshot can see the newly expired event.
	trace.pages = 0
	var appended SignedCheckpoint
	trace.appendEvent = func() { appended = appendRows(1, old, false) }
	suffix := retained(traced, first.Seq, boundary.Seq, nil, first, boundary, concurrent)
	if trace.pages != 2 || appended.Seq != concurrent.Seq+1 || suffix.WouldKeepExpired != 1 || suffix.WouldRemoveYounger != 0 || suffix.Future != 1 {
		t.Fatal("retained review crossed snapshots", trace.pages, suffix)
	}
	retained(f.Runtime, first.Seq, boundary.Seq, ErrCheckpointMismatch, first, boundary, concurrent)
	if got := retained(f.Runtime, first.Seq, boundary.Seq, nil, first, boundary, concurrent, appended); got.WouldKeepExpired != 2 || got.ExpiredPrefix != PageSize-1 {
		t.Fatal("missing later expired event", got)
	}
	// A second scan for event ages would now include a row outside the
	// signed backup. Require a single pass and reject the next snapshot.
	trace.pages = 0
	trace.appendEvent = func() { appendRows(1, old, false) }
	sourceHistory := []SignedCheckpoint{first, boundary, concurrent, appended}
	restored, err := ReviewRestoredSourceRetention(ctx, traced, id, pin, sourceHistory, appended)
	if err != nil || trace.pages != 2 || restored.BackupSeq != appended.Seq || restored.Events != appended.Seq ||
		restored.ExpiredPrefix != PageSize || restored.BlockedExpired != 2 || restored.Future != 1 ||
		restored.Candidate == nil || *restored.Candidate != want {
		t.Fatal("restored review crossed snapshots", trace.pages, restored, err)
	}
	if got, err := ReviewRestoredSourceRetention(ctx, f.Runtime, id, pin, sourceHistory, appended); !errors.Is(err, ErrCheckpointMismatch) || got != (RestoredSourceRetentionReview{}) {
		t.Fatal("append after backup accepted", got, err)
	}
	corrupt := appendRows(1, time.Hour, true)
	retained(f.Runtime, boundary.Seq, later.Seq, ErrBrokenChain, boundary, later, corrupt)
	review(f.Runtime, ErrBrokenChain, boundary)
	cut(f.Runtime, later.Seq, ErrBrokenChain, later, corrupt)
}
