//go:build integration

package audit

import (
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
)

func TestDetachedCheckpointsPostgreSQL(t *testing.T) {
	f := rolesplittest.New(t)
	ctx := t.Context()
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	// The snapshot must hold both locks before any event page is read.
	tx, err := f.Runtime.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if ok, err := durableAuditTables(ctx, tx, tablesIn(f.Schema)); err != nil || !ok {
		t.Fatal(ok, err)
	}
	var locked int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pg_catalog.pg_locks
 WHERE pid=pg_backend_pid() AND mode='AccessShareLock' AND granted
 AND relation IN ('audit_events'::regclass,'audit_chain_head'::regclass)`).Scan(&locked); err != nil || locked != 2 {
		t.Fatal("missing audit relation locks", locked, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	// Model a table owner replacing the entire chain, including the head.
	// The verifier only receives SELECT on the audit tables.
	for _, q := range []string{"REVOKE INSERT ON audit_events FROM " + f.RuntimeRole,
		"REVOKE UPDATE ON audit_chain_head FROM " + f.RuntimeRole,
		"ALTER TABLE audit_events DISABLE TRIGGER USER", "ALTER TABLE audit_chain_head DISABLE TRIGGER USER"} {
		if _, err := f.Owner.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	replace := func(n int, change int) [][32]byte {
		t.Helper()
		tx, err := f.Owner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.ExecContext(ctx, "DELETE FROM audit_events"); err != nil {
			t.Fatal(err)
		}
		hashes := make([][32]byte, n+1)
		for i := 1; i <= n; i++ {
			r := Row{Seq: int64(i), EventID: fmt.Sprintf("%032x", i), Schema: Schema, OccurredAt: time.Unix(int64(i), 0).UTC(), ActorKind: "user", ActorID: "original", AuthnMethod: "session", Action: "node.revoke", Outcome: "succeeded", TargetKind: "node", TargetID: "sample", Details: []byte("{}")}
			if i == change {
				r.ActorID = "changed"
			}
			hashes[i] = [32]byte(Hash(r, hashes[i-1][:]))
			if _, err = tx.ExecContext(ctx, `INSERT INTO audit_events(seq,event_id,schema,occurred_at,actor_kind,actor_id,authn_method,
 auth_session_id,node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,target_kind,target_id,
 operation_id,request_id,details,prev_hash,row_hash) VALUES ($1,$2,$3,$4,'user',$5,'session','','',false,'node.revoke','succeeded','','','node','sample','','','{}',$6,$7)`,
				r.Seq, r.EventID, r.Schema, r.OccurredAt, r.ActorID, hashes[i-1][:], hashes[i][:]); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = tx.ExecContext(ctx, "UPDATE audit_chain_head SET seq=$1,row_hash=$2", n, hashes[n][:]); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if r, err := VerifyDatabase(ctx, f.Runtime, 1, false); err != nil || r.Result != ResultPassUnanchoredTail || r.Events != int64(n) {
			t.Fatalf("expected self-consistent history: %+v %v", r, err)
		}
		return hashes
	}
	const last = PageSize + 1
	hashes := replace(last+2, 0)
	old, next := fixtureKey(2), fixtureKey(3)
	pin := [32]byte(old.Public().(ed25519.PublicKey))
	a := SignedCheckpoint{Seq: 500, RowHash: hashes[500], CreatedMicros: 500000001, MACKeyID: checkpointBytes(6), NextPublicKey: [32]byte(next.Public().(ed25519.PublicKey))}
	a.NextKeyID = sha256.Sum256(a.NextPublicKey[:])
	signFixture(&a, old)
	b := SignedCheckpoint{Seq: last, RowHash: hashes[last], CreatedMicros: last*1000000 + 1, MACKeyID: a.MACKeyID}
	signFixture(&b, next)
	check := func(db *sql.DB, want error, tail int64) {
		t.Helper()
		got, err := VerifyCheckpoints(ctx, db, checkpointBytes(1), pin, []SignedCheckpoint{a, b})
		var expected CheckpointReview
		if want == nil {
			expected = CheckpointReview{LastSignedSeq: last, UnsignedEvents: tail}
		}
		if !errors.Is(err, want) || got != expected {
			t.Fatalf("got %+v %v, want %+v %v", got, err, expected, want)
		}
	}
	check(f.Owner, ErrWriterRole, 0)
	check(f.Runtime, nil, 2)
	// The table owner can project a shorter, internally consistent history.
	// Even an all-visible policy must not silently change the reader's scope.
	exec := func(q string) {
		t.Helper()
		if _, err := f.Owner.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec("ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY")
	exec("CREATE POLICY visible ON audit_events FOR SELECT USING (true)")
	if r, err := VerifyCheckpoints(ctx, f.Runtime, checkpointBytes(1), pin, []SignedCheckpoint{a, b}); err == nil || r != (CheckpointReview{}) {
		t.Fatal("row security was not refused", r, err)
	}
	exec("ALTER TABLE audit_events DISABLE ROW LEVEL SECURITY")
	// Even an empty child invalidates the schema. Dropping it must restore
	// eligibility despite pg_class.relhassubclass remaining set.
	for _, parent := range []string{"audit_events", "audit_chain_head"} {
		exec("CREATE TABLE audit_child () INHERITS (" + parent + ")")
		check(f.Runtime, ErrSchema, 0)
		if r, err := ReviewRetentionWarning(ctx, f.Runtime, 24*time.Hour); !errors.Is(err, ErrSchema) || r != (RetentionWarning{}) {
			t.Fatalf("inherited %s: got %+v %v", parent, r, err)
		}
		exec("DROP TABLE audit_child")
		check(f.Runtime, nil, 2)
	}
	exec("ALTER TABLE audit_chain_head RENAME TO original_head")
	exec("CREATE VIEW audit_chain_head AS SELECT * FROM original_head")
	exec("GRANT SELECT ON audit_chain_head TO " + f.RuntimeRole)
	check(f.Runtime, ErrSchema, 0)
	exec("DROP VIEW audit_chain_head")
	exec("ALTER TABLE original_head RENAME TO audit_chain_head")
	check(f.Runtime, nil, 2)
	// Supplying a different successor and signing later rows with it cannot
	// authorize that key without a signature by the original pinned key.
	originalA, originalB := a, b
	other := fixtureKey(9)
	a.NextPublicKey = [32]byte(other.Public().(ed25519.PublicKey))
	a.NextKeyID = sha256.Sum256(a.NextPublicKey[:])
	signFixture(&b, other)
	check(f.Runtime, ErrCheckpointSignature, 0)
	a, b = originalA, originalB
	replace(last+1, last+1) // A shorter, rewritten unsigned tail remains undetectable.
	check(f.Runtime, nil, 1)
	exec("UPDATE audit_events SET actor_id='different' WHERE seq=37")
	r, err := VerifyCheckpoints(ctx, f.Runtime, checkpointBytes(1), pin, []SignedCheckpoint{a, b})
	var broken *CheckpointError
	if !errors.Is(err, ErrBrokenChain) || !errors.As(err, &broken) || broken.Seq != 37 || broken.Kind != KindHashMismatch || r != (CheckpointReview{}) {
		t.Fatal("missing failure evidence", r, err)
	}
	replace(last-1, 0)
	check(f.Runtime, ErrCheckpointMismatch, 0)
	replace(last+2, 1)
	check(f.Runtime, ErrCheckpointMismatch, 0)
	replace(last+2, last)
	check(f.Runtime, ErrCheckpointMismatch, 0)
}

func TestReviewRestoredSourcePostgreSQL(t *testing.T) {
	f := retentionCheckpointReader(t)
	ctx := t.Context()
	old, next := fixtureKey(2), fixtureKey(3)
	id, pin := checkpointBytes(1), [32]byte(old.Public().(ed25519.PublicKey))
	appendEvent := func(i int) SignedCheckpoint {
		t.Helper()
		tx, err := f.Owner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := (Recorder{Schema: f.Schema}).RecordAndCommit(ctx, tx, revokeEvent(i)); err != nil {
			t.Fatal(err)
		}
		seq, hash := head(t, ctx, f.Runtime)
		return SignedCheckpoint{Seq: seq, RowHash: [32]byte(hash), CreatedMicros: seq, MACKeyID: checkpointBytes(4)}
	}
	first := appendEvent(1)
	signFixture(&first, old)
	backup := appendEvent(2)
	backup.NextPublicKey = [32]byte(next.Public().(ed25519.PublicKey))
	backup.NextKeyID = sha256.Sum256(backup.NextPublicKey[:])
	signFixture(&backup, old)
	later := SignedCheckpoint{Seq: 4, RowHash: checkpointBytes(6), CreatedMicros: 4, MACKeyID: backup.MACKeyID}
	signFixture(&later, next)
	history := []SignedCheckpoint{first, backup, later}
	refuse := func(db *sql.DB, cs []SignedCheckpoint, anchor SignedCheckpoint, want error) {
		t.Helper()
		combined, err := ReviewRestoredSourceRetention(ctx, db, id, pin, cs, anchor)
		if !errors.Is(err, want) || combined != (RestoredSourceRetentionReview{}) {
			t.Fatalf("age and source evidence on failure: %+v %v, want %v", combined, err, want)
		}
		got, err := ReviewRestoredSource(ctx, db, id, pin, cs, anchor)
		if !errors.Is(err, want) || got != (RestoredSourceReview{}) {
			t.Fatalf("got %+v %v, want refusal %v", got, err, want)
		}
	}
	got, err := ReviewRestoredSource(ctx, f.Runtime, id, pin, history[:2], backup)
	if err != nil || got != (RestoredSourceReview{BackupSeq: 2}) {
		t.Fatal(got, err)
	}
	got, err = ReviewRestoredSource(ctx, f.Runtime, id, pin, history, backup)
	if err != nil || got.BackupSeq != 2 || got.LostWithSource.Count != 1 || got.LostWithSource.FirstSeq != 4 || got.LostWithSource.LastSeq != 4 {
		t.Fatal(got, err)
	}
	combined, err := ReviewRestoredSourceRetention(ctx, f.Runtime, id, pin, history, backup)
	if err != nil || combined.RestoredSourceReview != got || combined.Events != 2 || combined.Expired != 0 ||
		combined.Candidate != nil || combined.HoldStatus != "unknown" || combined.DeletionAuthorized {
		t.Fatal("age review across signing key rotation", combined, err)
	}
	if got, err := ReviewRestoredSource(ctx, f.Runtime, checkpointBytes(9), pin, history, backup); !errors.Is(err, ErrCheckpointSignature) || got != (RestoredSourceReview{}) {
		t.Fatal("foreign source accepted", got, err)
	}
	refuse(f.Owner, history, backup, ErrWriterRole)
	refuse(f.Runtime, history, first, ErrCheckpointMismatch)
	refuse(f.Runtime, history, later, ErrCheckpointMismatch)
	refuse(f.Runtime, history[:1], backup, ErrCheckpointMismatch)
	wrong := backup
	wrong.CreatedMicros++
	signFixture(&wrong, old)
	refuse(f.Runtime, history, wrong, ErrCheckpointMismatch)
	wrong = backup
	wrong.RowHash[0] ^= 1
	signFixture(&wrong, old)
	refuse(f.Runtime, []SignedCheckpoint{first, wrong, later}, wrong, ErrCheckpointMismatch)
	wrong = first
	wrong.RowHash[0] ^= 1
	signFixture(&wrong, old)
	refuse(f.Runtime, []SignedCheckpoint{wrong, backup, later}, backup, ErrCheckpointMismatch)
	wrong = later
	signFixture(&wrong, old)
	refuse(f.Runtime, []SignedCheckpoint{first, backup, wrong}, backup, ErrCheckpointSignature)
	appendEvent(3)
	refuse(f.Runtime, history, backup, ErrCheckpointMismatch)
}
