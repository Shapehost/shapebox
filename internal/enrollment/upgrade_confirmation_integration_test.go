//go:build integration

package enrollment

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeHeartbeatConfirmation(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	// A different replica can receive the live mTLS heartbeat.
	replica := NewStore(db, s.issuer)
	cert := leaf(t, identity)
	a := upgradegrant.HeartbeatAttempt{
		Node: identity.NodeID, Certificate: sha256.Sum256(cert.Raw), Expires: cert.NotAfter,
		Sequence: 7, Generation: strings.Repeat("a", 64),
		Pending: upgradegrant.Pending{Authorization: strings.Repeat("b", 64), Plan: strings.Repeat("c", 64)},
	}
	pair, err := json.Marshal(a.Pending)
	if err != nil {
		t.Fatal(err)
	}
	caps := `{"host_generation_sha256":"` + a.Generation + `","service_upgrade":` + string(pair) + `}`
	post := func(t *testing.T, seq int64, raw string) Node {
		t.Helper()
		n, err := replica.Heartbeat(ctx, cert, seq, []byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	// This fixture isolates the storage boundary. The machines tests
	// exercise real signed issuer history.
	reviewed := func(context.Context, *sql.Tx) error { return nil }
	prepare := func(t *testing.T) func(context.Context) (upgradegrant.HeartbeatConfirmation, error) {
		t.Helper()
		wait, err := s.PrepareUpgradeHeartbeat(ctx, a, testHeartbeatCommit, reviewed, reviewed)
		if err != nil || wait == nil {
			t.Fatal("registration failed", err)
		}
		return wait
	}
	refuse := func(step context.Context, attempt upgradegrant.HeartbeatAttempt) {
		t.Helper()
		if wait, err := s.PrepareUpgradeHeartbeat(step, attempt, testHeartbeatCommit, reviewed, reviewed); err == nil || wait != nil {
			t.Fatal("unexpected registration")
		}
	}
	post(t, 1, caps)
	if w, err := s.PrepareUpgradeHeartbeat(ctx, a, nil, reviewed, reviewed); err == nil || w != nil {
		t.Fatal("missing audit callback accepted")
	}
	if w, err := s.PrepareUpgradeHeartbeat(ctx, a, testHeartbeatCommit, nil, reviewed); err == nil || w != nil {
		t.Fatal("missing authorization")
	}
	if w, err := s.PrepareUpgradeHeartbeat(ctx, a, testHeartbeatCommit, reviewed, nil); err == nil || w != nil {
		t.Fatal("missing reviewer")
	}
	if w, err := s.PrepareUpgradeHeartbeat(ctx, a, testHeartbeatCommit, reviewed, func(context.Context, *sql.Tx) error { return ErrUnauthorized }); !errors.Is(err, ErrUnauthorized) || w != nil {
		t.Fatal("failed review armed registration", err)
	}
	stale := a
	stale.Sequence = 1
	refuse(ctx, stale)
	wrong := a
	wrong.Certificate[0] ^= 1
	refuse(ctx, wrong)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(canceled, a)

	wait := prepare(t)
	refuse(ctx, a)
	other := a
	other.Sequence++
	refuse(ctx, other)
	if _, err := db.ExecContext(ctx, `CREATE FUNCTION refuse_confirmation_commit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'fixture refused commit'; END $$;
CREATE CONSTRAINT TRIGGER refuse_confirmation_commit AFTER UPDATE ON nodes
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse_confirmation_commit()`); err != nil {
		t.Fatal(err)
	}
	if _, err := replica.Heartbeat(ctx, cert, a.Sequence, []byte(caps)); err == nil {
		t.Fatal("deferred failure did not roll back heartbeat")
	}
	if _, err := db.ExecContext(ctx, "DROP TRIGGER refuse_confirmation_commit ON nodes"); err != nil {
		t.Fatal(err)
	}
	// JSONB would collapse the repeated key to the expected value. Reject
	// before storage and leave the attempt pending for the valid retry.
	if _, err := replica.Heartbeat(ctx, cert, a.Sequence, []byte(`{"service_upgrade":null,`+caps[1:])); !errors.Is(err, ErrInvalid) {
		t.Fatal("duplicate upgrade field", err)
	}
	short, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	if got, err := wait(short); err == nil || short.Err() == nil || got != (upgradegrant.HeartbeatConfirmation{}) {
		t.Fatal("uncommitted heartbeat did not stay pending", err)
	}

	// A gap is valid when the stopped agent persisted failed attempts.
	n := post(t, a.Sequence, caps)
	refuse(ctx, a)
	// Waiting behind another owner must respect cancellation and leave
	// the committed confirmation available to its original reader.
	lock, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback()
	if _, err = lock.ExecContext(ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE", a.Node); err != nil {
		t.Fatal(err)
	}
	blocked, release := context.WithTimeout(ctx, 100*time.Millisecond)
	defer release()
	if got, err := wait(blocked); err == nil || blocked.Err() == nil || got != (upgradegrant.HeartbeatConfirmation{}) {
		t.Fatal("released while node locked", err)
	}
	if err = lock.Rollback(); err != nil {
		t.Fatal(err)
	}
	got, err := wait(ctx)
	if err != nil || !got.Matches(a) || n.LastHeartbeat == nil || !got.AcceptedAt.Equal(*n.LastHeartbeat) {
		t.Fatal("missing confirmation for committed heartbeat", err)
	}
	if _, err := wait(ctx); err == nil {
		t.Fatal("consumed confirmation twice")
	}

	for _, name := range []string{"missing pending", "intervening", "superseded", "overlap"} {
		t.Run(name, func(t *testing.T) {
			a.Sequence += 3
			wait := prepare(t)
			switch name {
			case "missing pending":
				post(t, a.Sequence, `{"host_generation_sha256":"`+a.Generation+`"}`)
			case "intervening":
				post(t, a.Sequence-1, caps)
				post(t, a.Sequence, caps)
			case "superseded":
				post(t, a.Sequence, caps)
				post(t, a.Sequence+1, caps)
			case "overlap":
				if _, err := s.Rotate(ctx, cert, "confirmation-rotation", csr(t)); err != nil {
					t.Fatal(err)
				}
				post(t, a.Sequence, caps)
			}
			if got, err := wait(ctx); !errors.Is(err, ErrConflict) || got != (upgradegrant.HeartbeatConfirmation{}) {
				t.Fatal("expected invalidated confirmation", err)
			}
		})
	}
}

// The enrollment fixture isolates slot semantics. Machines integration
// tests exercise the operator event and the real audit head lock.
func testHeartbeatCommit(_ context.Context, tx *sql.Tx, _ HeartbeatObservation, _, _ time.Time) error {
	return tx.Commit()
}
