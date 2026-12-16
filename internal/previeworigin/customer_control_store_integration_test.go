//go:build integration

package previeworigin

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// The private control comparison has no production schema or activation path.
// Each opener represents a separate verifier with its own PostgreSQL session.
func customerControlDatabase(t *testing.T) (context.Context, func() *sql.DB) {
	t.Helper()
	dsn := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("disposable PostgreSQL required")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	var id [16]byte
	rand.Read(id[:])
	schema := "preview_control_" + hex.EncodeToString(id[:])
	admin := stdlib.OpenDB(*cfg.Copy())
	t.Cleanup(func() { admin.Close() })
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, err := admin.ExecContext(clean, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	})
	cfg.RuntimeParams["search_path"] = schema + ",pg_temp"
	cfg.RuntimeParams["application_name"] = schema
	open := func() *sql.DB {
		db := stdlib.OpenDB(*cfg.Copy())
		db.SetMaxOpenConns(1)
		t.Cleanup(func() { db.Close() })
		return db
	}
	if _, err := open().ExecContext(ctx, `
		CREATE TABLE preview_customer_challenges (
			installation bytea NOT NULL, project text NOT NULL, binding text NOT NULL,
			generation bigint NOT NULL, origin text NOT NULL, challenge_hash bytea NOT NULL UNIQUE,
			issued_at bigint NOT NULL, expires_at bigint NOT NULL, state text NOT NULL,
			observed_at bigint, verified_at bigint, receipt_digest bytea,
			PRIMARY KEY (installation, project)
		)`); err != nil {
		t.Fatal(err)
	}
	return ctx, open
}

func TestCustomerControlStore(t *testing.T) {
	const dashboard = "https://example.com"
	ctx, open := customerControlDatabase(t)
	db := open()
	scope := controlFixture()
	clock := func() int64 {
		t.Helper()
		var now int64
		if err := db.QueryRowContext(ctx, "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint").Scan(&now); err != nil {
			t.Fatal(err)
		}
		return now
	}
	now := clock()
	seed := func(s customerControlScope, expiry int64) (customerChallenge, customerTXTObservation) {
		t.Helper()
		challenge, err := issueCustomerChallenge(dashboard, s, now-60, expiry)
		if err != nil {
			t.Fatal(err)
		}
		sum := customerChallengeHash(s, now-60, expiry, challenge.value)
		if _, err = db.ExecContext(ctx, `INSERT INTO preview_customer_challenges
			(installation,project,binding,generation,origin,challenge_hash,issued_at,expires_at,state)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending')
			ON CONFLICT (installation,project) DO UPDATE SET generation=EXCLUDED.generation,
			challenge_hash=EXCLUDED.challenge_hash,issued_at=EXCLUDED.issued_at,expires_at=EXCLUDED.expires_at`,
			s.installation[:], s.base.project, s.binding, s.generation, s.base.origin, sum[:], now-60, expiry); err != nil {
			t.Fatal(err)
		}
		return challenge, customerTXTObservation{name: challenge.name, values: []string{challenge.value}, authoritative: true, observedAt: now - 5}
	}
	refuse := func(pool *sql.DB, s customerControlScope, answer customerTXTObservation) {
		t.Helper()
		got, err := consumeCustomerChallenge(ctx, pool, dashboard, s, answer)
		if !errors.Is(err, ErrInvalid) || got != (customerControlReceipt{}) {
			t.Fatal("expected control refusal with no receipt", err)
		}
	}
	pending := func() {
		t.Helper()
		var intact bool
		if err := db.QueryRowContext(ctx, `SELECT state='pending' AND observed_at IS NULL
			AND verified_at IS NULL AND receipt_digest IS NULL FROM preview_customer_challenges`).Scan(&intact); err != nil || !intact {
			t.Fatal("refusal changed the pending row", err)
		}
	}
	// Queue independent SQL sessions behind a held row. Check that they
	// are all waiting before the holder changes the row or releases it.
	type result struct {
		receipt customerControlReceipt
		err     error
	}
	contend := func(scope customerControlScope, valid customerTXTObservation, consumers int, beforeRelease func(*sql.Tx)) <-chan result {
		t.Helper()
		lock, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Rollback()
		var state string
		if err = lock.QueryRowContext(ctx, "SELECT state FROM preview_customer_challenges FOR UPDATE").Scan(&state); err != nil || state != "pending" {
			t.Fatal("could not hold pending challenge", err)
		}
		results := make(chan result, consumers)
		for range consumers {
			go func(pool *sql.DB) {
				got, err := consumeCustomerChallenge(ctx, pool, dashboard, scope, valid)
				results <- result{got, err}
			}(open())
		}
		observer := open()
		for {
			var waiting int
			err = observer.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE application_name=current_setting('application_name') AND cardinality(pg_blocking_pids(pid))>0`).Scan(&waiting)
			if err != nil {
				t.Fatal("waiting for consumers", err)
			}
			if waiting == consumers {
				break
			}
			select {
			case early := <-results:
				t.Fatal("consumer returned before lock release", early.err)
			case <-ctx.Done():
				t.Fatal("consumers never contended for challenge")
			case <-time.After(5 * time.Millisecond):
			}
		}
		if beforeRelease != nil {
			beforeRelease(lock)
		}
		if err = lock.Commit(); err != nil {
			t.Fatal(err)
		}

		return results
	}

	_, expired := seed(scope, now-1)
	refuse(db, scope, expired)
	pending()
	scope.generation++
	// The verification deadline passes while the original challenge is
	// locked. Checking only at request arrival would allow the stale proof.
	now = clock()
	deadline := now + 3
	_, expiring := seed(scope, deadline)
	late := <-contend(scope, expiring, 1, func(lock *sql.Tx) {
		var remaining float64
		if err := lock.QueryRowContext(ctx, "SELECT expires_at-extract(epoch FROM clock_timestamp()) FROM preview_customer_challenges").Scan(&remaining); err != nil || remaining <= 0 {
			t.Fatal("proof was not current while blocked", err)
		}
		if _, err := lock.ExecContext(ctx, "SELECT pg_sleep($1)", remaining+0.01); err != nil {
			t.Fatal(err)
		}
	})
	if !errors.Is(late.err, ErrInvalid) || late.receipt != (customerControlReceipt{}) {
		t.Fatal("accepted after expiry under lock", late.err)
	}
	pending()
	scope.generation++
	_, old := seed(scope, now+120)
	stale := scope
	scope.generation++
	challenge, valid := seed(scope, now+120)
	refuse(db, stale, old)
	refuse(db, stale, valid)
	refuse(db, scope, old)
	for _, change := range []func(*customerTXTObservation){
		func(a *customerTXTObservation) { a.name = "_acme-challenge.apps.example.net" },
		func(a *customerTXTObservation) { a.authoritative = false },
		func(a *customerTXTObservation) { a.aliased = true },
		func(a *customerTXTObservation) { a.values = []string{challenge.value, challenge.value} },
		func(a *customerTXTObservation) { a.observedAt = now - 61 },
		func(a *customerTXTObservation) { a.observedAt = now + 100 },
	} {
		a := valid
		change(&a)
		refuse(db, scope, a)
	}
	pending()

	// A changed row and matching caller still need a newly issued proof.
	drift := scope
	drift.generation++
	if _, err := db.ExecContext(ctx, "UPDATE preview_customer_challenges SET generation=$1", drift.generation); err != nil {
		t.Fatal(err)
	}
	refuse(db, drift, valid)
	pending()
	if _, err := db.ExecContext(ctx, "UPDATE preview_customer_challenges SET generation=$1", scope.generation); err != nil {
		t.Fatal(err)
	}

	results := contend(scope, valid, 2, nil)
	won, lost := <-results, <-results
	if won.err != nil {
		won, lost = lost, won
	}
	if won.err != nil || !errors.Is(lost.err, ErrInvalid) || lost.receipt != (customerControlReceipt{}) {
		t.Fatal("expected exactly one committed proof", won.err, lost.err)
	}
	// This independent in-memory comparison is a test oracle only. It
	// cannot share a live issuance path with the SQL authority.
	want, err := challenge.verify(scope, valid, won.receipt.verifiedAt)
	if err != nil || want != won.receipt || want.verifiedAt < now {
		t.Fatal("receipt differs from the original proof", err)
	}

	fresh := open()
	refuse(fresh, scope, valid)
	var observed, verified int64
	var digest []byte
	var state string
	err = fresh.QueryRowContext(ctx, `SELECT state, observed_at,verified_at,receipt_digest FROM preview_customer_challenges
		WHERE installation=$1 AND project=$2 AND binding=$3 AND generation=$4 AND origin=$5`,
		scope.installation[:], scope.base.project, scope.binding, scope.generation, scope.base.origin).Scan(&state, &observed, &verified, &digest)
	if err != nil || state != "verified" || observed != want.observedAt || verified != want.verifiedAt || !bytes.Equal(digest, want.digest[:]) {
		t.Fatal("committed receipt missing or changed after replay", err)
	}
}
