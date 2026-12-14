//go:build integration

package machines

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// SQL contract only. The opaque bytes below cannot authorize an upgrade.
// A scratch schema lets independent sessions observe the same locks without
// running migrations or resolving any relation in the application's schema.
func issuerScratch(t *testing.T) (context.Context, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("disposable PostgreSQL required")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid database configuration")
	}
	suffix, err := id()
	if err != nil {
		t.Fatal(err)
	}
	schema := "issuer_test_" + suffix
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	owner := stdlib.OpenDB(*cfg.Copy())
	t.Cleanup(func() { owner.Close() })
	if _, err = owner.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, err := owner.ExecContext(clean, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	})
	cfg.RuntimeParams["search_path"] = schema + ",pg_temp"
	cfg.RuntimeParams["application_name"] = schema
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { db.Close() })
	_, err = db.ExecContext(ctx, `
 CREATE TABLE auth_users (id text PRIMARY KEY, platform_admin boolean, disabled_at timestamptz);
 CREATE TABLE nodes (id text PRIMARY KEY);
 CREATE TABLE node_capacities (node_id text PRIMARY KEY REFERENCES nodes, maintenance boolean, drain_only boolean, generation text, drained boolean);
 CREATE TABLE heads (node_id text PRIMARY KEY REFERENCES nodes, seq int NOT NULL CHECK(seq BETWEEN 0 AND 1024),
 digest bytea NOT NULL CHECK(octet_length(digest)=32));
 CREATE TABLE entries (
 node_id text REFERENCES heads, seq int CHECK(seq BETWEEN 1 AND 1024), PRIMARY KEY(node_id,seq),
 parent bytea NOT NULL CHECK(octet_length(parent)=32), actor text REFERENCES auth_users NOT NULL,
 key_hash bytea NOT NULL CHECK(octet_length(key_hash)=32), CONSTRAINT issuer_request_key UNIQUE(actor,key_hash),
 generation text NOT NULL, response bytea NOT NULL UNIQUE,
 issued timestamptz NOT NULL, expiry timestamptz NOT NULL CHECK(expiry>issued AND expiry<=issued+interval '30 minutes'));
 CREATE TABLE outcomes (node_id text, seq int, PRIMARY KEY(node_id,seq),
 FOREIGN KEY(node_id,seq) REFERENCES entries, voided boolean NOT NULL DEFAULT false, receipt bytea);
 CREATE TABLE audit_probe (node_id text, seq int, action text, PRIMARY KEY(node_id,seq,action),
 FOREIGN KEY(node_id,seq) REFERENCES entries);
 INSERT INTO auth_users VALUES ('admin',true,NULL);
 INSERT INTO nodes VALUES ('a'),('b');
 INSERT INTO node_capacities SELECT id,true,false,'g1',true FROM nodes;
 INSERT INTO heads SELECT id,0,sha256(convert_to(id,'UTF8')) FROM nodes;`)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, db
}

// One installation per synthetic node. Generation is the only mutable request
// field besides node. A candidate stands in for a freshly generated response.
func issuerAppend(ctx context.Context, db *sql.DB, node, key, generation string, candidate []byte, now time.Time) ([]byte, error) {
	if key == "" {
		return nil, ErrInvalid
	}
	out, err := issuerAppendOnce(ctx, db, node, key, generation, candidate, now)
	// Only request key conflicts merit replay. The first transaction
	// has rolled back, so revalidate the actor and read the winner once.
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "issuer_request_key" {
		return issuerAppendOnce(ctx, db, node, key, generation, candidate, now)
	}
	return out, err
}

func issuerAppendOnce(ctx context.Context, db *sql.DB, node, key, generation string, candidate []byte, now time.Time) ([]byte, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, "admin"); err != nil {
		return nil, err
	}
	var maintenance, drainOnly, drained bool
	var current string
	if err = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node); err != nil {
		return nil, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT maintenance,drain_only,generation,drained FROM node_capacities WHERE node_id=$1 FOR UPDATE`, node).Scan(&maintenance, &drainOnly, &current, &drained); err != nil {
		return nil, err
	}
	var same bool
	var stored []byte
	err = tx.QueryRowContext(ctx, `SELECT node_id=$1 AND generation=$2,response FROM entries
 WHERE actor='admin' AND key_hash=sha256(convert_to($3,'UTF8'))`, node, generation, key).Scan(&same, &stored)
	if err == nil {
		if !same {
			return nil, ErrConflict
		}
		if err = tx.Commit(); err != nil {
			return nil, err
		}
		return stored, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if nodeMode(maintenance, drainOnly) != NodeModeCordoned || !drained || current != generation {
		return nil, ErrInvalid
	}
	var seq int
	err = tx.QueryRowContext(ctx, `INSERT INTO entries
 SELECT node_id,seq+1,digest,'admin',sha256(convert_to($2,'UTF8')),$3,$4,$5::timestamptz,$5::timestamptz+interval '30 minutes'
 FROM heads WHERE node_id=$1 RETURNING seq`, node, key, generation, candidate, now).Scan(&seq)
	if err != nil {
		return nil, err
	}
	// A synthetic chain exercises the compare-and-swap. Production hashes the
	// entire canonical history entry, including administrator and key metadata.
	var advanced int
	err = tx.QueryRowContext(ctx, `UPDATE heads h SET seq=e.seq,digest=sha256(e.parent||e.response)
 FROM entries e WHERE h.node_id=$1 AND e.node_id=h.node_id AND e.seq=$2
 AND h.seq=e.seq-1 AND h.digest=e.parent RETURNING h.seq`, node, seq).Scan(&advanced)
	if err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO outcomes(node_id,seq) VALUES($1,$2)`, node, seq); err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_probe VALUES($1,$2,'node.upgrade.authorize')`, node, seq); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return candidate, nil
}

func TestUpgradeIssuerStorageAtomicRetry(t *testing.T) {
	ctx, db := issuerScratch(t)
	now := time.Now().UTC()
	raw := []byte{0, 255, 'a'}
	exec := func(q string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec("ALTER TABLE audit_probe ADD CONSTRAINT force_failure CHECK(false)")
	out, err := issuerAppend(ctx, db, "a", "key", "g1", raw, now)
	var pgErr *pgconn.PgError
	if out != nil || !errors.As(err, &pgErr) || pgErr.ConstraintName != "force_failure" {
		t.Fatalf("audit failure returned %x, %v", out, err)
	}
	var clean bool
	if err = db.QueryRowContext(ctx, `SELECT seq=0 AND digest=sha256(convert_to(node_id,'UTF8'))
 AND NOT EXISTS(TABLE entries) AND NOT EXISTS(TABLE outcomes) AND NOT EXISTS(TABLE audit_probe)
 FROM heads WHERE node_id='a'`).Scan(&clean); err != nil || !clean {
		t.Fatalf("rollback clean=%v err=%v", clean, err)
	}
	exec("ALTER TABLE audit_probe DROP CONSTRAINT force_failure")
	out, err = issuerAppend(ctx, db, "a", "key", "g1", raw, now)
	if err != nil || !bytes.Equal(out, raw) {
		t.Fatalf("append %x, %v", out, err)
	}
	later := now.Add(time.Hour)
	retry := func(node, key, gen string, want error) {
		t.Helper()
		got, err := issuerAppend(ctx, db, node, key, gen, []byte("different"), later)
		if !errors.Is(err, want) || (want == nil && !bytes.Equal(got, raw)) || (want != nil && got != nil) {
			t.Fatalf("got %x, %v, want %v", got, err, want)
		}
	}
	retry("a", "key", "g2", ErrConflict)
	retry("b", "key", "g1", ErrConflict)
	retry("a", "new", "g2", ErrInvalid)
	retry("a", "", "g1", ErrInvalid)
	out, err = issuerAppend(ctx, db, "b", "other", "g1", raw, now)
	if out != nil || !errors.As(err, &pgErr) || pgErr.Code != "23505" || pgErr.ConstraintName != "entries_response_key" {
		t.Fatalf("unrelated response collision returned %x, %v", out, err)
	}
	exec("UPDATE node_capacities SET drain_only=true")
	retry("a", "new", "g1", ErrInvalid)
	retry("a", "key", "g1", nil)
	exec("UPDATE auth_users SET disabled_at=now()")
	retry("a", "key", "g1", ErrUnauthorized)
	var ok bool
	if err = db.QueryRowContext(ctx, `SELECT seq=1 AND digest=sha256(sha256(convert_to(node_id,'UTF8'))||$1::bytea)
 AND (SELECT count(*) FROM entries)=1 AND (SELECT count(*) FROM audit_probe)=1 FROM heads WHERE node_id='a'`, raw).Scan(&ok); err != nil || !ok {
		t.Fatalf("unchanged head and audit=%v err=%v", ok, err)
	}
}

type issuerResult struct {
	out []byte
	err error
}

// Require both sessions to reach the intended contention point before
// releasing the lock. The schema name also isolates pg_stat_activity.
func raceIssuerRequests(t *testing.T, ctx context.Context, db *sql.DB, lock, query, secondNode string) (issuerResult, issuerResult) {
	t.Helper()
	now := time.Now().UTC()
	done := make(chan issuerResult, 2)
	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err = holder.ExecContext(ctx, lock); err != nil {
		t.Fatal(err)
	}
	for candidate, node := range map[string]string{"first": "a", "second": secondNode} {
		go func() {
			out, err := issuerAppend(ctx, db, node, "same", "g1", []byte(candidate), now)
			done <- issuerResult{out, err}
		}()
	}
	for {
		var waiting int
		if err = db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity
    WHERE application_name=current_setting('application_name') AND wait_event_type='Lock'
    AND query LIKE $1`, query).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting == 2 {
			break
		}
		select {
		case early := <-done:
			t.Fatalf("request bypassed lock: %+v", early)
		case <-time.After(5 * time.Millisecond):
		}
	}
	if err = holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	return <-done, <-done
}

func TestUpgradeIssuerStorageConcurrentNodes(t *testing.T) {
	ctx, db := issuerScratch(t)
	// Block the INSERT's source relation after both sessions have checked
	// the request key. Different node rows cannot serialize these requests.
	a, b := raceIssuerRequests(t, ctx, db, "LOCK TABLE heads IN ACCESS EXCLUSIVE MODE", "INSERT INTO entries%", "b")
	if a.err != nil {
		a, b = b, a
	}
	if a.err != nil || !errors.Is(b.err, ErrConflict) || b.out != nil {
		t.Fatalf("responses %+v %+v", a, b)
	}
	var ok bool
	if err := db.QueryRowContext(ctx, `SELECT
       (SELECT sum(seq) FROM heads)=1 AND (SELECT count(*) FROM entries)=1 AND
       (SELECT count(*) FROM outcomes)=1 AND (SELECT count(*) FROM audit_probe)=1 AND
       EXISTS(SELECT FROM entries WHERE response=$1 AND response=convert_to(CASE node_id WHEN 'a' THEN 'first' ELSE 'second' END,'UTF8'))`, a.out).Scan(&ok); err != nil || !ok {
		t.Fatalf("single committed winner=%v err=%v", ok, err)
	}
}

func TestUpgradeIssuerStorageConcurrentRetry(t *testing.T) {
	ctx, db := issuerScratch(t)
	a, b := raceIssuerRequests(t, ctx, db, "SELECT id FROM nodes WHERE id='a' FOR UPDATE", "SELECT id FROM nodes%", "a")
	if a.err != nil || b.err != nil || !bytes.Equal(a.out, b.out) || (string(a.out) != "first" && string(a.out) != "second") {
		t.Fatalf("responses %+v %+v", a, b)
	}
	var ok bool
	if err := db.QueryRowContext(ctx, `SELECT seq=1 AND (SELECT count(*) FROM audit_probe)=1 FROM heads WHERE node_id='a'`).Scan(&ok); err != nil || !ok {
		t.Fatalf("single append=%v err=%v", ok, err)
	}
}

func TestUpgradeIssuerStorageVoidedReport(t *testing.T) {
	ctx, db := issuerScratch(t)
	if _, err := issuerAppend(ctx, db, "a", "key", "g1", []byte("opaque"), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `WITH changed AS (UPDATE node_capacities SET maintenance=false WHERE node_id='a' RETURNING node_id AS id),
 marked AS (UPDATE outcomes SET voided=true FROM changed WHERE node_id=id AND receipt IS NULL AND NOT voided RETURNING node_id,seq)
 INSERT INTO audit_probe SELECT node_id,seq,'node.upgrade.voided' FROM marked`); err != nil {
		t.Fatal(err)
	}
	report := `WITH marked AS (UPDATE outcomes SET receipt=$2 WHERE node_id=$1 AND seq=1 AND receipt IS NULL RETURNING node_id,seq)
 INSERT INTO audit_probe SELECT node_id,seq,'node.upgrade.reported' FROM marked`
	for _, step := range []struct {
		node, receipt string
		want          int64
	}{{"b", "other", 0}, {"a", "proof", 1}, {"a", "proof", 0}, {"a", "changed", 0}} {
		r, err := db.ExecContext(ctx, report, step.node, []byte(step.receipt))
		if err != nil {
			t.Fatal(err)
		}
		if n, err := r.RowsAffected(); err != nil || n != step.want {
			t.Fatalf("step %+v got %d err=%v", step, n, err)
		}
	}
	var ok bool
	if err := db.QueryRowContext(ctx, `SELECT voided AND receipt=convert_to('proof','UTF8') AND
 (SELECT count(*) FROM audit_probe)=3 FROM outcomes WHERE node_id='a' AND seq=1`).Scan(&ok); err != nil || !ok {
		t.Fatalf("voided evidence=%v err=%v", ok, err)
	}
}
