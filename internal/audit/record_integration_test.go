//go:build integration

package audit

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func fixture(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("disposable PostgreSQL required")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid database configuration")
	}
	adminDB := stdlib.OpenDB(*cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	var b [8]byte
	_, _ = rand.Read(b[:])
	schema := "audit_test_" + hex.EncodeToString(b[:])
	if _, err = adminDB.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	cfg = cfg.Copy()
	cfg.RuntimeParams["search_path"] = schema
	cfg.RuntimeParams["application_name"] = schema
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(64)
	t.Cleanup(func() {
		db.Close()
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, e := adminDB.ExecContext(clean, "DROP SCHEMA "+schema+" CASCADE"); e != nil {
			t.Error(e)
		}
		adminDB.Close()
		cancel()
	})
	if err = migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `CREATE TABLE audited_action(id int PRIMARY KEY, n int NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	return db, ctx
}

func revokeEvent(i int) Event {
	return Admin(fmt.Sprintf("user-%d", i), "node.revoke", OutcomeSucceeded).Target("", fmt.Sprintf("node-%d", i)).With("previous_state", "Validating")
}

func head(t *testing.T, ctx context.Context, db *sql.DB) (int64, []byte) {
	t.Helper()
	var seq int64
	var hash []byte
	if err := db.QueryRowContext(ctx, `SELECT seq,row_hash FROM audit_chain_head`).Scan(&seq, &hash); err != nil {
		t.Fatal(err)
	}
	return seq, hash
}

func count(t *testing.T, ctx context.Context, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func record(t *testing.T, ctx context.Context, db *sql.DB, r Recorder, id int, events ...Event) error {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `INSERT INTO audited_action(id) VALUES($1)`, id); err != nil {
		return err
	}
	return r.RecordAndCommit(ctx, tx, events...)
}

func verify(t *testing.T, ctx context.Context, db *sql.DB) Receipt {
	t.Helper()
	r, err := VerifyDatabase(ctx, db, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRecordAndCommitChainVerifies(t *testing.T) {
	db, ctx := fixture(t)
	if seq, hash := head(t, ctx, db); seq != 0 || hex.EncodeToString(hash) != hex.EncodeToString(make([]byte, 32)) {
		t.Fatal("genesis head", seq, hash)
	}
	if r := verify(t, ctx, db); r.Result != ResultPassUnanchoredTail || r.Events != 0 {
		t.Fatal("empty chain", r)
	}
	for i := 1; i <= 5; i++ {
		if err := record(t, ctx, db, Recorder{}, i, revokeEvent(i)); err != nil {
			t.Fatal(err)
		}
	}
	// Two events of one action share one head acquisition.
	if err := record(t, ctx, db, Recorder{}, 6, revokeEvent(6), User("user-6", "auth.logout", OutcomeSucceeded).Target("", "session-6")); err != nil {
		t.Fatal(err)
	}
	r := verify(t, ctx, db)
	if r.Result != ResultPassUnanchoredTail || r.Events != 7 || r.LastSeq != 7 || r.HeadSeq != 7 || !r.WriterRole {
		t.Fatalf("%+v", r)
	}
	// The fixture role is the table owner and a superuser: refused unless
	// the caller accepts a writer role.
	if _, err := VerifyDatabase(ctx, db, 1, false); !errors.Is(err, ErrWriterRole) {
		t.Fatal("writer role accepted", err)
	}
	var actor, reason, details, target string
	var admin bool
	if err := db.QueryRowContext(ctx, `SELECT actor_id,platform_admin,reason_code,details::text,target_kind FROM audit_events WHERE seq=3`).Scan(&actor, &admin, &reason, &details, &target); err != nil {
		t.Fatal(err)
	}
	if actor != "user-3" || !admin || reason != "" || details != `{"previous_state": "Validating"}` || target != "node" {
		t.Fatal(actor, admin, reason, details, target)
	}
}

// Fifty concurrent audited actions, some with two events, produce a
// contiguous, verifiable chain and no lost or duplicated event.
func TestConcurrentRecordAndCommit(t *testing.T) {
	db, ctx := fixture(t)
	const writers = 50
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 1; i <= writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			events := []Event{revokeEvent(i)}
			if i%3 == 0 {
				events = append(events, User(fmt.Sprintf("user-%d", i), "auth.logout", OutcomeSucceeded).Target("", "s"))
			}
			errs <- record(t, ctx, db, Recorder{LockTimeout: 30 * time.Second}, i, events...)
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	want := writers + writers/3
	if n := count(t, ctx, db, `SELECT count(*) FROM audit_events`); n != want {
		t.Fatal("events", n)
	}
	if n := count(t, ctx, db, `SELECT count(*) FROM audited_action`); n != writers {
		t.Fatal("actions", n)
	}
	if n := count(t, ctx, db, `SELECT count(*) FROM audit_events WHERE seq BETWEEN 1 AND $1`, want); n != want {
		t.Fatal("seq not contiguous", n)
	}
	r := verify(t, ctx, db)
	if r.Result != ResultPassUnanchoredTail || r.Events != int64(want) || r.HeadSeq != int64(want) {
		t.Fatalf("%+v %+v", r, r.Failure)
	}
}

// An action and its events commit or roll back together.
func TestRecordAndCommitAtomicWithAction(t *testing.T) {
	db, ctx := fixture(t)
	if err := record(t, ctx, db, Recorder{}, 1, revokeEvent(1)); err != nil {
		t.Fatal(err)
	}
	// A refused event rolls the action back.
	if err := record(t, ctx, db, Recorder{}, 2, revokeEvent(2).With("comment", "x")); !errors.Is(err, ErrInvalidEvent) {
		t.Fatal(err)
	}
	// A later event in the same call refused: nothing of the action lands.
	if err := record(t, ctx, db, Recorder{}, 3, revokeEvent(3), User("u", "auth.logout", OutcomeAccepted).Target("", "s")); !errors.Is(err, ErrInvalidEvent) {
		t.Fatal(err)
	}
	// An action that fails at the database after its events were inserted
	// (here: the action row duplicates one that exists) leaves no event.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `CREATE TEMP TABLE late(x int PRIMARY KEY DEFERRABLE INITIALLY DEFERRED) ON COMMIT DROP`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO late VALUES(1),(1)`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audited_action(id) VALUES(4)`); err != nil {
		t.Fatal(err)
	}
	if err = RecordAndCommit(ctx, tx, revokeEvent(4)); err == nil {
		t.Fatal("deferred violation committed")
	}
	// An action rolled back before recording writes nothing.
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audited_action(id) VALUES(5)`); err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback()
	if n := count(t, ctx, db, `SELECT count(*) FROM audited_action`); n != 1 {
		t.Fatal("actions", n)
	}
	if seq, _ := head(t, ctx, db); seq != 1 || count(t, ctx, db, `SELECT count(*) FROM audit_events`) != 1 {
		t.Fatal("head moved", seq)
	}
	if r := verify(t, ctx, db); r.Result != ResultPassUnanchoredTail {
		t.Fatal(r)
	}
}

func TestRecordAndCommitRefusesIsolationAndSecondAcquisition(t *testing.T) {
	db, ctx := fixture(t)
	for _, level := range []sql.IsolationLevel{sql.LevelRepeatableRead, sql.LevelSerializable} {
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: level})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO audited_action(id) VALUES(1)`); err != nil {
			t.Fatal(err)
		}
		if err = RecordAndCommit(ctx, tx, revokeEvent(1)); !errors.Is(err, ErrIsolation) {
			t.Fatal(level, err)
		}
		if err = tx.Commit(); !errors.Is(err, sql.ErrTxDone) {
			t.Fatal("transaction left open after refusal", err)
		}
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = RecordAndCommit(ctx, tx, revokeEvent(1)); err != nil {
		t.Fatal(err)
	}
	if err = RecordAndCommit(ctx, tx, revokeEvent(2)); err == nil {
		t.Fatal("second acquisition after commit accepted")
	}
	// A transaction that already took the head (an append path that did not
	// commit) is refused.
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `SELECT set_config('agents_cloud.audit_head','held',true)`); err != nil {
		t.Fatal(err)
	}
	if err = RecordAndCommit(ctx, tx, revokeEvent(3)); !errors.Is(err, ErrHeadHeld) {
		t.Fatal(err)
	}
	if n := count(t, ctx, db, `SELECT count(*) FROM audit_events`); n != 1 || count(t, ctx, db, `SELECT count(*) FROM audited_action`) != 0 {
		t.Fatal("events", n)
	}
}

// A held head makes a waiting action fail with ErrHeadBusy after the lock
// timeout, and the action rolls back. Without a configured timeout the
// waiter waits until the holder commits.
func TestRecordAndCommitHeadBusy(t *testing.T) {
	db, ctx := fixture(t)
	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = holder.ExecContext(ctx, `SELECT 1 FROM audit_chain_head FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err = record(t, ctx, db, Recorder{LockTimeout: 300 * time.Millisecond}, 1, revokeEvent(1)); !errors.Is(err, ErrHeadBusy) {
		t.Fatal(err)
	}
	if waited := time.Since(start); waited < 250*time.Millisecond || waited > 10*time.Second {
		t.Fatal("waited", waited)
	}
	done := make(chan error, 1)
	go func() { done <- record(t, ctx, db, Recorder{}, 2, revokeEvent(2)) }()
	select {
	case err = <-done:
		t.Fatal("unbounded waiter returned while the head was held", err)
	case <-time.After(700 * time.Millisecond):
	}
	if err = holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if n := count(t, ctx, db, `SELECT count(*) FROM audited_action`); n != 1 {
		t.Fatal("busy action committed", n)
	}
	// The lock timeout is transaction-local: it does not outlive the action.
	var lt string
	if err = db.QueryRowContext(ctx, `SHOW lock_timeout`).Scan(&lt); err != nil || lt != "0" {
		t.Fatal("lock_timeout leaked", lt, err)
	}
}

// Deferred constraints are checked before the head is taken. Otherwise a
// transaction holding the head could wait at commit on a row lock held by a
// transaction that waits on the head: a deadlock.
func TestRecordAndCommitChecksDeferredConstraintsBeforeHead(t *testing.T) {
	db, ctx := fixture(t)
	for _, stmt := range []string{`CREATE TABLE parent(id int PRIMARY KEY)`, `CREATE TABLE child(id int PRIMARY KEY, parent int REFERENCES parent DEFERRABLE INITIALLY DEFERRED)`, `INSERT INTO parent VALUES(1)`} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	b, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Rollback()
	if _, err = b.ExecContext(ctx, `SELECT 1 FROM parent WHERE id=1 FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	a, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Rollback()
	if _, err = a.ExecContext(ctx, `INSERT INTO child VALUES(1,1)`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- RecordAndCommit(ctx, a, revokeEvent(1)) }()
	// a now waits on parent's row lock before it takes the head.
	deadline := time.Now().Add(10 * time.Second)
	for count(t, ctx, db, `SELECT count(*) FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND wait_event_type='Lock'`) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("a never waited")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err = RecordAndCommit(ctx, b, revokeEvent(2)); err != nil {
		t.Fatal("holder of the row lock could not append", err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if r := verify(t, ctx, db); r.Result != ResultPassUnanchoredTail || r.Events != 2 {
		t.Fatal(r)
	}
}

func TestAuditTablesRefuseChanges(t *testing.T) {
	db, ctx := fixture(t)
	for i := 1; i <= 3; i++ {
		if err := record(t, ctx, db, Recorder{}, i, revokeEvent(i)); err != nil {
			t.Fatal(err)
		}
	}
	for _, stmt := range []string{
		`UPDATE audit_events SET actor_id='x' WHERE seq=2`,
		`DELETE FROM audit_events WHERE seq=3`,
		`TRUNCATE audit_events`,
		`DELETE FROM audit_chain_head`,
		`TRUNCATE audit_chain_head`,
		`UPDATE audit_chain_head SET seq=2,row_hash=(SELECT row_hash FROM audit_events WHERE seq=2)`,
		`UPDATE audit_chain_head SET seq=4,row_hash=row_hash`,
		`UPDATE audit_chain_head SET row_hash=row_hash`, // never rewritten in place
		`INSERT INTO audit_chain_head VALUES(true,0,decode(repeat('00',32),'hex'))`,
		`INSERT INTO audit_events SELECT 5,repeat('e',32),schema,occurred_at,actor_kind,actor_id,authn_method,auth_session_id,node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,target_kind,target_id,operation_id,request_id,details,row_hash,sha256(row_hash) FROM audit_events WHERE seq=3`,
		`INSERT INTO audit_events SELECT 4,repeat('e',32),schema,occurred_at,actor_kind,actor_id,authn_method,auth_session_id,node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,target_kind,target_id,operation_id,request_id,details,prev_hash,sha256(row_hash) FROM audit_events WHERE seq=3`,
	} {
		if _, err := db.ExecContext(ctx, stmt); err == nil {
			t.Fatal("accepted", stmt)
		}
	}
	// An insert that extends the chain is accepted by the triggers (they
	// check linkage, not hashes), and the verifier then reports it.
	if _, err := db.ExecContext(ctx, `INSERT INTO audit_events SELECT 4,repeat('e',32),schema,occurred_at,actor_kind,'forged',authn_method,auth_session_id,node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,target_kind,target_id,operation_id,request_id,details,row_hash,sha256(row_hash) FROM audit_events WHERE seq=3`); err != nil {
		t.Fatal(err)
	}
	if r := verify(t, ctx, db); r.Result != ResultFail || r.Failure.Kind != KindHashMismatch || r.Failure.Seq != 4 {
		t.Fatal(r)
	}
	if r := verify(t, ctx, db); r.Events != 4 {
		t.Fatal(r)
	}
	// The head moves only onto the newest event: with seq 5 appended past
	// it, moving the head to seq 4 is refused, and moving it to 5 is not.
	if _, err := db.ExecContext(ctx, `INSERT INTO audit_events SELECT 5,repeat('d',32),schema,occurred_at,actor_kind,actor_id,authn_method,auth_session_id,node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,target_kind,target_id,operation_id,request_id,details,row_hash,sha256(sha256(row_hash)) FROM audit_events WHERE seq=4`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE audit_chain_head SET seq=4,row_hash=(SELECT row_hash FROM audit_events WHERE seq=4)`); err == nil {
		t.Fatal("head moved behind the newest event")
	}
	if _, err := db.ExecContext(ctx, `UPDATE audit_chain_head SET seq=5,row_hash=(SELECT row_hash FROM audit_events WHERE seq=5)`); err != nil {
		t.Fatal(err)
	}
}

// Tampering by the table owner, with the triggers disabled, is reported by
// the verifier with the first affected seq.
func TestVerifyDetectsDatabaseTampering(t *testing.T) {
	for name, c := range map[string]struct {
		stmts []string
		seq   int64
		kind  string
	}{
		"update one details byte":  {[]string{`UPDATE audit_events SET details='{"previous_state":"Validatinh"}' WHERE seq=5`}, 5, KindHashMismatch},
		"update actor":             {[]string{`UPDATE audit_events SET actor_id='someone-else' WHERE seq=2`}, 2, KindHashMismatch},
		"delete middle row":        {[]string{`DELETE FROM audit_events WHERE seq=4`}, 4, KindSeqGap},
		"reorder two rows":         {[]string{`UPDATE audit_events SET seq=seq+100 WHERE seq IN (6,7)`, `UPDATE audit_events SET seq=113-seq WHERE seq IN (106,107)`}, 6, KindChainBreak},
		"insert forged row":        {[]string{`UPDATE audit_events SET seq=seq+100 WHERE seq>=5`, `UPDATE audit_events SET seq=seq-99 WHERE seq>=105`, `INSERT INTO audit_events SELECT 5,repeat('f',32),schema,occurred_at,actor_kind,'forged',authn_method,auth_session_id,node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,target_kind,target_id,operation_id,request_id,details,row_hash,sha256(row_hash) FROM audit_events WHERE seq=4`}, 5, KindHashMismatch},
		"truncate tail, head kept": {[]string{`DELETE FROM audit_events WHERE seq>8`}, 9, KindHeadMismatch},
		"append forged row":        {[]string{`INSERT INTO audit_events SELECT 11,repeat('f',32),schema,occurred_at,actor_kind,actor_id,authn_method,auth_session_id,node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,target_kind,target_id,operation_id,request_id,details,row_hash,sha256(row_hash) FROM audit_events WHERE seq=10`}, 11, KindHashMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			db, ctx := fixture(t)
			for i := 1; i <= 10; i++ {
				if err := record(t, ctx, db, Recorder{}, i, revokeEvent(i)); err != nil {
					t.Fatal(err)
				}
			}
			conn, err := db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err = conn.ExecContext(ctx, `SET session_replication_role = replica`); err != nil {
				t.Fatal(err)
			}
			for _, stmt := range c.stmts {
				if _, err = conn.ExecContext(ctx, stmt); err != nil {
					t.Fatal(stmt, err)
				}
			}
			r := verify(t, ctx, db)
			if r.Result != ResultFail || r.Failure == nil || r.Failure.Seq != c.seq || r.Failure.Kind != c.kind {
				t.Fatalf("%+v %+v", r, r.Failure)
			}
		})
	}
}

// The documented S1 limits: without the per-row MAC (Q1) and exported
// anchors (Q2), a writer who deletes the tail and resets the head, or who
// re-hashes every row after an edit, is not detected. This test pins the
// limit so that the receipt's limits stay true.
func TestVerifyDocumentedLimits(t *testing.T) {
	db, ctx := fixture(t)
	for i := 1; i <= 6; i++ {
		if err := record(t, ctx, db, Recorder{}, i, revokeEvent(i)); err != nil {
			t.Fatal(err)
		}
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, `SET session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.ExecContext(ctx, `DELETE FROM audit_events WHERE seq>4`); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.ExecContext(ctx, `UPDATE audit_chain_head SET seq=4,row_hash=(SELECT row_hash FROM audit_events WHERE seq=4)`); err != nil {
		t.Fatal(err)
	}
	r := verify(t, ctx, db)
	if r.Result != ResultPassUnanchoredTail || r.LastSeq != 4 || len(r.Limits) != 2 || r.MAC != "unchecked" || r.Anchor != "none" || r.LastAnchoredSeq != 0 {
		t.Fatalf("%+v", r)
	}
	// The CP keeps chaining from the reset head.
	if err = record(t, ctx, db, Recorder{}, 7, revokeEvent(7)); err != nil {
		t.Fatal(err)
	}
	if r = verify(t, ctx, db); r.Result != ResultPassUnanchoredTail || r.LastSeq != 5 {
		t.Fatalf("%+v", r)
	}
}

// A role with SELECT only on the audit tables is a reader: it verifies
// without allowWriter and the receipt says writer_role false. A role
// granted any write privilege on either table is refused (SEC-07 review).
func TestVerifyReadOnlyRole(t *testing.T) {
	db, ctx := fixture(t)
	for i := 1; i <= 3; i++ {
		if err := record(t, ctx, db, Recorder{}, i, revokeEvent(i)); err != nil {
			t.Fatal(err)
		}
	}
	var schema string
	if err := db.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	role, password := "audit_reader_"+hex.EncodeToString(b[:]), hex.EncodeToString(b[:])+"pw"
	for _, stmt := range []string{
		`CREATE ROLE ` + role + ` LOGIN PASSWORD '` + password + `'`,
		`GRANT USAGE ON SCHEMA ` + schema + ` TO ` + role,
		`GRANT SELECT ON audit_events, audit_chain_head TO ` + role,
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_, _ = db.ExecContext(clean, `DROP OWNED BY `+role)
		_, _ = db.ExecContext(clean, `DROP ROLE `+role)
	})
	cfg, err := pgx.ParseConfig(os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.User, cfg.Password = role, password
	cfg.RuntimeParams["search_path"] = schema
	reader := stdlib.OpenDB(*cfg)
	defer reader.Close()
	r, err := VerifyDatabase(ctx, reader, 1, false)
	if err != nil || r.Result != ResultPassUnanchoredTail || r.WriterRole || r.Events != 3 {
		t.Fatalf("%+v %v", r, err)
	}
	// Nothing at or after from-seq: an error, not a failed chain.
	_, err = VerifyDatabase(ctx, reader, 9, false)
	var beyond *FromSeqBeyondHeadError
	if !errors.Is(err, ErrFromSeqBeyondHead) || !errors.As(err, &beyond) || beyond.FromSeq != 9 || beyond.HeadSeq != 3 {
		t.Fatal(err)
	}
	if r, err = VerifyDatabase(ctx, reader, 4, false); err != nil || r.Result != ResultPassUnanchoredTail || r.Events != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	for _, privilege := range []string{"INSERT", "UPDATE", "DELETE", "TRUNCATE"} {
		for _, table := range []string{"audit_events", "audit_chain_head"} {
			if _, err = db.ExecContext(ctx, `GRANT `+privilege+` ON `+table+` TO `+role); err != nil {
				t.Fatal(err)
			}
			if _, err = VerifyDatabase(ctx, reader, 1, false); !errors.Is(err, ErrWriterRole) {
				t.Fatal(privilege, table, err)
			}
			if _, err = db.ExecContext(ctx, `REVOKE `+privilege+` ON `+table+` FROM `+role); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Membership of the table owner without INHERIT carries no table
	// privilege, but SET ROLE to the owner can disable the triggers: refused.
	var owner string
	if err = db.QueryRowContext(ctx, `SELECT relowner::regrole::text FROM pg_class WHERE oid='audit_events'::regclass`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `GRANT `+owner+` TO `+role+` WITH INHERIT FALSE, SET TRUE`); err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyDatabase(ctx, reader, 1, false); !errors.Is(err, ErrWriterRole) {
		t.Fatal("owner member", err)
	}
	if _, err = db.ExecContext(ctx, `REVOKE `+owner+` FROM `+role); err != nil {
		t.Fatal(err)
	}
	if r, err = VerifyDatabase(ctx, reader, 1, false); err != nil || r.WriterRole {
		t.Fatalf("%+v %v", r, err)
	}
	// Rows past a head moved back are still verified: from-seq beyond the
	// head is not an error when there is a row to read.
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, stmt := range []string{`SET session_replication_role = replica`, `UPDATE audit_chain_head SET seq=1,row_hash=(SELECT row_hash FROM audit_events WHERE seq=1)`} {
		if _, err = conn.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if r, err = VerifyDatabase(ctx, reader, 3, false); err != nil || r.Result != ResultFail || r.Failure.Kind != KindHeadMismatch {
		t.Fatalf("%+v %v", r, err)
	}
}
