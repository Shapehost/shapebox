//go:build integration

package migrations

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// md5sum is PostgreSQL's md5() of s, the seed's row IDs.
func md5sum(s string) [16]byte { return md5.Sum([]byte(s)) }

func constraintNamed(e error, name string) bool {
	var pg *pgconn.PgError
	return errors.As(e, &pg) && pg.ConstraintName == name
}

// Migration 0071 (docs/qualification-anchor-retention.md §2.2, §2.5, §5 items
// 3 and 5): the anchor ledger, retirement_key on tombstones, the replaced
// delete trigger and the ledger guards.

const anchorTestNode = `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,last_sequence,capabilities) VALUES('existing','lab','1',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour',7,'{"os":"linux"}')`

// seedAnchorHistory inserts n accepted rows for node 'existing', each of its
// own generation and host_generation (so every row is an anchor), issued
// 867 s apart and ending two days ago, plus the current row.
func seedAnchorHistory(t *testing.T, ctx context.Context, db *sql.DB, n int) {
	t.Helper()
	for _, q := range []string{
		anchorTestNode,
		fmt.Sprintf(`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until)
 SELECT md5('id'||i),'existing',md5('key'||i),1,encode(sha256(convert_to('g'||i,'UTF8')),'hex'),t,t+interval '5 minutes',md5('r'||i)||md5('s'||i),jsonb_build_object('host_generation',jsonb_build_object('boot_id','b'||(i/100),'cgroup_inode',i)),t+interval '16 seconds',t+interval '15 minutes 16 seconds'
 FROM generate_series(1,%d) i, LATERAL (SELECT clock_timestamp()-interval '2 days'-(%d-i)*interval '867 seconds' AS t) x`, n, n),
		`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,receipt,accepted_at,valid_until) VALUES(md5('current'),'existing',md5('current-key'),2,repeat('c',64),repeat('c',64),'{"host_generation":{"boot_id":"now"}}',clock_timestamp(),clock_timestamp()+interval '15 minutes')`,
		`UPDATE nodes SET qualification_epoch=2,reported_generation=repeat('c',64),qualification_id=md5('current'),qualification_valid_until=clock_timestamp()+interval '15 minutes' WHERE id='existing'`,
	} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatal(e)
		}
	}
}

// compactSQL copies one row into the ledger and moves it into its tombstone,
// as the prune does.
const compactLedgerSQL = `INSERT INTO node_qualification_anchors(node_id,generation_sha256,host_generation,challenge_id,receipt_sha256,accepted_at) SELECT node_id,generation_sha256,receipt->'host_generation',id,receipt_sha256,accepted_at FROM node_qualifications WHERE id=$1 ON CONFLICT (node_id,generation_sha256,host_generation_digest) DO NOTHING`
const compactTombstoneSQL = `WITH d AS (DELETE FROM node_qualifications WHERE id=$1 RETURNING *) INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,retirement_key) SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,retirement_key FROM d`

// TestQualificationAnchorUpgradeFrom70 applies 0071 on PostgreSQL 16 to a
// version-70 database (0069's tombstones, #640's 0070) whose node has 1,100 anchors (past the old cap; a
// generated digest column would make this migration fail with "generation
// expression is not immutable"). It adds no row and changes no row, the
// ledger starts empty, and the plan entry and SHA256 constant match the file.
// The new guards then hold on the upgraded data.
func TestQualificationAnchorUpgradeFrom70(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := apply(ctx, db, migrationPlan()[:70]); e != nil {
		t.Fatal(e)
	}
	var pgVersion int
	if e := db.QueryRowContext(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&pgVersion); e != nil || pgVersion < 160000 {
		t.Fatal("PostgreSQL 16 required", pgVersion, e)
	}
	seedAnchorHistory(t, ctx, db, 1100)
	// One superseded row moved into a tombstone under 0069's rules: a
	// version-69 tombstone has no retirement_key.
	for _, q := range []string{
		`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until) SELECT md5('old'),'existing',md5('old-key'),1,generation_sha256,issued_at-interval '1 hour',expires_at-interval '1 hour',repeat('f',64),receipt,accepted_at-interval '1 hour',valid_until-interval '1 hour' FROM node_qualifications WHERE id=md5('id1')`,
	} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatal(e)
		}
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, `WITH d AS (DELETE FROM node_qualifications WHERE id=md5('old') RETURNING *) INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until) SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until FROM d`); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal("0069 prune of a superseded row", e)
	}
	snapshot := func() string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT (SELECT jsonb_agg(to_jsonb(q) ORDER BY q.id)::text FROM node_qualifications q)||(SELECT jsonb_agg(to_jsonb(t) - 'retirement_key' ORDER BY t.id)::text FROM node_qualification_tombstones t)||(SELECT (jsonb_build_object('upgrade_heartbeat',NULL) || to_jsonb(n))::text FROM nodes n WHERE id='existing')`).Scan(&out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	before := snapshot()
	if e = apply(ctx, db, migrationPlan()[:71]); e != nil {
		t.Fatal("apply 0071", e)
	}
	if after := snapshot(); after != before {
		t.Fatal("upgrade changed qualification history")
	}
	var ledger, keyed int
	var generated, version, checksum string
	if e = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM node_qualification_anchors),(SELECT count(*) FROM node_qualification_tombstones WHERE retirement_key IS NOT NULL),(SELECT attgenerated::text FROM pg_attribute WHERE attrelid='node_qualification_anchors'::regclass AND attname='host_generation_digest'),(SELECT max(version)::text FROM schema_migrations),(SELECT sha256 FROM schema_migrations WHERE version=71)`).Scan(&ledger, &keyed, &generated, &version, &checksum); e != nil {
		t.Fatal(e)
	}
	if ledger != 0 || keyed != 0 || generated != "" || version != "71" || checksum != Version71SHA256 {
		t.Fatal("upgraded schema", ledger, keyed, generated, version, checksum)
	}
	plan := migrationPlan()
	if last := plan[70]; last.version != 71 || last.name != "qualification_anchor_retention" || last.checksum != Version71SHA256 || fmt.Sprintf("%x", sha256.Sum256([]byte(qualificationAnchorRetentionSQL))) != Version71SHA256 || plan[68].checksum != Version69SHA256 || plan[69].checksum != Version70SHA256 {
		t.Fatal("plan entry or SHA256 constant does not match 0071")
	}
	if e = Apply(ctx, db); e != nil {
		t.Fatal("upgrade replay", e)
	}
	// The upgraded anchors compact 64 at a time, as the first challenge
	// does: the trigger sets the digest from the stored host_generation.
	tx, e = db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	for i := 1; i <= 64; i++ {
		id := fmt.Sprintf("%x", md5sum(fmt.Sprintf("id%d", i)))
		if _, e = tx.ExecContext(ctx, compactLedgerSQL, id); e != nil {
			t.Fatal(e)
		}
		if _, e = tx.ExecContext(ctx, compactTombstoneSQL, id); e != nil {
			t.Fatal(e)
		}
	}
	if e = tx.Commit(); e != nil {
		t.Fatal("compaction of upgraded anchors", e)
	}
	var mismatched int
	if e = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM node_qualification_anchors WHERE host_generation_digest<>encode(sha256(convert_to(host_generation::text,'UTF8')),'hex'))+(SELECT 64-count(*) FROM node_qualification_anchors)`).Scan(&mismatched); e != nil || mismatched != 0 {
		t.Fatal("ledger digests", mismatched, e)
	}
	// An upgraded anchor still cannot leave without its ledger row.
	tx, e = db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, compactTombstoneSQL, fmt.Sprintf("%x", md5sum("id65"))); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); !constraintNamed(e, "node_qualification_tombstone_required") {
		t.Fatal("upgraded anchor removed without its ledger row", e)
	}
}

// TestQualificationAnchorLedgerGuards is §5 item 5: every 0071 guard, each
// refusing with its own constraint name.
func TestQualificationAnchorLedgerGuards(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	seedAnchorHistory(t, ctx, db, 100)
	id := func(i int) string { return fmt.Sprintf("%x", md5sum(fmt.Sprintf("id%d", i))) }
	// inTx runs statements in one transaction, then forces the deferred
	// checks; it returns the first error.
	inTx := func(stmts ...func(tx *sql.Tx) error) error {
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		for _, s := range stmts {
			if e = s(tx); e != nil {
				return e
			}
		}
		if _, e = tx.ExecContext(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); e != nil {
			return e
		}
		return tx.Commit()
	}
	exec := func(q string, args ...any) func(*sql.Tx) error {
		return func(tx *sql.Tx) error {
			_, e := tx.ExecContext(ctx, q, args...)
			return e
		}
	}
	ledgerInsert := `INSERT INTO node_qualification_anchors(node_id,generation_sha256,host_generation,challenge_id,receipt_sha256,accepted_at,host_generation_digest) SELECT node_id,%s,%s,id,%s,%s,%s FROM node_qualifications WHERE id=$1`
	ledger := func(generation, hg, receipt, accepted, digest string) string {
		return fmt.Sprintf(ledgerInsert, generation, hg, receipt, accepted, digest)
	}
	exact := ledger("generation_sha256", "receipt->'host_generation'", "receipt_sha256", "accepted_at", "NULL")
	// retired inserts name, a retired anchor of its own pair (id(4)'s row
	// under a new generation), retired days ago. It is built retired: 0072
	// refuses a back-dated retirement by UPDATE.
	rid := func(name string) string { return fmt.Sprintf("%x", md5sum(name)) }
	retired := func(name string, days int) func(*sql.Tx) error {
		return exec(fmt.Sprintf(`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until,retired_at,retirement_key) SELECT md5('%[1]s'),node_id,md5('%[1]s-key'),epoch,encode(sha256(convert_to('%[1]s','UTF8')),'hex'),issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until,clock_timestamp()-interval '%[2]d days',repeat('1',32) FROM node_qualifications WHERE id=$1`, name, days), id(4))
	}
	for name, tc := range map[string]struct {
		stmts      []func(*sql.Tx) error
		constraint string
	}{
		"anchor_without_ledger_row":    {[]func(*sql.Tx) error{exec(compactTombstoneSQL, id(1))}, "node_qualification_tombstone_required"},
		"ledger_without_live_source":   {[]func(*sql.Tx) error{exec(`INSERT INTO node_qualification_anchors(node_id,generation_sha256,host_generation,challenge_id,receipt_sha256,accepted_at) VALUES('existing',repeat('a',64),'{"boot_id":"x"}',repeat('a',32),repeat('a',64),clock_timestamp())`)}, "node_qualification_anchor_source"},
		"ledger_other_host_generation": {[]func(*sql.Tx) error{exec(ledger("generation_sha256", `'{"boot_id":"other"}'::jsonb`, "receipt_sha256", "accepted_at", "NULL"), id(2))}, "node_qualification_anchor_source"},
		"ledger_other_generation":      {[]func(*sql.Tx) error{exec(ledger("repeat('0',64)", "receipt->'host_generation'", "receipt_sha256", "accepted_at", "NULL"), id(2))}, "node_qualification_anchor_source"},
		"ledger_other_receipt":         {[]func(*sql.Tx) error{exec(ledger("generation_sha256", "receipt->'host_generation'", "repeat('0',64)", "accepted_at", "NULL"), id(2))}, "node_qualification_anchor_source"},
		"ledger_other_accepted_at":     {[]func(*sql.Tx) error{exec(ledger("generation_sha256", "receipt->'host_generation'", "receipt_sha256", "accepted_at+interval '1 second'", "NULL"), id(2))}, "node_qualification_anchor_source"},
		"ledger_unaccepted_source": {[]func(*sql.Tx) error{
			exec(`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,receipt) VALUES(md5('pending'),'existing',md5('pending-key'),2,repeat('c',64),NULL)`),
			exec(`INSERT INTO node_qualification_anchors(node_id,generation_sha256,host_generation,challenge_id,receipt_sha256,accepted_at) VALUES('existing',repeat('c',64),'{"boot_id":"now"}',md5('pending'),repeat('c',64),clock_timestamp())`),
		}, "node_qualification_anchor_source"},
		"ledger_wrong_digest":       {[]func(*sql.Tx) error{exec(ledger("generation_sha256", "receipt->'host_generation'", "receipt_sha256", "accepted_at", "repeat('0',64)"), id(2))}, "node_qualification_anchor_digest"},
		"ledger_source_not_removed": {[]func(*sql.Tx) error{exec(exact, id(3))}, "node_qualification_anchor_tombstone"},
		"ledger_source_not_removed_forged_tombstone": {[]func(*sql.Tx) error{
			exec(exact, id(3)),
			exec(`INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until) SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until FROM node_qualifications WHERE id=$1`, id(3)),
		}, "node_qualification_anchor_removed"},
		"retired_under_7_days": {[]func(*sql.Tx) error{
			retired("retired6", 6),
			exec(compactLedgerSQL, rid("retired6")),
			exec(compactTombstoneSQL, rid("retired6")),
		}, "node_qualification_tombstone_required"},
		"retired_tombstone_without_key": {[]func(*sql.Tx) error{
			retired("retired8", 8),
			exec(compactLedgerSQL, rid("retired8")),
			exec(`WITH d AS (DELETE FROM node_qualifications WHERE id=$1 RETURNING *) INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at) SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at FROM d`, rid("retired8")),
		}, "node_qualification_tombstone_retirement_pair"},
		"retired_tombstone_other_key": {[]func(*sql.Tx) error{
			retired("retired8", 8),
			exec(compactLedgerSQL, rid("retired8")),
			exec(`WITH d AS (DELETE FROM node_qualifications WHERE id=$1 RETURNING *) INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,retirement_key) SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,repeat('2',32) FROM d`, rid("retired8")),
		}, "node_qualification_tombstone_required"},
	} {
		t.Run(name, func(t *testing.T) {
			if e := inTx(tc.stmts...); !constraintNamed(e, tc.constraint) {
				t.Fatalf("want %s, got %v", tc.constraint, e)
			}
		})
	}
	// The allowed moves: a retired anchor over 7 days old with its exact
	// tombstone and ledger row, and an anchor whose pair is already in the
	// ledger under an earlier challenge and a jsonb-equal respelling (A -> B
	// -> A): the delete trigger matches the pair by jsonb equality, never by
	// digest or challenge ID.
	if e := inTx(
		retired("retired8", 8),
		exec(compactLedgerSQL, rid("retired8")),
		exec(compactTombstoneSQL, rid("retired8")),
	); e != nil {
		t.Fatal("retired anchor over 7 days old refused", e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until) SELECT md5('again'),node_id,md5('again-key'),epoch,generation_sha256,issued_at+interval '1 hour',expires_at+interval '1 hour',repeat('9',64),jsonb_set(receipt,'{host_generation,cgroup_inode}','6.0'::jsonb),accepted_at+interval '1 hour',valid_until+interval '1 hour' FROM node_qualifications WHERE id=$1`, id(6)); e != nil {
		t.Fatal(e)
	}
	// id(6) is superseded by md5('again') (jsonb-equal pair); compact the
	// newer one first with its respelled host_generation...
	if e := inTx(exec(compactLedgerSQL, fmt.Sprintf("%x", md5sum("again"))), exec(compactTombstoneSQL, fmt.Sprintf("%x", md5sum("again")))); e != nil {
		t.Fatal("respelled anchor compaction", e)
	}
	// ...then id(6), now the pair's anchor, leaves with no ledger insert of
	// its own: its pair is in the ledger under another challenge and another
	// digest, and the delete trigger matches it by jsonb equality.
	if e := inTx(exec(compactTombstoneSQL, id(6))); e != nil {
		t.Fatal("anchor with its pair in the ledger under another challenge and spelling refused", e)
	}
	// Immutability and TRUNCATE, directly and through every CASCADE path.
	// Since 0081 and 0082 a CASCADE from qualifications or nodes also reaches
	// the publication credential holders and retained checkpoint history,
	// whose guards may refuse first. Each guard alone is proven by
	// TestQualificationAnchorGuardBypassAttempts
	// (truncate_cascade_each_guard_alone).
	for name, tc := range map[string]struct {
		q          string
		constraint []string
	}{
		"update":                          {`UPDATE node_qualification_anchors SET compacted_at=clock_timestamp()`, []string{"node_qualification_anchor_immutable"}},
		"delete":                          {`DELETE FROM node_qualification_anchors`, []string{"node_qualification_anchor_immutable"}},
		"truncate":                        {`TRUNCATE node_qualification_anchors`, []string{"node_qualification_anchor_immutable"}},
		"truncate_tombstones_cascade":     {`TRUNCATE node_qualification_tombstones CASCADE`, []string{"node_qualification_tombstone_immutable", "node_qualification_anchor_immutable"}},
		"truncate_qualifications_cascade": {`TRUNCATE node_qualifications CASCADE`, []string{"node_qualification_tombstone_immutable", "node_qualification_anchor_immutable", "retained_history_truncate", "snapshot_publication_credential_holders_kept"}},
		"truncate_nodes_cascade":          {`TRUNCATE nodes CASCADE`, []string{"node_qualification_tombstone_immutable", "node_qualification_anchor_immutable", "retained_history_truncate", "snapshot_publication_credential_holders_kept"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, e := db.ExecContext(ctx, tc.q)
			ok := false
			for _, c := range tc.constraint {
				ok = ok || constraintNamed(e, c)
			}
			if !ok {
				t.Fatalf("want %v, got %v", tc.constraint, e)
			}
		})
	}
	// Without CASCADE the FK graph refuses first.
	for _, q := range []string{`TRUNCATE node_qualifications`, `TRUNCATE nodes`, `TRUNCATE node_qualification_tombstones`} {
		if _, e := db.ExecContext(ctx, q); e == nil || !strings.Contains(e.Error(), "foreign key") && !constraintNamed(e, "node_qualification_tombstone_immutable") {
			t.Fatal("truncate without cascade", q, e)
		}
	}
	var ledgerRows, live int
	if e := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM node_qualification_anchors),(SELECT count(*) FROM node_qualifications)`).Scan(&ledgerRows, &live); e != nil || ledgerRows != 2 || live != 101-1 {
		t.Fatal("guards changed rows", ledgerRows, live, e)
	}
}
