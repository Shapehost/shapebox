//go:build integration

package migrations

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"strings"
	"testing"
)

// Migration 0072 (docs/qualification-anchor-retention.md §2.5, register
// OPS-35): the node_qualifications update guard.

// TestQualificationUpdateGuardUpgradeFrom71 applies 0072 to a version-71
// database with anchors, a pending row and a retired row. It adds no row and
// changes no row, and the plan entry and SHA256 constant match the file.
func TestQualificationUpdateGuardUpgradeFrom71(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := apply(ctx, db, migrationPlan()[:71]); e != nil {
		t.Fatal(e)
	}
	seedAnchorHistory(t, ctx, db, 120)
	for _, q := range []string{
		`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256) VALUES(md5('pending'),'existing',md5('pending-key'),2,repeat('c',64))`,
		// Under 0071 an UPDATE could still back-date a retirement.
		`UPDATE node_qualifications SET retired_at=clock_timestamp()-interval '3 days',retirement_key=repeat('1',32) WHERE id=md5('id7')`,
	} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatal(e)
		}
	}
	snapshot := func() string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT (SELECT jsonb_agg(to_jsonb(q) ORDER BY q.id)::text FROM node_qualifications q)||(SELECT (jsonb_build_object('upgrade_heartbeat',NULL) || to_jsonb(n))::text FROM nodes n WHERE id='existing')`).Scan(&out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	before := snapshot()
	plan := migrationPlan()
	if e := apply(ctx, db, plan[:72]); e != nil {
		t.Fatal("apply 0072", e)
	}
	if after := snapshot(); after != before {
		t.Fatal("upgrade changed qualification rows")
	}
	var version, checksum string
	if e := db.QueryRowContext(ctx, `SELECT (SELECT max(version)::text FROM schema_migrations),(SELECT sha256 FROM schema_migrations WHERE version=72)`).Scan(&version, &checksum); e != nil || version != "72" || checksum != Version72SHA256 {
		t.Fatal("upgraded schema", version, checksum, e)
	}
	if last := plan[71]; last.version != 72 || last.name != "qualification_update_guard" || last.checksum != Version72SHA256 || fmt.Sprintf("%x", sha256.Sum256([]byte(qualificationUpdateGuardSQL))) != Version72SHA256 || plan[70].checksum != Version71SHA256 || Version < 72 {
		t.Fatal("plan entry or SHA256 constant does not match 0072")
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal("upgrade replay", e)
	}
	// The guard is the last BEFORE UPDATE row trigger of the table, so
	// 0069's key_tombstoned trigger still refuses a rename to a pruned key
	// with its own constraint name (triggers fire in name order).
	var names string
	if e := db.QueryRowContext(ctx, `SELECT string_agg(tgname,',' ORDER BY tgname) FROM pg_trigger WHERE tgrelid='node_qualifications'::regclass AND NOT tgisinternal AND (tgtype & 2)<>0 AND (tgtype & 16)<>0`).Scan(&names); e != nil || names != "node_qualification_key_tombstoned,node_qualification_update_guard" {
		t.Fatal("BEFORE UPDATE triggers", names, e)
	}
	// The back-dated retirement made under 0071 is kept as it is.
	if _, e := db.ExecContext(ctx, `UPDATE node_qualifications SET retired_at=NULL,retirement_key=NULL WHERE id=md5('id7')`); !constraintNamed(e, "node_qualification_update_guard") {
		t.Fatal("upgraded retirement cleared", e)
	}
}

// TestQualificationUpdateGuardBypassAttempts tries every UPDATE of
// node_qualifications the product never makes, each refused with
// node_qualification_update_guard and leaving the rows as they were, and
// the two transitions it does make (AcceptQualification and
// RetireQualification), which pass.
func TestQualificationUpdateGuardBypassAttempts(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	seedAnchorHistory(t, ctx, db, 60)
	for _, q := range []string{
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,last_sequence,capabilities) VALUES('other','lab','2',decode(repeat('cd',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour',7,'{"os":"linux"}')`,
		// Pending rows (as Challenge inserts them), and rows built retired.
		`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256) SELECT md5('pending'||i),'existing',md5('pending-key'||i),2,repeat('c',64) FROM generate_series(1,9) i`,
		`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,retired_at,retirement_key) VALUES(md5('retired-pending'),'existing',md5('retired-pending-key'),2,repeat('c',64),clock_timestamp()-interval '1 minute',clock_timestamp()+interval '4 minutes',clock_timestamp(),repeat('1',32))`,
		`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until,retired_at,retirement_key) SELECT md5('retired-anchor'),node_id,md5('retired-anchor-key'),epoch,repeat('9',64),issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until,clock_timestamp()-interval '2 days',repeat('2',32) FROM node_qualifications WHERE id=md5('id1')`,
	} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatal(e)
		}
	}
	id := func(i int) string { return fmt.Sprintf("%x", md5sum(fmt.Sprintf("id%d", i))) }
	md5id := func(s string) string { return fmt.Sprintf("%x", md5sum(s)) }
	rows := func() string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT jsonb_agg(to_jsonb(q) ORDER BY q.id)::text FROM node_qualifications q`).Scan(&out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	// run executes stmts in one transaction and commits; the first error is
	// returned and nothing is kept.
	run := func(stmts ...string) error {
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		for _, s := range stmts {
			if _, e = tx.ExecContext(ctx, s); e != nil {
				return e
			}
		}
		if _, e = tx.ExecContext(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); e != nil {
			return e
		}
		return tx.Commit()
	}
	tombstone := func(id string) string {
		return fmt.Sprintf(`WITH d AS (DELETE FROM node_qualifications WHERE id='%s' RETURNING *) INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,retirement_key) SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,retirement_key FROM d`, id)
	}
	set := func(id, assignments string) string {
		return fmt.Sprintf(`UPDATE node_qualifications SET %s WHERE id='%s'`, assignments, id)
	}
	before := rows()
	for name, stmts := range map[string][]string{
		// An accepted anchor: its acceptance, receipt and pair never change.
		"unaccept":                        {set(id(2), `receipt=NULL,receipt_sha256=NULL,accepted_at=NULL,valid_until=NULL`)},
		"unaccept_then_remove":            {set(id(2), `receipt=NULL,receipt_sha256=NULL,accepted_at=NULL,valid_until=NULL`), tombstone(id(2))},
		"change_receipt_body":             {set(id(3), `receipt=jsonb_set(receipt,'{evidence}','{}'::jsonb)`)},
		"change_host_generation":          {set(id(3), `receipt=jsonb_set(receipt,'{host_generation,cgroup_inode}','0'::jsonb)`)},
		"move_to_another_pair_and_remove": {set(id(3), fmt.Sprintf(`generation_sha256=(SELECT generation_sha256 FROM node_qualifications WHERE id='%[1]s'),receipt=(SELECT receipt FROM node_qualifications WHERE id='%[1]s')`, id(4))), tombstone(id(3))},
		"change_receipt_sha256":           {set(id(3), `receipt_sha256=repeat('0',64)`)},
		"reaccept_with_new_receipt":       {set(id(3), `receipt='{"host_generation":{"boot_id":"x"}}',receipt_sha256=repeat('0',64),accepted_at=clock_timestamp(),valid_until=clock_timestamp()+interval '15 minutes'`)},
		"backdate_accepted_at":            {set(id(3), `accepted_at=accepted_at-interval '1 day'`)},
		"forward_accepted_at":             {set(id(3), `accepted_at=clock_timestamp()`)},
		"extend_valid_until":              {set(id(3), `valid_until=valid_until+interval '1 hour'`)},
		"change_generation":               {set(id(3), `generation_sha256=repeat('0',64)`)},
		"change_node":                     {set(id(3), `node_id='other'`)},
		"change_request_key":              {set(id(3), `request_key=md5('fresh-key')`)},
		"change_id":                       {set(id(3), `id=md5('fresh-id')`)},
		"change_epoch":                    {set(id(3), `epoch=epoch+1`)},
		"age_accepted_row":                {set(id(3), `issued_at=issued_at-interval '1 day',expires_at=expires_at-interval '1 day',accepted_at=accepted_at-interval '1 day',valid_until=valid_until-interval '1 day'`)},
		"age_current_row":                 {set(md5id("current"), `issued_at=issued_at-interval '2 days',expires_at=expires_at-interval '2 days',accepted_at=accepted_at-interval '2 days',valid_until=valid_until-interval '2 days'`)},
		"unaccept_current_row":            {set(md5id("current"), `receipt=NULL,receipt_sha256=NULL,accepted_at=NULL,valid_until=NULL`)},
		// A pending row: its window never moves and it is accepted only at
		// the current time.
		"pending_backdate_expiry":   {set(md5id("pending1"), `issued_at=clock_timestamp()-interval '2 days',expires_at=clock_timestamp()-interval '2 days'+interval '5 minutes'`)},
		"pending_extend_expiry":     {set(md5id("pending1"), `expires_at=expires_at+interval '1 hour'`)},
		"pending_change_generation": {set(md5id("pending1"), `generation_sha256=repeat('0',64)`)},
		"pending_move_issued_at":    {set(md5id("pending1"), `issued_at=issued_at-interval '1 second'`)},
		"accepted_move_issued_at":   {set(id(3), `issued_at=issued_at-interval '1 second'`)},
		// A partial acceptance is the guard's refusal, not only 0006's CHECK.
		"accept_receipt_only": {set(md5id("pending5"), `receipt='{"host_generation":{"boot_id":"b"}}'`)},
		// The acceptance and retirement windows have no slack: one second
		// before the transaction's start or after the trigger's clock read is
		// refused.
		"accept_one_second_early": {set(md5id("pending6"), `receipt='{"host_generation":{"boot_id":"b"}}',receipt_sha256=repeat('0',64),accepted_at=now()-interval '1 second',valid_until=clock_timestamp()+interval '15 minutes'`)},
		"accept_one_second_late":  {set(md5id("pending6"), `receipt='{"host_generation":{"boot_id":"b"}}',receipt_sha256=repeat('0',64),accepted_at=clock_timestamp()+interval '1 second',valid_until=clock_timestamp()+interval '15 minutes'`)},
		"retire_one_second_early": {set(id(5), `retired_at=now()-interval '1 second',retirement_key=repeat('3',32)`)},
		"retire_one_second_late":  {set(id(5), `retired_at=clock_timestamp()+interval '1 second',retirement_key=repeat('3',32)`)},
		// The window opens at the statement's start, not the transaction's:
		// a stamp of now() after an earlier statement of the same
		// transaction is a back-date and is refused.
		"accept_at_transaction_start": {`SELECT pg_sleep(0.05)`, set(md5id("pending6"), `receipt='{"host_generation":{"boot_id":"b"}}',receipt_sha256=repeat('0',64),accepted_at=now(),valid_until=clock_timestamp()+interval '15 minutes'`)},
		"retire_at_transaction_start": {`SELECT pg_sleep(0.05)`, set(id(5), `retired_at=now(),retirement_key=repeat('3',32)`)},
		"accept_backdated":            {set(md5id("pending2"), `receipt='{"host_generation":{"boot_id":"b"}}',receipt_sha256=repeat('0',64),accepted_at=clock_timestamp()-interval '2 days',valid_until=clock_timestamp()-interval '2 days'+interval '15 minutes'`)},
		"accept_in_the_future":        {set(md5id("pending2"), `receipt='{"host_generation":{"boot_id":"b"}}',receipt_sha256=repeat('0',64),accepted_at=clock_timestamp()+interval '1 hour',valid_until=clock_timestamp()+interval '2 hours'`)},
		"accept_and_retire":           {set(md5id("pending2"), `receipt='{"host_generation":{"boot_id":"b"}}',receipt_sha256=repeat('0',64),accepted_at=clock_timestamp(),valid_until=clock_timestamp()+interval '15 minutes',retired_at=clock_timestamp(),retirement_key=repeat('3',32)`)},
		"accept_retired_pending":      {set(md5id("retired-pending"), `receipt='{"host_generation":{"boot_id":"b"}}',receipt_sha256=repeat('0',64),accepted_at=clock_timestamp(),valid_until=clock_timestamp()+interval '15 minutes'`)},
		// A retirement is set once, at the current time.
		"retire_backdated":            {set(id(5), `retired_at=clock_timestamp()-interval '8 days',retirement_key=repeat('3',32)`)},
		"retire_backdated_and_remove": {set(id(5), `retired_at=clock_timestamp()-interval '8 days',retirement_key=repeat('3',32)`), tombstone(id(5))},
		"retire_in_the_future":        {set(id(5), `retired_at=clock_timestamp()+interval '1 day',retirement_key=repeat('3',32)`)},
		"unretire":                    {set(md5id("retired-anchor"), `retired_at=NULL,retirement_key=NULL`)},
		"unretire_pending":            {set(md5id("retired-pending"), `retired_at=NULL,retirement_key=NULL`)},
		"change_retirement_key":       {set(md5id("retired-anchor"), `retirement_key=repeat('4',32)`)},
		"backdate_retirement":         {set(md5id("retired-anchor"), `retired_at=retired_at-interval '6 days'`)},
		// Every statement form that fires a row UPDATE trigger.
		"upsert_do_update": {fmt.Sprintf(`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256) VALUES('%s','existing',md5('upsert-key'),1,repeat('a',64)) ON CONFLICT (id) DO UPDATE SET receipt=NULL,receipt_sha256=NULL,accepted_at=NULL,valid_until=NULL`, id(6))},
		"merge_update":     {fmt.Sprintf(`MERGE INTO node_qualifications q USING (SELECT '%s' AS id) s ON q.id=s.id WHEN MATCHED THEN UPDATE SET receipt=NULL,receipt_sha256=NULL,accepted_at=NULL,valid_until=NULL`, id(6))},
		"update_from_join": {fmt.Sprintf(`UPDATE node_qualifications q SET accepted_at=l.accepted_at,valid_until=l.valid_until FROM node_qualifications l WHERE q.id='%s' AND l.id='%s'`, id(7), id(8))},
		"every_row":        {`UPDATE node_qualifications SET valid_until=valid_until+interval '1 second' WHERE accepted_at IS NOT NULL`},
	} {
		t.Run(name, func(t *testing.T) {
			if e := run(stmts...); !constraintNamed(e, "node_qualification_update_guard") {
				t.Fatalf("want node_qualification_update_guard, got %v", e)
			}
		})
	}
	// A rename to a pruned key keeps 0069's refusal, which fires first.
	if e := run(fmt.Sprintf(`INSERT INTO node_qualification_anchors(node_id,generation_sha256,host_generation,challenge_id,receipt_sha256,accepted_at) SELECT node_id,generation_sha256,receipt->'host_generation',id,receipt_sha256,accepted_at FROM node_qualifications WHERE id='%s'`, id(40)), tombstone(id(40))); e != nil {
		t.Fatal("compaction", e)
	}
	if e := run(set(id(9), fmt.Sprintf(`request_key=(SELECT request_key FROM node_qualification_tombstones WHERE id='%s')`, id(40)))); !constraintNamed(e, "node_qualification_key_tombstoned") {
		t.Fatal("rename to a pruned key", e)
	}
	before = rows()
	// The product's two transitions pass, with its own statements
	// (internal/enrollment/qualification.go, qualification_recovery.go).
	accept := `UPDATE node_qualifications SET receipt_sha256=$2,receipt=$3,accepted_at=clock_timestamp(),valid_until=clock_timestamp()+interval '15 minutes' WHERE id=$1 RETURNING accepted_at,valid_until`
	retire := `UPDATE node_qualifications SET retired_at=clock_timestamp(),retirement_key=$2 WHERE id=$1`
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	var accepted, valid sql.NullTime
	if e = tx.QueryRowContext(ctx, accept, md5id("pending3"), fmt.Sprintf("%x", sha256.Sum256([]byte("r"))), `{"host_generation":{"boot_id":"now"}}`).Scan(&accepted, &valid); e != nil || !accepted.Valid || !valid.Valid {
		t.Fatal("acceptance of a pending row", e)
	}
	for _, q := range []struct{ id, key string }{{md5id("pending3"), "5"}, {md5id("pending4"), "6"}, {id(10), "7"}, {md5id("current"), "8"}} {
		if _, e = tx.ExecContext(ctx, retire, q.id, strings.Repeat(q.key, 32)); e != nil {
			t.Fatal("retirement of", q.id, e)
		}
	}
	// An UPDATE that changes no column changes nothing and passes.
	if _, e = tx.ExecContext(ctx, `UPDATE node_qualifications SET receipt=receipt,retired_at=retired_at WHERE node_id='existing'`); e != nil {
		t.Fatal("no-op update", e)
	}
	// After the transitions, the same rows refuse a second one.
	for name, q := range map[string]string{
		"accept_twice":        set(md5id("pending3"), `receipt='{}',receipt_sha256=repeat('0',64),accepted_at=clock_timestamp(),valid_until=clock_timestamp()+interval '15 minutes'`),
		"retire_twice":        set(id(10), `retired_at=clock_timestamp(),retirement_key=repeat('9',32)`),
		"accept_after_retire": set(md5id("pending4"), `receipt='{}',receipt_sha256=repeat('0',64),accepted_at=clock_timestamp(),valid_until=clock_timestamp()+interval '15 minutes'`),
	} {
		if _, e = tx.ExecContext(ctx, `SAVEPOINT s`); e != nil {
			t.Fatal(e)
		}
		if _, e = tx.ExecContext(ctx, q); !constraintNamed(e, "node_qualification_update_guard") {
			t.Fatal(name, e)
		}
		if _, e = tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT s`); e != nil {
			t.Fatal(e)
		}
	}
	if e = tx.Rollback(); e != nil {
		t.Fatal(e)
	}
	if after := rows(); after != before {
		t.Fatal("refused or rolled-back updates changed rows")
	}
}
