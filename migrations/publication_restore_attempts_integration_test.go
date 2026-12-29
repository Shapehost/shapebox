//go:build integration

package migrations

import (
	"errors"
	"testing"
)

func TestUpgradePublicationRestoreAttemptsFrom111(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:112]
	if plan[110].checksum != Version111SHA256 || plan[111].name != "publication_restore_attempts" {
		t.Fatal("wrong restore attempt migration identity")
	}
	if err := apply(ctx, db, plan[:83]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, snapshotHoldsSeedSQL83()); err != nil {
		t.Fatal(err)
	}
	if err := apply(ctx, db, plan[:111]); err != nil {
		t.Fatal(err)
	}
	// Two restores used the same last attempt ID. One reached terminal
	// failure and the other saw a transient error after two counted failures.
	if _, err := db.ExecContext(ctx, `INSERT INTO publication_restore_failures
 (operation_id,machine_id,last_class,last_attempt_id,reports,terminal_failures,
 first_reported_at,last_reported_at,terminal_class,terminal_at,abort_operation_id)
 VALUES ($1,'tfenced','store_missing',repeat('c',32),7,5,now(),now(),'store_missing',now(),$2),
 ($3,'topen','timeout',repeat('c',32),3,2,now(),now(),NULL,NULL,NULL)`,
		hexID("a", "3"), hexID("f", "3"), hexID("a", "4")); err != nil {
		t.Fatal(err)
	}
	summary := func() string {
		t.Helper()
		var raw string
		if err := db.QueryRowContext(ctx, `SELECT jsonb_agg(to_jsonb(f) ORDER BY operation_id)::text FROM publication_restore_failures f`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	before := summary()
	for range 2 {
		if err := apply(ctx, db, plan); err != nil {
			t.Fatal(err)
		}
		var ok bool
		if err := db.QueryRowContext(ctx, `SELECT count(*)=2 AND count(*) FILTER(WHERE a.attempt_id=f.last_attempt_id AND a.class=f.last_class)=2
 FROM publication_restore_attempts a FULL JOIN publication_restore_failures f USING(operation_id)`).Scan(&ok); err != nil || !ok || summary() != before {
			t.Fatal("backfill must preserve aggregates and only known attempts", err)
		}
	}
	for stmt, want := range map[string]string{
		`UPDATE publication_restore_attempts SET class='internal'`:                            "23514",
		`DELETE FROM publication_restore_attempts`:                                            "23514",
		`TRUNCATE publication_restore_attempts`:                                               "23514",
		`INSERT INTO publication_restore_attempts SELECT * FROM publication_restore_attempts`: "23505",
	} {
		if _, err := db.ExecContext(ctx, stmt); sqlState(err) != want {
			t.Fatal(stmt, err)
		}
	}
	if err := apply(ctx, db, plan[:111]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("older binary accepted newer ledger", err)
	}
}
