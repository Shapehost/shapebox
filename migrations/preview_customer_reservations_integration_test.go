//go:build integration

package migrations

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

func TestPreviewCustomerReservationsMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:104]
	if plan[102].checksum != Version103SHA256 || plan[103].name != "preview_customer_reservations" {
		t.Fatal("unexpected preview reservation migration identity")
	}
	if err := apply(ctx, db, plan[:103]); err != nil {
		t.Fatal(err)
	}
	must := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := func(query string) string {
		t.Helper()
		var result string
		if err := db.QueryRowContext(ctx, query).Scan(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	// Seed a route on the existing authority. Its hostname must never
	// become a customer reservation merely by upgrading the schema.
	must(`
 INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true);
 INSERT INTO projects(id,name) VALUES('p','First'),('q','Second');
 INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after)
 VALUES('n','lab','serial',decode(repeat('a',64),'hex'),now(),now()+interval '1 hour');
 INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256)
 VALUES(repeat('a',32),'admin',repeat('b',32),'lab','{}',repeat('c',64));
 INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib)
 VALUES('t','admin','key',decode(repeat('a',64),'hex'),'Linux','lab',repeat('a',32),1,256,64,512,512);
 INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state)
 VALUES('op','p','machine.create','key',decode(repeat('a',64),'hex'),'{}');
 INSERT INTO machines(id,project_id,template_id,operation_id,current_operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state)
 VALUES('m','p','t','op','op','assignment','n',repeat('d',64),1,1,'running','pending');
 INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256)
 VALUES('op','m','n','assignment',1,1,repeat('d',64));
 INSERT INTO preview_routes(id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,assignment_id,
 expected_host,discovery,phase,request_key,request_sha256,created_at,expires_at,discovery_expires_at)
 VALUES(repeat('a',32),'p','m','admin','session','n','op','assignment','app.legacy.test','{}','pending_discovery',
 'legacy',decode(repeat('d',64),'hex'),now(),now()+interval '10 minutes',now()+interval '30 seconds')`)
	const routes = `SELECT jsonb_agg(r ORDER BY id)::text FROM preview_routes r`
	legacy := snapshot(routes)
	stop := errors.New("stop before preview reservation commit")
	err := applyWith(ctx, db, plan, func(ctx context.Context, tx *sql.Tx) error {
		var ready bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM schema_migrations WHERE version=104)
 AND NOT EXISTS(SELECT FROM preview_customer_sites)
 AND NOT EXISTS(SELECT FROM preview_customer_reservations)`).Scan(&ready); err != nil {
			return err
		}
		if !ready {
			return errors.New("unexpected ledger or preview backfill")
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatal("unexpected interruption result", err)
	}
	var absent bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('preview_customer_sites') IS NULL
 AND to_regclass('preview_customer_reservations') IS NULL`).Scan(&absent); err != nil || !absent || ledgerCount(t, ctx, db) != 103 || snapshot(routes) != legacy {
		t.Fatal("rollback changed schema or legacy preview", err)
	}
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}
	refuse := func(code, query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); sqlState(err) != code {
			t.Fatalf("want SQLSTATE %s for %s, got %v", code, query, err)
		}
	}
	const site = `INSERT INTO preview_customer_sites(registration,project_id,installation)
 VALUES($1,$2,decode(repeat($3,64),'hex'))`
	must(site, "first.test", "p", "a")
	must(site, "second.test", "q", "b")
	refuse("23505", site, "first.test", "q", "b")
	refuse("23514", site, "zero.test", "q", "0")

	const reserve = `INSERT INTO preview_customer_reservations(binding_id,project_id,installation,registration,generation,origin,actor_id)
 VALUES(repeat($1,32),$2,decode(repeat($3,64),'hex'),$4,$5,$6,'admin')`
	must(reserve, "a", "p", "a", "first.test", 1, "https://app.first.test")
	must(reserve, "b", "q", "b", "second.test", 1, "https://app.second.test")
	refuse("23505", reserve, "a", "q", "b", "second.test", 2, "https://other.second.test")
	refuse("23505", reserve, "c", "p", "a", "first.test", 1, "https://other.first.test")
	refuse("23503", reserve, "c", "q", "a", "first.test", 2, "https://other.first.test")
	refuse("23503", reserve, "c", "p", "b", "first.test", 2, "https://other.first.test")
	refuse("23514", reserve, "c", "p", "a", "first.test", 0, "https://other.first.test")
	for _, origin := range []string{
		"https://first.test", "https://notfirst.test", "http://other.first.test",
		"https://other.first.test:0", "https://other.first.test:0443",
		"https://other.first.test:443", "https://other.first.test:65536",
	} {
		refuse("23514", reserve, "c", "p", "a", "first.test", 2, origin)
	}
	must(reserve, "c", "p", "a", "first.test", 2, "https://other.first.test:65535")

	const history = `SELECT jsonb_build_array(
 (SELECT jsonb_agg(s ORDER BY registration) FROM preview_customer_sites s),
 (SELECT jsonb_agg(r ORDER BY binding_id) FROM preview_customer_reservations r))::text`
	before := snapshot(history)
	for _, statement := range []string{
		"UPDATE preview_customer_sites SET project_id='q' WHERE project_id='p'",
		"DELETE FROM preview_customer_sites",
		"TRUNCATE preview_customer_sites CASCADE",
		"UPDATE preview_customer_reservations SET generation=3 WHERE generation=1",
		"DELETE FROM preview_customer_reservations",
		"TRUNCATE preview_customer_reservations",
	} {
		refuse("23514", statement)
	}
	if err := apply(ctx, db, plan[:103]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("prior migration plan accepted version 104", err)
	}
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}
	if ledgerCount(t, ctx, db) != 104 || snapshot(routes) != legacy || snapshot(history) != before {
		t.Fatal("replay changed reservations or legacy preview")
	}
}
