//go:build integration

package migrations

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestPreviewCustomerRouteMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:108]
	if plan[106].checksum != Version107SHA256 || plan[107].name != "preview_customer_route" {
		t.Fatal("unexpected preview route migration identity")
	}
	if err := apply(ctx, db, plan[:107]); err != nil {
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

 INSERT INTO preview_customer_sites(registration,project_id,installation)
 VALUES('first.test','p',decode(repeat('a',64),'hex')),('second.test','q',decode(repeat('b',64),'hex'));
 INSERT INTO preview_customer_reservations(binding_id,project_id,installation,registration,generation,origin,actor_id,assignment_hash)
 SELECT repeat(r.id,32),s.project_id,s.installation,s.registration,r.generation,'https://apps.'||s.registration,'admin',decode(repeat(r.id,64),'hex')
 FROM preview_customer_sites s JOIN (VALUES ('a','p',1),('b','p',2),('c','q',1)) AS r(id,project,generation)
 ON s.project_id=r.project;
 -- Even a matching hostname does not assign a legacy route to a customer.
 INSERT INTO preview_routes(id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,assignment_id,
 expected_host,discovery,phase,request_key,request_sha256,created_at,expires_at,discovery_expires_at)
 VALUES(repeat('a',32),'p','m','admin','session','n','op','assignment','legacy.apps.first.test','{}','pending_discovery',
 'legacy',decode(repeat('d',64),'hex'),now(),now()+interval '10 minutes',now()+interval '30 seconds')`)
	const routes = `SELECT jsonb_agg(r ORDER BY id)::text FROM preview_routes r`
	legacy := snapshot(routes)
	stop := errors.New("stop before preview route commit")
	err := applyWith(ctx, db, plan, func(ctx context.Context, tx *sql.Tx) error {
		var ready bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM schema_migrations WHERE version=108)
 AND EXISTS(SELECT FROM preview_routes WHERE request_key='legacy' AND customer_binding_id IS NULL)`).Scan(&ready); err != nil {
			return err
		}
		if !ready {
			return errors.New("unexpected ledger or legacy route binding")
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatal("unexpected interruption result", err)
	}
	var absent bool
	if err := db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM pg_attribute WHERE attrelid='preview_routes'::regclass
 AND attname='customer_binding_id' AND NOT attisdropped)`).Scan(&absent); err != nil || !absent || ledgerCount(t, ctx, db) != 107 || snapshot(routes) != legacy {
		t.Fatal("rollback changed schema or legacy preview", err)
	}
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}
	if snapshot(`SELECT jsonb_agg(to_jsonb(r)-'customer_binding_id' ORDER BY id)::text FROM preview_routes r WHERE customer_binding_id IS NULL`) != legacy {
		t.Fatal("migration changed or bound the legacy route")
	}

	const insert = `INSERT INTO preview_routes(id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,assignment_id,
 expected_host,discovery,phase,request_key,request_sha256,created_at,expires_at,discovery_expires_at,customer_binding_id)
 VALUES(repeat($2,32),'p','m','admin','session','n','op','assignment',$3,'{}','pending_discovery',
 $4,decode(repeat('d',64),'hex'),now(),now()+interval '10 minutes',now()+interval '30 seconds',repeat($1,32))`
	for _, binding := range []string{"c", "f"} {
		if _, err := db.ExecContext(ctx, insert, binding, "b", "bound.apps.first.test", "bound"); sqlState(err) != "23503" {
			t.Fatal("expected foreign project or missing binding refusal", binding, err)
		}
	}
	must(insert, "b", "b", "bound.apps.first.test", "bound")
	immutable := func(query string) {
		t.Helper()
		_, err := db.ExecContext(ctx, query)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "preview_customer_route_immutable" {
			t.Fatalf("expected immutable route refusal for %s, got %v", query, err)
		}
	}
	immutable(`UPDATE preview_routes SET customer_binding_id=repeat('b',32) WHERE request_key='legacy'`)
	for _, change := range []string{
		"customer_binding_id=NULL", "customer_binding_id=repeat('a',32)", "id=repeat('c',32)",
		"project_id='q'", "machine_id='other'", "request_key='other'",
		"request_sha256=decode(repeat('e',64),'hex')", "expected_host='other.apps.first.test'",
	} {
		immutable("UPDATE preview_routes SET " + change + " WHERE request_key='bound'")
	}

	// Discovery and revocation still work for both kinds of route.
	must(`UPDATE preview_routes SET discovery_authorized_at=now();
 UPDATE preview_routes SET phase='ready',discovery_result='{}';
 UPDATE preview_routes SET phase='revoked',revoked_at=now()`)
	if snapshot(`SELECT count(*)::text FROM preview_routes WHERE phase='revoked' AND discovery_result IS NOT NULL
 AND ((request_key='legacy' AND customer_binding_id IS NULL) OR (request_key='bound' AND customer_binding_id=repeat('b',32)))`) != "2" {
		t.Fatal("route lifecycle changed bindings")
	}
	before := snapshot(routes)
	if err := apply(ctx, db, plan[:107]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("prior migration plan accepted version 108", err)
	}
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}
	if ledgerCount(t, ctx, db) != 108 || snapshot(routes) != before {
		t.Fatal("replay changed route history")
	}
	// Migration 88 checks the expiry and matching tombstone at commit.
	must(`UPDATE preview_routes SET created_at=created_at-interval '2 days',
 expires_at=expires_at-interval '2 days',discovery_expires_at=discovery_expires_at-interval '2 days',
 discovery_authorized_at=discovery_authorized_at-interval '2 days',revoked_at=revoked_at-interval '2 days';
 WITH pruned AS (DELETE FROM preview_routes WHERE phase='revoked' RETURNING *)
 INSERT INTO session_record_tombstones(surface,id,project_id,machine_id,user_id,request_key_sha256,
 request_sha256,created_at,expires_at,ended_at,preview_host)
 SELECT 'preview',id,project_id,machine_id,user_id,sha256(convert_to(request_key,'UTF8')),
 request_sha256,created_at,expires_at,revoked_at,expected_host FROM pruned`)
	if snapshot(`SELECT count(*)::text FROM preview_routes`) != "0" || snapshot(`SELECT count(*)::text FROM preview_customer_reservations`) != "3" {
		t.Fatal("pruning revoked routes failed or changed reservation history")
	}
	if snapshot(`SELECT count(*)::text FROM session_record_tombstones WHERE surface='preview' AND project_id='p'
 AND ((id=repeat('a',32) AND preview_host='legacy.apps.first.test')
 OR (id=repeat('b',32) AND preview_host='bound.apps.first.test'))`) != "2" {
		t.Fatal("missing preview host tombstones")
	}
	// Fresh IDs and request keys isolate the host reuse check.
	for _, host := range []string{"legacy.apps.first.test", "bound.apps.first.test"} {
		_, err := db.ExecContext(ctx, insert, "b", "d", host, "replacement")
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23505" || pg.ConstraintName != "session_record_tombstoned" {
			t.Fatal("expected tombstoned host refusal", host, err)
		}
	}
}
