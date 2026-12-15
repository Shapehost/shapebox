//go:build integration

package migrations

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestMachineNodeWriteOnce(t *testing.T) {
	for _, upgrade := range []bool{false, true} {
		name := "fresh"
		if upgrade {
			name = "from101"
		}
		t.Run(name, func(t *testing.T) {
			db, ctx := testDatabase(t)
			plan := migrationPlan()
			if len(plan) < 102 || plan[100].checksum != Version101SHA256 || plan[101].name != "machine_node_write_once" {
				t.Fatal("unexpected placement migration identity")
			}
			if upgrade {
				plan = plan[:101]
			}
			if err := apply(ctx, db, plan); err != nil {
				t.Fatal(err)
			}
			must := func(statement string) {
				t.Helper()
				if _, err := db.ExecContext(ctx, statement); err != nil {
					t.Fatal(err)
				}
			}
			must(`
 INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','placement@example.test','unused',true);
 INSERT INTO projects(id,name) VALUES('p','Placement');
 INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after)
 SELECT id,'lab',id,decode(repeat(id,64),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour' FROM (VALUES ('a'), ('b')) n(id);
 INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES(repeat('a',32),'admin',repeat('b',32),'lab','{}',repeat('c',64));
 INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib) VALUES('t','admin','key',decode(repeat('a',64),'hex'),'Linux','lab',repeat('a',32),1,256,64,512,512);
 INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state)
 SELECT repeat(id,32),'p','machine.create',id,decode(repeat('a',64),'hex'),'{}' FROM (VALUES ('a'), ('b')) n(id);`)
			create := func(id string) {
				t.Helper()
				_, err := db.ExecContext(ctx, `
 WITH m AS (
  INSERT INTO machines(id,project_id,template_id,operation_id,current_operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state)
  VALUES($1,'p','t',repeat($1,32),repeat($1,32),'assignment-'||$1,$1,repeat('d',64),1,1,'running','pending') RETURNING *
 ), i AS (
  INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256)
  SELECT operation_id,id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256 FROM m
 )
 INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib)
 SELECT id,node_id,project_id,1,320,1024 FROM m`, id)
				if err != nil {
					t.Fatal(err)
				}
			}
			create("a")
			// Self-consistent placement change, with normal triggers and FK checks.
			// Force deferred checks before rollback so a broken fixture cannot pass.
			const rekey = `
 DELETE FROM machine_reservations WHERE machine_id='a';
 UPDATE machine_incarnations SET node_id='b' WHERE machine_id='a';
 UPDATE machines SET node_id='b' WHERE id='a';
 INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib) VALUES('a','b','p',1,320,1024);
 SET CONSTRAINTS ALL IMMEDIATE;`
			if upgrade {
				// Unlike the paired migration from 100, the index and its
				// ledger entry are already committed when 102 starts.
				snapshot := func() string {
					t.Helper()
					var data string
					if err := db.QueryRowContext(ctx, `SELECT jsonb_build_array(
 'outbox_runtime_age'::regclass::oid,
 (SELECT jsonb_agg(s ORDER BY version) FROM schema_migrations s WHERE version<=101),
 (SELECT to_jsonb(m) FROM machines m),
 (SELECT to_jsonb(i) FROM machine_incarnations i),
 (SELECT to_jsonb(r) FROM machine_reservations r))::text`).Scan(&data); err != nil {
						t.Fatal(err)
					}
					return data
				}
				before := snapshot()
				interrupted := errors.New("stop before placement migration commit")
				err := applyWith(ctx, db, migrationPlan()[:102], func(ctx context.Context, tx *sql.Tx) error {
					var ready bool
					if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM schema_migrations WHERE version=102)
 AND EXISTS(SELECT FROM pg_trigger WHERE tgrelid='machines'::regclass
 AND tgname='machines_node_write_once' AND tgenabled='O'
 AND tgfoid='reject_machine_node_change()'::regprocedure)`).Scan(&ready); err != nil {
						return err
					}
					if !ready {
						return errors.New("placement migration incomplete before interruption")
					}
					return interrupted
				})
				if !errors.Is(err, interrupted) {
					t.Fatal("unexpected placement migration outcome", err)
				}
				var clean bool
				if err := db.QueryRowContext(ctx, `SELECT to_regprocedure('reject_machine_node_change()') IS NULL
 AND NOT EXISTS(SELECT FROM pg_trigger WHERE tgrelid='machines'::regclass AND tgname='machines_node_write_once')`).Scan(&clean); err != nil || !clean {
					t.Fatal("placement migration residue", err)
				}
				if ledgerCount(t, ctx, db) != 101 || snapshot() != before {
					t.Fatal("rollback changed schema 101 or machine placement")
				}
				// Exercise the old placement behavior after rollback.
				tx, err := db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				if _, err := tx.ExecContext(ctx, rekey); err != nil {
					t.Fatal(err)
				}
				var node string
				if err := tx.QueryRowContext(ctx, "SELECT node_id FROM machines WHERE id='a'").Scan(&node); err != nil || node != "b" {
					t.Fatal(node, err)
				}
				if err := tx.Rollback(); err != nil {
					t.Fatal(err)
				}
				if err := apply(ctx, db, migrationPlan()[:102]); err != nil {
					t.Fatal(err)
				}
				if ledgerCount(t, ctx, db) != 102 || snapshot() != before {
					t.Fatal("retry changed committed index, prior ledger or machine placement")
				}
			}
			if err := Apply(ctx, db); err != nil {
				t.Fatal(err)
			}
			create("b")
			must("UPDATE machines SET node_id=node_id, observed_at=clock_timestamp() WHERE id='a'")
			for _, statement := range []string{
				"UPDATE machines SET node_id='b' WHERE id='a'",
				"UPDATE machines SET node_id=NULL WHERE id='a'",
				"INSERT INTO machines SELECT * FROM machines WHERE id='a' ON CONFLICT(id) DO UPDATE SET node_id='b'",
				rekey,
			} {
				_, err := db.ExecContext(ctx, statement)
				var pg *pgconn.PgError
				if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "machines_node_write_once" {
					t.Fatalf("%s: %v", statement, err)
				}
			}
			var intact int
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM machines m
 JOIN machine_reservations r ON r.machine_id=m.id AND r.node_id=m.node_id
 JOIN machine_incarnations i ON i.machine_id=m.id AND i.node_id=m.node_id
 WHERE m.node_id=m.id AND (m.id='b' OR m.observed_at IS NOT NULL)`).Scan(&intact); err != nil || intact != 2 {
				t.Fatal(intact, err)
			}
		})
	}
}
