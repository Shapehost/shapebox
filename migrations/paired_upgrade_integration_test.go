//go:build integration

package migrations

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

// A failure after both DDL statements must roll back only the migration
// transaction. An operator's earlier concurrent index build must survive.
func TestPopulatedUpgrade100Through102(t *testing.T) {
	for _, prebuild := range []bool{false, true} {
		name := "inline"
		if prebuild {
			name = "prebuilt"
		}
		t.Run(name, func(t *testing.T) {
			db, ctx := testDatabase(t)
			plan := migrationPlan()[:102]
			if err := apply(ctx, db, plan[:100]); err != nil {
				t.Fatal(err)
			}
			fillOperations(t, ctx, db, 2)
			// These are synthetic bytes, not an authenticated grant.
			if _, err := db.ExecContext(ctx, `
 INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload,delivered_at)
 VALUES ('pending','op-1','operation.requested',0,'{}',NULL),
        ('delivered','op-2','machine.runtime_observed',1,'{"revision":1}',now());
 INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES(repeat('a',32),'admin@example.test','unused',true);
 INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after)
 VALUES(repeat('b',32),'lab','serial',sha256('node'),now(),now()+interval '1 hour');
 INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256)
 VALUES(repeat('c',32),repeat('a',32),repeat('d',32),'lab','{}',repeat('e',64));
 INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
 VALUES(repeat('b',32),sha256('install'),sha256('key'),
 sha256(convert_to('linux_node_service_upgrade_issuer/v1','UTF8')||decode('00','hex')||
 convert_to(repeat('b',32)||encode(sha256('install'),'hex'),'UTF8')));
 INSERT INTO node_service_upgrades(node_id,install_receipt_sha256,sequence,grant_id,admin_id,
 request_key_sha256,request_sha256,parent_sha256,canonical_entry,envelope,envelope_sha256,
 generation_sha256,manifest_sha256,policy_id,issued_at,expires_at)
 SELECT node_id,install_receipt_sha256,1,repeat('1',32),repeat('a',32),
 sha256('request'),sha256('input'),head_sha256,'entry','grant',sha256('grant'),
 sha256('generation'),sha256('manifest'),repeat('c',32),now(),now()+interval '30 minutes'
 FROM node_upgrade_heads;
 INSERT INTO node_upgrade_outcomes(node_id,install_receipt_sha256,sequence)
 SELECT node_id,install_receipt_sha256,sequence FROM node_service_upgrades;
 UPDATE node_upgrade_heads h SET sequence=u.sequence,head_sha256=sha256(u.canonical_entry),
 canonical_bytes=octet_length(u.canonical_entry),last_issued_at=u.issued_at FROM node_service_upgrades u;`); err != nil {
				t.Fatal(err)
			}
			history := func() string {
				t.Helper()
				var data string
				if err := db.QueryRowContext(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(o ORDER BY id) FROM operations o),
 (SELECT jsonb_agg(e ORDER BY id) FROM outbox_events e),
 (SELECT to_jsonb(h) FROM node_upgrade_heads h),
 (SELECT to_jsonb(u) FROM node_service_upgrades u),
 (SELECT to_jsonb(r) FROM node_upgrade_outcomes r),
 (SELECT jsonb_agg(m ORDER BY version) FROM schema_migrations m WHERE version<=100))::text`).Scan(&data); err != nil {
					t.Fatal(err)
				}
				return data
			}
			before := history()
			if prebuild {
				if _, err := db.ExecContext(ctx, SlowMigrations()[1].Indexes[0].Statement); err != nil {
					t.Fatal(err)
				}
			}
			index := func() int64 {
				t.Helper()
				var oid int64
				if err := db.QueryRowContext(ctx, "SELECT coalesce(to_regclass('outbox_runtime_age')::bigint,0)").Scan(&oid); err != nil {
					t.Fatal(err)
				}
				return oid
			}
			old := index()
			if (old != 0) != prebuild {
				t.Fatal("unexpected initial index", old)
			}
			const triggerState = `COALESCE((SELECT tgenabled::text FROM pg_trigger
 WHERE tgrelid='machines'::regclass AND tgname='machines_node_write_once'), 'absent')`
			interrupted := errors.New("stop before commit")
			err := applyWith(ctx, db, plan, func(ctx context.Context, tx *sql.Tx) error {
				var ready bool
				if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM schema_migrations)=102
 AND to_regclass('outbox_runtime_age') IS NOT NULL AND `+triggerState+`='O'`).Scan(&ready); err != nil {
					return err
				}
				if !ready {
					return errors.New("did not reach both migrations")
				}
				return interrupted
			})
			if !errors.Is(err, interrupted) {
				t.Fatal("unexpected migration outcome", err)
			}
			check := func(version int, oid int64) {
				t.Helper()
				var state string
				if err := db.QueryRowContext(ctx, "SELECT "+triggerState).Scan(&state); err != nil {
					t.Fatal(err)
				}
				want := "absent"
				if version == 102 {
					want = "O"
				}
				if state != want {
					t.Fatalf("placement trigger at version %d: got %q, want %q", version, state, want)
				}
				if ledgerCount(t, ctx, db) != version || index() != oid || history() != before {
					t.Fatalf("unexpected schema or changed retained history at version %d", version)
				}
			}
			check(100, old)
			if err := apply(ctx, db, plan); err != nil {
				t.Fatal(err)
			}
			current := index()
			if current == 0 || (prebuild && current != old) {
				t.Fatal("missing or replaced runtime index", old, current)
			}
			check(102, current)
			for _, end := range []int{100, 101} {
				if err := apply(ctx, db, plan[:end]); !errors.Is(err, ErrUnknownVersion) {
					t.Fatalf("plan ending at %d: %v", end, err)
				}
			}
			if err := apply(ctx, db, plan); err != nil {
				t.Fatal(err)
			}
			check(102, current)
		})
	}
}
