//go:build integration

package migrations

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// rebootNodeHeldSnapshotFenceVersion is this migration's number. If another
// migration takes it first, renumber the file and this constant together.
const rebootNodeHeldSnapshotFenceVersion = 85

// TestRebootNodeHeldSnapshotFenceMigration upgrades a version-84 schema with
// snapshots on two nodes and three registrations: a live one on node A that
// binds snapshot 1, an expired one on node A that binds snapshot 2, and a
// live one on node B that names snapshot 3 of node A. The upgrade keeps every
// row. Afterwards a write of snapshot 1's disk_snapshots or
// snapshot_reservations row is refused and every other write applies:
// the fence is node scoped, bound by the closure, and lasts the
// registration's lifetime. No source machine is reboot fenced, so the 0047
// and 0084 fences never refuse here.
func TestRebootNodeHeldSnapshotFenceMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := rebootNodeHeldSnapshotFenceVersion
	if int64(len(plan)) < int64(v) || plan[v-1].version != int64(v) || plan[v-1].name != "reboot_node_held_snapshot_fence" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(rebootNodeHeldSnapshotFenceSQL))) || Version85SHA256 != plan[v-1].checksum {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if plan[v-2].checksum != Version84SHA256 || Version84SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(rebootFenceSnapshotHoldsSQL))) {
		t.Fatal("migration 84 identity changed")
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	op := func(id, action string) string {
		return fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('%s','project','%s','%s',decode(repeat('a',64),'hex'),'{}')`, id, action, id)
	}
	seed := []string{`BEGIN`,
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','fence@example.test','unused',true)`,
		`INSERT INTO projects(id,name) VALUES('project','Fence')`,
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node-a','lab','serial-a',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour'),('node-b','lab','serial-b',decode(repeat('cd',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`,
		`INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES(repeat('a',32),'admin',repeat('b',32),'lab','{}',repeat('c',64))`,
		`INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib) VALUES('template','admin','key',decode(repeat('a',64),'hex'),'Linux','lab',repeat('a',32),1,256,64,512,512)`,
		op(hexID("a", "1"), "machine.create"),
		fmt.Sprintf(`INSERT INTO machines(id,project_id,template_id,operation_id,current_operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state) VALUES('source','project','template','%s','%s','assignment','node-a',repeat('d',64),1,1,'stopped','stopped')`, hexID("a", "1"), hexID("a", "1")),
		fmt.Sprintf(`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES('%s','source','node-a','assignment',1,1,repeat('d',64))`, hexID("a", "1")),
	}
	// Snapshots 1-3 on node A, 4 on node B.
	for _, s := range []struct{ n, node string }{{"1", "node-a"}, {"2", "node-a"}, {"3", "node-a"}, {"4", "node-b"}} {
		seed = append(seed, op(hexID("b", s.n), "snapshot.create"),
			fmt.Sprintf(`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,ready_at) VALUES('%s','project','source','%s','template','%s','ready','{}','{}',repeat('a',64),clock_timestamp())`, hexID("1", s.n), s.node, hexID("b", s.n)),
			fmt.Sprintf(`INSERT INTO snapshot_reservations(snapshot_id,project_id,node_id,disk_mib) VALUES('%s','project','%s',512)`, hexID("1", s.n), s.node))
	}
	registration := func(id, node, expires, snapshot string) string {
		return fmt.Sprintf(`INSERT INTO node_recovery_registrations(id,node_id,issuer_id,registration_sha256,registration,graph,ownership_closure) VALUES('%s','%s','admin',repeat('a',64),jsonb_build_object('expires_at',%s),'{}',jsonb_build_object('version',3,'snapshots',jsonb_build_array(jsonb_build_object('snapshot_id','%s','state','ready'))))`, id, node, expires, snapshot)
	}
	seed = append(seed,
		registration(hexID("5", "1"), "node-a", `to_char((clock_timestamp()+interval '1 hour') AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"')`, hexID("1", "1")),
		registration(hexID("5", "2"), "node-a", `'2026-01-01T00:00:00Z'`, hexID("1", "2")),
		registration(hexID("5", "3"), "node-b", `to_char((clock_timestamp()+interval '1 hour') AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"')`, hexID("1", "3")),
		`COMMIT`)
	if _, e := db.ExecContext(ctx, strings.Join(seed, ";\n")); e != nil {
		t.Fatal("seed", e)
	}
	rows := func(table string) string {
		t.Helper()
		var raw string
		if e := db.QueryRowContext(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text),'[]'::jsonb)::text FROM `+table+` t`).Scan(&raw); e != nil {
			t.Fatal(e)
		}
		return raw
	}
	tables := []string{"disk_snapshots", "snapshot_reservations", "node_recovery_registrations"}
	before := map[string]string{}
	for _, table := range tables {
		before[table] = rows(table)
	}
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
		if e := Verify(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	for _, table := range tables {
		if rows(table) != before[table] {
			t.Fatalf("upgrade changed %s", table)
		}
	}
	// Catalog: one WHEN-free BEFORE ROW INSERT/UPDATE/DELETE trigger per
	// table, beside (not replacing) the 0047 and 0084 fences.
	for table, existing := range map[string]string{"disk_snapshots": "reject_reboot_fenced_machine_write", "snapshot_reservations": "reject_reboot_fenced_snapshot_hold_write"} {
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger g JOIN pg_class c ON c.oid=g.tgrelid JOIN pg_proc p ON p.oid=g.tgfoid WHERE c.relname=$1 AND c.relnamespace=current_schema()::regnamespace AND NOT g.tgisinternal AND g.tgenabled='O' AND g.tgname='reboot_node_fence_'||c.relname AND p.proname='reject_reboot_bound_snapshot_write' AND g.tgtype&31=31 AND g.tgqual IS NULL`, table).Scan(&n); e != nil || n != 1 {
			t.Errorf("%s: node-held fence triggers=%d err=%v", table, n, e)
		}
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger g JOIN pg_class c ON c.oid=g.tgrelid JOIN pg_proc p ON p.oid=g.tgfoid WHERE c.relname=$1 AND c.relnamespace=current_schema()::regnamespace AND NOT g.tgisinternal AND p.proname=$2`, table, existing).Scan(&n); e != nil || n != 1 {
			t.Errorf("%s: machine fence triggers=%d err=%v", table, n, e)
		}
	}
	attempt := func(q string) (int64, error) {
		t.Helper()
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		r, e := tx.ExecContext(ctx, q)
		if e != nil {
			return 0, e
		}
		return r.RowsAffected()
	}
	fenceError := func(e error) bool {
		var pg *pgconn.PgError
		return errors.As(e, &pg) && pg.Code == "23514" && pg.ConstraintName == "machine_reboot_recovery_fence"
	}
	writes := func(s string) []string {
		id := hexID("1", s)
		return []string{
			`UPDATE disk_snapshots SET state='deleting' WHERE id='` + id + `'`,
			`UPDATE disk_snapshots SET id=id WHERE id='` + id + `'`,
			`UPDATE snapshot_reservations SET released_at=clock_timestamp() WHERE snapshot_id='` + id + `'`,
			`DELETE FROM snapshot_reservations WHERE snapshot_id='` + id + `'`,
		}
	}
	// Snapshot 1: bound by a live registration of its node. Every write is
	// refused, including a move off the node and a reinsert (both refused
	// before the foreign and primary keys).
	bound := append(writes("1"),
		`UPDATE snapshot_reservations SET node_id='node-b' WHERE snapshot_id='`+hexID("1", "1")+`'`,
		`INSERT INTO snapshot_reservations SELECT * FROM snapshot_reservations WHERE snapshot_id='`+hexID("1", "1")+`'`)
	for _, q := range bound {
		if _, e := attempt(q); !fenceError(e) {
			t.Errorf("bound snapshot write err=%v: %s", e, q)
		}
	}
	// Snapshot 2: its registration expired. Snapshot 3: named only by node
	// B's registration. Snapshot 4: on node B, named by no registration.
	for _, s := range []string{"2", "3", "4"} {
		for _, q := range writes(s) {
			if n, e := attempt(q); e != nil || n != 1 {
				t.Errorf("unbound snapshot %s write n=%d err=%v: %s", s, n, e, q)
			}
		}
	}
	// The registration's expiry ends the fence.
	if _, e := db.ExecContext(ctx, `UPDATE node_recovery_registrations SET registration=jsonb_build_object('expires_at','2026-01-01T00:00:00Z') WHERE id=$1`, hexID("5", "1")); e != nil {
		t.Fatal(e)
	}
	for _, q := range writes("1") {
		if n, e := attempt(q); e != nil || n != 1 {
			t.Errorf("expired binding still fences n=%d err=%v: %s", n, e, q)
		}
	}
}
