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

// rebootDeletedOwnerCollectionVersion is this migration's number. If another
// migration takes it first, renumber the file and this constant together.
const rebootDeletedOwnerCollectionVersion = 86

// TestRebootDeletedOwnerCollectionMigration upgrades a version-85 schema with
// a completed and a pending machine deletion and a retirement-bound
// collection. The upgrade keeps every row. Afterwards a collection row may
// name a completed deletion only of a deleted, released, never fenced machine
// without checkpoint history, on its own node and project; it names exactly
// one authority; and a completed deletion refuses UPDATE, DELETE and
// TRUNCATE while a pending one stays writable (CompleteDelete).
func TestRebootDeletedOwnerCollectionMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := rebootDeletedOwnerCollectionVersion
	if int64(len(plan)) < int64(v) || plan[v-1].version != int64(v) || plan[v-1].name != "reboot_deleted_owner_collection" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(rebootDeletedOwnerCollectionSQL))) || Version86SHA256 != plan[v-1].checksum {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if plan[v-2].checksum != Version85SHA256 || Version85SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(rebootNodeHeldSnapshotFenceSQL))) {
		t.Fatal("migration 85 identity changed")
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	op := func(id, action, status string) string {
		return fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES('%s','project','%s','%s',decode(repeat('a',64),'hex'),'{}','%s')`, id, action, id, status)
	}
	// machine seeds one machine on node A with its incarnation and
	// reservation; released marks the reservation released.
	machine := func(name, create, state string, released bool) []string {
		r := "NULL"
		if released {
			r = "clock_timestamp()"
		}
		return []string{
			op(create, "machine.create", "succeeded"),
			fmt.Sprintf(`INSERT INTO machines(id,project_id,template_id,operation_id,current_operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state) VALUES('%s','project','template','%s','%s','assignment-%s','node-a',repeat('d',64),1,1,'%s','%s')`, name, create, create, name, state, state),
			fmt.Sprintf(`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES('%s','%s','node-a','assignment-%s',1,1,repeat('d',64))`, create, name, name),
			fmt.Sprintf(`INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib,released_at,compute_released_at) VALUES('%s','node-a','project',1,320,1024,%s,%s)`, name, r, r),
		}
	}
	deletion := func(name, create, del string, completed bool) []string {
		status, done := "pending", "NULL,NULL,NULL,NULL"
		if completed {
			status, done = "succeeded", `clock_timestamp(),decode(repeat('ab',32),'hex'),'{}','{}'`
		}
		return []string{op(del, "machine.delete", status),
			fmt.Sprintf(`INSERT INTO machine_deletions(machine_id,operation_id,create_operation_id,node_id,command_sha256,completed_at,receipt_sha256,runtime_receipt,completion) VALUES('%s','%s','%s','node-a',repeat('e',64),%s)`, name, del, create, done)}
	}
	seed := []string{`BEGIN`,
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','deleted@example.test','unused',true)`,
		`INSERT INTO projects(id,name) VALUES('project','Deleted'),('other','Other')`,
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node-a','lab','serial-a',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour'),('node-b','lab','serial-b',decode(repeat('cd',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`,
		`INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES(repeat('a',32),'admin',repeat('b',32),'lab','{}',repeat('c',64))`,
		`INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib) VALUES('template','admin','key',decode(repeat('a',64),'hex'),'Linux','lab',repeat('a',32),1,256,64,512,512)`,
		`INSERT INTO node_recovery_registrations(id,node_id,issuer_id,registration_sha256,registration,graph,ownership_closure) VALUES('` + hexID("f", "1") + `','node-a','admin',repeat('a',64),'{}','{}','{}')`,
	}
	seed = append(seed, machine("gone", hexID("a", "1"), "deleted", true)...)
	seed = append(seed, deletion("gone", hexID("a", "1"), hexID("d", "1"), true)...)
	seed = append(seed, machine("gone2", hexID("a", "3"), "deleted", true)...)
	seed = append(seed, deletion("gone2", hexID("a", "3"), hexID("d", "3"), true)...)
	seed = append(seed, machine("going", hexID("a", "2"), "stopped", false)...)
	seed = append(seed, deletion("going", hexID("a", "2"), hexID("d", "2"), false)...)
	seed = append(seed, `UPDATE machines SET desired_state='deleted' WHERE id='going'`, `COMMIT`)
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
	tables := []string{"machine_deletions", "machine_reservations", "machine_reboot_collections", "machines"}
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
		after := rows(table)
		if table == "machine_reboot_collections" {
			continue // no rows; the new column is NULL for any existing row
		}
		if after != before[table] {
			t.Fatalf("upgrade changed %s", table)
		}
	}
	attempt := func(statements ...string) error {
		t.Helper()
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		for _, q := range statements {
			if _, e = tx.ExecContext(ctx, q); e != nil {
				return e
			}
		}
		return nil
	}
	constraint := func(e error, name string) bool {
		var pg *pgconn.PgError
		return errors.As(e, &pg) && pg.Code == "23514" && pg.ConstraintName == name
	}
	collection := func(id, machine, project, node, deletion string) []string {
		return []string{op(id, "machine.reboot.collect", "running"),
			fmt.Sprintf(`INSERT INTO machine_reboot_collections(operation_id,deletion_operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,command_sha256,command) VALUES('%s','%s','%s','%s','%s','%s','admin','%s',repeat('f',64),'{}')`, id, deletion, hexID("f", "1"), node, machine, project, id)}
	}
	good := collection(hexID("c", "1"), "gone", "project", "node-a", hexID("d", "1"))
	if e := attempt(good...); e != nil {
		t.Fatal("completed deletion refused", e)
	}
	authority := "reboot_deleted_collection_authority"
	for name, c := range map[string]struct {
		pre []string
		row []string
	}{
		"pending deletion": {nil, collection(hexID("c", "2"), "going", "project", "node-a", hexID("d", "2"))},
		"other machine":    {nil, collection(hexID("c", "3"), "going", "project", "node-a", hexID("d", "1"))},
		"other node":       {nil, collection(hexID("c", "4"), "gone", "project", "node-b", hexID("d", "1"))},
		// Each of these violates exactly one condition of the trigger.
		"deletion of another deleted machine": {nil, collection(hexID("c", "6"), "gone2", "project", "node-a", hexID("d", "1"))},
		"deletion not completed":              {[]string{`SET LOCAL session_replication_role=replica`, `UPDATE machine_deletions SET completed_at=NULL,receipt_sha256=NULL,runtime_receipt=NULL,completion=NULL WHERE machine_id='gone'`, `SET LOCAL session_replication_role=origin`}, good},
		"deletion on another node":            {[]string{`SET LOCAL session_replication_role=replica`, `UPDATE machine_deletions SET node_id='node-b' WHERE machine_id='gone'`, `SET LOCAL session_replication_role=origin`}, good},
		"other project":                       {nil, collection(hexID("c", "5"), "gone", "other", "node-a", hexID("d", "1"))},
		"machine not deleted":                 {[]string{`UPDATE machines SET observed_state='stopped' WHERE id='gone'`}, good},
		"desired not deleted":                 {[]string{`UPDATE machines SET desired_state='stopped' WHERE id='gone'`}, good},
		"reservation held":                    {[]string{`UPDATE machine_reservations SET released_at=NULL WHERE machine_id='gone'`}, good},
		"compute held":                        {[]string{`UPDATE machine_reservations SET compute_released_at=NULL,released_at=NULL WHERE machine_id='gone'`}, good},
		// Rows no product path writes for a deleted machine, seeded with
		// foreign keys and user triggers off (replica role).
		"storage receipted":  {[]string{`SET LOCAL session_replication_role=replica`, `UPDATE machine_reservations SET disk_released_at=clock_timestamp(),reboot_storage_release_receipt='{}' WHERE machine_id='gone'`, `SET LOCAL session_replication_role=origin`}, good},
		"reboot retired":     {[]string{`SET LOCAL session_replication_role=replica`, fmt.Sprintf(`INSERT INTO machine_reboot_retirements(operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,fence_epoch,fence_sha256,fence,command) VALUES('%s','%s','node-a','gone','project','admin','r',1,repeat('f',64),'{}','{}')`, hexID("e", "1"), hexID("f", "1")), `SET LOCAL session_replication_role=origin`}, good},
		"checkpoint history": {[]string{`SET LOCAL session_replication_role=replica`, fmt.Sprintf(`INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at) VALUES('%s','project','gone','node-a','admin','%s','%s','retired','{}',clock_timestamp())`, hexID("e", "3"), hexID("a", "1"), hexID("e", "2")), `SET LOCAL session_replication_role=origin`}, good},
	} {
		statements := append(append([]string{}, c.pre...), c.row...)
		if e := attempt(statements...); !constraint(e, authority) {
			// A seed statement of the case itself must not be the refusal.
			if e != nil && strings.Contains(e.Error(), "does not exist") {
				t.Fatalf("%s: fixture %v", name, e)
			}
			t.Errorf("%s: err=%v, want %s", name, e, authority)
		}
	}
	// Exactly one authority per collection row (foreign keys and the
	// authority triggers off, so only the CHECK decides).
	columns := `INSERT INTO machine_reboot_collections(operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,command_sha256,command%s) VALUES('` + hexID("c", "1") + `','` + hexID("f", "1") + `','node-a','gone','project','admin','k',repeat('f',64),'{}'%s)`
	for name, q := range map[string]string{
		"none":                fmt.Sprintf(columns, "", ""),
		"deletion+cleanup":    fmt.Sprintf(columns, ",deletion_operation_id,cleanup_operation_id", ",'"+hexID("d", "1")+"','x'"),
		"deletion+retirement": fmt.Sprintf(columns, ",deletion_operation_id,retirement_operation_id", ",'"+hexID("d", "1")+"','x'"),
		"all three":           fmt.Sprintf(columns, ",deletion_operation_id,retirement_operation_id,cleanup_operation_id", ",'"+hexID("d", "1")+"','x','y'"),
	} {
		e := attempt(`SET LOCAL session_replication_role=replica`, q)
		var pg *pgconn.PgError
		if !errors.As(e, &pg) || pg.Code != "23514" || pg.ConstraintName != "machine_reboot_collections_one_authority" {
			t.Errorf("%s: err=%v", name, e)
		}
	}
	// A completed deletion is immutable; a pending one is not.
	history := "machine_deletion_history"
	for _, q := range []string{
		`UPDATE machine_deletions SET receipt_sha256=decode(repeat('cd',32),'hex') WHERE machine_id='gone'`,
		`UPDATE machine_deletions SET machine_id=machine_id WHERE machine_id='gone'`,
		`DELETE FROM machine_deletions WHERE machine_id='gone'`,
	} {
		if e := attempt(q); !constraint(e, history) {
			t.Errorf("completed deletion write err=%v: %s", e, q)
		}
	}
	// TRUNCATE: the foreign key from machine_reboot_collections refuses a
	// plain TRUNCATE first; a CASCADE reaches the statement triggers, of
	// which this table's is one (TestRowRefusalTablesRefuseTruncate checks
	// that it really refuses).
	for _, q := range []string{`TRUNCATE machine_deletions`, `TRUNCATE machine_deletions CASCADE`} {
		var pg *pgconn.PgError
		if e := attempt(q); !errors.As(e, &pg) || (pg.Code != "23514" && pg.Code != "0A000") {
			t.Errorf("TRUNCATE accepted err=%v: %s", e, q)
		}
	}
	var guards int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger g JOIN pg_class c ON c.oid=g.tgrelid JOIN pg_proc p ON p.oid=g.tgfoid WHERE c.relname='machine_deletions' AND c.relnamespace=current_schema()::regnamespace AND NOT g.tgisinternal AND g.tgenabled='O' AND ((p.proname='refuse_machine_deletion_truncate' AND g.tgtype&35=34) OR (p.proname='preserve_completed_machine_deletion' AND g.tgtype&27=27))`).Scan(&guards); e != nil || guards != 2 {
		t.Errorf("machine_deletions guards=%d err=%v", guards, e)
	}
	complete := `UPDATE machine_deletions SET completed_at=clock_timestamp(),receipt_sha256=decode(repeat('ab',32),'hex'),runtime_receipt='{}',completion='{}' WHERE machine_id='going'`
	if e := attempt(complete); e != nil {
		t.Fatal("pending deletion not completable", e)
	}
	if e := attempt(`DELETE FROM machine_deletions WHERE machine_id='going'`); e != nil {
		t.Fatal("pending deletion not deletable", e)
	}
}
