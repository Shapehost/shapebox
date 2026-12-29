//go:build integration

package migrations

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// rebootFenceSnapshotHoldsVersion is this migration's number. If another
// migration takes it first, renumber the file and this constant together.
const rebootFenceSnapshotHoldsVersion = 84

// Every table created by 0020-0025 has one reboot fence class (CKP-06 F1').
var (
	// 0047 fences these by the snapshot's source machine.
	snapshotHold0047Tables = []string{"disk_snapshots", "snapshot_operations", "snapshot_publications"}
	// 0084 fences these; the value is the lineage column.
	snapshotHold0084Tables = map[string]string{
		"snapshot_reservations":              "snapshot_id",
		"snapshot_publication_reservations":  "publication_id",
		"snapshot_transfer_references":       "publication_id",
		"snapshot_publication_dispatch":      "publication_id",
		"snapshot_publication_cancellations": "publication_id",
		"snapshot_restore_references":        "machine_id",
		"publication_restore_references":     "machine_id",
		"publication_restore_aborts":         "machine_id",
	}
	snapshotHoldExemptTables = map[string]string{
		"snapshot_publication_quotas": "project-scoped publication quota; no machine lineage",
	}
)

// hexID is a 32-hex identifier: c repeated 31 times, then the suffix digit.
func hexID(c, s string) string { return strings.Repeat(c, 31) + s }

func snapshotHoldsSeedSQL83() string {
	// Sources: fenced (1) and open (2). Targets: tfenced (3) restores the open
	// source's snapshot and publication, topen (4) the fenced source's.
	machines := []struct{ name, s string }{{"fenced", "1"}, {"open", "2"}, {"tfenced", "3"}, {"topen", "4"}}
	seed := []string{`BEGIN`,
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','holds@example.test','unused',true)`,
		`INSERT INTO projects(id,name) VALUES('project','Holds')`,
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node','lab','serial',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`,
		`INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES(repeat('a',32),'admin',repeat('b',32),'lab','{}',repeat('c',64))`,
		`INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib) VALUES('template','admin','key',decode(repeat('a',64),'hex'),'Linux','lab',repeat('a',32),1,256,64,512,512)`,
	}
	op := func(id, action string) string {
		return fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('%s','project','%s','%s',decode(repeat('a',64),'hex'),'{}')`, id, action, id)
	}
	for _, m := range machines {
		create := hexID("a", m.s)
		seed = append(seed, op(create, "machine.create"),
			fmt.Sprintf(`INSERT INTO machines(id,project_id,template_id,operation_id,current_operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state) VALUES('%s','project','template','%s','%s','assignment-%s','node',repeat('d',64),1,1,'running','pending')`, m.name, create, create, m.name),
			fmt.Sprintf(`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES('%s','%s','node','assignment-%s',1,1,repeat('d',64))`, create, m.name, m.name),
			fmt.Sprintf(`INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib) VALUES('%s','node','project',1,320,1024)`, m.name))
	}
	for _, m := range machines[:2] {
		snapshot, publication, cancel := hexID("1", m.s), hexID("2", m.s), hexID("d", m.s)
		seed = append(seed, op(hexID("b", m.s), "snapshot.create"), op(hexID("c", m.s), "snapshot.publish"), op(cancel, "snapshot.publication.cancel"),
			fmt.Sprintf(`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,ready_at) VALUES('%s','project','%s','node','template','%s','ready','{}','{}',repeat('a',64),clock_timestamp())`, snapshot, m.name, hexID("b", m.s)),
			fmt.Sprintf(`INSERT INTO snapshot_reservations(snapshot_id,project_id,node_id,disk_mib) VALUES('%s','project','node',512)`, snapshot),
			fmt.Sprintf(`INSERT INTO snapshot_publications(id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,state,dispatch_started_at,cancel_operation_id,issuer_user_id) VALUES('%s','%s','project','%s','node','backend',repeat('a',64),'local',repeat('a',64),'{}',1,40,'canceling',clock_timestamp(),'%s','admin')`, publication, hexID("c", m.s), snapshot, cancel),
			fmt.Sprintf(`INSERT INTO snapshot_publication_reservations(publication_id,project_id,node_id,remote_mib,staging_mib) VALUES('%s','project','node',1,40)`, publication),
			fmt.Sprintf(`INSERT INTO snapshot_transfer_references(publication_id,snapshot_id,node_id,project_id) VALUES('%s','%s','node','project')`, publication, snapshot),
			fmt.Sprintf(`INSERT INTO snapshot_publication_dispatch(publication_id,command,command_sha256) VALUES('%s','{}',repeat('a',64))`, publication),
			fmt.Sprintf(`INSERT INTO snapshot_publication_cancellations(publication_id,cancel_operation_id,cancellation,cancellation_sha256,requested_at) VALUES('%s','%s','{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, publication, cancel))
	}
	for _, x := range []struct{ target, s, source string }{{"tfenced", "3", "2"}, {"topen", "4", "1"}} {
		seed = append(seed, op(hexID("e", x.s), "machine.restore"), op(hexID("f", x.s), "machine.restore.abort"),
			fmt.Sprintf(`INSERT INTO snapshot_restore_references(operation_id,snapshot_id,machine_id) VALUES('%s','%s','%s')`, hexID("e", x.s), hexID("1", x.source), x.target),
			fmt.Sprintf(`INSERT INTO publication_restore_references(operation_id,publication_id,machine_id,node_id,project_id,issuer_user_id,staging_mib) VALUES('%s','%s','%s','node','project','admin',40)`, hexID("a", x.s), hexID("2", x.source), x.target),
			fmt.Sprintf(`INSERT INTO publication_restore_aborts(operation_id,abort_operation_id,machine_id,abort,abort_sha256,requested_at) VALUES('%s','%s','%s','{}',repeat('a',64),clock_timestamp())`, hexID("a", x.s), hexID("f", x.s), x.target))
	}
	// The fences are recorded after the holds they cover, as reboot admission
	// does: 0047 refuses a new snapshot of a fenced machine.
	seed = append(seed,
		`INSERT INTO node_recovery_registrations(id,node_id,issuer_id,registration_sha256,registration,graph,ownership_closure) VALUES(repeat('5',32),'node','admin',repeat('a',64),'{}','{}','{}')`,
		`INSERT INTO machine_reboot_retirements(operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,fence_epoch,fence_sha256,fence,command) VALUES(repeat('6',32),repeat('5',32),'node','fenced','project','admin','reboot-fenced',1,repeat('a',64),'{}','{}'),(repeat('7',32),repeat('5',32),'node','tfenced','project','admin','reboot-tfenced',2,repeat('a',64),'{}','{}')`,
		`COMMIT`)
	return strings.Join(seed, ";\n")
}

// TestRebootFenceSnapshotHoldsMigration upgrades a version-83 schema that
// holds snapshot, publication and restore holds for two source machines and
// two restored machines, one of each reboot fenced. The upgrade keeps every
// row. Afterwards each hold table refuses every write of a fenced lineage and
// only of it. Restore references and aborts follow the restored machine, not
// the snapshot's or the publication's source.
func TestRebootFenceSnapshotHoldsMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := rebootFenceSnapshotHoldsVersion
	if int64(len(plan)) < int64(v) || plan[v-1].version != int64(v) || plan[v-1].name != "reboot_fence_snapshot_holds" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(rebootFenceSnapshotHoldsSQL))) || Version84SHA256 != plan[v-1].checksum {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if plan[v-2].checksum != Version83SHA256 || Version83SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(releaseSecurityFloorSQL))) {
		t.Fatal("migration 83 identity changed")
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, snapshotHoldsSeedSQL83()); e != nil {
		t.Fatal("seed", e)
	}
	tables := append(append([]string{}, snapshotHold0047Tables...), "snapshot_publication_quotas", "machines", "machine_reboot_retirements")
	for table := range snapshotHold0084Tables {
		tables = append(tables, table)
	}
	sort.Strings(tables)
	rows := func(table string) string {
		t.Helper()
		var raw string
		if e := db.QueryRowContext(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text),'[]'::jsonb)::text FROM `+table+` t`).Scan(&raw); e != nil {
			t.Fatal(e)
		}
		return raw
	}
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

	// Catalog: each table of 0020-0025 has exactly one class, and the class is
	// true of the schema.
	created := map[string]bool{}
	for _, migration := range plan[19:25] {
		for _, line := range strings.Split(migration.sql, "\n") {
			if rest, ok := strings.CutPrefix(line, "CREATE TABLE "); ok {
				created[strings.Fields(rest)[0]] = true
			}
		}
	}
	classes := map[string]int{}
	for _, table := range snapshotHold0047Tables {
		classes[table]++
	}
	for table := range snapshotHold0084Tables {
		classes[table]++
	}
	for table := range snapshotHoldExemptTables {
		classes[table]++
	}
	if len(created) != 12 || len(classes) != len(created) {
		t.Fatalf("0020-0025 created %d tables, %d classified", len(created), len(classes))
	}
	for table := range created {
		if classes[table] != 1 {
			t.Errorf("table %s from 0020-0025 has %d reboot fence classes", table, classes[table])
		}
	}
	triggers := func(table, function string) int {
		t.Helper()
		var n int
		// tgtype bits: 1 ROW, 2 BEFORE, 4 INSERT, 8 DELETE, 16 UPDATE. tgqual IS NULL: no WHEN clause,
		// so the fence cannot be made conditional.
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger g JOIN pg_class c ON c.oid=g.tgrelid JOIN pg_proc p ON p.oid=g.tgfoid WHERE c.relname=$1 AND c.relnamespace=current_schema()::regnamespace AND NOT g.tgisinternal AND g.tgenabled='O' AND g.tgname LIKE 'reboot\_fence\_%' AND (p.proname=$2 OR $2='')
 AND ($2<>'reject_reboot_fenced_snapshot_hold_write' OR (g.tgname='reboot_fence_'||c.relname AND g.tgtype&31=31 AND g.tgqual IS NULL))`, table, function).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	for _, table := range snapshotHold0047Tables {
		if n := triggers(table, "reject_reboot_fenced_machine_write"); n != 1 {
			t.Errorf("%s: 0047 fence triggers=%d", table, n)
		}
	}
	for table := range snapshotHold0084Tables {
		if n := triggers(table, "reject_reboot_fenced_snapshot_hold_write"); n != 1 {
			t.Errorf("%s: 0084 fence triggers=%d", table, n)
		}
		if n := triggers(table, ""); n != 1 {
			t.Errorf("%s: reboot fence triggers=%d", table, n)
		}
	}
	for table := range snapshotHoldExemptTables {
		if n := triggers(table, ""); n != 0 {
			t.Errorf("exempt %s has %d reboot fence triggers", table, n)
		}
	}

	// attempt runs q in a transaction that is rolled back, and returns the
	// rows q changed and, when check is set, its result in that transaction.
	attempt := func(q, check string) (int64, bool, error) {
		t.Helper()
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		r, e := tx.ExecContext(ctx, q)
		if e != nil {
			return 0, false, e
		}
		n, e := r.RowsAffected()
		if e != nil {
			t.Fatal(e)
		}
		ok := false
		if check != "" {
			if e = tx.QueryRowContext(ctx, check).Scan(&ok); e != nil {
				t.Fatal(e)
			}
		}
		return n, ok, nil
	}
	fenceError := func(e error) bool {
		var pg *pgconn.PgError
		return errors.As(e, &pg) && pg.Code == "23514" && pg.ConstraintName == "machine_reboot_recovery_fence"
	}
	type lineage struct{ key, lineage string }
	// Each table's key column (its first) and, per lineage, the key of the
	// seeded row and the lineage value naming that row's machine.
	type holdTable struct {
		key          string
		fenced, open lineage
	}
	snapshot := func(s string) lineage { return lineage{hexID("1", s), hexID("1", s)} }
	publication := func(s string) lineage { return lineage{hexID("2", s), hexID("2", s)} }
	holds := map[string]holdTable{
		"snapshot_reservations":              {"snapshot_id", snapshot("1"), snapshot("2")},
		"snapshot_publication_reservations":  {"publication_id", publication("1"), publication("2")},
		"snapshot_transfer_references":       {"publication_id", publication("1"), publication("2")},
		"snapshot_publication_dispatch":      {"publication_id", publication("1"), publication("2")},
		"snapshot_publication_cancellations": {"publication_id", publication("1"), publication("2")},
		// The fenced target's references name the open source and the open
		// target's name the fenced source: only the target decides.
		"snapshot_restore_references":    {"operation_id", lineage{hexID("e", "3"), "tfenced"}, lineage{hexID("e", "4"), "topen"}},
		"publication_restore_references": {"operation_id", lineage{hexID("a", "3"), "tfenced"}, lineage{hexID("a", "4"), "topen"}},
		"publication_restore_aborts":     {"operation_id", lineage{hexID("a", "3"), "tfenced"}, lineage{hexID("a", "4"), "topen"}},
	}
	if len(holds) != len(snapshotHold0084Tables) {
		t.Fatal("hold fixtures do not cover every fenced table")
	}
	for table, h := range holds {
		column := snapshotHold0084Tables[table]
		var first string
		if e := db.QueryRowContext(ctx, `SELECT attname FROM pg_attribute WHERE attrelid=$1::regclass AND attnum=1`, table).Scan(&first); e != nil || first != h.key {
			t.Fatalf("%s key column %q, err=%v", table, first, e)
		}
		for _, l := range []lineage{h.fenced, h.open} {
			var n int
			if e := db.QueryRowContext(ctx, `SELECT count(*) FROM `+table+` WHERE `+h.key+`=$1 AND `+column+`=$2`, l.key, l.lineage).Scan(&n); e != nil || n != 1 {
				t.Fatalf("%s fixture %s rows=%d err=%v", table, l.key, n, e)
			}
		}
		where := func(l lineage) string { return h.key + `='` + l.key + `'` }
		// with returns the row of l with column set to value, as a full row.
		with := func(l lineage, value string) string {
			return `SELECT (jsonb_populate_record(NULL::` + table + `,to_jsonb(x)||jsonb_build_object('` + column + `','` + value + `'))).* FROM ` + table + ` x WHERE ` + where(l)
		}
		var pg *pgconn.PgError
		// Insert: the fenced lineage is refused by the fence before the key,
		// the open one reaches its unique key.
		if _, _, e := attempt(`INSERT INTO `+table+` SELECT x.* FROM `+table+` x WHERE `+where(h.fenced), ""); !fenceError(e) {
			t.Errorf("%s: fenced insert err=%v", table, e)
		}
		if _, _, e := attempt(`INSERT INTO `+table+` SELECT x.* FROM `+table+` x WHERE `+where(h.open), ""); !errors.As(e, &pg) || pg.Code != "23505" {
			t.Errorf("%s: open insert should reach its unique key, err=%v", table, e)
		}
		// An unresolved lineage is refused by the fence, before the foreign key.
		if _, _, e := attempt(`INSERT INTO `+table+` `+with(h.open, hexID("9", "9")), ""); !fenceError(e) {
			t.Errorf("%s: unresolved lineage insert err=%v", table, e)
		}
		// Update: a fenced row cannot change, even to itself; an open row can.
		if _, _, e := attempt(`UPDATE `+table+` SET `+h.key+`=`+h.key+` WHERE `+where(h.fenced), ""); !fenceError(e) {
			t.Errorf("%s: fenced update err=%v", table, e)
		}
		if n, ok, e := attempt(`UPDATE `+table+` SET `+h.key+`=`+h.key+` WHERE `+where(h.open), `SELECT count(*)=1 FROM `+table+` WHERE `+where(h.open)); e != nil || n != 1 || !ok {
			t.Errorf("%s: open update n=%d ok=%v err=%v", table, n, ok, e)
		}
		// A fenced row cannot move to the open lineage, nor an open row to the
		// fenced one.
		if _, _, e := attempt(`UPDATE `+table+` SET `+column+`='`+h.open.lineage+`' WHERE `+where(h.fenced), ""); !fenceError(e) {
			t.Errorf("%s: fenced row moved out, err=%v", table, e)
		}
		if _, _, e := attempt(`UPDATE `+table+` SET `+column+`='`+h.fenced.lineage+`' WHERE `+where(h.open), ""); !fenceError(e) {
			t.Errorf("%s: open row moved into the fence, err=%v", table, e)
		}
		// Delete: refused for the fenced row; the open row is removed unless a
		// referencing row's foreign key refuses it.
		if _, _, e := attempt(`DELETE FROM `+table+` WHERE `+where(h.fenced), ""); !fenceError(e) {
			t.Errorf("%s: fenced delete err=%v", table, e)
		}
		if n, ok, e := attempt(`DELETE FROM `+table+` WHERE `+where(h.open), `SELECT count(*)=0 FROM `+table+` WHERE `+where(h.open)); e != nil && (!errors.As(e, &pg) || pg.Code != "23503") || e == nil && (n != 1 || !ok) {
			t.Errorf("%s: open delete n=%d ok=%v err=%v", table, n, ok, e)
		}
	}

	// The release a deletion or a successful restored boot writes: refused for
	// the fenced target, applied for the open target whose snapshot and
	// publication come from the fenced source.
	for _, table := range []string{"snapshot_restore_references", "publication_restore_references"} {
		release := `UPDATE ` + table + ` SET released_at=COALESCE(released_at,clock_timestamp()) WHERE machine_id=`
		if _, _, e := attempt(release+`'tfenced'`, ""); !fenceError(e) {
			t.Errorf("%s: fenced target released, err=%v", table, e)
		}
		if n, ok, e := attempt(release+`'topen'`, `SELECT released_at IS NOT NULL FROM `+table+` WHERE machine_id='topen'`); e != nil || n != 1 || !ok {
			t.Errorf("%s: open target release n=%d ok=%v err=%v", table, n, ok, e)
		}
	}
	// Each release of the open source's publication and snapshot holds
	// applies; the same statement on the fenced source is refused.
	for _, s := range []struct {
		source string
		fenced bool
	}{{"1", true}, {"2", false}} {
		for _, q := range []string{
			`UPDATE snapshot_reservations SET released_at=clock_timestamp() WHERE snapshot_id='` + hexID("1", s.source) + `'`,
			`UPDATE snapshot_publication_reservations SET remote_released_at=clock_timestamp(),staging_released_at=clock_timestamp() WHERE publication_id='` + hexID("2", s.source) + `'`,
			`UPDATE snapshot_transfer_references SET released_at=clock_timestamp() WHERE publication_id='` + hexID("2", s.source) + `'`,
			`UPDATE snapshot_publication_dispatch SET result='{}',result_sha256=decode(repeat('ab',32),'hex'),completion='{}' WHERE publication_id='` + hexID("2", s.source) + `'`,
			`UPDATE snapshot_publication_cancellations SET drained_completion='{}' WHERE publication_id='` + hexID("2", s.source) + `'`,
			`UPDATE publication_restore_aborts SET drained_at=clock_timestamp() WHERE machine_id='` + map[bool]string{true: "tfenced", false: "topen"}[s.fenced] + `'`,
		} {
			n, _, e := attempt(q, "")
			if s.fenced && !fenceError(e) {
				t.Errorf("fenced lineage write err=%v: %s", e, q)
			}
			if !s.fenced && (e != nil || n != 1) {
				t.Errorf("open lineage write n=%d err=%v: %s", n, e, q)
			}
		}
	}

	// The fence serializes with reboot admission, which locks the machine
	// FOR UPDATE: a hold write of that machine waits for the lock.
	admission, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer admission.Rollback()
	var locked string
	if e = admission.QueryRowContext(ctx, `SELECT id FROM machines WHERE id='open' FOR UPDATE`).Scan(&locked); e != nil {
		t.Fatal(e)
	}
	writer, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer writer.Rollback()
	if _, e = writer.ExecContext(ctx, `SET LOCAL lock_timeout='200ms'`); e != nil {
		t.Fatal(e)
	}
	var pg *pgconn.PgError
	if _, e = writer.ExecContext(ctx, `UPDATE snapshot_reservations SET released_at=clock_timestamp() WHERE snapshot_id='`+hexID("1", "2")+`'`); !errors.As(e, &pg) || pg.Code != "55P03" {
		t.Fatal("hold write did not wait for the machine lock", e)
	}
}
