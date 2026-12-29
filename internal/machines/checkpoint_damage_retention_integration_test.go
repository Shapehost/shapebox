//go:build integration

package machines

import (
	"slices"
	"testing"
)

func TestCheckpointDamageRetentionReasons(t *testing.T) {
	_, db, ctx, _, _, _ := execStoreFixture(t)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	exec := func(q string) {
		t.Helper()
		if _, err := tx.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	// Keep real production queries and isolate each reference from unrelated
	// fixture state. These temporary rows grant no lifecycle authority.
	for _, table := range []string{"checkpoint_resume_attempts", "disk_snapshots", "snapshot_publications", "snapshot_restore_references", "publication_restore_references", "file_transfers", "terminal_sessions", "node_qualifications", "node_recovery_registrations", "machine_checkpoint_cold_recoveries", "checkpoint_transition_preparations", "checkpoint_ordinary_resume_recoveries", "machine_checkpoints", "snapshot_publication_tombstones", "machine_stops", "machine_deletions", "exec_helper_retirements"} {
		exec("CREATE TEMP TABLE " + table + " ON COMMIT DROP AS SELECT * FROM " + table + " WITH NO DATA")
	}
	resumeWork := []struct{ table, reason string }{
		{"checkpoint_resume_retirements", "resume_retirement"},
		{"checkpoint_resume_disposals", "resume_disposal"},
		{"checkpoint_ordinary_resume_disposals", "ordinary_disposal"},
		{"checkpoint_ordinary_resume_cleanups", "ordinary_cleanup"},
	}
	for _, work := range resumeWork {
		exec("CREATE TEMP TABLE " + work.table + " ON COMMIT DROP AS SELECT * FROM " + work.table + " WITH NO DATA")
	}
	check := func(want ...string) {
		t.Helper()
		got, err := damageReferenceReasons(ctx, tx, "m", "n", "g", "op", "cp")
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("holds %v want %v: %v", got, want, err)
		}
	}
	check("resume_receipt_missing")
	exec("INSERT INTO checkpoint_resume_attempts(machine_id,node_id,operation_id,resume_receipt,checkpoint_id) VALUES('m','n','op','{}','other')")
	check("resume_receipt_missing")
	exec("UPDATE checkpoint_resume_attempts SET checkpoint_id='cp'")
	check()
	// A completed recovery of an older checkpoint cannot settle downstream
	// work. An unrelated machine's pending rows must not hold this one.
	exec("INSERT INTO machine_checkpoints(id,machine_id) VALUES('older','m'),('other','peer')")
	exec("INSERT INTO checkpoint_ordinary_resume_recoveries(checkpoint_id,result) VALUES('older','{}')")
	for _, work := range resumeWork {
		exec("INSERT INTO " + work.table + "(checkpoint_id) VALUES('other')")
		check()
		exec("INSERT INTO " + work.table + "(checkpoint_id) VALUES('older')")
		check(work.reason)
		exec("UPDATE " + work.table + " SET result='{}',completed_at=clock_timestamp() WHERE checkpoint_id='older'")
		check()
	}
	exec("INSERT INTO checkpoint_resume_retirements(checkpoint_id,refusal,completed_at) VALUES('older','{}',clock_timestamp())")
	check()
	exec("INSERT INTO disk_snapshots(id,source_machine_id,state) VALUES('source','m','ready'),('peer','other','ready')")
	exec("INSERT INTO snapshot_publications(id,snapshot_id) VALUES('source','source'),('peer','peer')")
	exec("INSERT INTO snapshot_publication_tombstones(publication_id,collection_started_at,revoked_at,collected_at) VALUES('peer',now(),NULL,NULL),('source',NULL,NULL,NULL),('source',now(),now(),NULL),('source',now(),NULL,now())")
	exec("INSERT INTO machine_stops(machine_id,completed_at) VALUES('peer',NULL),('m',now())")
	exec("INSERT INTO machine_deletions(machine_id,completed_at) VALUES('peer',NULL),('m',now())")
	exec("INSERT INTO exec_helper_retirements(machine_id,acknowledged) VALUES('peer',false),('m',true)")
	check()
	for _, r := range []struct{ table, key string }{{"snapshot_restore_references", "snapshot_id"}, {"publication_restore_references", "publication_id"}} {
		insert := "INSERT INTO " + r.table + "(machine_id," + r.key + ") VALUES"
		exec(insert + "('other','peer')")
		check()
		for _, pair := range []string{"('other','source')", "('m','peer')"} {
			exec(insert + pair)
			check("restore_reference")
			exec("UPDATE " + r.table + " SET released_at=clock_timestamp()")
			check()
		}
	}
	exec(`INSERT INTO node_recovery_registrations(node_id,registration) VALUES
 ('n','{"expires_at":"2000-01-01T00:00:00.123456789Z"}'),('other','{"expires_at":"invalid"}')`)
	check()
	for _, c := range []struct{ reason, seed string }{
		{"resume_receipt_missing", "INSERT INTO checkpoint_resume_attempts(machine_id,node_id,operation_id) VALUES('m','n','older')"},
		{"file_transfer", "INSERT INTO file_transfers(machine_id,body) VALUES('m','{}')"},
		{"terminal_session", "INSERT INTO terminal_sessions(machine_id,phase) VALUES('m','running')"},
		{"qualification", "INSERT INTO node_qualifications(node_id,generation_sha256,expires_at) VALUES('n','g',now()+interval '1 minute')"},
		{"reboot", "INSERT INTO node_recovery_registrations(node_id,registration) VALUES('n','{}')"},
		{"reboot", `INSERT INTO node_recovery_registrations(node_id,registration) VALUES('n','{"expires_at":"2020-02-31T12:00:00Z"}')`},
		{"reboot", `INSERT INTO node_recovery_registrations(node_id,registration) VALUES('n','{"expires_at":"2000-01-01T24:00:00Z"}')`},
		{"reboot", `INSERT INTO node_recovery_registrations(node_id,registration) VALUES('n','{"expires_at":"2000-01-01T12:00:00+02:00"}')`},
		{"reboot", `INSERT INTO node_recovery_registrations(node_id,registration) VALUES('n','{"expires_at":"2000-01-01T00:00:60Z"}')`},
		{"reboot", `INSERT INTO node_recovery_registrations(node_id,registration) VALUES('n','{"expires_at":"1969-12-31T23:59:59Z"}')`},
		{"reboot", `INSERT INTO node_recovery_registrations(node_id,registration) VALUES('n','{"expires_at":"-infinity"}')`},
		{"reboot", `INSERT INTO node_recovery_registrations(node_id,registration) VALUES('n','{"expires_at":"9999-12-31T00:00:00Z"}')`},
		{"publication_collection", "INSERT INTO snapshot_publication_tombstones(publication_id,collection_started_at) VALUES('source',now())"},
		{"stop_pending", "UPDATE machine_stops SET completed_at=NULL WHERE machine_id='m'"},
		{"delete_pending", "UPDATE machine_deletions SET completed_at=NULL WHERE machine_id='m'"},
		{"exec_retirement", "UPDATE exec_helper_retirements SET acknowledged=false WHERE machine_id='m'"},
		{"snapshot_capture", "UPDATE disk_snapshots SET state='capturing' WHERE id='source'"},
		{"cold_recovery", "INSERT INTO machine_checkpoint_cold_recoveries(machine_id) VALUES('m')"},
		{"transition", "INSERT INTO checkpoint_transition_preparations(machine_id,expires_at) VALUES('m',now()+interval '1 minute')"},
		{"ordinary_recovery", "WITH c AS (INSERT INTO machine_checkpoints(id,machine_id) VALUES('cp','m') RETURNING id) INSERT INTO checkpoint_ordinary_resume_recoveries(checkpoint_id) SELECT id FROM c"},
	} {
		exec("SAVEPOINT reason")
		exec(c.seed)
		check(c.reason)
		exec("ROLLBACK TO reason")
		exec("RELEASE reason")
		check()
	}
}
