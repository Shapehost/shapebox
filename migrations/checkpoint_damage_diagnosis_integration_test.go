//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

const checkpointDamageDiagnosisVersion = 93

// TestCheckpointDamageDiagnosisMigration (CKP-10 slice S1) checks the plan
// identity, then upgrades a version-92 schema: the probe and diagnosis
// tables exist, no column of machine_checkpoints or machines changed, the
// diagnosis guard and TRUNCATE refusal exist, and TRUNCATE is refused. Row
// behavior (append-only, no UPDATE or DELETE) is pinned on PostgreSQL by
// machines.TestCheckpointDamageDiagnosisRecordedOnceAndRetained.
func TestCheckpointDamageDiagnosisMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := checkpointDamageDiagnosisVersion
	if int64(len(plan)) != Version || Version != int64(v) || plan[v-1].version != int64(v) || plan[v-1].name != "checkpoint_damage_diagnosis" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(checkpointDamageDiagnosisSQL))) || SHA256 != plan[v-1].checksum {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if plan[v-2].checksum != Version92SHA256 || Version92SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(auditRoleSplitSQL))) {
		t.Fatal("migration 92 identity changed")
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	columns := func(table string) string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT string_agg(column_name||':'||data_type||':'||is_nullable,',' ORDER BY column_name COLLATE "C") FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=$1`, table).Scan(&out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	checkpoints, machines := columns("machine_checkpoints"), columns("machines")
	if e := apply(ctx, db, plan); e != nil {
		t.Fatal(e)
	}
	if columns("machine_checkpoints") != checkpoints || columns("machines") != machines {
		t.Fatal("0093 changed machine_checkpoints or machines")
	}
	if got := columns("checkpoint_damage_probes"); got != "challenge_id:text:NO,checkpoint_id:text:NO,expires_at:timestamp with time zone:NO,issued_at:timestamp with time zone:NO,probe:jsonb:NO" {
		t.Fatal("probe columns", got)
	}
	if got := columns("checkpoint_damage_diagnoses"); got != "challenge_id:text:NO,checkpoint_id:text:NO,class:text:NO,diagnosis_sha256:text:NO,machine_id:text:NO,node_id:text:NO,observation:jsonb:NO,project_id:text:NO,recorded_at:timestamp with time zone:NO,trigger:text:NO" {
		t.Fatal("diagnosis columns", got)
	}
	var triggers int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgrelid='checkpoint_damage_diagnoses'::regclass AND tgname IN ('checkpoint_damage_diagnosis_immutable','checkpoint_damage_diagnosis_truncate') AND NOT tgisinternal`).Scan(&triggers); e != nil || triggers != 2 {
		t.Fatal("triggers", triggers, e)
	}
	if _, e := db.ExecContext(ctx, `TRUNCATE checkpoint_damage_diagnoses`); sqlState(e) != "23514" {
		t.Fatal("TRUNCATE of retained diagnoses", e)
	}
	if e := apply(ctx, db, plan); e != nil {
		t.Fatal(e)
	}
}
