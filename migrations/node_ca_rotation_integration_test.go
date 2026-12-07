//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

// nodeCARotationVersion is this migration's number. If another migration
// takes it first, renumber the file and this constant together.
const nodeCARotationVersion = 79

// OPS-05 K2b (migration 0079): one steady rotation row, the phase shapes the
// commands rely on, and append-only retirement history.
func TestNodeCARotationMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := nodeCARotationVersion
	if plan[v-1].name != "node_ca_rotation" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(nodeCARotationSQL))) {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	var phase string
	var generation, rows int64
	if e := db.QueryRowContext(ctx, `SELECT phase,generation,(SELECT count(*) FROM node_ca_rotation) FROM node_ca_rotation WHERE id=1`).Scan(&phase, &generation, &rows); e != nil {
		t.Fatal(e)
	}
	if phase != "steady" || generation != 0 || rows != 1 {
		t.Fatalf("initial row %s %d %d", phase, generation, rows)
	}
	a, b := `decode(repeat('aa',32),'hex')`, `decode(repeat('bb',32),'hex')`
	staged := `UPDATE node_ca_rotation SET phase='staged',generation=1,from_ca_sha256=` + a + `,from_spki_sha256=` + a + `,to_ca_sha256=` + b + `,to_spki_sha256=` + b + `,staged_at=clock_timestamp(),staged_by='admin' WHERE id=1`
	refused := map[string]string{
		`INSERT INTO node_ca_rotation(id,phase,generation,updated_at) VALUES(2,'steady',0,clock_timestamp())`: "node_ca_rotation_singleton",
		`UPDATE node_ca_rotation SET phase='drained'`:                                                         "node_ca_rotation_phase",
		`UPDATE node_ca_rotation SET generation=-1`:                                                           "node_ca_rotation_generation",
		`UPDATE node_ca_rotation SET phase='staged'`:                                                          "node_ca_rotation_shape",
		`UPDATE node_ca_rotation SET from_ca_sha256=` + a:                                                     "node_ca_rotation_shape",
		strings.Replace(staged, `to_spki_sha256=`+b, `to_spki_sha256=`+a, 1):                                  "node_ca_rotation_shape",
		strings.Replace(staged, `to_ca_sha256=`+b, `to_ca_sha256=`+a, 1):                                      "node_ca_rotation_shape",
		// cut_over_excluded (0097) is set so that only the 0079 shape fails.
		strings.Replace(strings.Replace(staged, "phase='staged'", "phase='cut_over'", 1), "WHERE", ",cut_over_excluded='{}' WHERE", 1): "node_ca_rotation_shape",
		`DELETE FROM node_ca_rotation`: "node_ca_rotation_append_only",
		`INSERT INTO node_ca_retired VALUES(decode('aa','hex'),` + a + `,clock_timestamp(),'admin',1)`: "node_ca_retired_spki_length",
		`INSERT INTO node_ca_retired VALUES(` + a + `,decode('aa','hex'),clock_timestamp(),'admin',1)`: "node_ca_retired_ca_length",
	}
	for q, constraint := range refused {
		_, e := db.ExecContext(ctx, q)
		if e == nil || !strings.Contains(e.Error(), constraint) && !strings.Contains(fmt.Sprintf("%#v", e), constraint) {
			t.Errorf("%s: %v, want %s", q, e, constraint)
		}
	}
	if _, e := db.ExecContext(ctx, staged); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO node_ca_retired VALUES(`+a+`,`+a+`,clock_timestamp(),'admin',2)`); e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{`UPDATE node_ca_retired SET generation=3`, `DELETE FROM node_ca_retired`} {
		if _, e := db.ExecContext(ctx, q); e == nil || !strings.Contains(fmt.Sprintf("%v %#v", e, e), "node_ca_rotation_append_only") {
			t.Errorf("%s: %v", q, e)
		}
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO node_ca_retired VALUES(`+a+`,`+b+`,clock_timestamp(),'admin',3)`); e == nil {
		t.Error("one key retired twice")
	}
}
