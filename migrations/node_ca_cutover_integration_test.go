//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

// nodeCACutoverVersion is this migration's number. If another migration
// takes it first, renumber the file and this constant together.
const nodeCACutoverVersion = 97

// OPS-05 K2b cut-over with K3 (migration 0097): the exclusions recorded with
// a cut-over exist exactly in cut_over, as a bounded list of node IDs, and an
// upgrade from 0096 keeps the existing row.
func TestNodeCACutoverMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := nodeCACutoverVersion
	if int64(len(plan)) < int64(v) || plan[v-1].version != int64(v) || plan[v-1].name != "node_ca_cutover" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(nodeCACutoverSQL))) {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if Version == int64(v) && SHA256 != plan[v-1].checksum {
		t.Fatal("SHA256 constant does not match the latest migration")
	}
	if plan[v-2].checksum != Version96SHA256 || Version96SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(checkpointDamageFenceSQL))) {
		t.Fatal("migration 96 identity changed")
	}
	// A 0096 database with a staged rotation upgrades unchanged.
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	a, b := `decode(repeat('aa',32),'hex')`, `decode(repeat('bb',32),'hex')`
	if _, e := db.ExecContext(ctx, `UPDATE node_ca_rotation SET phase='staged',generation=1,from_ca_sha256=`+a+`,from_spki_sha256=`+a+`,to_ca_sha256=`+b+`,to_spki_sha256=`+b+`,staged_at=clock_timestamp(),staged_by='admin' WHERE id=1`); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	var phase string
	var excludedNull bool
	if e := db.QueryRowContext(ctx, `SELECT phase,cut_over_excluded IS NULL FROM node_ca_rotation WHERE id=1`).Scan(&phase, &excludedNull); e != nil || phase != "staged" || !excludedNull {
		t.Fatalf("upgraded row %s %v %v", phase, excludedNull, e)
	}
	n1, n2 := strings.Repeat("0", 31)+"1", strings.Repeat("0", 31)+"2"
	cut := `UPDATE node_ca_rotation SET phase='cut_over',generation=2,cut_over_at=clock_timestamp(),cut_over_by='admin',cut_over_excluded=%s WHERE id=1`
	refused := map[string]string{
		fmt.Sprintf(cut, "NULL"):                                                                     "node_ca_rotation_excluded",
		`UPDATE node_ca_rotation SET cut_over_excluded='{}'`:                                         "node_ca_rotation_excluded",
		fmt.Sprintf(cut, "ARRAY['node-a']"):                                                          "node_ca_rotation_excluded_shape",
		fmt.Sprintf(cut, "ARRAY['"+strings.ToUpper(strings.Repeat("a", 32))+"']"):                    "node_ca_rotation_excluded_shape",
		fmt.Sprintf(cut, "ARRAY['"+n1+"',NULL]"):                                                     "node_ca_rotation_excluded_shape",
		fmt.Sprintf(cut, "ARRAY['"+n1+"x']"):                                                         "node_ca_rotation_excluded_shape",
		fmt.Sprintf(cut, "(SELECT array_agg(lpad(to_hex(g),32,'0')) FROM generate_series(1,257) g)"): "node_ca_rotation_excluded_shape",
	}
	for q, constraint := range refused {
		_, e := db.ExecContext(ctx, q)
		if e == nil || !strings.Contains(e.Error(), constraint) && !strings.Contains(fmt.Sprintf("%#v", e), constraint) {
			t.Errorf("%s: %v, want %s", q, e, constraint)
		}
	}
	for _, list := range []string{"'{}'::text[]", "ARRAY['" + n1 + "','" + n2 + "']", "(SELECT array_agg(lpad(to_hex(g),32,'0')) FROM generate_series(1,256) g)"} {
		if _, e := db.ExecContext(ctx, fmt.Sprintf(cut, list)); e != nil {
			t.Fatalf("%s refused: %v", list, e)
		}
	}
	// Back to steady needs the list cleared.
	steady := `UPDATE node_ca_rotation SET phase='steady',generation=3,from_ca_sha256=NULL,from_spki_sha256=NULL,to_ca_sha256=NULL,to_spki_sha256=NULL,staged_at=NULL,staged_by=NULL,cut_over_at=NULL,cut_over_by=NULL WHERE id=1`
	if _, e := db.ExecContext(ctx, steady); e == nil || !strings.Contains(e.Error()+fmt.Sprintf("%#v", e), "node_ca_rotation_excluded") {
		t.Fatalf("steady with exclusions: %v", e)
	}
	if _, e := db.ExecContext(ctx, strings.Replace(steady, "cut_over_by=NULL", "cut_over_by=NULL,cut_over_excluded=NULL", 1)); e != nil {
		t.Fatal(e)
	}
}
