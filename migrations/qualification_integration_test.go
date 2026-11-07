//go:build integration

package migrations

import "testing"

func TestQualificationUpgradePreservesVersionFiveInventory(t *testing.T) {
	db, ctx := testDatabase(t)
	prior := []migration{{1, "operations", Version1SHA256, operationsSQL}, {2, "operation_transitions", Version2SHA256, transitionsSQL}, {3, "auth", Version3SHA256, authSQL}, {4, "node_enrollment", Version4SHA256, enrollmentSQL}, {5, "node_rotation", Version5SHA256, rotationSQL}}
	if e := apply(ctx, db, prior); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,last_sequence,capabilities) VALUES('existing','lab','1',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour',7,'{"os":"linux"}')`); e != nil {
		t.Fatal(e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	var seq, epoch int64
	var state string
	var absent bool
	e := db.QueryRowContext(ctx, `SELECT last_sequence,qualification_epoch,state,reported_generation IS NULL AND qualification_id IS NULL AND qualification_valid_until IS NULL FROM nodes WHERE id='existing'`).Scan(&seq, &epoch, &state, &absent)
	if e != nil || seq != 7 || epoch != 0 || state != "Validating" || !absent {
		t.Fatal(seq, epoch, state, absent, e)
	}
	if e = Apply(ctx, db); e != nil {
		t.Fatal("upgrade replay", e)
	}
}
