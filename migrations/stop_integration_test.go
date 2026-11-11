//go:build integration

package migrations

import "testing"

func TestStopUpgradeFromDeletionSchema(t *testing.T) {
	db, ctx := testDatabase(t)
	prior := []migration{{1, "operations", Version1SHA256, operationsSQL}, {2, "operation_transitions", Version2SHA256, transitionsSQL}, {3, "auth", Version3SHA256, authSQL}, {4, "node_enrollment", Version4SHA256, enrollmentSQL}, {5, "node_rotation", Version5SHA256, rotationSQL}, {6, "node_qualification", Version6SHA256, qualificationSQL}, {7, "node_artifact_policy", Version7SHA256, artifactPolicySQL}, {8, "qualification_retirement", Version8SHA256, retirementSQL}, {9, "machine_admission", Version9SHA256, machineAdmissionSQL}, {10, "command_receipts", Version10SHA256, commandReceiptsSQL}, {11, "runtime_observations", Version11SHA256, runtimeObservationsSQL}, {12, "machine_deletion", Version12SHA256, machineDeletionSQL}}
	if e := apply(ctx, db, prior); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	var count int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_stops`).Scan(&count); e != nil || count != 0 {
		t.Fatal(count, e)
	}
	var exists bool
	if e := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='machines' AND column_name='desired_revision' AND is_nullable='NO')`).Scan(&exists); e != nil || !exists {
		t.Fatal(exists, e)
	}
}
