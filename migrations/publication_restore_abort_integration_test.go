//go:build integration

package migrations

import "testing"

func TestPublicationRestoreAbortUpgradePreservesRestoreHistory(t *testing.T) {
	db, ctx := testDatabase(t)
	prior := []migration{{1, "operations", Version1SHA256, operationsSQL}, {2, "operation_transitions", Version2SHA256, transitionsSQL}, {3, "auth", Version3SHA256, authSQL}, {4, "node_enrollment", Version4SHA256, enrollmentSQL}, {5, "node_rotation", Version5SHA256, rotationSQL}, {6, "node_qualification", Version6SHA256, qualificationSQL}, {7, "node_artifact_policy", Version7SHA256, artifactPolicySQL}, {8, "qualification_retirement", Version8SHA256, retirementSQL}, {9, "machine_admission", Version9SHA256, machineAdmissionSQL}, {10, "command_receipts", Version10SHA256, commandReceiptsSQL}, {11, "runtime_observations", Version11SHA256, runtimeObservationsSQL}, {12, "machine_deletion", Version12SHA256, machineDeletionSQL}, {13, "machine_stop", Version13SHA256, machineStopSQL}, {14, "machine_incarnations", Version14SHA256, machineIncarnationsSQL}, {15, "machine_network_mode", Version15SHA256, machineNetworkModeSQL}, {16, "guest_exec", Version16SHA256, guestExecSQL}, {17, "runtime_profiles", Version17SHA256, runtimeProfilesSQL}, {18, "guest_files", Version18SHA256, guestFilesSQL}, {19, "terminal_sessions", Version19SHA256, terminalSessionsSQL}, {20, "disk_snapshots", Version20SHA256, diskSnapshotsSQL}, {21, "snapshot_publications", Version21SHA256, snapshotPublicationsSQL}, {22, "publication_dispatch", Version22SHA256, publicationDispatchSQL}, {23, "publication_cancellation", Version23SHA256, publicationCancellationSQL}, {24, "publication_restore", Version24SHA256, publicationRestoreSQL}}
	if e := apply(ctx, db, prior); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO projects(id,name) VALUES('retained','Retained'); INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES(repeat('a',32),'retained','snapshot.publish','old',decode(repeat('b',64),'hex'),'{}')`); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	var checksum, status, nullable string
	if e := db.QueryRowContext(ctx, `SELECT sha256 FROM schema_migrations WHERE version=24`).Scan(&checksum); e != nil || checksum != Version24SHA256 {
		t.Fatal(checksum, e)
	}
	if e := db.QueryRowContext(ctx, `SELECT status FROM operations WHERE id=repeat('a',32)`).Scan(&status); e != nil || status != "pending" {
		t.Fatal(status, e)
	}
	if e := db.QueryRowContext(ctx, `SELECT is_nullable FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='snapshot_publications' AND column_name='issuer_user_id'`).Scan(&nullable); e != nil || nullable != "YES" {
		t.Fatal("legacy issuer must not be invented", nullable, e)
	}
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM publication_restore_aborts`).Scan(&n); e != nil || n != 0 {
		t.Fatal("upgrade invented abort", n, e)
	}
}
