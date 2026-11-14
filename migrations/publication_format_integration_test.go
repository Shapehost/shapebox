//go:build integration

package migrations

import "testing"

func TestPublicationFormatUpgradePreservesVersion25(t *testing.T) {
	db, ctx := testDatabase(t)
	prior := []migration{{1, "operations", Version1SHA256, operationsSQL}, {2, "operation_transitions", Version2SHA256, transitionsSQL}, {3, "auth", Version3SHA256, authSQL}, {4, "node_enrollment", Version4SHA256, enrollmentSQL}, {5, "node_rotation", Version5SHA256, rotationSQL}, {6, "node_qualification", Version6SHA256, qualificationSQL}, {7, "node_artifact_policy", Version7SHA256, artifactPolicySQL}, {8, "qualification_retirement", Version8SHA256, retirementSQL}, {9, "machine_admission", Version9SHA256, machineAdmissionSQL}, {10, "command_receipts", Version10SHA256, commandReceiptsSQL}, {11, "runtime_observations", Version11SHA256, runtimeObservationsSQL}, {12, "machine_deletion", Version12SHA256, machineDeletionSQL}, {13, "machine_stop", Version13SHA256, machineStopSQL}, {14, "machine_incarnations", Version14SHA256, machineIncarnationsSQL}, {15, "machine_network_mode", Version15SHA256, machineNetworkModeSQL}, {16, "guest_exec", Version16SHA256, guestExecSQL}, {17, "runtime_profiles", Version17SHA256, runtimeProfilesSQL}, {18, "guest_files", Version18SHA256, guestFilesSQL}, {19, "terminal_sessions", Version19SHA256, terminalSessionsSQL}, {20, "disk_snapshots", Version20SHA256, diskSnapshotsSQL}, {21, "snapshot_publications", Version21SHA256, snapshotPublicationsSQL}, {22, "publication_dispatch", Version22SHA256, publicationDispatchSQL}, {23, "publication_cancellation", Version23SHA256, publicationCancellationSQL}, {24, "publication_restore", Version24SHA256, publicationRestoreSQL}, {25, "publication_restore_abort", Version25SHA256, publicationRestoreAbortSQL}}
	if e := apply(ctx, db, prior); e != nil {
		t.Fatal(e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal("replay", e)
	}
	var checksum string
	if e := db.QueryRowContext(ctx, `SELECT sha256 FROM schema_migrations WHERE version=25`).Scan(&checksum); e != nil || checksum != Version25SHA256 {
		t.Fatal("prior checksum", e)
	}
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='snapshot_publications' AND column_name IN ('manifest_version','manifest_format','encoder_profile') AND is_nullable='NO' AND column_default IS NOT NULL`).Scan(&n); e != nil || n != 3 {
		t.Fatal("legacy defaults", n, e)
	}
}
