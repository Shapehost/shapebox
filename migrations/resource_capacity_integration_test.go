//go:build integration

package migrations

import "testing"

func TestResourceCapacityUpgradePreservesLegacy(t *testing.T) {
	db, ctx := testDatabase(t)
	prior := []migration{{1, "operations", Version1SHA256, operationsSQL}, {2, "operation_transitions", Version2SHA256, transitionsSQL}, {3, "auth", Version3SHA256, authSQL}, {4, "node_enrollment", Version4SHA256, enrollmentSQL}, {5, "node_rotation", Version5SHA256, rotationSQL}, {6, "node_qualification", Version6SHA256, qualificationSQL}, {7, "node_artifact_policy", Version7SHA256, artifactPolicySQL}, {8, "qualification_retirement", Version8SHA256, retirementSQL}, {9, "machine_admission", Version9SHA256, machineAdmissionSQL}, {10, "command_receipts", Version10SHA256, commandReceiptsSQL}, {11, "runtime_observations", Version11SHA256, runtimeObservationsSQL}, {12, "machine_deletion", Version12SHA256, machineDeletionSQL}, {13, "machine_stop", Version13SHA256, machineStopSQL}, {14, "machine_incarnations", Version14SHA256, machineIncarnationsSQL}, {15, "machine_network_mode", Version15SHA256, machineNetworkModeSQL}, {16, "guest_exec", Version16SHA256, guestExecSQL}, {17, "runtime_profiles", Version17SHA256, runtimeProfilesSQL}, {18, "guest_files", Version18SHA256, guestFilesSQL}, {19, "terminal_sessions", Version19SHA256, terminalSessionsSQL}, {20, "disk_snapshots", Version20SHA256, diskSnapshotsSQL}, {21, "snapshot_publications", Version21SHA256, snapshotPublicationsSQL}, {22, "publication_dispatch", Version22SHA256, publicationDispatchSQL}, {23, "publication_cancellation", Version23SHA256, publicationCancellationSQL}, {24, "publication_restore", Version24SHA256, publicationRestoreSQL}, {25, "publication_restore_abort", Version25SHA256, publicationRestoreAbortSQL}, {26, "publication_format", Version26SHA256, publicationFormatSQL}, {27, "reserved_node_identity", Version27SHA256, reservedNodeIdentitySQL}}
	if e := apply(ctx, db, prior); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('legacy','lab','1',decode(repeat('a',64),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour'); INSERT INTO node_capacities(node_id,vcpus,memory_mib,disk_mib) VALUES('legacy',4,4096,4096)`); e != nil {
		t.Fatal(e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	var preserved bool
	if e := db.QueryRowContext(ctx, `SELECT resource_policy_sha256 IS NULL AND vcpus=4 AND memory_mib=4096 AND disk_mib=4096 FROM node_capacities WHERE node_id='legacy'`).Scan(&preserved); e != nil || !preserved {
		t.Fatal("legacy changed", e)
	}
	for _, pin := range []string{"", "abc", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"} {
		if _, e := db.ExecContext(ctx, `UPDATE node_capacities SET resource_policy_sha256=$1`, pin); e == nil {
			t.Fatal("invalid pin accepted")
		}
	}
	if _, e := db.ExecContext(ctx, `UPDATE node_capacities SET resource_policy_sha256=repeat('a',64)`); e != nil {
		t.Fatal(e)
	}
	var checksum string
	if e := db.QueryRowContext(ctx, `SELECT sha256 FROM schema_migrations WHERE version=27`).Scan(&checksum); e != nil || checksum != Version27SHA256 {
		t.Fatal("prior checksum", e)
	}
}
