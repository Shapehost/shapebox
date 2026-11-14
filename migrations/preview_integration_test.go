//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestPreviewAuthorityUpgradePreservesVersion30(t *testing.T) {
	db, ctx := testDatabase(t)
	prior := []migration{{1, "operations", Version1SHA256, operationsSQL}, {2, "operation_transitions", Version2SHA256, transitionsSQL}, {3, "auth", Version3SHA256, authSQL}, {4, "node_enrollment", Version4SHA256, enrollmentSQL}, {5, "node_rotation", Version5SHA256, rotationSQL}, {6, "node_qualification", Version6SHA256, qualificationSQL}, {7, "node_artifact_policy", Version7SHA256, artifactPolicySQL}, {8, "qualification_retirement", Version8SHA256, retirementSQL}, {9, "machine_admission", Version9SHA256, machineAdmissionSQL}, {10, "command_receipts", Version10SHA256, commandReceiptsSQL}, {11, "runtime_observations", Version11SHA256, runtimeObservationsSQL}, {12, "machine_deletion", Version12SHA256, machineDeletionSQL}, {13, "machine_stop", Version13SHA256, machineStopSQL}, {14, "machine_incarnations", Version14SHA256, machineIncarnationsSQL}, {15, "machine_network_mode", Version15SHA256, machineNetworkModeSQL}, {16, "guest_exec", Version16SHA256, guestExecSQL}, {17, "runtime_profiles", Version17SHA256, runtimeProfilesSQL}, {18, "guest_files", Version18SHA256, guestFilesSQL}, {19, "terminal_sessions", Version19SHA256, terminalSessionsSQL}, {20, "disk_snapshots", Version20SHA256, diskSnapshotsSQL}, {21, "snapshot_publications", Version21SHA256, snapshotPublicationsSQL}, {22, "publication_dispatch", Version22SHA256, publicationDispatchSQL}, {23, "publication_cancellation", Version23SHA256, publicationCancellationSQL}, {24, "publication_restore", Version24SHA256, publicationRestoreSQL}, {25, "publication_restore_abort", Version25SHA256, publicationRestoreAbortSQL}, {26, "publication_format", Version26SHA256, publicationFormatSQL}, {27, "reserved_node_identity", Version27SHA256, reservedNodeIdentitySQL}, {28, "resource_capacity_policy", Version28SHA256, resourceCapacityPolicySQL}, {29, "desktop_authority", Version29SHA256, desktopAuthoritySQL}, {30, "file_stream", Version30SHA256, fileStreamSQL}}
	if e := apply(ctx, db, prior); e != nil {
		t.Fatal(e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal("replay", e)
	}
	if fmt.Sprintf("%x", sha256.Sum256([]byte(fileStreamSQL))) != Version30SHA256 {
		t.Fatal("legacy migration checksum")
	}
	for _, name := range []string{"preview_routes", "preview_tickets", "preview_browser_sessions", "preview_attachments"} {
		var count int
		if e := db.QueryRowContext(ctx, "SELECT count(*) FROM "+name).Scan(&count); e != nil || count != 0 {
			t.Fatal(name, count, e)
		}
	}
}
