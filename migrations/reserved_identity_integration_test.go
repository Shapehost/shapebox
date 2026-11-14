//go:build integration

package migrations

import "testing"

func TestReservedNodeIdentityUpgradePreservesLegacyTickets(t *testing.T) {
	db, ctx := testDatabase(t)
	prior := []migration{{1, "operations", Version1SHA256, operationsSQL}, {2, "operation_transitions", Version2SHA256, transitionsSQL}, {3, "auth", Version3SHA256, authSQL}, {4, "node_enrollment", Version4SHA256, enrollmentSQL}, {5, "node_rotation", Version5SHA256, rotationSQL}, {6, "node_qualification", Version6SHA256, qualificationSQL}, {7, "node_artifact_policy", Version7SHA256, artifactPolicySQL}, {8, "qualification_retirement", Version8SHA256, retirementSQL}, {9, "machine_admission", Version9SHA256, machineAdmissionSQL}, {10, "command_receipts", Version10SHA256, commandReceiptsSQL}, {11, "runtime_observations", Version11SHA256, runtimeObservationsSQL}, {12, "machine_deletion", Version12SHA256, machineDeletionSQL}, {13, "machine_stop", Version13SHA256, machineStopSQL}, {14, "machine_incarnations", Version14SHA256, machineIncarnationsSQL}, {15, "machine_network_mode", Version15SHA256, machineNetworkModeSQL}, {16, "guest_exec", Version16SHA256, guestExecSQL}, {17, "runtime_profiles", Version17SHA256, runtimeProfilesSQL}, {18, "guest_files", Version18SHA256, guestFilesSQL}, {19, "terminal_sessions", Version19SHA256, terminalSessionsSQL}, {20, "disk_snapshots", Version20SHA256, diskSnapshotsSQL}, {21, "snapshot_publications", Version21SHA256, snapshotPublicationsSQL}, {22, "publication_dispatch", Version22SHA256, publicationDispatchSQL}, {23, "publication_cancellation", Version23SHA256, publicationCancellationSQL}, {24, "publication_restore", Version24SHA256, publicationRestoreSQL}, {25, "publication_restore_abort", Version25SHA256, publicationRestoreAbortSQL}, {26, "publication_format", Version26SHA256, publicationFormatSQL}}
	if e := apply(ctx, db, prior); e != nil {
		t.Fatal(e)
	}
	for _, query := range []string{
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true)`,
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES(repeat('a',32),'lab','1',decode(repeat('a',64),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`,
		`INSERT INTO enrollment_tickets(id,pool,issuer_user_id,idempotency_key,requested_ttl_seconds,token_hash,expires_at) VALUES('pending','lab','admin','pending',60,decode(repeat('b',64),'hex'),clock_timestamp()+interval '1 minute')`,
		`INSERT INTO enrollment_tickets(id,pool,issuer_user_id,idempotency_key,requested_ttl_seconds,token_hash,expires_at,consumed_at,node_id,csr_sha256,certificate_pem,certificate_der,ca_pem) VALUES('consumed','lab','admin','consumed',60,decode(repeat('c',64),'hex'),clock_timestamp()+interval '1 minute',clock_timestamp(),repeat('a',32),decode(repeat('d',64),'hex'),'cert','der','ca')`,
	} {
		if _, e := db.ExecContext(ctx, query); e != nil {
			t.Fatal(e)
		}
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM enrollment_tickets WHERE reserved_node_id IS NULL AND ((id='pending' AND consumed_at IS NULL AND node_id IS NULL) OR (id='consumed' AND node_id=repeat('a',32) AND consumed_at IS NOT NULL AND certificate_pem='cert'::bytea))`).Scan(&n); e != nil || n != 2 {
		t.Fatal("legacy changed", n, e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE enrollment_tickets SET reserved_node_id=repeat('f',32) WHERE id='pending'`); e != nil {
		t.Fatal("reservation requires no node", e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO enrollment_tickets(id,pool,issuer_user_id,idempotency_key,requested_ttl_seconds,token_hash,expires_at) VALUES('second','lab','admin','second',60,decode(repeat('e',64),'hex'),clock_timestamp()+interval '1 minute')`); e != nil {
		t.Fatal(e)
	}
	for _, query := range []string{
		`UPDATE enrollment_tickets SET reserved_node_id=repeat('f',32) WHERE id='second'`,
		`UPDATE enrollment_tickets SET reserved_node_id='bad' WHERE id='pending'`,
		`UPDATE enrollment_tickets SET reserved_node_id=repeat('f',32) WHERE id='consumed'`,
		`UPDATE enrollment_tickets SET reserved_node_id=repeat('e',32) WHERE id='consumed'`,
	} {
		if _, e := db.ExecContext(ctx, query); e == nil {
			t.Fatal("invalid reservation accepted")
		}
	}
	var checksum string
	if e := db.QueryRowContext(ctx, `SELECT sha256 FROM schema_migrations WHERE version=26`).Scan(&checksum); e != nil || checksum != Version26SHA256 {
		t.Fatal("prior migration changed", e)
	}
}
