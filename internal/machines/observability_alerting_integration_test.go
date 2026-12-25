//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/enrollment"
)

func stateCounts(counts []StateCount) map[string]int64 {
	out := map[string]int64{}
	for _, c := range counts {
		out[c.State] = c.Count
	}
	return out
}

// The alerting-minimum aggregates (OPS-04) follow the node, host-stack,
// resume-failure, retirement and revoked-node-hold rows they summarize and
// never carry an identifier.
func TestObservabilityAlertingAggregates(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	collectionResumeAttempt(t, s, ctx, cert, c, "alert-suspend", nil, true)
	snap := func() ObservabilityCounts {
		t.Helper()
		got, e := s.ObservabilitySnapshot(ctx)
		if e != nil {
			t.Fatal(e)
		}
		raw, _ := json.Marshal(got)
		if strings.Contains(string(raw), "node-a") || strings.Contains(string(raw), execProject) || strings.Contains(string(raw), c.MachineID) {
			t.Fatalf("snapshot leaked an identifier: %s", raw)
		}
		return got
	}

	got := snap()
	if got.NodesHeartbeatStale != 0 || got.NodesCertificateMinRemainingSeconds == nil || *got.NodesCertificateMinRemainingSeconds <= 0 {
		t.Fatalf("fresh node: stale %d remaining %v", got.NodesHeartbeatStale, got.NodesCertificateMinRemainingSeconds)
	}
	if len(got.NodesHostStack) != len(HostStackStates) || len(got.CheckpointResumeFailuresRecent) != len(ResumeFailureClasses) || len(got.HoldsRevokedNode) != len(RevokedNodeHoldKinds) {
		t.Fatalf("families incomplete: %+v %+v %+v", got.NodesHostStack, got.CheckpointResumeFailuresRecent, got.HoldsRevokedNode)
	}
	for _, n := range append(append([]StateCount(nil), got.NodesHostStack...), got.CheckpointResumeFailuresRecent...) {
		if n.Count != 0 {
			t.Fatalf("unexpected count %+v", n)
		}
	}
	if len(got.Checkpoints) != len(CheckpointStates) || stateCounts(got.Checkpoints)["suspended"] != 1 || got.CheckpointResumeRetirementsPending != 0 || got.CheckpointResumeRetirementOldestPendingSeconds != 0 {
		t.Fatalf("checkpoints %+v retirements %d/%f", got.Checkpoints, got.CheckpointResumeRetirementsPending, got.CheckpointResumeRetirementOldestPendingSeconds)
	}

	// A resume admission creates the attempt a failure cause belongs to.
	if _, _, e := s.Resume(ctx, "operator", execProject, c.MachineID, "alert-resume"); e != nil {
		t.Fatal(e)
	}
	var attempt string
	if e := db.QueryRowContext(ctx, `SELECT operation_id FROM checkpoint_resume_attempts`).Scan(&attempt); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO checkpoint_resume_failures(operation_id,report) VALUES($1,'{"version":1,"cause":{"version":1,"stage":"unknown","class":"busy"}}')`, attempt); e != nil {
		t.Fatal(e)
	}
	got = snap()
	if f := stateCounts(got.CheckpointResumeFailuresRecent); f["busy"] != 1 || f["other"] != 0 {
		t.Fatalf("recent failures %+v", got.CheckpointResumeFailuresRecent)
	}
	if stateCounts(got.Checkpoints)["other"] != 0 {
		t.Fatalf("checkpoint state folded into other: %+v", got.Checkpoints)
	}
	if _, e := db.ExecContext(ctx, `UPDATE checkpoint_resume_failures SET recorded_at=clock_timestamp()-interval '61 minutes'`); e != nil {
		t.Fatal(e)
	}
	if f := stateCounts(snap().CheckpointResumeFailuresRecent); f["busy"] != 0 {
		t.Fatalf("expired failure still counted %+v", f)
	}

	// Host-stack guard states, including a stored value that no longer
	// parses, which the resume guard treats as unverified.
	h1, h2 := strings.Repeat("1", 64), strings.Repeat("2", 64)
	if e := hostStackHeartbeat(t, db, ctx, cert, `{"version":1,"state":"changed","baseline_sha256":"`+h1+`","current_sha256":"`+h2+`","changed_fields":["kernel"]}`); e != nil {
		t.Fatal(e)
	}
	if st := stateCounts(snap().NodesHostStack); st["changed"] != 1 || st["sanctioned"] != 0 {
		t.Fatalf("host stack %+v", st)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_set(capabilities,'{host_stack}','{"bogus":1}') WHERE id='node-a'`); e != nil {
		t.Fatal(e)
	}
	if st := stateCounts(snap().NodesHostStack); st["unverified"] != 1 || st["changed"] != 0 || st["other"] != 0 {
		t.Fatalf("unparseable host stack %+v", st)
	}

	if _, e := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()+interval '5 minutes' WHERE id='node-a'`); e != nil {
		t.Fatal(e)
	}
	if n := snap().NodesHeartbeatStale; n != 1 {
		t.Fatalf("future heartbeat: stale %d", n)
	}

	// A silent node with an expired certificate.
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '5 minutes',cert_not_after=clock_timestamp()-interval '1 minute' WHERE id='node-a'`); e != nil {
		t.Fatal(e)
	}
	got = snap()
	if got.NodesHeartbeatStale != 1 || got.NodesCertificateMinRemainingSeconds == nil || *got.NodesCertificateMinRemainingSeconds > -50 {
		t.Fatalf("stale %d remaining %v", got.NodesHeartbeatStale, got.NodesCertificateMinRemainingSeconds)
	}

	// An admitted retirement without a result, two hours old.
	if _, e := db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,created_at) VALUES(repeat('8',32),$1,'machine.checkpoint.resume-retire','alert-retire',decode(repeat('a',64),'hex'),'{}',clock_timestamp()-interval '2 hours')`, execProject); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO checkpoint_resume_retirements(operation_id,resume_operation_id,checkpoint_id,issuer_id,command) SELECT repeat('8',32),operation_id,checkpoint_id,'admin','{}' FROM checkpoint_resume_attempts`); e != nil {
		t.Fatal(e)
	}
	got = snap()
	if got.CheckpointResumeRetirementsPending != 1 || got.CheckpointResumeRetirementOldestPendingSeconds < 7000 {
		t.Fatalf("pending retirement %d/%f", got.CheckpointResumeRetirementsPending, got.CheckpointResumeRetirementOldestPendingSeconds)
	}
	for _, h := range got.HoldsRevokedNode {
		if h.Count != 0 {
			t.Fatalf("holds counted on a live node: %+v", got.HoldsRevokedNode)
		}
	}
	// A typed refusal (CKP-103, migration 0075) settles the retirement
	// without a result; it is no longer pending.
	if _, e := db.ExecContext(ctx, `UPDATE checkpoint_resume_retirements SET refusal='{"version":1}',completed_at=clock_timestamp() WHERE operation_id=repeat('8',32)`); e != nil {
		t.Fatal(e)
	}
	got = snap()
	if got.CheckpointResumeRetirementsPending != 0 || got.CheckpointResumeRetirementOldestPendingSeconds != 0 {
		t.Fatalf("refused retirement still pending %d/%f", got.CheckpointResumeRetirementsPending, got.CheckpointResumeRetirementOldestPendingSeconds)
	}

	// A first attempt charges no copy of its own (its target copy is in the
	// checkpoint reservation) and gets no release row, so it is not a hold.
	// A retry-shaped attempt with an additional copy is.
	if _, e := db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES(repeat('9',32),$1,'machine.resume','alert-retry',decode(repeat('ab',32),'hex'),'{}','succeeded')`, execProject); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,additional_disk_mib) SELECT repeat('9',32),checkpoint_id,project_id,machine_id,node_id,'operator','{}',64 FROM checkpoint_resume_attempts LIMIT 1`); e != nil {
		t.Fatal(e)
	}

	// A retry copy with a release row is no longer a hold, for the gate or
	// the gauge.
	if _, e := db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES(repeat('b',32),$1,'machine.resume','alert-released',decode(repeat('ad',32),'hex'),'{}','succeeded'),(repeat('c',32),$1,'machine.checkpoint.resume-dispose','alert-release',decode(repeat('ae',32),'hex'),'{}','succeeded')`, execProject); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,additional_disk_mib) SELECT repeat('b',32),checkpoint_id,project_id,machine_id,node_id,'operator','{}',128 FROM checkpoint_resume_attempts WHERE operation_id=repeat('9',32)`); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO checkpoint_resume_copy_releases(resume_operation_id,checkpoint_id,release_operation_id,copy_disk_mib,receipt) SELECT operation_id,checkpoint_id,repeat('c',32),128,'{}' FROM checkpoint_resume_attempts WHERE operation_id=repeat('b',32)`); e != nil {
		t.Fatal(e)
	}

	// A cold recovery source disk is a checkpoint hold of the revoke gate too
	// (CKP-104); the gauge does not count it.
	if _, e := db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES(repeat('7',32),$1,'machine.checkpoint-cold-recover','alert-cold',decode(repeat('ac',32),'hex'),'{}')`, execProject); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO machine_checkpoint_cold_recoveries(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,source_disk_mib) SELECT repeat('7',32),checkpoint_id,project_id,machine_id,node_id,'operator','{}',32 FROM checkpoint_resume_attempts WHERE operation_id=repeat('9',32)`); e != nil {
		t.Fatal(e)
	}

	// seed writes settled release history directly: the rows the node's
	// receipts would have written, without their operations and commands.
	seed := func(statements ...string) {
		t.Helper()
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		if _, e = tx.ExecContext(ctx, `SET LOCAL session_replication_role = replica`); e != nil {
			t.Fatal("seeding needs a superuser test role: ", e)
		}
		for _, statement := range statements {
			if _, e = tx.ExecContext(ctx, statement); e != nil {
				t.Fatal(statement, e)
			}
		}
		if e = tx.Commit(); e != nil {
			t.Fatal(e)
		}
	}
	// A retry copy whose typed disposal completed, and one a reboot
	// collection released, are no longer holds either (CKP-104 review).
	seed(`INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,additional_disk_mib) SELECT repeat('d',32),checkpoint_id,project_id,machine_id,node_id,'operator','{}',256 FROM checkpoint_resume_attempts WHERE operation_id=repeat('9',32)`,
		`INSERT INTO checkpoint_resume_disposals(operation_id,retirement_operation_id,resume_operation_id,checkpoint_id,issuer_id,reservation_kind,copy_disk_mib,command,result,completed_at) SELECT repeat('d',31)||'1',repeat('d',31)||'2',operation_id,checkpoint_id,'operator','attempt_additional',256,'{}','{}',clock_timestamp() FROM checkpoint_resume_attempts WHERE operation_id=repeat('d',32)`,
		`INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,additional_disk_mib) SELECT repeat('e',32),checkpoint_id,project_id,machine_id,node_id,'operator','{}',512 FROM checkpoint_resume_attempts WHERE operation_id=repeat('9',32)`,
		`INSERT INTO machine_reboot_collection_copy_releases(resume_operation_id,checkpoint_id,collection_operation_id,copy_disk_mib,receipt) SELECT operation_id,checkpoint_id,repeat('e',31)||'1',512,'{}' FROM checkpoint_resume_attempts WHERE operation_id=repeat('e',32)`)

	// The node-revoke gate counts these holds with the gauge's queries: it
	// refuses the plain revoke and names every kind.
	nodes := enrollment.NewStore(db, nil)
	_, e := nodes.RevokeNode(ctx, "admin", "node-a", enrollment.RevokeRequest{})
	var refused *enrollment.CheckpointHoldsError
	if !errors.As(e, &refused) {
		t.Fatal("revoke with checkpoint holds not refused", e)
	}
	gate := map[string]enrollment.CheckpointHoldCount{}
	for _, h := range refused.Holds {
		gate[h.Kind] = h
	}
	if gate["checkpoint"].Count != 1 || gate["checkpoint"].DiskMiB <= 0 || gate["cold_source"] != (enrollment.CheckpointHoldCount{Kind: "cold_source", Count: 1, DiskMiB: 32}) || gate["resume_copy"] != (enrollment.CheckpointHoldCount{Kind: "resume_copy", Count: 1, DiskMiB: 64}) {
		t.Fatalf("gate holds %+v", refused.Holds)
	}
	// A cold recovery source disk released by its cleanup receipt is no
	// longer a hold; the revoke is still refused for the others.
	seed(`UPDATE machine_checkpoint_cold_recoveries SET source_disk_released_at=clock_timestamp(),source_cleanup_receipt='{}' WHERE operation_id=repeat('7',32)`)
	_, e = nodes.RevokeNode(ctx, "admin", "node-a", enrollment.RevokeRequest{})
	if !errors.As(e, &refused) {
		t.Fatal("revoke with checkpoint holds not refused", e)
	}
	for _, h := range refused.Holds {
		gate[h.Kind] = h
	}
	if gate["checkpoint"].Count != 1 || gate["cold_source"] != (enrollment.CheckpointHoldCount{Kind: "cold_source"}) || gate["resume_copy"] != (enrollment.CheckpointHoldCount{Kind: "resume_copy", Count: 1, DiskMiB: 64}) {
		t.Fatalf("gate holds after the cold source release %+v", refused.Holds)
	}

	// After the accepted revoke the checkpoint reservation and the retry copy
	// stay charged on the revoked node, and the node leaves the node-health
	// aggregates.
	if _, e = nodes.RevokeNode(ctx, "admin", "node-a", enrollment.RevokeRequest{AcceptCheckpointHoldLeak: true}); e != nil {
		t.Fatal(e)
	}
	// The record keeps each kind in its own columns.
	var record [6]int64
	if e = db.QueryRowContext(ctx, `SELECT checkpoint_holds,checkpoint_disk_mib,cold_source_holds,cold_source_disk_mib,resume_copy_holds,resume_copy_disk_mib FROM node_revoke_checkpoint_holds WHERE node_id='node-a' AND basis='accepted'`).Scan(&record[0], &record[1], &record[2], &record[3], &record[4], &record[5]); e != nil {
		t.Fatal("record", e)
	}
	if record != [6]int64{1, gate["checkpoint"].DiskMiB, 0, 0, 1, 64} {
		t.Fatalf("record by kind %v, gate %+v", record, refused.Holds)
	}
	got = snap()
	holds := map[string]HoldCount{}
	for _, h := range got.HoldsRevokedNode {
		holds[h.Kind] = h
	}
	if holds["checkpoint"].Count != 1 || holds["checkpoint"].DiskMiB <= 0 || holds["resume_copy"] != (HoldCount{Kind: "resume_copy", Count: 1, DiskMiB: 64}) {
		t.Fatalf("revoked-node holds %+v", got.HoldsRevokedNode)
	}
	if holds["checkpoint"].DiskMiB != gate["checkpoint"].DiskMiB || len(got.HoldsRevokedNode) != len(RevokedNodeHoldKinds) {
		t.Fatalf("gauge %+v differs from the gate %+v", got.HoldsRevokedNode, refused.Holds)
	}
	all := map[string]HoldCount{}
	for _, h := range got.Holds {
		all[h.Kind] = h
	}
	if holds["checkpoint"] != all["checkpoint"] || holds["resume_copy"] != all["resume_copy"] {
		t.Fatalf("revoked-node holds %+v differ from all holds %+v on a single-node installation", holds, all)
	}
	if got.NodesHeartbeatStale != 0 || got.NodesCertificateMinRemainingSeconds != nil {
		t.Fatalf("revoked node still in node health: %d %v", got.NodesHeartbeatStale, got.NodesCertificateMinRemainingSeconds)
	}
	for _, n := range got.NodesHostStack {
		if n.Count != 0 {
			t.Fatalf("revoked node still in host stack counts %+v", got.NodesHostStack)
		}
	}
}

// CheckpointStates must list every state the CHECK constraint allows, so
// none is exported as "other".
func TestCheckpointStatesMatchConstraint(t *testing.T) {
	_, db, ctx, _ := admissionFixture(t)
	var def string
	if e := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='machine_checkpoints_state_check' AND conrelid='machine_checkpoints'::regclass`).Scan(&def); e != nil {
		t.Fatal(e)
	}
	n := strings.Count(def, "'")
	if n/2 != len(CheckpointStates) {
		t.Fatalf("constraint allows %d states, CheckpointStates has %d: %s", n/2, len(CheckpointStates), def)
	}
	for _, st := range CheckpointStates {
		if !strings.Contains(def, "'"+st+"'") {
			t.Fatalf("state %s not in constraint %s", st, def)
		}
	}
}

// A session whose transactions default to read-only refuses every mutation,
// yet the read-only snapshot still succeeds; DatabaseReadOnly must show it
// (the OPS-07 /readyz condition). The startup parameter applies the same GUC
// default that ALTER ROLE/DATABASE ... SET would, without changing shared
// cluster state.
func TestObservabilityDatabaseReadOnly(t *testing.T) {
	s, db, ctx, _ := admissionFixture(t)
	got, e := s.ObservabilitySnapshot(ctx)
	if e != nil || got.DatabaseReadOnly {
		t.Fatalf("writable database reported read-only: %v %v", got.DatabaseReadOnly, e)
	}
	var schema string
	if e = db.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); e != nil {
		t.Fatal(e)
	}
	cfg, e := pgx.ParseConfig(os.Getenv("SHAPEBOX_TEST_DATABASE_URL"))
	if e != nil {
		t.Fatal("invalid database configuration")
	}
	cfg.RuntimeParams["search_path"] = schema
	cfg.RuntimeParams["default_transaction_read_only"] = "on"
	ro := stdlib.OpenDB(*cfg)
	defer ro.Close()
	if got, e = NewStore(ro).ObservabilitySnapshot(ctx); e != nil || !got.DatabaseReadOnly {
		t.Fatalf("read-only database not reported: %v %v", got.DatabaseReadOnly, e)
	}
}
