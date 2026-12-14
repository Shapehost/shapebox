//go:build integration

package httpapi

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// This seed is presentation data inside the fixture's newly migrated schema.
// It neither qualifies a real node nor asserts object verification or a boot.
func seedRecoveryBrowser(t *testing.T, ctx context.Context, db *sql.DB, project, actor string) map[string]string {
	t.Helper()
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal("seed transaction failed")
	}
	defer tx.Rollback()
	statement := 0
	exec := func(q string, args ...any) {
		t.Helper()
		statement++
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("fixture seed statement %d failed", statement)
		}
	}
	marshal := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal("fixture encoding failed")
		}
		return string(raw)
	}
	counter := 100
	op := func(action string) string {
		counter++
		id := fmt.Sprintf("%032x", counter)
		exec(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,$3,$1,decode(repeat('a',64),'hex'),'{}')`, id, project, action)
		return id
	}
	node := "seeded-recovery-node"
	policy := strings.Repeat("b", 32)
	template := strings.Repeat("c", 32)
	machine := strings.Repeat("d", 32)
	start := op("machine.create")
	assignment := strings.Repeat("e", 32)
	exec(`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES($1,'seeded',$1,decode(repeat('a',64),'hex'),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour')`, node)
	exec(`INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES($1,$2,$1,'seeded','{}',repeat('a',64))`, policy, actor)
	exec(`INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib) VALUES($1,$2,$1,decode(repeat('a',64),'hex'),'Seeded <img src=x onerror=alert(1)>','seeded',$3,1,256,512,256,512)`, template, actor, policy)
	exec(`INSERT INTO machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state,current_operation_id) VALUES($1,$2,$3,$4,$5,$6,repeat('a',64),1,1,'stopped','stopped',$4)`, machine, project, template, start, assignment, node)
	exec(`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES($1,$2,$3,$4,1,1,repeat('a',64))`, start, machine, node, assignment)
	exec(`INSERT INTO project_quotas(project_id,pool,machines,vcpus,memory_mib,disk_mib) VALUES($1,'seeded',8,8,8192,8192)`, project)
	exec(`INSERT INTO snapshot_publication_quotas(project_id,remote_mib,pending_limit) VALUES($1,4096,8)`, project)
	ids := map[string]string{"ready_snapshot": strings.Repeat("1", 32), "held_snapshot": strings.Repeat("2", 32), "deleted_snapshot": strings.Repeat("3", 32), "stale_snapshot": strings.Repeat("4", 32), "released_publication": strings.Repeat("5", 32), "pending_publication": strings.Repeat("6", 32), "stale_publication": strings.Repeat("7", 32), "cleanup_publication": strings.Repeat("8", 32)}
	manifests := map[string]hostruntime.SnapshotManifest{}
	for _, key := range []string{"ready_snapshot", "held_snapshot", "deleted_snapshot", "stale_snapshot"} {
		id := ids[key]
		create := op("snapshot.create")
		now := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
		c := hostruntime.SnapshotCommand{Version: 1, Action: "create", OperationID: create, SnapshotID: id, ProjectID: project, SourceMachineID: machine, SourceGeneration: 1, SourceAssignmentID: assignment, SourceAssignmentEpoch: 1, SourceStartOperationID: start, SourceStartCommandSHA256: strings.Repeat("a", 64), DiskOwnerOperationID: start, SourceNodeID: node, SourceNodeGenerationSHA256: strings.Repeat("a", 64), StopOperationID: strings.Repeat("f", 32), ShutdownEvidenceSHA256: strings.Repeat("a", 64), QualifiedProfileSHA256: strings.Repeat("a", 64), ArtifactPolicyID: policy, KernelSHA256: strings.Repeat("a", 64), RootFSSHA256: strings.Repeat("a", 64), DataDiskSHA256: strings.Repeat("a", 64), IssuedAt: now}
		m := hostruntime.SnapshotManifest{Version: 1, Command: c, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}, CreatedAt: now}
		if !m.Valid() {
			t.Fatal("invalid fixture manifest")
		}
		manifests[id] = m
		state := "ready"
		var deleted any
		if key == "deleted_snapshot" {
			state = "deleted"
			deleted = time.Now().UTC()
		}
		exec(`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,created_at,ready_at,deleted_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11,$12)`, id, project, machine, node, template, create, state, marshal(c), marshal(m), m.SHA256(), now, deleted)
		result := hostruntime.SnapshotResult{Version: 1, OperationID: create, CommandSHA256: c.SHA256(), SnapshotID: id, State: "ready", Manifest: &m, ManifestSHA256: m.SHA256()}
		raw := marshal(result)
		hash := sha256.Sum256([]byte(raw))
		completion := machines.SnapshotCompletion{OperationID: create, SnapshotID: id, CommandSHA256: c.SHA256(), ManifestSHA256: m.SHA256(), State: "ready", DiskReservationHeld: true, CompletedAt: now}
		exec(`INSERT INTO snapshot_operations(operation_id,snapshot_id,node_id,action,command,command_sha256,requested_at,completed_at,result,result_sha256,completion)
 SELECT create_operation_id,id,node_id,'create',command,$2,$3,ready_at,$4,$5,$6 FROM disk_snapshots WHERE id=$1`, id, c.SHA256(), now, raw, hash[:], marshal(completion))
		exec(`INSERT INTO snapshot_reservations(snapshot_id,project_id,node_id,disk_mib,released_at) VALUES($1,$2,$3,256,$4)`, id, project, node, deleted)
	}
	for _, key := range []string{"released_publication", "pending_publication", "stale_publication", "cleanup_publication"} {
		id := ids[key]
		snapshot := ids["held_snapshot"]
		state := "pending"
		var dispatch, release, canceled, cancel any
		if key == "released_publication" {
			snapshot = ids["deleted_snapshot"]
			state = "released"
			dispatch = time.Now().UTC()
			release = time.Now().UTC()
		}
		if key == "stale_publication" {
			snapshot = ids["stale_snapshot"]
			release = time.Now().UTC()
		}
		if key == "cleanup_publication" {
			state = "canceled_dispatched"
			dispatch = time.Now().UTC()
			release = time.Now().UTC()
			canceled = time.Now().UTC().Add(time.Second)
			cancel = op("snapshot.publish.cancel")
		}
		m := manifests[snapshot]
		source := snapshotexport.SourceSpec{ProjectID: project, SnapshotID: snapshot, SourceManifestSHA256: m.SHA256(), Root: snapshotexport.DiskSpec{Bytes: m.Root.Bytes, SHA256: m.Root.SHA256}, Data: snapshotexport.DiskSpec{Bytes: m.Data.Bytes, SHA256: m.Data.SHA256}}
		pubop := op("snapshot.publish")
		exec(`INSERT INTO snapshot_publications(id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,state,dispatch_started_at,canceled_at,cancel_operation_id,issuer_user_id) VALUES($1,$2,$3,$4,$5,'seeded-local',repeat('a',64),'local',$6,$7,256,40,$8,$9,$10,$11,$12)`, id, pubop, project, snapshot, node, m.SHA256(), marshal(source), state, dispatch, canceled, cancel, actor)
		var stagingReleased any
		if state == "released" || state == "canceled_dispatched" {
			stagingReleased = release
		}
		exec(`INSERT INTO snapshot_publication_reservations(publication_id,project_id,node_id,remote_mib,staging_mib,staging_released_at) VALUES($1,$2,$3,256,40,$4)`, id, project, node, stagingReleased)
		exec(`INSERT INTO snapshot_transfer_references(publication_id,snapshot_id,node_id,project_id,released_at) VALUES($1,$2,$3,$4,$5)`, id, snapshot, node, project, release)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal("seed commit failed")
	}
	return ids
}

func TestSnapshotRecoveryBrowserSeedContracts(t *testing.T) {
	db, ctx := httpDatabase(t)
	svc := auth.NewService(db)
	token, e := auth.GenerateToken()
	if e != nil {
		t.Fatal(e)
	}
	if e = svc.IssueBootstrap(ctx, token, time.Minute); e != nil {
		t.Fatal(e)
	}
	login, e := svc.RedeemBootstrap(ctx, token, "seed-contract@example.test", "long seed contract password", "Fixture")
	if e != nil {
		t.Fatal(e)
	}
	projects, e := svc.Projects(ctx, login.SessionToken)
	if e != nil || len(projects) != 1 {
		t.Fatal(e)
	}
	project := projects[0].ID
	ids := seedRecoveryBrowser(t, ctx, db, project, login.User.ID)
	store := machines.NewStore(db)
	backend := machines.PublicationBackend{ID: "seeded-local", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	v, e := store.SnapshotRecovery(ctx, login.User.ID, project, backend)
	if e != nil || len(v.Snapshots) != 4 || len(v.Publications) != 4 {
		t.Fatal("seed projection invalid", e)
	}
	for _, item := range v.Snapshots {
		if item.LocalAvailable != (item.Snapshot.State == "ready") {
			t.Fatal("seed lacks matching capture or reservation", item.Snapshot.ID)
		}
	}
	for _, p := range v.Publications {
		if p.OffHostDurable {
			t.Fatal("seed claimed offhost durability")
		}
		if p.Publication.ID == ids["released_publication"] && (p.RemoteReservedMiB != 256 || p.StagingReservedMiB != 0 || p.SourceReferenceHeld) {
			t.Fatal("released fixture charges invalid")
		}
	}
	if _, e = db.ExecContext(ctx, `UPDATE snapshot_transfer_references SET released_at=NULL WHERE publication_id=$1`, ids["stale_publication"]); e != nil {
		t.Fatal(e)
	}
	if _, _, e = store.DeleteSnapshot(ctx, login.User.ID, project, ids["stale_snapshot"], "stale-delete"); !errors.Is(e, machines.ErrConflict) {
		t.Fatal("stale deletion accepted", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE snapshot_publications SET state='verified',dispatch_started_at=clock_timestamp() WHERE id=$1`, ids["stale_publication"]); e != nil {
		t.Fatal(e)
	}
	if _, _, e = store.CancelPublication(ctx, login.User.ID, project, ids["stale_publication"], "stale-cancel"); !errors.Is(e, machines.ErrConflict) {
		t.Fatal("stale cancellation accepted", e)
	}
	if _, _, e = store.CancelPublication(ctx, login.User.ID, project, ids["pending_publication"], "safe-cancel"); e != nil {
		t.Fatal("safe seeded cancellation failed", e)
	}
	v, e = store.SnapshotRecovery(ctx, login.User.ID, project, backend)
	if e != nil {
		t.Fatal(e)
	}
	for _, p := range v.Publications {
		if p.Publication.ID == ids["pending_publication"] && (p.RemoteReservedMiB != 0 || p.StagingReservedMiB != 0 || p.SourceReferenceHeld) {
			t.Fatal("safe cancellation holds remained")
		}
	}
}
