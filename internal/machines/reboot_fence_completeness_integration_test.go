//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// fencePublicationSource records a reboot fence for machine directly. The CP
// publication fence keys on the durable machine_reboot_retirements row; how
// admission creates that row is covered by the reboot retirement tests.
func fencePublicationSource(t *testing.T, db *sql.DB, ctx context.Context, node, project, machine string) func() {
	t.Helper()
	registration, operation := strings.Repeat("5", 32), strings.Repeat("6", 32)
	if _, e := db.ExecContext(ctx, `INSERT INTO node_recovery_registrations(id,node_id,issuer_id,registration_sha256,registration,graph,ownership_closure) VALUES($1,$2,'admin',repeat('a',64),'{}','{}','{}')`, registration, node); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO machine_reboot_retirements(operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,fence_epoch,fence_sha256,fence,command) VALUES($1,$2,$3,$4,$5,'admin','fixture-fence',1,repeat('a',64),'{}','{}')`, operation, registration, node, machine, project); e != nil {
		t.Fatal(e)
	}
	return func() {
		t.Helper()
		if _, e := db.ExecContext(ctx, `DELETE FROM machine_reboot_retirements WHERE operation_id=$1`, operation); e != nil {
			t.Fatal(e)
		}
		if _, e := db.ExecContext(ctx, `DELETE FROM node_recovery_registrations WHERE id=$1`, registration); e != nil {
			t.Fatal(e)
		}
	}
}

func tombstoneRow(t *testing.T, db *sql.DB, ctx context.Context, publication string) string {
	t.Helper()
	var raw string
	if e := db.QueryRowContext(ctx, `SELECT (to_jsonb(t)-'deferred_reason'-'next_check_at')::text FROM snapshot_publication_tombstones t WHERE publication_id=$1 AND revoked_at IS NULL`, publication).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	return raw
}

// TestPublicationRetentionRefusesRebootFencedSource covers the 0058/0059 paths
// for a publication whose source machine is reboot fenced: tombstoning,
// revocation, reassignment and completion are refused, and collection hand-out
// defers with reason reboot_fenced, holding objects and the remote charge.
// Removing the fence makes each refused action succeed, so the fence is the
// only cause.
func TestPublicationRetentionRefusesRebootFencedSource(t *testing.T) {
	s, db, ctx, cert, snap, p, backend := publicationRestoreFixture(t)
	reassignmentFixture(t, db, ctx)
	var machine string
	if e := db.QueryRowContext(ctx, `SELECT source_machine_id FROM disk_snapshots WHERE id=$1`, snap.ID).Scan(&machine); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, p.ID)

	unfence := fencePublicationSource(t, db, ctx, "node-a", "project", machine)
	before := tombstoneRow(t, db, ctx, p.ID)
	if got, e := s.NextPublicationCollection(ctx, cert, backend); e != nil || got != nil {
		t.Fatal("fenced collection handed out", got, e)
	}
	if reason := deferredReason(t, db, ctx, p.ID); reason != "reboot_fenced" {
		t.Fatal("deferral reason", reason)
	}
	if tombstoneRow(t, db, ctx, p.ID) != before || !remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("fenced deferral changed collection state or released the charge")
	}
	if _, _, e := s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo"); !errors.Is(e, ErrConflict) {
		t.Fatal("fenced tombstone revoked", e)
	}
	if _, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceDeclaredLost, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("fenced collection reassigned", e)
	}
	if tombstoneRow(t, db, ctx, p.ID) != before {
		t.Fatal("refused actions changed the tombstone")
	}
	var assignments int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publication_collection_assignments WHERE publication_id=$1`, p.ID).Scan(&assignments); e != nil || assignments != 0 {
		t.Fatal("assignment recorded under fence", assignments, e)
	}

	// Unfenced, the same reassignment and a later revocation are accepted.
	unfence()
	if _, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceDeclaredLost, backend); e != nil {
		t.Fatal("unfenced reassignment", e)
	}
	if _, _, e := s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo"); e != nil {
		t.Fatal("unfenced revocation", e)
	}

	// A new tombstone is refused while fenced and accepted afterwards.
	unfence = fencePublicationSource(t, db, ctx, "node-a", "project", machine)
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete-fenced", time.Hour); !errors.Is(e, ErrConflict) {
		t.Fatal("fenced publication tombstoned", e)
	}
	unfence()
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete-fenced", time.Hour); e != nil {
		t.Fatal("unfenced tombstone", e)
	}
	// A new tombstone is collected by the source node again.
	expireGrace(t, db, ctx, p.ID)

	// A collection started before a fence cannot be completed under it.
	started, e := s.NextPublicationCollectionFor(ctx, cert, backend, &backend)
	if e != nil || started == nil {
		t.Fatal("unfenced collection", started, e)
	}
	unfence = fencePublicationSource(t, db, ctx, "node-a", "project", machine)
	if _, _, e = s.CompletePublicationCollection(ctx, cert, completedReport(*started)); !errors.Is(e, ErrConflict) {
		t.Fatal("fenced collection completed", e)
	}
	if !remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("fenced completion released the charge")
	}
	unfence()
	if _, _, e = s.CompletePublicationCollection(ctx, cert, completedReport(*started)); e != nil || remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("unfenced completion", e)
	}
}

// TestSnapshotRecoveryHidesRebootFencedPublicationDeletion keeps the recovery
// view consistent with the publication fence: delete and delete-revoke are
// shown as unavailable, with the fence as the reason, only while the source
// machine is fenced.
func TestSnapshotRecoveryHidesRebootFencedPublicationDeletion(t *testing.T) {
	s, db, ctx, _, snap, p, backend := publicationRestoreFixture(t)
	var machine string
	if e := db.QueryRowContext(ctx, `SELECT source_machine_id FROM disk_snapshots WHERE id=$1`, snap.ID).Scan(&machine); e != nil {
		t.Fatal(e)
	}
	action := func(name string) RecoveryAction {
		t.Helper()
		v, e := s.SnapshotRecovery(ctx, "operator", "project", backend)
		if e != nil {
			t.Fatal(e)
		}
		for _, item := range v.Publications {
			if item.Publication.ID == p.ID {
				return item.Actions[name]
			}
		}
		t.Fatal("publication missing from the recovery view")
		return RecoveryAction{}
	}
	fencedReason := func(a RecoveryAction) bool { return !a.Eligible && strings.Contains(a.Reason, "reboot recovery fence") }
	if a := action("delete"); !a.Eligible {
		t.Fatal("unfenced delete unavailable", a)
	}
	unfence := fencePublicationSource(t, db, ctx, "node-a", "project", machine)
	if a := action("delete"); !fencedReason(a) {
		t.Fatal("fenced delete shown", a)
	}
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); !errors.Is(e, ErrConflict) {
		t.Fatal("fenced publication tombstoned", e)
	}
	unfence()
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil {
		t.Fatal(e)
	}
	if a := action("delete-revoke"); !a.Eligible {
		t.Fatal("unfenced revoke unavailable", a)
	}
	unfence = fencePublicationSource(t, db, ctx, "node-a", "project", machine)
	if a := action("delete-revoke"); !fencedReason(a) {
		t.Fatal("fenced revoke shown", a)
	}
	if _, _, e := s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo"); !errors.Is(e, ErrConflict) {
		t.Fatal("fenced tombstone revoked", e)
	}
	unfence()
	if a := action("delete-revoke"); !a.Eligible {
		t.Fatal("revoke unavailable after the fence", a)
	}
}

// rebootBusyClause is one 0048-0057 authority chain for a machine and the SQL
// that gives the chain a durable result.
type rebootBusyClause struct {
	name     string
	seed     []string
	complete string
}

func rebootBusyClauses(m, project, node, start string) []rebootBusyClause {
	n := func(c string) string { return strings.Repeat(c, 32) }
	op := func(c string) string {
		return fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES('%s','%s','fixture','busy-%s',decode(repeat('a',64),'hex'),'{}','succeeded')`, n(c), project, c)
	}
	checkpoint := []string{op("3"), op("2"),
		fmt.Sprintf(`INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at,suspend_command,suspend_receipt,discovery_result,resume_issuer_id,resume_operation_id,resume_command) VALUES('%s','%s','%s','%s','admin','%s','%s','running','{}',clock_timestamp(),'{}','{}','{}','admin','%s','{}')`, n("1"), project, m, node, start, n("3"), n("2")),
		fmt.Sprintf(`INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command) VALUES('%s','%s','%s','%s','%s','admin','{}')`, n("2"), n("1"), project, m, node),
	}
	retirement := append(append([]string{}, checkpoint...), op("4"),
		fmt.Sprintf(`INSERT INTO checkpoint_resume_retirements(operation_id,resume_operation_id,checkpoint_id,issuer_id,command) VALUES('%s','%s','%s','admin','{}')`, n("4"), n("2"), n("1")))
	retired := fmt.Sprintf(`UPDATE checkpoint_resume_retirements SET result='{}',retry_ownership='{}',completed_at=clock_timestamp() WHERE operation_id='%s'`, n("4"))
	disposal := append(append(append([]string{}, retirement...), retired), op("5"),
		fmt.Sprintf(`INSERT INTO checkpoint_resume_disposals(operation_id,retirement_operation_id,resume_operation_id,checkpoint_id,issuer_id,reservation_kind,copy_disk_mib,command) VALUES('%s','%s','%s','%s','admin','checkpoint_initial',1,'{}')`, n("5"), n("4"), n("2"), n("1")))
	recovery := append(append([]string{}, checkpoint...), op("8"),
		fmt.Sprintf(`INSERT INTO checkpoint_ordinary_resume_recoveries(operation_id,resume_operation_id,checkpoint_id,issuer_id,command_sha256,command) VALUES('%s','%s','%s','admin',repeat('a',64),'{}')`, n("8"), n("2"), n("1")))
	recovered := fmt.Sprintf(`UPDATE checkpoint_ordinary_resume_recoveries SET result='{}' WHERE operation_id='%s'`, n("8"))
	ordinaryDisposal := append(append(append([]string{}, recovery...), recovered), op("a"),
		fmt.Sprintf(`INSERT INTO checkpoint_ordinary_resume_disposals(operation_id,recovery_operation_id,resume_operation_id,checkpoint_id,issuer_id,copy_disk_mib,command) VALUES('%s','%s','%s','%s','admin',1,'{}')`, n("a"), n("8"), n("2"), n("1")))
	disposed := fmt.Sprintf(`UPDATE checkpoint_ordinary_resume_disposals SET result='{}',completed_at=clock_timestamp() WHERE operation_id='%s'`, n("a"))
	cleanup := append(append(append([]string{}, ordinaryDisposal...), disposed), op("c"),
		fmt.Sprintf(`INSERT INTO checkpoint_ordinary_resume_cleanups(operation_id,disposal_operation_id,resume_operation_id,checkpoint_id,issuer_id,amounts,command) VALUES('%s','%s','%s','%s','admin','{}','{}')`, n("c"), n("a"), n("2"), n("1")))
	return []rebootBusyClause{
		{"resume_retirement", retirement, retired},
		{"resume_disposal", disposal, fmt.Sprintf(`UPDATE checkpoint_resume_disposals SET result='{}',completed_at=clock_timestamp() WHERE operation_id='%s'`, n("5"))},
		{"ordinary_recovery", recovery, recovered},
		{"ordinary_disposal", ordinaryDisposal, disposed},
		{"ordinary_cleanup", cleanup, fmt.Sprintf(`UPDATE checkpoint_ordinary_resume_cleanups SET result='{}',completed_at=clock_timestamp() WHERE operation_id='%s'`, n("c"))},
	}
}

// startedCollection gives machine m a locally deleted snapshot whose verified
// publication has a started, uncollected tombstone collection. Reboot
// registration accepts deleted snapshots, so this clause is reachable end to end.
func startedCollection(m, project, node, template string) (seed []string, complete string) {
	n := func(c string) string { return strings.Repeat(c, 32) }
	op := func(c string) string {
		return fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES('%s','%s','fixture','collect-%s',decode(repeat('a',64),'hex'),'{}','succeeded')`, n(c), project, c)
	}
	seed = []string{op("d"), op("e"), op("f"),
		fmt.Sprintf(`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,ready_at,deleted_at) VALUES('%s','%s','%s','%s','%s','%s','deleted','{}','{}',repeat('a',64),clock_timestamp(),clock_timestamp())`, n("9"), project, m, node, template, n("d")),
		fmt.Sprintf(`INSERT INTO snapshot_publications(id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,state) VALUES('%s','%s','%s','%s','%s','backend',repeat('a',64),'local',repeat('a',64),'{}',1,40,'released')`, n("9"), n("e"), project, n("9"), node),
		fmt.Sprintf(`INSERT INTO snapshot_publication_tombstones(operation_id,publication_id,project_id,node_id,collector_node_id,requested_by,tombstoned_at,grace_until,next_check_at,collection_started_at,collection_attempts,collection_lease_until) VALUES('%s','%s','%s','%s','%s','admin',clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()-interval '1 hour',clock_timestamp()-interval '30 minutes',1,clock_timestamp()+interval '30 minutes')`, n("f"), n("9"), project, node, node),
	}
	complete = fmt.Sprintf(`UPDATE snapshot_publication_tombstones SET collected_at=clock_timestamp(),collection='{}',collection_sha256=decode(repeat('c',64),'hex') WHERE operation_id='%s'`, n("f"))
	return seed, complete
}

func execAll(t *testing.T, db *sql.DB, ctx context.Context, statements ...string) {
	t.Helper()
	for _, q := range statements {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatalf("%v\n%s", e, q)
		}
	}
}

func rebootBusy(t *testing.T, db *sql.DB, ctx context.Context, project, machine string) bool {
	t.Helper()
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	busy, e := rebootRetirementBusy(ctx, tx, project, machine)
	if e != nil {
		t.Fatal(e)
	}
	return busy
}

// TestRebootAdmissionBusySetClauses gives each unfinished 0048-0059 authority
// its own PostgreSQL fixture. Each clause marks only its own machine busy, and
// a durable result clears it. Pending authority on a peer machine never makes
// this machine busy.
func TestRebootAdmissionBusySetClauses(t *testing.T) {
	probe := rebootBusyClauses("m", "p", "n", "o")
	for i := range append(probe, rebootBusyClause{name: "publication_collection"}) {
		name := "publication_collection"
		if i < len(probe) {
			name = probe[i].name
		}
		t.Run(name, func(t *testing.T) {
			_, db, ctx, _, start, input := rebootCPFixture(t, true)
			peer := input.Graph.Owners[0].MachineID
			if peer == start.MachineID {
				peer = input.Graph.Owners[1].MachineID
			}
			for _, machine := range []string{peer, start.MachineID} {
				if rebootBusy(t, db, ctx, execProject, machine) {
					t.Fatal("fixture already busy", machine)
				}
			}
			var seed []string
			var complete string
			if i < len(probe) {
				clause := rebootBusyClauses(peer, execProject, start.NodeID, start.OperationID)[i]
				seed, complete = clause.seed, clause.complete
			} else {
				var template string
				if e := db.QueryRowContext(ctx, `SELECT template_id FROM machines WHERE id=$1`, peer).Scan(&template); e != nil {
					t.Fatal(e)
				}
				seed, complete = startedCollection(peer, execProject, start.NodeID, template)
			}
			execAll(t, db, ctx, seed...)
			if !rebootBusy(t, db, ctx, execProject, peer) {
				t.Fatal("unfinished authority not busy")
			}
			if rebootBusy(t, db, ctx, execProject, start.MachineID) {
				t.Fatal("peer authority made another machine busy")
			}
			execAll(t, db, ctx, complete)
			if rebootBusy(t, db, ctx, execProject, peer) {
				t.Fatal("durable result still busy")
			}
		})
	}
}

// TestRebootAdmissionRefusesStartedPublicationCollection drives real reboot
// admission: a started tombstone collection of the machine's publication is
// refused before the fence, the refusal changes nothing, and admission succeeds
// once the collection has a durable result. The fence then defers collection.
func TestRebootAdmissionRefusesStartedPublicationCollection(t *testing.T) {
	s, db, ctx, cert, start, input := rebootCPFixture(t)
	r := input.Registration
	var template string
	if e := db.QueryRowContext(ctx, `SELECT template_id FROM machines WHERE id=$1`, start.MachineID).Scan(&template); e != nil {
		t.Fatal(e)
	}
	seed, complete := startedCollection(start.MachineID, execProject, start.NodeID, template)
	execAll(t, db, ctx, seed...)
	if e := s.RegisterRebootRoot(ctx, "admin", input); e != nil {
		t.Fatal("register with deleted snapshot", e)
	}
	observation := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: r.CurrentGeneration, SHA256: r.CurrentGenerationSHA256}
	if e := s.ConfirmRebootRoot(ctx, cert, r.RegistrationID, r.SHA256(), observation); e != nil {
		t.Fatal(e)
	}
	state := func() string {
		t.Helper()
		var raw string
		if e := db.QueryRowContext(ctx, `SELECT jsonb_build_object('machine',(SELECT to_jsonb(m) FROM machines m WHERE id=$1),'fences',(SELECT count(*) FROM machine_reboot_retirements WHERE machine_id=$1),'epochs',(SELECT count(*) FROM node_recovery_epochs))::text`, start.MachineID).Scan(&raw); e != nil {
			t.Fatal(e)
		}
		return raw
	}
	before := state()
	if _, e := s.AdmitRebootRetirement(ctx, "operator", execProject, start.MachineID, r.RegistrationID, "retire", true); !errors.Is(e, ErrConflict) {
		t.Fatal("fence admitted over a started collection", e)
	}
	if state() != before {
		t.Fatal("refused admission changed state")
	}
	execAll(t, db, ctx, complete)
	if _, e := s.AdmitRebootRetirement(ctx, "operator", execProject, start.MachineID, r.RegistrationID, "retire", true); e != nil {
		t.Fatal("admission after collection result", e)
	}
	// The collected tombstone is now immutable history of a fenced machine.
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_tombstones SET collection_attempts=collection_attempts+1 WHERE operation_id=repeat('f',32)`); e == nil || !strings.Contains(e.Error(), "machine reboot recovery fenced") {
		t.Fatal("fenced tombstone mutated", e)
	}
}
