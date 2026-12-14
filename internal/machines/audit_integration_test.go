//go:build integration

package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

// auditRow is one stored SEC-07 audit event.
type auditRow struct {
	ActorKind, ActorID, Authn, Session, Outcome, Reason, Project, TargetKind, Operation string
	Admin                                                                               bool
	Details                                                                             map[string]any
}

// auditEvents returns the events of action on target, in seq order.
func auditEvents(t *testing.T, ctx context.Context, db *sql.DB, action, target string) []auditRow {
	t.Helper()
	rows, e := db.QueryContext(ctx, `SELECT actor_kind,actor_id,authn_method,auth_session_id,outcome,reason_code,project_id,target_kind,operation_id,platform_admin,details::text FROM audit_events WHERE action=$1 AND target_id=$2 ORDER BY seq`, action, target)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var r auditRow
		var details string
		if e = rows.Scan(&r.ActorKind, &r.ActorID, &r.Authn, &r.Session, &r.Outcome, &r.Reason, &r.Project, &r.TargetKind, &r.Operation, &r.Admin, &details); e != nil {
			t.Fatal(e)
		}
		d := json.NewDecoder(strings.NewReader(details))
		d.UseNumber()
		if e = d.Decode(&r.Details); e != nil {
			t.Fatal(e)
		}
		out = append(out, r)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	return out
}

// userEvents drops node completion events (design §4.1), keeping the
// admissions.
func userEvents(rows []auditRow) []auditRow {
	var out []auditRow
	for _, r := range rows {
		if r.ActorKind != "node" {
			out = append(out, r)
		}
	}
	return out
}

// wantAudit requires exactly one admission event of action on target, by a user actor,
// in project, admitting operation (when not empty), and a verifiable chain.
func wantAudit(t *testing.T, ctx context.Context, db *sql.DB, action, actor, project, target, operation string) auditRow {
	t.Helper()
	events := userEvents(auditEvents(t, ctx, db, action, target))
	if len(events) != 1 {
		t.Fatalf("%s on %s: %d admission events, want 1", action, target, len(events))
	}
	r := events[0]
	if r.ActorKind != "user" || r.ActorID != actor || r.Project != project || (operation != "" && r.Operation != operation) || r.TargetKind != audit.Actions[action].TargetKind {
		t.Fatalf("%s: %+v", action, r)
	}
	auditChainVerifies(t, ctx, db)
	return r
}

// wantCompletion requires that operation's action has exactly two events on
// target: the user's admission and then the node's succeeded completion,
// signed by the certificate fingerprint of node, linked by operation ID
// and naming the receipt.
func wantCompletion(t *testing.T, ctx context.Context, db *sql.DB, action, target, operation, node string) {
	t.Helper()
	rows, e := db.QueryContext(ctx, `SELECT actor_kind,actor_id,outcome,authn_method,CASE WHEN EXISTS(SELECT 1 FROM node_certificates c WHERE c.node_id=a.actor_id AND c.fingerprint=a.node_cert_fingerprint) THEN 32 ELSE -1 END,coalesce(details->>'receipt_sha256','') FROM audit_events a WHERE action=$1 AND target_id=$2 AND operation_id=$3 ORDER BY seq`, action, target, operation)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var kind, actor, outcome, authn, receipt string
		var fp int
		if e = rows.Scan(&kind, &actor, &outcome, &authn, &fp, &receipt); e != nil {
			t.Fatal(e)
		}
		got = append(got, kind+"/"+outcome)
		if kind == "node" && (actor != node || authn != "node_mtls" || fp != 32 || len(receipt) != 64) {
			t.Fatalf("%s completion: %s %s %d %q", action, actor, authn, fp, receipt)
		}
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	if len(got) != 2 || got[0] != "user/accepted" || got[1] != "node/succeeded" {
		t.Fatalf("%s on %s (%s): %v, want admission then completion", action, target, operation, got)
	}
	auditChainVerifies(t, ctx, db)
}

func auditChainVerifies(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	receipt, e := audit.VerifyDatabase(ctx, db, 1, true)
	if e != nil || receipt.Result != audit.ResultPassUnanchoredTail {
		t.Fatalf("audit chain: %+v %v", receipt, e)
	}
}

// auditMentions reports whether any audit column contains s.
func auditMentions(t *testing.T, ctx context.Context, db *sql.DB, s string) bool {
	t.Helper()
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events a WHERE strpos(to_jsonb(a)::text,$1)>0`, s).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n > 0
}

func detail(r auditRow, key string) string {
	switch v := r.Details[key].(type) {
	case json.Number:
		return v.String()
	case string:
		return v
	case bool:
		if v {
			return "true"
		}
		return "false"
	case nil:
		return ""
	}
	return "?"
}

func auditSigner(t *testing.T, s *Store) {
	t.Helper()
	raw, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	if s.signer, e = executiongrant.NewSigner(raw); e != nil {
		t.Fatal(e)
	}
}

func auditCount(t *testing.T, ctx context.Context, db *sql.DB) int {
	t.Helper()
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events`).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

// SEC-07: quota, capacity and the machine lifecycle had no actor (design
// §1.2, §1.3). Each admission now records its actor, project and operation;
// refusals and idempotent replays record nothing.
func TestAuditActorlessAdministrationAndLifecycle(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	auditSigner(t, s)

	quota := wantAudit(t, ctx, db, "quota.machine.set", "admin", "project", "project", "")
	if !quota.Admin || detail(quota, "machines") != "20" || detail(quota, "pool_changed") != "true" || detail(quota, "previous_machines") != "" {
		t.Fatal("first quota", quota)
	}
	if e := s.ConfigureQuota(ctx, "admin", "project", Quota{Pool: "lab", Machines: 30, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigureQuota(ctx, "operator", "project", Quota{Pool: "lab", Machines: 40, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("non-admin quota", e)
	}
	quotas := auditEvents(t, ctx, db, "quota.machine.set", "project")
	if len(quotas) != 2 || detail(quotas[1], "machines") != "30" || detail(quotas[1], "previous_machines") != "20" || detail(quotas[1], "pool_changed") != "false" {
		t.Fatal("quota change", quotas)
	}
	if e := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 1024, PendingLimit: 2}); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 3}); e != nil {
		t.Fatal(e)
	}
	pubs := auditEvents(t, ctx, db, "quota.publication.set", "project")
	if len(pubs) != 2 || detail(pubs[0], "previous_remote_mib") != "" || detail(pubs[1], "remote_mib") != "2048" || detail(pubs[1], "previous_remote_mib") != "1024" || detail(pubs[1], "previous_pending_limit") != "2" {
		t.Fatal("publication quota", pubs)
	}

	capacity := auditEvents(t, ctx, db, "node.capacity.set", "node-a")
	if len(capacity) != 2 || detail(capacity[0], "previous_vcpus") != "" || detail(capacity[1], "memory_mib") != "4096" || detail(capacity[1], "previous_memory_mib") != "1536" || detail(capacity[1], "maintenance") != "false" || capacity[1].ActorID != "admin" || !capacity[1].Admin {
		t.Fatal("capacity", capacity)
	}

	created := wantAudit(t, ctx, db, "machine.create", "operator", "project", c.MachineID, c.OperationID)
	if created.Outcome != "accepted" || created.Admin || detail(created, "template_id") == "" || created.Authn != "none" {
		t.Fatal("create", created)
	}

	// Stop, then start again; a replayed or refused stop records nothing.
	if _, e := s.AuthorizeStart(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	running := runtimeReport(c, "running", true)
	if _, _, e := s.ObserveRuntime(ctx, cert, running); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.Stop(ctx, "viewer", "project", c.MachineID, "stop-key"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer stop", e)
	}
	stop, _, e := s.Stop(ctx, "operator", "project", c.MachineID, "stop-key")
	if e != nil {
		t.Fatal(e)
	}
	before := auditCount(t, ctx, db)
	if _, replay, e := s.Stop(ctx, "operator", "project", c.MachineID, "stop-key"); e != nil || !replay {
		t.Fatal("stop replay", e)
	}
	if auditCount(t, ctx, db) != before {
		t.Fatal("replayed stop recorded an event")
	}
	wantAudit(t, ctx, db, "machine.stop", "operator", "project", c.MachineID, stop.OperationID)
	if _, e = s.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	stopped := running
	stopped.ReportKey = strings.Repeat("4", 32)
	stopped.Status.State = "stopped"
	end := time.Now().UTC()
	stopped.Status.StoppedAt = &end
	stopped.Status.Evidence.CleanupVerified = true
	stopped.ObservedAt = end
	if _, _, e = s.ObserveRuntime(ctx, cert, stopped); e != nil {
		t.Fatal(e)
	}
	receipt := StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: stopped.Status}
	checkUnconfirmed := func(commit bool) {
		t.Helper()
		got, replay, err := unconfirmedRelease(t, ctx, s, commit).CompleteStop(ctx, cert, receipt)
		if !errors.Is(err, errReleaseCommit) || replay || got != (StopCompletion{}) {
			t.Errorf("unconfirmed stop: commit=%v replay=%v released=%v err=%v", commit, replay, got.ComputeReleased, err)
		}
	}
	before = auditCount(t, ctx, db)
	checkUnconfirmed(false)
	unchanged(t, ctx, db, before, "rolled-back stop")
	var held bool
	if err := db.QueryRowContext(ctx, `SELECT r.compute_released_at IS NULL AND r.released_at IS NULL AND s.completed_at IS NULL
 FROM machine_reservations r JOIN machine_stops s USING(machine_id) WHERE s.operation_id=$1`, stop.OperationID).Scan(&held); err != nil || !held {
		t.Fatal("rolled-back stop released compute", err)
	}
	checkUnconfirmed(true)
	wantCompletion(t, ctx, db, "machine.stop", c.MachineID, stop.OperationID, "node-a")
	before = auditCount(t, ctx, db)
	checkUnconfirmed(false) // Replay commit also failed.
	if done, replay, err := s.CompleteStop(ctx, cert, receipt); err != nil || !replay || !done.ComputeReleased || !done.ReservationsHeld {
		t.Fatal("stop receipt replay", err)
	}
	if auditCount(t, ctx, db) != before {
		t.Fatal("replayed stop receipt recorded an event")
	}
	started, _, e := s.Start(ctx, "operator", "project", c.MachineID, "start-key")
	if e != nil {
		t.Fatal(e)
	}
	wantAudit(t, ctx, db, "machine.start", "operator", "project", c.MachineID, started.CurrentOperationID)

	// A running machine's delete also issues a stop; the delete event names
	// it, and no separate machine.stop event is written for it.
	next, e := s.NextCommand(ctx, cert)
	if e != nil || next == nil {
		t.Fatal(next, e)
	}
	if _, e = s.AckCommand(ctx, cert, next.OperationID, next.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeStart(ctx, cert, next.OperationID, next.SHA256()); e != nil {
		t.Fatal(e)
	}
	again := runtimeReport(*next, "running", true)
	again.ReportKey = strings.Repeat("5", 32)
	if _, _, e = s.ObserveRuntime(ctx, cert, again); e != nil {
		t.Fatal(e)
	}
	d, _, e := s.Delete(ctx, "operator", "project", c.MachineID, "delete-key")
	if e != nil {
		t.Fatal(e)
	}
	deleted := wantAudit(t, ctx, db, "machine.delete", "operator", "project", c.MachineID, d.OperationID)
	var implied string
	if e = db.QueryRowContext(ctx, `SELECT operation_id FROM machine_stops WHERE machine_id=$1 AND create_operation_id=$2`, c.MachineID, next.OperationID).Scan(&implied); e != nil {
		t.Fatal(e)
	}
	if deleted.Outcome != "accepted" || detail(deleted, "stop_operation_id") != implied || len(userEvents(auditEvents(t, ctx, db, "machine.stop", c.MachineID))) != 1 {
		t.Fatal("delete event", deleted)
	}
	before = auditCount(t, ctx, db)
	if _, replay, e := s.Delete(ctx, "operator", "project", c.MachineID, "delete-key"); e != nil || !replay {
		t.Fatal("delete replay", e)
	}
	if auditCount(t, ctx, db) != before {
		t.Fatal("replayed delete recorded an event")
	}
}

// A stopped machine's delete issues no stop, and its event names none.
func TestAuditDeleteOfStoppedMachine(t *testing.T) {
	s, db, ctx, _, c, _ := deletionFixture(t)
	d, _, e := s.Delete(ctx, "operator", "project", c.MachineID, "delete-key")
	if e != nil {
		t.Fatal(e)
	}
	if ev := wantAudit(t, ctx, db, "machine.delete", "operator", "project", c.MachineID, d.OperationID); detail(ev, "stop_operation_id") != "" {
		t.Fatal("stopped delete named a stop", ev)
	}
}

// An audited action whose event cannot be written does not commit: with
// the chain head held and a lock timeout set, the quota change fails with
// audit.ErrHeadBusy and the quota is unchanged (fail closed, design Q11).
func TestAuditHeadBusyRollsBackAction(t *testing.T) {
	s, db, ctx, _ := admissionFixture(t)
	holder, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer holder.Rollback()
	if _, e = holder.ExecContext(ctx, `SELECT 1 FROM audit_chain_head FOR UPDATE`); e != nil {
		t.Fatal(e)
	}
	audit.Configure(audit.Recorder{LockTimeout: 200 * time.Millisecond})
	defer audit.Configure(audit.Recorder{})
	if e = s.ConfigureQuota(ctx, "admin", "project", Quota{Pool: "lab", Machines: 7, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal(e)
	}
	var machines int
	if e = db.QueryRowContext(ctx, `SELECT machines FROM project_quotas WHERE project_id='project'`).Scan(&machines); e != nil || machines != 20 {
		t.Fatal("quota changed without its event", machines, e)
	}
	if n := len(auditEvents(t, ctx, db, "quota.machine.set", "project")); n != 1 {
		t.Fatal(n)
	}
}

// operatorFamilies maps each checkpoint operator operations action to the
// audit action that records its admission (design §2.2).
var operatorFamilies = map[string]string{
	"machine.checkpoint.collect":                         "checkpoint.dispose",
	"machine.checkpoint.cold-recover":                    "checkpoint.cold_recover",
	"machine.checkpoint.cold-dispose":                    "checkpoint.dispose",
	"machine.checkpoint.cold-recover-uncertain":          "checkpoint.cold_recover",
	"machine.checkpoint.cold-recover-contained":          "checkpoint.cold_recover",
	"machine.checkpoint.resume-retire":                   "checkpoint.retire",
	"machine.checkpoint.resume-dispose":                  "checkpoint.dispose",
	"machine.checkpoint.ordinary-resume-recovery":        "checkpoint.repair",
	"machine.checkpoint.ordinary-resume-recovery-repair": "checkpoint.repair",
	"machine.checkpoint.ordinary-resume-cleanup":         "checkpoint.dispose",
	"machine.checkpoint.ordinary-resume-dispose":         "checkpoint.dispose",
	"machine.checkpoint.ordinary-disposal-repair":        "checkpoint.repair",
	"machine.checkpoint.ordinary-cleanup-repair":         "checkpoint.repair",
	"machine.checkpoint-transition":                      "checkpoint.transition",
	"machine.checkpoint-transition-cancel":               "checkpoint.transition",
	"machine.checkpoint-transition-terminal":             "checkpoint.transition",
	"machine.checkpoint-transition-ambiguous":            "checkpoint.transition",
	"machine.checkpoint-transition-ambiguous-disposal":   "checkpoint.transition",
	"machine.checkpoint-transition-predecessor-disposal": "checkpoint.transition",
	"machine.checkpoint-transition-collect":              "checkpoint.transition",
	"machine.checkpoint-transition-cleanup":              "checkpoint.transition",
	"machine.checkpoint-transition-disposal":             "checkpoint.transition",
	"machine.reboot.collect":                             "reboot.collect",
}

// wantOperatorAdmissions requires that every committed operator operation
// has exactly one admission event naming it, with its family, project and
// accepted outcome, that operation family has at least one, the actor is
// actor, platform_admin is admin, and the chain verifies.
func wantOperatorAdmissions(t *testing.T, ctx context.Context, db *sql.DB, family, actor string, admin bool) {
	t.Helper()
	rows, e := db.QueryContext(ctx, `SELECT o.id,o.project_id,o.action,a.action,a.details->>'family',a.project_id,a.outcome,a.actor_id,a.platform_admin,a.target_kind,(SELECT count(*) FROM audit_events x WHERE x.operation_id=o.id) FROM operations o LEFT JOIN audit_events a ON a.operation_id=o.id WHERE o.action=ANY($1)`, operatorFamilyKeys())
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var id, project, opAction string
		var action, got, eventProject, outcome, eventActor, kind sql.NullString
		var platformAdmin sql.NullBool
		var n int
		if e = rows.Scan(&id, &project, &opAction, &action, &got, &eventProject, &outcome, &eventActor, &platformAdmin, &kind, &n); e != nil {
			t.Fatal(e)
		}
		if n != 1 || action.String != operatorFamilies[opAction] || got.String != opAction || eventProject.String != project || outcome.String != "accepted" || kind.String != "machine" {
			t.Fatalf("operation %s %s: %d events, %s %s %s %s %s", id, opAction, n, action.String, got.String, eventProject.String, outcome.String, kind.String)
		}
		if opAction == family {
			seen++
			if eventActor.String != actor || platformAdmin.Bool != admin {
				t.Fatalf("operation %s %s: actor %s admin %v", id, opAction, eventActor.String, platformAdmin.Bool)
			}
		}
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	if seen == 0 {
		t.Fatalf("no %s operation", family)
	}
	auditChainVerifies(t, ctx, db)
}

func operatorFamilyKeys() []string {
	out := make([]string, 0, len(operatorFamilies))
	for k := range operatorFamilies {
		out = append(out, k)
	}
	return out
}

// A node receipt whose completion event cannot be written does not settle
// the operation: with the head held, CompleteDelete fails with ErrHeadBusy,
// the deletion stays incomplete and only the admission event exists. The
// retried receipt then records the completion with the settlement.
func TestAuditCompletionRollsBackWithItsReceipt(t *testing.T) {
	s, db, ctx, cert, c, prior := deletionFixture(t)
	d, _, e := s.Delete(ctx, "operator", "project", c.MachineID, "delete-key")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	holder, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = holder.ExecContext(ctx, `SELECT 1 FROM audit_chain_head FOR UPDATE`); e != nil {
		t.Fatal(e)
	}
	audit.Configure(audit.Recorder{LockTimeout: 200 * time.Millisecond})
	defer audit.Configure(audit.Recorder{})
	receipt := deleteReceipt(c, d, prior)
	if _, _, e = s.CompleteDelete(ctx, cert, receipt); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal(e)
	}
	_ = holder.Rollback()
	var completed bool
	var status string
	if e = db.QueryRowContext(ctx, `SELECT completed_at IS NOT NULL,(SELECT status FROM operations WHERE id=$2) FROM machine_deletions WHERE machine_id=$1`, c.MachineID, d.OperationID).Scan(&completed, &status); e != nil || completed || status != "pending" {
		t.Fatal("receipt settled without its completion event", completed, status, e)
	}
	if n := len(auditEvents(t, ctx, db, "machine.delete", c.MachineID)); n != 1 {
		t.Fatal("events after the rolled-back receipt", n)
	}
	if _, replay, e := s.CompleteDelete(ctx, cert, receipt); e != nil || replay {
		t.Fatal("retried receipt", replay, e)
	}
	wantCompletion(t, ctx, db, "machine.delete", c.MachineID, d.OperationID, c.NodeID)
}

// Producers of different families append concurrently without a deadlock:
// each takes its own locks and then the chain head last (#678 lock order).
// Concurrent quota changes (project lock, then head) race four copies of one
// delete receipt (machine and reservation locks, then head). Every quota
// change records its event, exactly one receipt settles and records the
// completion, the other copies replay and record nothing, and the chain
// verifies.
func TestAuditMixedProducersConcurrently(t *testing.T) {
	s, db, ctx, cert, c, prior := deletionFixture(t)
	d, _, e := s.Delete(ctx, "operator", "project", c.MachineID, "delete-key")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	var q Quota
	if e = db.QueryRowContext(ctx, `SELECT pool,machines,vcpus,memory_mib,disk_mib FROM project_quotas WHERE project_id='project'`).Scan(&q.Pool, &q.Machines, &q.VCPUs, &q.MemoryMiB, &q.DiskMiB); e != nil {
		t.Fatal(e)
	}
	before := auditCount(t, ctx, db)
	receipt := deleteReceipt(c, d, prior)
	const quotas, receipts = 8, 4
	var wg sync.WaitGroup
	quotaErrs := make(chan error, quotas)
	receiptErrs := make(chan error, receipts)
	replays := make(chan bool, receipts)
	for i := range quotas {
		next := q
		next.Machines += int64(i + 1)
		wg.Go(func() { quotaErrs <- s.ConfigureQuota(ctx, "admin", "project", next) })
	}
	for range receipts {
		wg.Go(func() {
			_, replay, e := s.CompleteDelete(ctx, cert, receipt)
			receiptErrs <- e
			replays <- replay
		})
	}
	wg.Wait()
	close(quotaErrs)
	close(receiptErrs)
	close(replays)
	for e := range quotaErrs {
		if e != nil {
			t.Fatal("quota", e)
		}
	}
	for e := range receiptErrs {
		if e != nil {
			t.Fatal("receipt", e)
		}
	}
	settled := 0
	for replay := range replays {
		if !replay {
			settled++
		}
	}
	if settled != 1 {
		t.Fatal("receipts settled", settled)
	}
	if n := auditCount(t, ctx, db); n != before+quotas+1 {
		t.Fatal("events", n-before)
	}
	if n := len(auditEvents(t, ctx, db, "quota.machine.set", "project")); n < quotas {
		t.Fatal("quota events", n)
	}
	wantCompletion(t, ctx, db, "machine.delete", c.MachineID, d.OperationID, c.NodeID)
}
