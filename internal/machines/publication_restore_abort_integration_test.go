//go:build integration

package machines

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Synthetic receipts follow the database-issued abort timestamp rather than
// mixing it with the test process clock (which may differ from the DB VM).
func publicationAbortTestReceipt(t *testing.T, state PublicationRestoreAbort) hostruntime.PublicationImportAbortReceipt {
	t.Helper()
	if !state.ValidFor(state.Command) {
		t.Fatal("invalid synthetic abort lifecycle state")
	}
	after := state.Abort.RequestedAt
	if state.DrainedAt != nil && state.DrainedAt.After(after) {
		after = *state.DrainedAt
	}
	receipt := hostruntime.PublicationImportAbortReceipt{Version: 1, Abort: state.Abort, RemovedAt: after.Add(time.Millisecond)}
	if !receipt.ValidFor(state.Abort) || (state.DrainedAt != nil && receipt.RemovedAt.Before(*state.DrainedAt)) {
		t.Fatal("invalid synthetic abort receipt ordering")
	}
	return receipt
}

func TestPublicationRestoreAbortDrainReceiptReleasesExactHolds(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	m, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
	if e != nil {
		t.Fatal(e)
	}
	// Abort before command receipt must remain discoverable through normal delivery.
	a, replay, e := s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "abort")
	if e != nil || replay || a.State != "requested" || !a.ValidFor(a.Command) {
		t.Fatal(a, e)
	}
	if again, replay, e := s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "abort"); e != nil || !replay || again.Abort.SHA256() != a.Abort.SHA256() {
		t.Fatal("request replay", e)
	}
	if _, _, e = s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "other"); !errors.Is(e, ErrConflict) {
		t.Fatal("second abort", e)
	}
	c, e := s.NextCommand(ctx, cert)
	if e != nil || c == nil || c.OperationID != m.OperationID {
		t.Fatal("abort stranded undispatched command", e)
	}
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeStart(ctx, cert, c.OperationID, c.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("start after intent", e)
	}
	if _, e = s.AuthorizePublicationRestore(ctx, cert, c.OperationID, c.SHA256(), executiongrant.PublicationRestoreWriteScope, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("write after intent", e)
	}
	if got, e := s.GetPublicationRestoreAbort(ctx, cert, c.OperationID, c.SHA256()); e != nil || got == nil || got.Abort.SHA256() != a.Abort.SHA256() {
		t.Fatal("get", e)
	}
	if _, e = s.AuthorizePublicationRestoreAbort(ctx, cert, a.Abort); !errors.Is(e, ErrConflict) {
		t.Fatal("grant before drain", e)
	}
	premature := publicationAbortTestReceipt(t, a)
	if _, e = s.CompletePublicationRestoreAbort(ctx, cert, premature); !errors.Is(e, ErrConflict) {
		t.Fatal("release before drain", e)
	}
	wrong := a.Abort
	wrong.AbortOperationID = strings.Repeat("0", 32)
	if _, e = s.DrainPublicationRestoreAbort(ctx, cert, wrong); !errors.Is(e, ErrConflict) {
		t.Fatal("changed abort", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE user_id='operator'; UPDATE node_artifact_policies SET revoked_at=clock_timestamp(); UPDATE nodes SET reported_generation=repeat('9',64)`); e != nil {
		t.Fatal(e)
	}
	drained, e := s.DrainPublicationRestoreAbort(ctx, cert, a.Abort)
	if e != nil || drained.State != "drained" || !drained.ValidFor(*c) {
		t.Fatal("historical drain", e)
	}
	if replay, e := s.DrainPublicationRestoreAbort(ctx, cert, a.Abort); e != nil || !replay.DrainedAt.Equal(*drained.DrainedAt) {
		t.Fatal("drain replay", e)
	}
	grant, e := s.AuthorizePublicationRestoreAbort(ctx, cert, a.Abort)
	if e != nil {
		t.Fatal(e)
	}
	if e = executiongrant.VerifyPublicationRestoreAbortFor(s.signer.PublicKey(), grant, a.Abort.SHA256(), c.NodeID, c.NodeGeneration, a.Abort.AbortOperationID, time.Now()); e != nil {
		t.Fatal(e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT r.released_at IS NULL AND f.released_at IS NULL FROM machine_reservations r JOIN publication_restore_references f ON f.machine_id=r.machine_id WHERE r.machine_id=$1`, m.ID).Scan(&held); e != nil || !held {
		t.Fatal("premature quota release", e)
	}
	receipt := publicationAbortTestReceipt(t, drained)
	checkUnconfirmed := func(commit bool) {
		t.Helper()
		v, err := unconfirmedRelease(t, ctx, s, commit).CompletePublicationRestoreAbort(ctx, cert, receipt)
		if !errors.Is(err, errReleaseCommit) || v.State != "" || v.ReleasedAt != nil {
			t.Errorf("unconfirmed release: commit=%v state=%q err=%v", commit, v.State, err)
		}
	}
	checkUnconfirmed(false)
	released, e := s.CompletePublicationRestoreAbort(ctx, cert, receipt)
	if e != nil || released.State != "released" || !released.ValidFor(*c) {
		t.Fatal("complete", released, e)
	}
	checkUnconfirmed(true) // The replay commit acknowledgement was lost.
	if _, e = s.CompletePublicationRestoreAbort(ctx, cert, receipt); e != nil {
		t.Fatal("completion replay", e)
	}
	altered := receipt
	altered.RemovedAt = altered.RemovedAt.Add(time.Microsecond)
	if _, e = s.CompletePublicationRestoreAbort(ctx, cert, altered); !errors.Is(e, ErrConflict) {
		t.Fatal("changed receipt", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT r.released_at IS NOT NULL AND r.compute_released_at IS NOT NULL AND f.released_at IS NOT NULL AND m.observed_state='deleted' AND m.desired_state='deleted' AND m.runtime_started_at IS NULL FROM machine_reservations r JOIN publication_restore_references f ON f.machine_id=r.machine_id JOIN machines m ON m.id=r.machine_id WHERE r.machine_id=$1`, m.ID).Scan(&held); e != nil || !held {
		t.Fatal("terminal accounting", e)
	}
	desired, e := s.Desired(ctx, cert, c.OperationID, c.SHA256())
	if e != nil || desired.DesiredState != "superseded" || desired.DeleteOperationID != "" {
		t.Fatal("fabricated normal deletion", desired, e)
	}
	if e = db.QueryRowContext(ctx, `SELECT remote_released_at IS NULL FROM snapshot_publication_reservations WHERE publication_id=$1`, p.ID).Scan(&held); e != nil || !held {
		t.Fatal("lost remote publication charge", e)
	}
	for op, want := range map[string]string{c.OperationID: "0,1", a.Abort.AbortOperationID: "0,1,2"} {
		var revisions string
		if e = db.QueryRowContext(ctx, `SELECT string_agg(operation_revision::text,',' ORDER BY operation_revision) FROM outbox_events WHERE operation_id=$1 AND event_type IN ('operation.requested','operation.transitioned')`, op).Scan(&revisions); e != nil || revisions != want {
			t.Fatal("event gap", revisions, e)
		}
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_certificates SET status='retired',overlap_until=NULL`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.GetPublicationRestoreAbort(ctx, cert, c.OperationID, c.SHA256()); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("retired identity lookup", e)
	}
	if _, e = s.CompletePublicationRestoreAbort(ctx, cert, receipt); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("retired identity replay", e)
	}
}
func TestPublicationRestoreAbortOldStartWinnerPreservesNormalCleanup(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	m, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextCommand(ctx, cert)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeStart(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	a, _, e := s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "abort")
	if e != nil {
		t.Fatal(e)
	}
	drained, e := s.DrainPublicationRestoreAbort(ctx, cert, a.Abort)
	if e != nil || drained.DrainedAt == nil {
		t.Fatal("missing drain receipt", e)
	}
	running := runtimeReport(*c, "running", true)
	if _, _, e = s.ObserveRuntime(ctx, cert, running); e != nil {
		t.Fatal("historical success denied", e)
	}
	if _, e = s.AuthorizePublicationRestoreAbort(ctx, cert, a.Abort); !errors.Is(e, ErrConflict) {
		t.Fatal("started cleanup granted", e)
	}
	receipt := publicationAbortTestReceipt(t, drained)
	if v, e := s.CompletePublicationRestoreAbort(ctx, cert, receipt); e != nil || v.State != "superseded" || v.SupersededAt == nil || v.Receipt != nil || v.ReleasedAt != nil || !v.ValidFor(*c) {
		t.Fatal("runtime winner not explicit", v, e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, m.ID).Scan(&held); e != nil || !held {
		t.Fatal(e)
	}
	stopped := running
	stopped.ReportKey = strings.Repeat("4", 32)
	stopped.ObservedAt = time.Now().UTC()
	stopped.Status.State = "stopped"
	stopped.Status.StoppedAt = &stopped.ObservedAt
	stopped.Status.Evidence.CleanupVerified = true
	if _, _, e = s.ObserveRuntime(ctx, cert, stopped); e != nil {
		t.Fatal(e)
	}
	d, _, e := s.Delete(ctx, "operator", "project", m.ID, "delete")
	if e != nil {
		t.Fatal("normal delete denied", e)
	}
	if _, _, e = s.CompleteDelete(ctx, cert, deleteReceipt(*c, d, stopped)); e != nil {
		t.Fatal(e)
	}
}
func TestPublicationRestoreAbortTransactionRollbackAndStartRace(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	m, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextCommand(ctx, cert)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	reject := func() {
		t.Helper()
		if _, e := db.ExecContext(ctx, `ALTER TABLE outbox_events ADD CONSTRAINT abort_reject CHECK(false) NOT VALID`); e != nil {
			t.Fatal(e)
		}
	}
	allow := func() {
		t.Helper()
		if _, e := db.ExecContext(ctx, `ALTER TABLE outbox_events DROP CONSTRAINT abort_reject`); e != nil {
			t.Fatal(e)
		}
	}
	reject()
	if _, _, e = s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "abort"); e == nil {
		t.Fatal("request survived failed outbox")
	}
	allow()
	if got, e := s.GetPublicationRestoreAbort(ctx, cert, c.OperationID, c.SHA256()); e != nil || got != nil {
		t.Fatal("partial abort", e)
	}
	if n := len(auditEvents(t, ctx, db, "publication.restore.abort", m.ID)); n != 0 {
		t.Fatal("rolled-back abort recorded an event", n)
	}
	a, _, e := s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "abort")
	if e != nil {
		t.Fatal(e)
	}
	if ev := wantAudit(t, ctx, db, "publication.restore.abort", "operator", "project", m.ID, a.Abort.AbortOperationID); ev.Outcome != "accepted" || detail(ev, "restore_operation_id") != c.OperationID {
		t.Fatal("restore abort event", ev)
	}
	drained, e := s.DrainPublicationRestoreAbort(ctx, cert, a.Abort)
	if e != nil || drained.DrainedAt == nil {
		t.Fatal("missing drain receipt", e)
	}
	receipt := publicationAbortTestReceipt(t, drained)
	reject()
	if _, e = s.CompletePublicationRestoreAbort(ctx, cert, receipt); e == nil {
		t.Fatal("completion survived failed outbox")
	}
	allow()
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT r.released_at IS NULL AND a.released_at IS NULL FROM machine_reservations r JOIN publication_restore_aborts a ON a.machine_id=r.machine_id WHERE r.machine_id=$1`, m.ID).Scan(&held); e != nil || !held {
		t.Fatal("partial release", e)
	}
	// Runtime reconciliation and abort completion serialize on the target/machine.
	running := runtimeReport(*c, "running", true)
	if !running.Status.ValidObservation() {
		t.Fatal("invalid synthetic running observation")
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, e := s.CompletePublicationRestoreAbort(ctx, cert, receipt)
		results <- e
	}()
	go func() {
		defer wg.Done()
		<-start
		_, _, e := s.ObserveRuntime(ctx, cert, running)
		results <- e
	}()
	close(start)
	wg.Wait()
	close(results)
	for e := range results {
		if e != nil && !errors.Is(e, ErrConflict) {
			t.Fatal(e)
		}
	}
	var state string
	if e = db.QueryRowContext(ctx, `SELECT observed_state FROM machines WHERE id=$1`, m.ID).Scan(&state); e != nil {
		t.Fatal(e)
	}
	if state != "running" && state != "deleted" {
		t.Fatal(state)
	}
	if e = db.QueryRowContext(ctx, `SELECT (m.observed_state='deleted')=(r.released_at IS NOT NULL) FROM machines m JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1`, m.ID).Scan(&held); e != nil || !held {
		t.Fatal("race lost ownership", e)
	}
}

func TestPublicationRestoreAbortExactCharges(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	m, _, err := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
	if err != nil {
		t.Fatal(err)
	}
	a, _, err := s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "abort")
	if err != nil {
		t.Fatal(err)
	}
	drained, err := s.DrainPublicationRestoreAbort(ctx, cert, a.Abort)
	if err != nil {
		t.Fatal(err)
	}
	receipt := publicationAbortTestReceipt(t, drained)
	exec := func(t *testing.T, q string) {
		t.Helper()
		res, err := db.ExecContext(ctx, q, m.ID)
		if err != nil {
			t.Fatal(err)
		}
		if count, err := res.RowsAffected(); err != nil || count != 1 {
			t.Fatal(count, err)
		}
	}
	for _, tc := range []struct{ name, change, repair string }{
		{"cpu", "UPDATE machine_reservations SET vcpus=vcpus+1", "UPDATE machine_reservations SET vcpus=vcpus-1"},
		{"memory", "UPDATE machine_reservations SET memory_mib=memory_mib-1", "UPDATE machine_reservations SET memory_mib=memory_mib+1"},
		{"disk", "UPDATE machine_reservations SET disk_mib=disk_mib-1", "UPDATE machine_reservations SET disk_mib=disk_mib+1"},
		{"staging_project", "UPDATE publication_restore_references SET project_id='foreign-project'", "UPDATE publication_restore_references SET project_id='project'"},
	} {
		if !t.Run(tc.name, func(t *testing.T) {
			exec(t, tc.change+" WHERE machine_id=$1")
			defer exec(t, tc.repair+" WHERE machine_id=$1")
			if g, err := s.AuthorizePublicationRestoreAbort(ctx, cert, a.Abort); !errors.Is(err, ErrConflict) || g != (executiongrant.Grant{}) {
				t.Fatal("granted changed charge", err)
			}
			if got, err := s.CompletePublicationRestoreAbort(ctx, cert, receipt); !errors.Is(err, ErrConflict) || got.State != "" {
				t.Fatal("settled changed charge", err)
			}
			var held bool
			if err := db.QueryRowContext(ctx, `SELECT r.released_at IS NULL AND r.compute_released_at IS NULL AND r.disk_released_at IS NULL
 AND f.released_at IS NULL AND a.released_at IS NULL AND a.receipt IS NULL AND o.status='pending' AND o.revision=0
 FROM machine_reservations r JOIN publication_restore_references f USING(machine_id)
 JOIN publication_restore_aborts a USING(machine_id) JOIN operations o ON o.id=f.operation_id WHERE r.machine_id=$1`, m.ID).Scan(&held); err != nil || !held {
				t.Fatal("lost hold", err)
			}
		}) {
			return
		}
	}
	if _, err = s.AuthorizePublicationRestoreAbort(ctx, cert, a.Abort); err != nil {
		t.Fatal(err)
	}
	if done, err := s.CompletePublicationRestoreAbort(ctx, cert, receipt); err != nil || done.State != "released" {
		t.Fatal("release after repair", err)
	}
}
