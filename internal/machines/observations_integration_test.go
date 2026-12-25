//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func observationFixture(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, Command) {
	t.Helper()
	s, db, ctx, policy := admissionFixture(t)
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); e != nil {
		t.Fatal(e)
	}
	template := admissionTemplate(t, s, ctx, policy, TemplateSpec{Name: "persistent", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512})
	cert := deliveryCert(t, db, ctx, "node-a")
	if _, _, e := s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template.ID); e != nil {
		t.Fatal(e)
	}
	c, e := s.NextCommand(ctx, cert)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	return s, db, ctx, cert, *c
}
func runtimeReport(c Command, state string, proof bool) RuntimeObservation {
	started := time.Now().UTC().Add(-time.Minute)
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	s := hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", OperationID: c.OperationID, CommandSHA256: c.SHA256(), ProfileSHA256: strings.Repeat("a", 64), NetworkMode: "isolated_no_nic", State: state, StartedAt: started}
	if proof {
		s.GuestBootID = boot
		s.Evidence = hostruntime.Evidence{GuestReady: true, BlockProbeVerified: true, GuestBootID: boot, VMState: "Running", RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}}
	}
	if state == "stopped" {
		stop := started.Add(30 * time.Second)
		s.StoppedAt = &stop
		s.Evidence.CleanupVerified = true
	}
	return RuntimeObservation{ReportKey: strings.Repeat("3", 32), OperationID: c.OperationID, CommandSHA256: c.SHA256(), ObservedAt: time.Now().UTC(), Status: s}
}
func TestRuntimeObservationsMonotonicReplayAndReservations(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	running := runtimeReport(c, "running", true)
	first, replayed, e := s.ObserveRuntime(ctx, cert, running)
	if e != nil || replayed || !first.Applied || first.ObservedState != "running" {
		t.Fatal(first, e)
	}
	again, replayed, e := s.ObserveRuntime(ctx, cert, running)
	if e != nil || !replayed || !reflect.DeepEqual(first, again) {
		t.Fatal("replay changed", e)
	}
	bad := running
	bad.ObservedAt = bad.ObservedAt.Add(time.Second)
	if _, _, e = s.ObserveRuntime(ctx, cert, bad); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	list, e := s.List(ctx, "viewer", "project")
	if e != nil || len(list) != 1 || !list[0].RuntimeCurrent || list[0].ObservedRevision != 1 {
		t.Fatal(list, e)
	}
	stopped := running
	stopped.ReportKey = strings.Repeat("4", 32)
	stopped.Status.State = "stopped"
	stop := running.Status.StartedAt.Add(30 * time.Second)
	stopped.Status.StoppedAt = &stop
	stopped.Status.Evidence.CleanupVerified = true
	stopped.ObservedAt = running.ObservedAt.Add(time.Millisecond)
	final, _, e := s.ObserveRuntime(ctx, cert, stopped)
	if e != nil || !final.Applied || final.ObservedState != "stopped" {
		t.Fatal(final, e)
	}
	late := running
	late.ReportKey = strings.Repeat("5", 32)
	historical, _, e := s.ObserveRuntime(ctx, cert, late)
	if e != nil || historical.Applied || historical.ObservedState != "stopped" {
		t.Fatal("late report revived", historical, e)
	}
	var state string
	var held bool
	var revision int64
	if e = db.QueryRowContext(ctx, `SELECT o.status,r.released_at IS NULL,m.observed_revision FROM machines m JOIN operations o ON o.id=m.operation_id JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1`, c.MachineID).Scan(&state, &held, &revision); e != nil || state != "succeeded" || !held || revision != 2 {
		t.Fatal(state, held, revision, e)
	}
}
func TestStoppedFirstCreationOutcomeAndTerminalOperation(t *testing.T) {
	for _, proof := range []bool{false, true} {
		t.Run(map[bool]string{false: "failed_start", true: "historical_start"}[proof], func(t *testing.T) {
			s, db, ctx, cert, c := observationFixture(t)
			report := runtimeReport(c, "stopped", proof)
			r, _, e := s.ObserveRuntime(ctx, cert, report)
			if e != nil || r.ObservedState != "stopped" || !r.Applied {
				t.Fatal(r, e)
			}
			var state string
			if e = db.QueryRowContext(ctx, `SELECT status FROM operations WHERE id=$1`, c.OperationID).Scan(&state); e != nil {
				t.Fatal(e)
			}
			want := "failed"
			if proof {
				want = "succeeded"
			}
			if state != want {
				t.Fatal(state, want)
			}
			list, e := s.List(ctx, "viewer", "project")
			if e != nil || !list[0].RuntimeCurrent {
				t.Fatal(list, e)
			}
		})
	}
	s, db, ctx, cert, c := observationFixture(t)
	if _, e := db.ExecContext(ctx, `UPDATE operations SET status='canceled' WHERE id=$1`, c.OperationID); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.ObserveRuntime(ctx, cert, runtimeReport(c, "running", true)); e != nil {
		t.Fatal(e)
	}
	var state string
	if e := db.QueryRowContext(ctx, `SELECT status FROM operations WHERE id=$1`, c.OperationID).Scan(&state); e != nil || state != "canceled" {
		t.Fatal(state, e)
	}
}
func TestRuntimeObservationFreshnessAndAuthority(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	r := runtimeReport(c, "running", true)
	future := r
	future.ObservedAt = time.Now().Add(time.Minute)
	if _, _, e := s.ObserveRuntime(ctx, cert, future); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	if _, _, e := s.ObserveRuntime(ctx, cert, r); e != nil {
		t.Fatal(e)
	}
	// The host observation admits five seconds of clock skew. A current
	// heartbeat cannot rescue an observation outside that window.
	for _, tc := range []struct {
		offset  time.Duration
		current bool
	}{{3 * time.Second, true}, {time.Hour, false}, {-3 * time.Minute, false}} {
		if _, e := db.ExecContext(ctx, `UPDATE machines SET observed_at=clock_timestamp()+make_interval(secs=>$1)`, tc.offset.Seconds()); e != nil {
			t.Fatal(e)
		}
		list, e := s.List(ctx, "viewer", "project")
		if e != nil || len(list) != 1 || list[0].RuntimeCurrent != tc.current {
			t.Fatal(tc.offset, list, e)
		}
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp()`); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.ObserveRuntime(ctx, cert, r); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked replay accepted", e)
	}
}
func TestObservationOutboxFailureRollsBackEntireTransition(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	if _, e := db.ExecContext(ctx, `ALTER TABLE outbox_events ADD CONSTRAINT reject_runtime_event CHECK(event_type<>'machine.runtime_observed')`); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.ObserveRuntime(ctx, cert, runtimeReport(c, "running", true)); e == nil {
		t.Fatal("outbox failure ignored")
	}
	var intact bool
	if e := db.QueryRowContext(ctx, `SELECT m.observed_state='pending' AND m.observed_revision=0 AND o.status='pending' AND o.revision=0 AND NOT EXISTS(SELECT 1 FROM machine_runtime_observations) AND NOT EXISTS(SELECT 1 FROM operation_transitions) FROM machines m JOIN operations o ON o.id=m.operation_id WHERE m.id=$1`, c.MachineID).Scan(&intact); e != nil || !intact {
		t.Fatal("partial observation committed", e)
	}
}
func TestOlderRunningObservationDoesNotRefreshLiveness(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	newer := runtimeReport(c, "running", true)
	if _, _, e := s.ObserveRuntime(ctx, cert, newer); e != nil {
		t.Fatal(e)
	}
	older := newer
	older.ReportKey = strings.Repeat("6", 32)
	older.ObservedAt = older.ObservedAt.Add(-10 * time.Second)
	r, _, e := s.ObserveRuntime(ctx, cert, older)
	if e != nil || r.Applied {
		t.Fatal(r, e)
	}
	var at time.Time
	var revision int64
	if e = db.QueryRowContext(ctx, `SELECT observed_at,observed_revision FROM machines WHERE id=$1`, c.MachineID).Scan(&at, &revision); e != nil || revision != 1 || at.Sub(newer.ObservedAt) > time.Microsecond || newer.ObservedAt.Sub(at) > time.Microsecond {
		t.Fatal(at, revision, e)
	}
}

func TestConcurrentRuntimeReportsCannotReviveStopped(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	running := runtimeReport(c, "running", true)
	stopped := running
	stopped.ReportKey = strings.Repeat("7", 32)
	stopped.Status.State = "stopped"
	at := running.Status.StartedAt.Add(30 * time.Second)
	stopped.Status.StoppedAt = &at
	stopped.Status.Evidence.CleanupVerified = true
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, report := range []RuntimeObservation{running, stopped} {
		wg.Add(1)
		go func(r RuntimeObservation) { defer wg.Done(); _, _, e := s.ObserveRuntime(ctx, cert, r); errs <- e }(report)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	var state string
	if e := db.QueryRowContext(ctx, `SELECT observed_state FROM machines WHERE id=$1`, c.MachineID).Scan(&state); e != nil || state != "stopped" {
		t.Fatal(state, e)
	}
}
func TestRuntimeIdentityUsesFullPrecisionJSON(t *testing.T) {
	s, _, ctx, cert, c := observationFixture(t)
	running := runtimeReport(c, "running", true)
	running.Status.StartedAt = time.Unix(running.Status.StartedAt.Unix(), 123456789).UTC()
	if _, _, e := s.ObserveRuntime(ctx, cert, running); e != nil {
		t.Fatal(e)
	}
	duplicate := running
	duplicate.ReportKey = strings.Repeat("8", 32)
	r, _, e := s.ObserveRuntime(ctx, cert, duplicate)
	if e != nil || r.Applied {
		t.Fatal("equal nanosecond capture refreshed revision", r, e)
	}
	stopped := running
	stopped.ReportKey = strings.Repeat("9", 32)
	stopped.Status.State = "stopped"
	at := running.Status.StartedAt.Add(30 * time.Second)
	stopped.Status.StoppedAt = &at
	stopped.Status.Evidence.CleanupVerified = true
	if _, _, e = s.ObserveRuntime(ctx, cert, stopped); e != nil {
		t.Fatal("nanosecond start identity changed in SQL", e)
	}
	mismatch := running
	mismatch.ReportKey = strings.Repeat("a", 32)
	mismatch.Status.ProfileSHA256 = strings.Repeat("b", 64)
	if _, _, e = s.ObserveRuntime(ctx, cert, mismatch); !errors.Is(e, ErrConflict) {
		t.Fatal("profile identity changed", e)
	}
	mismatch = running
	mismatch.ReportKey = strings.Repeat("b", 32)
	mismatch.Status.GuestBootID = "11234567-89ab-cdef-0123-456789abcdef"
	mismatch.Status.Evidence.GuestBootID = mismatch.Status.GuestBootID
	if _, _, e = s.ObserveRuntime(ctx, cert, mismatch); !errors.Is(e, ErrConflict) {
		t.Fatal("guest boot identity changed", e)
	}
}
func TestObservationTupleCannotMixMachines(t *testing.T) {
	s, db, ctx, _, c := observationFixture(t)
	var templateID string
	if e := db.QueryRowContext(ctx, `SELECT template_id FROM machines WHERE id=$1`, c.MachineID).Scan(&templateID); e != nil {
		t.Fatal(e)
	}
	second, _, e := s.Create(ctx, "operator", "project", strings.Repeat("e", 32), templateID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO machine_runtime_observations(operation_id,report_key,machine_id,node_id,request_sha256,report,receipt) VALUES($1,repeat('a',32),$2,$3,decode(repeat('a',64),'hex'),'{}','{}')`, c.OperationID, second.ID, c.NodeID); e == nil {
		t.Fatal("mixed observation assignment accepted")
	}
}

func TestReceiptClockOrderCannotRegressAppliedObservation(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	first := runtimeReport(c, "running", true)
	first.ObservedAt = first.ObservedAt.Add(-20 * time.Second)
	if _, _, e := s.ObserveRuntime(ctx, cert, first); e != nil {
		t.Fatal(e)
	}
	latest := first
	latest.ReportKey = strings.Repeat("8", 32)
	latest.ObservedAt = first.ObservedAt.Add(10 * time.Second)
	if _, _, e := s.ObserveRuntime(ctx, cert, latest); e != nil {
		t.Fatal(e)
	}
	// Receipt wall clocks are not the authoritative transition order.
	if _, e := db.ExecContext(ctx, `UPDATE machine_runtime_observations SET received_at=CASE WHEN report_key=$1 THEN clock_timestamp()+interval '1 hour' ELSE clock_timestamp()-interval '1 hour' END WHERE operation_id=$2`, first.ReportKey, c.OperationID); e != nil {
		t.Fatal(e)
	}
	between := first
	between.ReportKey = strings.Repeat("9", 32)
	between.ObservedAt = first.ObservedAt.Add(5 * time.Second)
	receipt, _, e := s.ObserveRuntime(ctx, cert, between)
	if e != nil || receipt.Applied {
		t.Fatal("stale report applied after receipt clock inversion", receipt, e)
	}
	var revision int64
	if e = db.QueryRowContext(ctx, `SELECT observed_revision FROM machines WHERE id=$1`, c.MachineID).Scan(&revision); e != nil || revision != 2 {
		t.Fatal(revision, e)
	}
}

func TestObservationRequiresConfirmedCommit(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	report := runtimeReport(c, "stopped", false)
	unconfirmed := func(commit bool) {
		t.Helper()
		got, replay, err := unconfirmedRelease(t, ctx, s, commit).ObserveRuntime(ctx, cert, report)
		if !errors.Is(err, errReleaseCommit) || got != (ObservationReceipt{}) || replay {
			t.Errorf("commit=%t: provisional receipt returned (applied=%t replay=%t err=%v)", commit, got.Applied, replay, err)
		}
	}
	verify := func(released bool, want int) {
		t.Helper()
		var compute, disk bool
		var rows, transitions, events int
		err := db.QueryRowContext(ctx, `SELECT compute_released_at IS NOT NULL,released_at IS NOT NULL,
 (SELECT count(*) FROM machine_runtime_observations WHERE operation_id=$2),
 (SELECT count(*) FROM operation_transitions WHERE operation_id=$2),
 (SELECT count(*) FROM outbox_events WHERE operation_id=$2 AND event_type='machine.runtime_observed')
 FROM machine_reservations WHERE machine_id=$1`, c.MachineID, c.OperationID).Scan(&compute, &disk, &rows, &transitions, &events)
		if err != nil || compute != released || disk || rows != want || transitions != want || events != want {
			t.Fatal("unexpected failed boot settlement", err, compute, disk, rows, transitions, events)
		}
	}
	unconfirmed(false)
	verify(false, 0)
	unconfirmed(true)
	verify(true, 1)
	unconfirmed(false) // read-only replay still needs a successful commit
	got, replay, err := s.ObserveRuntime(ctx, cert, report)
	if err != nil || !replay || !got.Applied || got.ReportKey != report.ReportKey || got.ObservedState != "stopped" {
		t.Fatal("failed to reconcile", err)
	}
	verify(true, 1)
}
