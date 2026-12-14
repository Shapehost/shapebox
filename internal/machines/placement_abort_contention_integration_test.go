//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

// A's release pauses between the machine reservation and import reference.
// Losing B's reply must still make only B available for a replacement.
func TestPlacementConcurrentImportCancellation(t *testing.T) {
	s, db, ctx, certA, snap, p, backend := publicationRestoreFixture(t)
	certB := addRestoreTarget(t, s, db, ctx, snap, "node-b", "b1")
	requalify(t, ctx, db, "node-b", qualificationtest.Requalification{Generation: "repeat('b',64)"})
	if _, err := db.ExecContext(ctx, `UPDATE nodes SET reported_generation=repeat('b',64) WHERE id='node-b'`); err != nil {
		t.Fatal(err)
	}
	history := placementHistory(t, schedulingEnv{s: s, db: db, ctx: ctx})
	base := nodeUsage(t, db, ctx, "node-a")
	const disk = slotMiB + PublicationStagingMiB
	if err := s.ConfigureQuota(ctx, "admin", "project", Quota{Pool: "lab", Machines: base.Machines + 2, VCPUs: base.VCPUs + 2, MemoryMiB: base.MemoryMiB + 2*slotMiB, DiskMiB: base.DiskMiB + 2*disk}); err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{"node-a", "node-b"} {
		u := nodeUsage(t, db, ctx, node)
		if err := s.ConfigureCapacity(ctx, "admin", node, Capacity{VCPUs: u.VCPUs + 1, MemoryMiB: u.MemoryMiB + slotMiB, DiskMiB: u.DiskMiB + disk}); err != nil {
			t.Fatal(err)
		}
	}
	admit := func(key, node, generation string) Machine {
		t.Helper()
		got, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, key, backend)
		if err != nil || replay || got.NodeID != node || got.NodeGenerationSHA256 != strings.Repeat(generation, 64) || got.Generation != 1 || got.AssignmentEpoch != 1 {
			t.Fatal("restore placement", key, got.NodeID, err)
		}
		return got
	}
	a := admit("a", "node-a", "d")
	b := admit("b", "node-b", "b")
	startA, startB := history(a, -1), history(b, -1)
	abort := func(m Machine, cert *x509.Certificate) hostruntime.PublicationImportAbortReceipt {
		t.Helper()
		cmd, err := s.NextCommand(ctx, cert)
		if err != nil || cmd == nil || cmd.OperationID != m.OperationID {
			t.Fatal("delivery", err)
		}
		if _, err = s.AckCommand(ctx, cert, cmd.OperationID, cmd.SHA256()); err != nil {
			t.Fatal(err)
		}
		requested, replay, err := s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "abort-"+m.NodeID)
		if err != nil || replay {
			t.Fatal("abort", err)
		}
		drained, err := s.DrainPublicationRestoreAbort(ctx, cert, requested.Abort)
		if err != nil || drained.State != "drained" {
			t.Fatal("drain", err)
		}
		return publicationAbortTestReceipt(t, drained)
	}
	ra, rb := abort(a, certA), abort(b, certB)
	check := func(activeA, activeB bool, total int) {
		t.Helper()
		want := 0
		for node, active := range map[string]bool{"node-a": activeA, "node-b": activeB} {
			var expected Quota
			if node == "node-a" {
				expected = base
			}
			if active {
				expected.Machines++
				expected.VCPUs++
				expected.MemoryMiB += slotMiB
				expected.DiskMiB += disk
				want++
			}
			if got := nodeUsage(t, db, ctx, node); got != expected {
				t.Fatalf("%s usage %+v want %+v", node, got, expected)
			}
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		charged, err := projectQuotaUsage(ctx, tx, "project")
		tx.Rollback()
		n := int64(want)
		if err != nil || charged.Machines != base.Machines+n || charged.VCPUs != base.VCPUs+n || charged.MemoryMiB != base.MemoryMiB+n*slotMiB || charged.DiskMiB != base.DiskMiB+n*disk {
			t.Fatal("project usage", charged, err)
		}
		if ops, refs := restoreRows(t, db, ctx); ops != total || refs != want {
			t.Fatal("restore accounting", ops, refs)
		}
		var matched int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM publication_restore_references f
 JOIN machines m ON m.id=f.machine_id AND m.node_id=f.node_id AND m.operation_id=f.operation_id
 JOIN machine_incarnations i ON i.operation_id=m.operation_id AND i.assignment_id=m.assignment_id AND i.node_generation_sha256=m.node_generation_sha256
 JOIN machine_reservations r ON r.machine_id=m.id AND r.node_id=m.node_id
 WHERE f.publication_id=$1 AND f.staging_mib=$2 AND f.released_at IS NOT DISTINCT FROM r.released_at
 AND f.released_at IS NOT DISTINCT FROM r.compute_released_at AND (f.released_at IS NOT NULL)=(m.observed_state='deleted')
 AND EXISTS(SELECT FROM snapshot_publication_reservations WHERE publication_id=f.publication_id AND remote_released_at IS NULL)
 AND (SELECT count(*) FROM outbox_events WHERE operation_id=m.operation_id AND event_type='operation.requested')=1`, p.ID, PublicationStagingMiB).Scan(&matched); err != nil || matched != total {
			t.Fatal("claim or timestamp mismatch", matched, err)
		}
		assertCapacityInvariant(t, db, ctx)
	}
	check(true, true, 2)
	gate := holdRow(t, db, ctx, `SELECT machine_id FROM publication_restore_references WHERE machine_id=$1 FOR UPDATE`, a.ID)
	var pid int
	if err := gate.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	request, cancel := context.WithCancel(ctx)
	defer cancel()
	type outcome struct {
		result PublicationRestoreAbort
		err    error
	}
	done := make(chan outcome, 1)
	go func() { got, err := s.CompletePublicationRestoreAbort(request, certA, ra); done <- outcome{got, err} }()
	for {
		var blocked bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case out := <-done:
			t.Fatal("release skipped lock", out.err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	check(true, true, 2)
	if m, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, "replacement-b", backend); !errors.Is(err, ErrQuotaExceeded) || replay || m.ID != "" {
		t.Fatal("premature replacement", err)
	}
	lost, err := unconfirmedRelease(t, ctx, s, true).CompletePublicationRestoreAbort(ctx, certB, rb)
	checkRecoveryError(t, "B release", err, lost)
	check(true, false, 2)
	nextB := admit("replacement-b", "node-b", "b")
	check(true, true, 3)
	if !reflect.DeepEqual(history(a, -1), startA) {
		t.Fatal("uncommitted A transition")
	}
	cancel()
	out := <-done
	if !errors.Is(out.err, context.Canceled) || !reflect.ValueOf(out.result).IsZero() {
		t.Fatal("canceled release", out.err)
	}
	if err = gate.Rollback(); err != nil {
		t.Fatal(err)
	}
	check(true, true, 3)
	for _, receipt := range []struct {
		cert *x509.Certificate
		r    hostruntime.PublicationImportAbortReceipt
	}{{certB, rb}, {certA, ra}} {
		if got, err := s.CompletePublicationRestoreAbort(ctx, receipt.cert, receipt.r); err != nil || got.State != "released" {
			t.Fatal("release retry", err)
		}
	}
	check(false, true, 3)
	nextA := admit("replacement-a", "node-a", "d")
	check(true, true, 4)
	for key, m := range map[string]Machine{"a": a, "b": b, "replacement-a": nextA, "replacement-b": nextB} {
		got, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, key, backend)
		if err != nil || !replay || !reflect.DeepEqual(got, m) {
			t.Fatal("changed admission replay", key, err)
		}
		old := key == "a" || key == "b"
		page := history(m, -1)
		if page.Terminal != old || len(page.Events) != 1+int(page.Revision) || len(history(m, page.Revision).Events) != 0 {
			t.Fatal("event cursor", key)
		}
		if old {
			first := startA
			if key == "b" {
				first = startB
			}
			if page.Revision != 1 || !reflect.DeepEqual(page.Events[:1], first.Events) || !reflect.DeepEqual(page.Events[1:], history(m, 0).Events) {
				t.Fatal("changed history", key)
			}
		} else if page.Revision != 0 {
			t.Fatal("unexpected replacement transition")
		}
	}
	for _, m := range []Machine{a, b} {
		state, replay, err := s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "abort-"+m.NodeID)
		if err != nil || !replay || state.State != "released" || state.Receipt == nil {
			t.Fatal("abort replay", err)
		}
		op := Machine{ProjectID: m.ProjectID, OperationID: state.Abort.AbortOperationID}
		page := history(op, -1)
		if !page.Terminal || page.Revision != 2 || len(page.Events) != 3 || !reflect.DeepEqual(page.Events[2:], history(op, 1).Events) || len(history(op, 2).Events) != 0 {
			t.Fatal("abort cursor included observation or lost transition")
		}
	}
	check(true, true, 4)
}
