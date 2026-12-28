//go:build integration

package machines

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestColdRestartIncarnationsComputeAndHistoricalIsolation(t *testing.T) {
	s, db, ctx, cert, first, prior := deletionFixture(t)
	stop, _, e := s.Stop(ctx, "operator", "project", first.MachineID, "first-stop")
	if e != nil {
		t.Fatal(e)
	}
	input := StopResult{StopOperationID: stop.OperationID, CommandSHA256: first.SHA256(), Status: prior.Status}
	completed, _, e := s.CompleteStop(ctx, cert, input)
	if e != nil || !completed.ComputeReleased {
		t.Fatal(completed, e)
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	u, e := usage(ctx, tx, "project_id", "project")
	tx.Rollback()
	if e != nil || u.VCPUs != 0 || u.MemoryMiB != 0 || u.DiskMiB == 0 || u.Machines != 1 {
		t.Fatal(u, e)
	}
	// Occupy compute without releasing the stopped machine's retained disks.
	if _, e = db.ExecContext(ctx, `UPDATE project_quotas SET vcpus=1,memory_mib=768 WHERE project_id='project'`); e != nil {
		t.Fatal(e)
	}
	var template string
	if e = db.QueryRowContext(ctx, `SELECT template_id FROM machines WHERE id=$1`, first.MachineID).Scan(&template); e != nil {
		t.Fatal(e)
	}
	other, _, e := s.Create(ctx, "operator", "project", "other", template)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Start(ctx, "operator", "project", first.MachineID, "blocked"); !errors.Is(e, ErrQuotaExceeded) {
		t.Fatal("quota reacquisition", e)
	}
	otherCommand, e := s.NextCommand(ctx, cert)
	if e != nil || otherCommand == nil || otherCommand.MachineID != other.ID {
		t.Fatal(otherCommand, e)
	}
	if _, e = s.AckCommand(ctx, cert, otherCommand.OperationID, otherCommand.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=clock_timestamp() WHERE machine_id=$1`, other.ID); e != nil {
		t.Fatal(e)
	}
	m, replay, e := s.Start(ctx, "operator", "project", first.MachineID, "restart")
	if e != nil || replay || m.Generation != 2 || m.OperationID != first.OperationID || m.CurrentOperationID == first.OperationID {
		t.Fatal(m, e)
	}
	again, replay, e := s.Start(ctx, "operator", "project", first.MachineID, "restart")
	if e != nil || !replay || again.CurrentOperationID != m.CurrentOperationID {
		t.Fatal(again, e)
	}
	next, e := s.NextCommand(ctx, cert)
	if e != nil || next == nil || next.OperationID != m.CurrentOperationID || next.PreviousOperationID != first.OperationID || next.PreviousCommandSHA256 != first.SHA256() || next.DiskOwnerOperationID != first.OperationID || next.Generation != 2 || !next.Valid() {
		t.Fatal(next, e)
	}
	if _, e = s.AckCommand(ctx, cert, next.OperationID, next.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeStart(ctx, cert, first.OperationID, first.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("old start authorized", e)
	}
	if _, e = s.AuthorizeStart(ctx, cert, next.OperationID, next.SHA256()); e != nil {
		t.Fatal(e)
	}
	desired, e := s.Desired(ctx, cert, first.OperationID, first.SHA256())
	if e != nil || desired.DesiredState != "superseded" || desired.CurrentOperationID != next.OperationID {
		t.Fatal(desired, e)
	}
	late := prior
	late.ReportKey = strings.Repeat("f", 32)
	late.ObservedAt = time.Now().UTC()
	// Retry a late observation from generation one and a fresh observation
	// from generation two through rollback and lost acknowledgements.
	observe := func(report RuntimeObservation, apply bool) {
		t.Helper()
		var initial int64
		if err := db.QueryRowContext(ctx, `SELECT observed_revision FROM machines WHERE id=$1`, first.MachineID).Scan(&initial); err != nil {
			t.Fatal(err)
		}
		receipt := snapshotCommitSequence(t, ctx, s, func(store *Store) (ObservationReceipt, bool, error) {
			return store.ObserveRuntime(ctx, cert, report)
		}, func(commit bool) {
			var rows, intervals int
			var revision int64
			var held bool
			err := db.QueryRowContext(ctx, `SELECT m.observed_revision,
 m.current_operation_id=$2 AND m.generation=2 AND r.compute_released_at IS NULL AND r.disk_released_at IS NULL AND r.released_at IS NULL,
 (SELECT count(*) FROM machine_runtime_observations WHERE operation_id=$3 AND report_key=$4),
 (SELECT count(*) FROM machine_running_intervals WHERE machine_id=$1 AND generation=2)
 FROM machines m JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1`, first.MachineID, next.OperationID, report.OperationID, report.ReportKey).Scan(&revision, &held, &rows, &intervals)
			delta := 0
			if apply && commit {
				delta = 1
			}
			if err != nil || !held || rows > 1 || (rows == 1) != commit || intervals != delta || revision != initial+int64(delta) {
				t.Fatal("restart observation", held, rows, intervals, revision, err)
			}
		})
		want := "pending"
		if apply {
			want = "running"
		}
		if receipt.Applied != apply || receipt.ObservedState != want || receipt.OperationID != report.OperationID || receipt.ReportKey != report.ReportKey {
			t.Fatal("replayed observation", receipt)
		}
	}
	observe(late, false)
	if _, replay, e = s.CompleteStop(ctx, cert, input); e != nil || !replay {
		t.Fatal("historical stop replay", e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT compute_released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, first.MachineID).Scan(&held); e != nil || !held {
		t.Fatal("old stop released new compute", e)
	}
	running := runtimeReport(*next, "running", true)
	observe(running, true)
	stop2, _, e := s.Stop(ctx, "operator", "project", first.MachineID, "second-stop")
	if e != nil {
		t.Fatal(e)
	}
	stopped := running
	stopped.ReportKey = strings.Repeat("e", 32)
	stopped.Status.State = "stopped"
	end := time.Now().UTC()
	stopped.Status.StoppedAt = &end
	stopped.Status.Evidence.CleanupVerified = true
	stopped.ObservedAt = end
	if _, _, e = s.ObserveRuntime(ctx, cert, stopped); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop2.OperationID, CommandSHA256: next.SHA256(), Status: stopped.Status}); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Start(ctx, "operator", "project", first.MachineID, "third"); e != nil {
		t.Fatal("third incarnation", e)
	}
	historical, replayed, e := s.Start(ctx, "operator", "project", first.MachineID, "restart")
	if e != nil || !replayed || historical.CurrentOperationID != m.CurrentOperationID || historical.Generation != 2 {
		t.Fatal("start replay changed admission identity", historical, e)
	}
	created, replayed, e := s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template)
	if e != nil || !replayed || created.CurrentOperationID != first.OperationID || created.Generation != 1 {
		t.Fatal("create replay changed admission identity", created, e)
	}
}

func TestConcurrentRestartKeysAndHeadIdentity(t *testing.T) {
	s, db, ctx, cert, c, prior := deletionFixture(t)
	stop, _, e := s.Stop(ctx, "operator", "project", c.MachineID, "stop")
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: prior.Status}); e != nil {
		t.Fatal(e)
	}
	type result struct {
		machine Machine
		key     string
		err     error
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for _, key := range []string{"concurrent-a", "concurrent-b"} {
		wg.Add(1)
		go func(key string) {
			defer wg.Done()
			m, _, e := s.Start(ctx, "operator", "project", c.MachineID, key)
			results <- result{m, key, e}
		}(key)
	}
	wg.Wait()
	close(results)
	var winner result
	success, conflicts := 0, 0
	for r := range results {
		if r.err == nil {
			success++
			winner = r
		} else if errors.Is(r.err, ErrConflict) {
			conflicts++
		} else {
			t.Fatal(r.err)
		}
	}
	if success != 1 || conflicts != 1 {
		t.Fatal(success, conflicts)
	}
	replay, replayed, e := s.Start(ctx, "operator", "project", c.MachineID, winner.key)
	if e != nil || !replayed || replay.CurrentOperationID != winner.machine.CurrentOperationID {
		t.Fatal(replay, e)
	}
	var template string
	if e = db.QueryRowContext(ctx, `SELECT template_id FROM machines WHERE id=$1`, c.MachineID).Scan(&template); e != nil {
		t.Fatal(e)
	}
	other, _, e := s.Create(ctx, "operator", "project", "other-head", template)
	if e != nil {
		t.Fatal(e)
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET current_operation_id=$2,assignment_id=$3 WHERE id=$1`, c.MachineID, other.CurrentOperationID, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); e == nil {
		t.Fatal("cross-machine current incarnation accepted")
	}
}

func TestFailedStartupReleasesOnlyCurrentCompute(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	failed := runtimeReport(c, "stopped", false)
	if _, _, e := s.ObserveRuntime(ctx, cert, failed); e != nil {
		t.Fatal(e)
	}
	var released, disks bool
	if e := db.QueryRowContext(ctx, `SELECT compute_released_at IS NOT NULL,released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, c.MachineID).Scan(&released, &disks); e != nil || !released || !disks {
		t.Fatal(released, disks, e)
	}
	stop, _, e := s.Stop(ctx, "operator", "project", c.MachineID, "failed-stop")
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: failed.Status}); e != nil {
		t.Fatal(e)
	}
	m, _, e := s.Start(ctx, "operator", "project", c.MachineID, "retry")
	if e != nil {
		t.Fatal(e)
	}
	late := failed
	late.ReportKey = strings.Repeat("9", 32)
	late.ObservedAt = time.Now().UTC()
	r, _, e := s.ObserveRuntime(ctx, cert, late)
	if e != nil || r.Applied || r.ObservedState != "pending" {
		t.Fatal(r, e)
	}
	if e = db.QueryRowContext(ctx, `SELECT compute_released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, c.MachineID).Scan(&released); e != nil || !released {
		t.Fatal("old failed proof released new compute", e)
	}
	command, e := s.NextCommand(ctx, cert)
	if e != nil || command == nil || command.OperationID != m.CurrentOperationID {
		t.Fatal(command, e)
	}
	if _, e = s.AckCommand(ctx, cert, command.OperationID, command.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.ObserveRuntime(ctx, cert, runtimeReport(*command, "stopped", false)); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRowContext(ctx, `SELECT compute_released_at IS NOT NULL AND released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, c.MachineID).Scan(&released); e != nil || !released {
		t.Fatal("failed restart compute retained", e)
	}
}

func TestRestartGenerationBoundDoesNotReacquireCompute(t *testing.T) {
	s, db, ctx, cert, c, prior := deletionFixture(t)
	stop, _, e := s.Stop(ctx, "operator", "project", c.MachineID, "stop-bound")
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: prior.Status}); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machines SET generation=1024 WHERE id=$1`, c.MachineID); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Start(ctx, "operator", "project", c.MachineID, "over-bound"); !errors.Is(e, ErrConflict) {
		t.Fatal("unsupported generation admitted", e)
	}
	var intact bool
	if e = db.QueryRowContext(ctx, `SELECT m.generation=1024 AND m.current_operation_id=$2 AND m.desired_state='stopped' AND r.compute_released_at IS NOT NULL AND r.released_at IS NULL AND NOT EXISTS(SELECT 1 FROM operations WHERE action='machine.start' AND idempotency_key='over-bound') FROM machines m JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1`, c.MachineID, c.OperationID).Scan(&intact); e != nil || !intact {
		t.Fatal("rejected generation changed admission", intact, e)
	}
	command := c
	command.Version = 2
	command.Action = "machine.start"
	command.OperationID = strings.Repeat("d", 32)
	command.PreviousOperationID = c.OperationID
	command.PreviousCommandSHA256 = c.SHA256()
	command.DiskOwnerOperationID = c.OperationID
	command.Generation = 1024
	if !command.Valid() {
		t.Fatal("maximum supported generation rejected")
	}
	command.Generation = 1025
	if command.Valid() {
		t.Fatal("unsupported generation command accepted")
	}
}

func TestRestartRequiresExactStoppedReservation(t *testing.T) {
	s, db, ctx, cert, c, prior := deletionFixture(t)
	stop, _, err := s.Stop(ctx, "operator", "project", c.MachineID, "stop-before-repair")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: prior.Status}); err != nil {
		t.Fatal(err)
	}
	start := func() (Machine, bool, error) {
		return s.Start(ctx, "operator", "project", c.MachineID, "restart-after-repair")
	}
	for _, tc := range []struct{ name, mutation string }{
		{"cpu", "vcpus=vcpus+1"},
		{"memory", "memory_mib=memory_mib-1"},
		{"disk", "disk_mib=disk_mib-1"},
		{"released_disk", "disk_released_at=clock_timestamp()"},
	} {
		if !t.Run(tc.name, func(t *testing.T) {
			var before string
			if err := db.QueryRowContext(ctx, `UPDATE machine_reservations r SET `+tc.mutation+` WHERE machine_id=$1 RETURNING to_jsonb(r)::text`, c.MachineID).Scan(&before); err != nil {
				t.Fatal(err)
			}
			if m, replayed, err := start(); !errors.Is(err, ErrConflict) || replayed || m.ID != "" {
				t.Fatal("mismatched restart", m.ID, replayed, err)
			}
			var intact bool
			if err := db.QueryRowContext(ctx, `SELECT to_jsonb(r)::text=$2 AND m.current_operation_id=$3 AND m.assignment_id=$4 AND m.generation=$5
 AND m.desired_state='stopped' AND m.observed_state='stopped'
 AND (SELECT count(*) FROM machine_incarnations WHERE machine_id=m.id)=1
 AND NOT EXISTS(SELECT FROM operations WHERE action='machine.start' AND idempotency_key='restart-after-repair')
 FROM machines m JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1`, c.MachineID, before, c.OperationID, c.AssignmentID, c.Generation).Scan(&intact); err != nil || !intact {
				t.Fatal("rejected start changed admission", intact, err)
			}
			if _, err := db.ExecContext(ctx, `UPDATE machine_reservations SET vcpus=$2,memory_mib=$3,disk_mib=$4,disk_released_at=NULL WHERE machine_id=$1`, c.MachineID, c.ReservedVCPUs, c.ReservedMemoryMiB, c.ReservedDiskMiB); err != nil {
				t.Fatal(err)
			}
		}) {
			return
		}
	}
	m, replayed, err := start()
	if err != nil || replayed || m.Generation != c.Generation+1 {
		t.Fatal("repaired start", m.Generation, replayed, err)
	}
	if again, replayed, err := start(); err != nil || !replayed || again.CurrentOperationID != m.CurrentOperationID || again.AssignmentID != m.AssignmentID {
		t.Fatal("repaired replay", err)
	}
	next, err := s.NextCommand(ctx, cert)
	if err != nil || next == nil || next.OperationID != m.CurrentOperationID || next.PreviousCommandSHA256 != c.SHA256() || next.ReservedVCPUs != c.ReservedVCPUs || next.ReservedMemoryMiB != c.ReservedMemoryMiB || next.ReservedDiskMiB != c.ReservedDiskMiB {
		t.Fatal("repaired command unavailable or changed", err)
	}
}
