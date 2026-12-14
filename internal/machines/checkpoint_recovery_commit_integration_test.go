//go:build integration

package machines

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func checkRecoveryError(t *testing.T, step string, err error, values ...any) {
	t.Helper()
	if !errors.Is(err, errReleaseCommit) {
		t.Fatalf("%s: wrong error %v", step, err)
	}
	for _, v := range values {
		if !reflect.ValueOf(v).IsZero() {
			t.Errorf("%s returned unconfirmed %T", step, v)
		}
	}
}

func TestCheckpointRecoveryCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	c := warmCleanupCycle(t, s, ctx, cert, start, "resume")
	var stored string
	for _, commit := range []bool{false, true, true} {
		q, g, err := unconfirmedRelease(t, ctx, s, commit).CheckpointRecoveryProbe(ctx, cert, c.OperationID, c.SHA256())
		checkRecoveryError(t, "probe", err, q, g)
		var raw string
		err = db.QueryRowContext(ctx, `SELECT COALESCE(recovery_probe::text,'') FROM machine_checkpoints WHERE resume_operation_id=$1`, c.OperationID).Scan(&raw)
		if err != nil || (raw != "") != commit || (stored != "" && stored != raw) {
			t.Fatal("probe persistence", err)
		}
		stored = raw
	}
	q, g, err := s.CheckpointRecoveryProbe(ctx, cert, c.OperationID, c.SHA256())
	if err != nil || !q.Valid() || g.Payload.CommandSHA256 != q.SHA256() {
		t.Fatal("confirmed probe", err)
	}
	report := recoveryReport(q)
	var initial int64
	if err = db.QueryRowContext(ctx, `SELECT observed_revision FROM machines WHERE id=$1`, c.MachineID).Scan(&initial); err != nil {
		t.Fatal(err)
	}
	got := snapshotCommitSequence(t, ctx, s, func(store *Store) (hostruntime.CheckpointRecoveryProbeResult, bool, error) {
		return store.ObserveCheckpointRecovery(ctx, cert, report)
	}, func(committed bool) {
		var recorded, held bool
		var observed, desired string
		var revision int64
		var count int
		err := db.QueryRowContext(ctx, `SELECT c.recovery_observation IS NOT NULL,m.observed_state,m.desired_state,m.observed_revision,
 r.released_at IS NULL AND r.compute_released_at IS NULL,
 (SELECT count(*) FROM outbox_events WHERE operation_id=c.resume_operation_id AND event_type='machine.runtime_observed' AND operation_revision>$2)
 FROM machine_checkpoints c JOIN machines m ON m.id=c.machine_id JOIN machine_reservations r ON r.machine_id=m.id
 WHERE c.resume_operation_id=$1`, c.OperationID, initial).Scan(&recorded, &observed, &desired, &revision, &held, &count)
		want, n := "running", 0
		if committed {
			want, n = "recovery_required", 1
		}
		if err != nil || recorded != committed || observed != want || desired != "running" || !held || revision != initial+int64(n) || count != n {
			t.Fatal("observation", committed, recorded, observed, desired, revision, held, count, err)
		}
	})
	if !sameCheckpointJSON(got, report) {
		t.Fatal("observation changed")
	}
}

// Exercise ordinary completion and repair separately. Both preserve the real
// grant drain and use independent PostgreSQL schemas.
func TestOrdinaryRecoveryCommitConfirmation(t *testing.T) {
	for _, repair := range []bool{false, true} {
		name := "ordinary"
		if repair {
			name = "repair"
		}
		t.Run(name, func(t *testing.T) {
			s, db, _, cert, c, _, in := ordinaryRecoveryFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); err != nil {
				t.Fatal(err)
			}
			checkCount := func(query, id string, want int) {
				t.Helper()
				var n int
				if err := db.QueryRowContext(ctx, query, id).Scan(&n); err != nil || n != want {
					t.Fatalf("%s: count %d want %d, err=%v", query, n, want, err)
				}
			}
			admit := func(store *Store) (OrdinaryResumeRecoveryOperation, bool, error) {
				return store.RequestOrdinaryResumeRecovery(ctx, "admin", execProject, c.MachineID, "recover", in)
			}
			for _, commit := range []bool{false, true, true} {
				o, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
				checkRecoveryError(t, "admit", err, o, replay)
				var exists bool
				if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_recoveries)`).Scan(&exists); err != nil || exists != commit {
					t.Fatal("admission persistence", err)
				}
			}
			o, replay, err := admit(s)
			if err != nil || !replay {
				t.Fatal("admission", err)
			}
			before := ordinaryRecoverySnapshot(t, db, ctx, c.OperationID)
			id, hash := o.Command.OperationID, o.Command.SHA256()
			time.Sleep(time.Until(o.Command.NotBefore) + 10*time.Millisecond)
			for n, commit := range []bool{false, true} {
				fault := unconfirmedRelease(t, ctx, s, commit)
				next, err := fault.NextOrdinaryResumeRecovery(ctx, cert, id, hash)
				checkRecoveryError(t, "delivery", err, next)
				q, g, err := fault.PrepareOrdinaryResumeRecovery(ctx, cert, id, hash)
				checkRecoveryError(t, "prepare", err, q, g)
				checkCount(`SELECT count(*) FROM checkpoint_ordinary_resume_recoveries WHERE operation_id=$1 AND preparation_request IS NOT NULL`, id, n)
			}
			q, _, err := s.PrepareOrdinaryResumeRecovery(ctx, cert, id, hash)
			if err != nil {
				t.Fatal("prepare", err)
			}
			e := hostruntime.OrdinaryResumeRecoveryExecution{Command: o.Command, Preparation: ordinaryRepairCPPreparation(q)}
			for n, commit := range []bool{false, true} {
				g, err := unconfirmedRelease(t, ctx, s, commit).AuthorizeOrdinaryResumeRecovery(ctx, cert, e)
				checkRecoveryError(t, "authorize", err, g)
				checkCount(`SELECT count(*) FROM checkpoint_ordinary_recovery_grants WHERE operation_id=$1`, id, n)
			}
			grant, err := s.AuthorizeOrdinaryResumeRecovery(ctx, cert, e)
			if err != nil {
				t.Fatal("authorize", err)
			}
			checkCount(`SELECT count(*) FROM checkpoint_ordinary_recovery_grants WHERE operation_id=$1`, id, 2)
			var ex hostruntime.OrdinaryResumeRecoveryRepairExecution
			if repair {
				req := OrdinaryResumeRecoveryRepairAdmission{RecoveryOperationID: id, RecoveryCommandSHA256: hash, PriorExecutionSHA256: e.SHA256()}
				request := func(store *Store) (OrdinaryResumeRecoveryRepairOperation, bool, error) {
					return store.RequestOrdinaryResumeRecoveryRepair(ctx, "admin", execProject, c.MachineID, "repair", req)
				}
				for _, commit := range []bool{false, true, true} {
					p, replay, err := request(unconfirmedRelease(t, ctx, s, commit))
					checkRecoveryError(t, "repair admission", err, p, replay)
				}
				p, replay, err := request(s)
				if err != nil || !replay || p.Sequence != 1 {
					t.Fatal("repair", err)
				}
				rid, rhash := p.Command.RepairID, p.Command.SHA256()
				time.Sleep(time.Until(p.Command.NotBefore) + 10*time.Millisecond)
				for n, commit := range []bool{false, true} {
					fault := unconfirmedRelease(t, ctx, s, commit)
					next, err := fault.NextOrdinaryResumeRecoveryRepair(ctx, cert, rid, rhash)
					checkRecoveryError(t, "repair delivery", err, next)
					q, g, err := fault.PrepareOrdinaryResumeRecoveryRepair(ctx, cert, rid, rhash)
					checkRecoveryError(t, "repair prepare", err, q, g)
					checkCount(`SELECT count(*) FROM checkpoint_ordinary_recovery_repairs WHERE repair_id=$1 AND preparation_request IS NOT NULL`, rid, n)
				}
				r, _, err := s.PrepareOrdinaryResumeRecoveryRepair(ctx, cert, rid, rhash)
				if err != nil {
					t.Fatal("repair prepare", err)
				}
				ex = hostruntime.OrdinaryResumeRecoveryRepairExecution{Repair: p.Command, Preparation: hostruntime.OrdinaryResumeRecoveryRepairPreparation{Version: 1, RepairSHA256: rhash, RequestSHA256: r.SHA256(), Preparation: ordinaryRepairCPPreparation(r.Request)}}
				for n, commit := range []bool{false, true} {
					g, err := unconfirmedRelease(t, ctx, s, commit).AuthorizeOrdinaryResumeRecoveryRepair(ctx, cert, ex)
					checkRecoveryError(t, "repair authorize", err, g)
					checkCount(`SELECT count(*) FROM checkpoint_ordinary_repair_grants WHERE repair_id=$1`, rid, n)
				}
				grant, err = s.AuthorizeOrdinaryResumeRecoveryRepair(ctx, cert, ex)
				if err != nil {
					t.Fatal("repair authorize", err)
				}
				checkCount(`SELECT count(*) FROM checkpoint_ordinary_repair_grants WHERE repair_id=$1`, rid, 2)
				e = ex.OrdinaryExecution()
			}
			result := hostruntime.OrdinaryResumeRecoveryResult{Version: 1, Command: o.Command, Preparation: e.Preparation, ExecutionSHA256: e.SHA256(), FenceSHA256: o.Command.FenceSHA256(), ProcessInventorySHA256: strings.Repeat("d", 64), ResourceInventorySHA256: strings.Repeat("e", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: grant.Payload.IssuedAt.Add(time.Millisecond)}
			check := func(committed bool) {
				var stored bool
				var events int
				err := db.QueryRowContext(ctx, `SELECT result IS NOT NULL,(SELECT count(*) FROM outbox_events WHERE event_type='operation.transitioned' AND operation_id=$1) FROM checkpoint_ordinary_resume_recoveries WHERE operation_id=$1`, id).Scan(&stored, &events)
				n := 0
				if committed {
					n = 1
				}
				if repair {
					checkCount(`SELECT count(*) FROM checkpoint_ordinary_recovery_repairs WHERE repair_id=$1 AND result IS NOT NULL`, ex.Repair.RepairID, n)
					checkCount(`SELECT count(*) FROM outbox_events WHERE event_type='operation.transitioned' AND operation_id=$1`, ex.Repair.RepairID, n)
				}
				if err != nil || stored != committed || events != n || ordinaryRecoverySnapshot(t, db, ctx, c.OperationID) != before {
					t.Fatal("terminal persistence", stored, events, err)
				}
			}
			if repair {
				receipt := hostruntime.OrdinaryResumeRecoveryRepairResult{Version: 1, Execution: ex, Recovery: result}
				got := snapshotCommitSequence(t, ctx, s, func(store *Store) (hostruntime.OrdinaryResumeRecoveryRepairResult, bool, error) {
					return store.CompleteOrdinaryResumeRecoveryRepair(ctx, cert, receipt)
				}, check)
				if got.SHA256() != receipt.SHA256() {
					t.Fatal("repair changed")
				}
			} else {
				got := snapshotCommitSequence(t, ctx, s, func(store *Store) (hostruntime.OrdinaryResumeRecoveryResult, bool, error) {
					return store.CompleteOrdinaryResumeRecovery(ctx, cert, result)
				}, check)
				if got.SHA256() != result.SHA256() {
					t.Fatal("result changed")
				}
			}
		})
	}
}
