//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func checkDamageApplication(t *testing.T, s *Store, db *sql.DB, parent context.Context, old Command, c hostruntime.CheckpointDamageRecoveryCommand, at time.Time, lost bool) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	op, h := c.Candidate.Identity.OperationID, c.SHA256()
	id := old.MachineID
	check := func(store *Store, hash string, want bool, wantErr error) {
		t.Helper()
		replay, err := store.reconcileDamageStartup(ctx, execProject, op, hash)
		if replay != want || !errors.Is(err, wantErr) {
			t.Fatal("application", replay, err, want, wantErr)
		}
	}
	check(s, c.MachineCommandSHA256, false, ErrConflict)
	check(unconfirmedRelease(t, ctx, s, false), h, false, errReleaseCommit)
	var pending bool
	if err := db.QueryRowContext(ctx, `SELECT current_operation_id=$2 AND desired_state='suspended' AND observed_state='checkpoint_damaged'
 AND NOT EXISTS(SELECT 1 FROM machine_incarnations WHERE operation_id=$3) FROM machines WHERE id=$1`, id, old.OperationID, op).Scan(&pending); err != nil || !pending {
		t.Fatal("partial rollback", err)
	}
	// A stale or preexisting successor interval must roll back every write.
	func() {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err = recordRunningInterval(ctx, tx, id, c.Candidate.Identity.MachineGeneration); err != nil {
			t.Fatal(err)
		}
		if err = applyDamageStartup(ctx, tx, execProject, op, h); !errors.Is(err, ErrConflict) {
			t.Fatal("accepted duplicate interval", err)
		}
	}()
	if lost {
		next, err := unconfirmedRelease(t, ctx, s, true).reconcileNextDamageStartup(ctx, "")
		if next != op || !errors.Is(err, errReleaseCommit) {
			t.Fatal("uncertain startup application", next, err)
		}
		for _, after := range []string{next, ""} {
			if cursor, err := s.reconcileNextDamageStartup(ctx, after); err != nil || cursor != "" {
				t.Fatal("completed startup selected", cursor, err)
			}
		}
	} else {
		type answer struct {
			replay bool
			err    error
		}
		answers := make(chan answer, 2)
		start := make(chan struct{})
		for range 2 {
			go func() {
				<-start
				replay, err := s.reconcileDamageStartup(ctx, execProject, op, h)
				answers <- answer{replay, err}
			}()
		}
		close(start)
		a, b := <-answers, <-answers
		if a.err != nil || b.err != nil || a.replay == b.replay {
			t.Fatal("concurrent recovery", a, b)
		}
	}
	type evidence struct {
		revision           int64
		accepted, observed time.Time
	}
	read := func() evidence {
		t.Helper()
		var x evidence
		var exact bool
		err := db.QueryRowContext(ctx, `SELECT m.observed_revision,i.accepted_at,m.observed_at,
    m.current_operation_id=$2 AND m.assignment_id=$3 AND m.generation=$4 AND i.generation=m.generation
    AND m.desired_state='running' AND m.observed_state='running' AND m.runtime_started_at=$5 AND m.runtime_stopped_at IS NULL
    AND o.status='succeeded' AND o.revision=1 AND o.observed_state=$6::jsonb
    AND (SELECT count(*) FROM outbox_events WHERE operation_id=$2 AND event_type='operation.transitioned' AND operation_revision=1 AND payload=o.observed_state)=1
    AND (SELECT count(*) FROM machine_runtime_observations WHERE operation_id=$2 AND applied_revision=m.observed_revision)=1
    AND EXISTS(SELECT 1 FROM machine_checkpoints WHERE id=$7 AND state='damage_fenced')
    FROM machines m JOIN machine_running_intervals i ON i.machine_id=m.id JOIN operations o ON o.id=$2 WHERE m.id=$1`,
			id, op, c.Candidate.Identity.AssignmentID, c.Candidate.Identity.MachineGeneration, at, string(damageStartupNotice(damageStartupReport(t, old, c, at))), c.Candidate.Fence.Command.Resume().Manifest.CheckpointID).Scan(&x.revision, &x.accepted, &x.observed, &exact)
		if err != nil || !exact || !x.observed.Equal(at) {
			t.Fatal("startup evidence", err, exact)
		}
		return x
	}
	first := read()
	check(s, h, true, nil)
	check(s, c.MachineCommandSHA256, false, ErrConflict)
	check(unconfirmedRelease(t, ctx, s, true), h, false, errReleaseCommit)
	check(s, h, true, nil)
	if read() != first {
		t.Fatal("replay changed running interval or observation")
	}
}
