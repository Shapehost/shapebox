//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func admitTransitionTest(ctx context.Context, s *Store, db *sql.DB, machine, key, prep string) (TransitionOperation, bool, error) {
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return TransitionOperation{}, false, e
	}
	defer tx.Rollback()
	r, replay, e := s.admitCheckpointTransitionTx(ctx, tx, "operator", execProject, machine, key, prep)
	if e != nil {
		return r, replay, e
	}
	return r, replay, tx.Commit()
}
func TestTransitionAdmissionAtomicReplayAndDebt(t *testing.T) {
	s, db, ctx, cert, old, p, ev, artifact := transitionPreparationFixture(t)
	if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "policy", p); e != nil {
		t.Fatal(e)
	}
	prep, _, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, old.MachineID, "prep", p.PolicyID, artifact, ev)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = admitTransitionTest(ctx, s, db, old.MachineID, "admit", prep.ID); !errors.Is(e, ErrConflict) {
		t.Fatal("unaccepted", e)
	}
	if _, e = s.AcceptCheckpointTransitionPreparation(ctx, cert, prep.ID, ev.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles_generation_sha256',$1::text,'runtime_profiles',jsonb_build_array($2::text)) WHERE id=$3`, ev.TargetNodeGenerationSHA256, old.Template.EffectiveRuntimeProfile().SHA256(), old.NodeID); e != nil {
		t.Fatal(e)
	}
	// Accepted preparation does not authorize a change to either reservation.
	// Reuse the same key below after restoring the original charges.
	checkSuspendedShape(t, ctx, db, old.MachineID, func(t *testing.T) error {
		op, replayed, err := admitTransitionTest(ctx, s, db, old.MachineID, "admit", prep.ID)
		if replayed || !reflect.ValueOf(op).IsZero() {
			t.Fatal("reservation drift returned transition evidence")
		}
		return err
	})
	var before int64
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM operations`).Scan(&before); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	results := make(chan TransitionOperation, 2)
	errs := make(chan error, 2)
	replays := make(chan bool, 2)
	for n := 0; n < 2; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, replay, e := admitTransitionTest(ctx, s, db, old.MachineID, "admit", prep.ID)
			results <- r
			errs <- e
			replays <- replay
		}()
	}
	wg.Wait()
	a, b := <-results, <-results
	for n := 0; n < 2; n++ {
		if e := <-errs; e != nil {
			t.Fatal("admission", e)
		}
	}
	if a.Command.SHA256() != b.Command.SHA256() || !a.Command.Valid() || (<-replays) == (<-replays) {
		t.Fatal("concurrent replay")
	}
	c := a.Command
	if c.NodeGeneration != ev.TargetNodeGenerationSHA256 || c.CheckpointTransition.Manifest.Source.NodeGenerationSHA256 != ev.SourceNodeGenerationSHA256 || c.CheckpointResume != nil {
		t.Fatal("generation rewriting")
	}
	var after, debt int64
	var state string
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM operations`).Scan(&after); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRowContext(ctx, `SELECT additional_disk_mib FROM checkpoint_resume_attempts WHERE operation_id=$1`, c.OperationID).Scan(&debt); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRowContext(ctx, `SELECT state FROM machine_checkpoints WHERE id=$1`, a.CheckpointID).Scan(&state); e != nil {
		t.Fatal(e)
	}
	if after != before+1 || debt != old.Template.MemoryMiB+old.Template.DiskMiB+64 || state != "transitioning" {
		t.Fatal("atomic allocation", after-before, debt, state)
	}
	if _, _, e = admitTransitionTest(ctx, s, db, old.MachineID, "admit", strings.Repeat("f", 32)); !errors.Is(e, ErrConflict) {
		t.Fatal("changed replay", e)
	}
	if _, _, e = admitTransitionTest(ctx, s, db, old.MachineID, "another", prep.ID); e == nil {
		t.Fatal("duplicate admission")
	}
	bad := c
	copy := *c.CheckpointTransition
	bad.CheckpointTransition = &copy
	bad.ReservedDiskMiB--
	if bad.Valid() {
		t.Fatal("undercharged command")
	}
	if _, e = db.ExecContext(ctx, `UPDATE checkpoint_transition_attempts SET transition_id=repeat('f',32) WHERE operation_id=$1`, c.OperationID); e == nil {
		t.Fatal("mutable transition history")
	}
}
func TestTransitionAdmissionRejectsStaleAuthority(t *testing.T) {
	for _, kind := range []string{"policy-revocation", "maintenance", "stale-capability", "disk-quota"} {
		t.Run(kind, func(t *testing.T) {
			s, db, ctx, cert, c, p, ev, artifact := transitionPreparationFixture(t)
			if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "policy", p); e != nil {
				t.Fatal(e)
			}
			prep, _, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, c.MachineID, "prep", p.PolicyID, artifact, ev)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.AcceptCheckpointTransitionPreparation(ctx, cert, prep.ID, ev.SHA256()); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "policy-revocation":
				e = s.RevokeCheckpointTransitionPolicy(ctx, "admin", p.PolicyID)
			case "maintenance":
				_, e = db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true WHERE node_id=$1`, c.NodeID)
			case "disk-quota":
				_, e = db.ExecContext(ctx, `UPDATE project_quotas SET disk_mib=1 WHERE project_id=$1`, execProject)
			}
			if e != nil {
				t.Fatal(e)
			}
			var before, after int64
			db.QueryRowContext(ctx, `SELECT count(*) FROM operations`).Scan(&before)
			if _, _, e = admitTransitionTest(ctx, s, db, c.MachineID, "admit", prep.ID); e == nil {
				t.Fatal("stale accepted")
			}
			db.QueryRowContext(ctx, `SELECT count(*) FROM operations`).Scan(&after)
			if before != after {
				t.Fatal("failed admission mutated operations")
			}
		})
	}
}
