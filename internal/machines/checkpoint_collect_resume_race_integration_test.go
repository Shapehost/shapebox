//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// A suspended successor makes both operations eligible separately. Only one
// may proceed while the other is in flight, even if the caller lost the ACK.
func TestCheckpointCollectResumeCommitRace(t *testing.T) {
	for _, first := range []string{"collect", "resume"} {
		for _, outcome := range []string{"rollback", "lost_ack"} {
			t.Run(first+"_first/"+outcome, func(t *testing.T) {
				testCheckpointCollectResumeCommitRace(t, first, outcome == "lost_ack")
			})
		}
	}
}

func testCheckpointCollectResumeCommitRace(t *testing.T, first string, committed bool) {
	s, db, parent, cert, source, _ := execStoreFixture(t)
	current, receipt := collectionResumeAttempt(t, s, parent, cert, source, "first", nil)
	if _, _, err := s.CompleteResume(parent, cert, receipt); err != nil {
		t.Fatal(err)
	}
	collectionResumeAttempt(t, s, parent, cert, current, "second", &receipt, true)
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	target := receipt.Command.Manifest.CheckpointID
	next, err := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints
 WHERE source_operation_id=$1 AND state='suspended'`, current.OperationID))
	if err != nil || next.SuspendReceipt == nil || next.ID == target {
		t.Fatal("expected suspended successor", err)
	}
	before := auditCount(t, ctx, db)
	gate, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback()
	var pid int
	if err := gate.QueryRowContext(ctx, "SELECT pg_backend_pid() FROM machines WHERE id=$1 FOR UPDATE", current.MachineID).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	admit := func(store *Store, action string) (r checkpointAdmissionResult) {
		if action == "collect" {
			r.op, r.replay, r.err = store.CollectCheckpoint(ctx, "operator", execProject, target, action)
		} else {
			r.op, r.replay, r.err = store.Resume(ctx, "operator", execProject, current.MachineID, action)
		}
		return r
	}
	second := "collect"
	if first == "collect" {
		second = "resume"
	}
	winner, win := raceCheckpointAdmissions(t, ctx, s, gate, pid, first, second, committed, admit)
	if win.err != nil || !win.replay || auditCount(t, ctx, db) != before+1 {
		t.Fatal("winner replay or audit", win.err)
	}
	assertHolds := func(collected bool) {
		t.Helper()
		var ok bool
		err := db.QueryRowContext(ctx, `SELECT
 (SELECT (released_at IS NOT NULL)=$3 FROM machine_checkpoint_reservations WHERE checkpoint_id=$1)
 AND (SELECT released_at IS NULL FROM machine_checkpoint_reservations WHERE checkpoint_id=$2)`, target, next.ID, collected).Scan(&ok)
		if err != nil || !ok {
			t.Fatal("unexpected predecessor or successor reservation", collected, err)
		}
	}
	assertHolds(false)
	if n := countRows(t, ctx, db, `SELECT count(*) FROM machine_checkpoints WHERE machine_id=$1 AND state IN ('collecting','resuming')`, current.MachineID); n != 1 {
		t.Fatal("dispatchable actions", n)
	}
	if winner == "collect" {
		queued, err := s.NextCheckpoint(ctx, cert)
		c := win.op.CollectCommand
		if err != nil || queued == nil || queued.ID != target || win.op.ID != target ||
			queued.CollectCommand == nil || c == nil || !c.Valid() || queued.CollectCommand.SHA256() != c.SHA256() ||
			c.Target.Manifest.SHA256() != receipt.Command.Manifest.SHA256() || c.Successor.Manifest.SHA256() != next.SuspendReceipt.Manifest.SHA256() {
			t.Fatal("wrong collection lineage", err)
		}
		if _, err := s.AuthorizeCheckpointCollect(ctx, cert, target, c.SHA256()); err != nil {
			t.Fatal(err)
		}
		id := c.Resume.Command.ResumeIdentity()
		ownership := checkpoint.Ownership{Version: 1, CheckpointID: target, ManifestSHA256: c.Target.Manifest.SHA256(),
			Revision: 5, Phase: "retired", SourceExit: &c.Target.SourceExit, Resume: &id, Runtime: &c.Resume.Runtime, ResumeExit: &c.Successor.SourceExit}
		now := time.Now().UTC()
		completion := hostruntime.CheckpointCollectResult{Version: 1, Command: *c, Collection: checkpoint.CollectionReceipt{
			Version: 1, Manifest: c.Target.Manifest, Ownership: ownership, CollectedAt: now}, CompletedAt: now, ArtifactsRemoved: true}
		if _, _, err := s.CompleteCheckpointCollect(ctx, cert, completion); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted missing backing removal", err)
		}
		assertHolds(false)
		completion.BackingRemoved = true
		if _, replay, err := s.CompleteCheckpointCollect(ctx, cert, completion); err != nil || replay {
			t.Fatal("collection completion", err)
		}
		assertHolds(true)
		win = admit(s, "resume")
		if win.err != nil || win.replay {
			t.Fatal("successor resume after collection", win.err)
		}
	}
	queued, err := s.NextCheckpoint(ctx, cert)
	c := win.op.ResumeCommand
	if err != nil || queued == nil || queued.ID != next.ID || win.op.ID != next.ID ||
		queued.ResumeCommand == nil || c == nil || !c.Valid() || queued.ResumeCommand.SHA256() != c.SHA256() ||
		c.Generation != current.Generation+1 || c.CheckpointResume == nil || c.CheckpointResume.Manifest.SHA256() != next.SuspendReceipt.Manifest.SHA256() {
		t.Fatal("wrong successor resume", err)
	}
	if _, err := s.AuthorizeResume(ctx, cert, next.ID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	assertHolds(winner == "collect")
	if n := countRows(t, ctx, db, `SELECT count(*) FROM machines m JOIN machine_reservations r ON r.machine_id=m.id
 WHERE m.id=$1 AND m.current_operation_id=$2 AND m.generation=$3 AND m.observed_state='resuming'
 AND r.compute_released_at IS NULL AND r.disk_released_at IS NULL AND r.released_at IS NULL`,
		current.MachineID, c.OperationID, c.Generation); n != 1 {
		t.Fatal("successor lost its current generation or runtime reservation")
	}
}
