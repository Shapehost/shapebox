//go:build integration

package machines

import (
	"database/sql"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Verify current reservation evidence through two cycles. A retry of an old
// receipt must never close or reopen the current incarnation's compute hold.
func TestUsageEvidenceAcrossCheckpointReplays(t *testing.T) {
	s, db, ctx, cert, current, _ := execStoreFixture(t)
	check := func(stage string, checkpoints int64, compute bool) sql.NullTime {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		// 256 MiB data plus 512 MiB snapshot budget. Each checkpoint
		// reserves three copies of 256 MiB RAM + 256 MiB data + 64 MiB.
		want := Quota{Machines: 1, DiskMiB: 768 + 1728*checkpoints}
		if compute {
			want.VCPUs, want.MemoryMiB = 1, 768
		}
		project, err := projectQuotaUsage(ctx, tx, execProject)
		if err != nil {
			t.Fatal(err)
		}
		node, err := usage(ctx, tx, "node_id", current.NodeID)
		if err != nil {
			t.Fatal(err)
		}
		fleet, err := usageWhere(ctx, tx, "TRUE")
		if err != nil {
			t.Fatal(err)
		}
		if project != want || node != want || fleet != want {
			t.Fatalf("%s: project %+v node %+v fleet %+v want %+v", stage, project, node, fleet, want)
		}
		var release sql.NullTime
		var holds int64
		err = tx.QueryRowContext(ctx, `SELECT r.compute_released_at,
 (SELECT count(*) FROM machine_checkpoint_reservations h JOIN machine_checkpoints c ON c.id=h.checkpoint_id
  WHERE c.machine_id=r.machine_id AND h.released_at IS NULL AND h.disk_mib=1728)
 FROM machine_reservations r WHERE r.machine_id=$1 AND r.released_at IS NULL AND r.disk_released_at IS NULL`, current.MachineID).Scan(&release, &holds)
		if err != nil || release.Valid == compute || holds != checkpoints {
			t.Fatalf("%s: compute release present=%t, checkpoint holds=%d err=%v", stage, release.Valid, holds, err)
		}
		return release
	}
	check("initial", 0, true)
	var previous hostruntime.ResumeResult
	for i, key := range []string{"first", "second"} {
		n := int64(i + 1)
		cp, replay, err := s.Suspend(ctx, "operator", execProject, current.MachineID, key)
		if err != nil || replay {
			t.Fatal("suspend admission", err)
		}
		s = NewStoreWithSigner(db, s.signer)
		if again, repeated, err := s.Suspend(ctx, "operator", execProject, current.MachineID, key); err != nil || !repeated || again.ID != cp.ID {
			t.Fatal("suspend admission replay", err)
		}
		check("suspend requested", n, true)
		_, exit := auditDiscover(t, s, ctx, cert, current, cp)
		if i > 0 {
			exit.SourceExit.Runtime = previous.Runtime
		}
		if _, replay, err = s.CompleteSuspend(ctx, cert, exit); err != nil || replay {
			t.Fatal("suspend", err)
		}
		released := check("source exit", n, false)
		s = NewStoreWithSigner(db, s.signer)
		if _, replay, err = s.CompleteSuspend(ctx, cert, exit); err != nil || !replay {
			t.Fatal("suspend replay", err)
		}
		if i > 0 {
			if _, replay, err = s.CompleteResume(ctx, cert, previous); err != nil || !replay {
				t.Fatal("previous resume replay", err)
			}
		}
		if got := check("suspended after replay", n, false); !got.Time.Equal(released.Time) {
			t.Fatal("compute release timestamp changed on replay")
		}
		resume, replay, err := s.Resume(ctx, "operator", execProject, current.MachineID, key)
		if err != nil || replay || resume.ResumeCommand == nil {
			t.Fatal("resume admission", err)
		}
		current = *resume.ResumeCommand
		s = NewStoreWithSigner(db, s.signer)
		if again, repeated, err := s.Resume(ctx, "operator", execProject, current.MachineID, key); err != nil || !repeated || again.ResumeCommand == nil || again.ResumeCommand.OperationID != current.OperationID {
			t.Fatal("resume admission replay", err)
		}
		check("resume admitted", n, true)
		if _, err = s.AuthorizeResume(ctx, cert, cp.ID, current.SHA256()); err != nil {
			t.Fatal(err)
		}
		previous = auditResumeResult(t, current)
		if _, replay, err = s.CompleteResume(ctx, cert, previous); err != nil || replay {
			t.Fatal("resume", err)
		}
		s = NewStoreWithSigner(db, s.signer)
		if _, replay, err = s.CompleteSuspend(ctx, cert, exit); err != nil || !replay {
			t.Fatal("previous exit replay", err)
		}
		check("previous exit during resumed incarnation", n, true)
		if _, replay, err = s.CompleteResume(ctx, cert, previous); err != nil || !replay {
			t.Fatal("resume replay", err)
		}
		check("resumed after replay", n, true)
	}
}
