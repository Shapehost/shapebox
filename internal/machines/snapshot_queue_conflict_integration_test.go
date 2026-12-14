//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestSnapshotNextAfterBlockedDeletion(t *testing.T) {
	s, db, ctx, cert, source := snapshotFixture(t, true, true)
	one := snapshotReady(t, s, ctx, cert, source, "one")
	two := snapshotReady(t, s, ctx, cert, source, "two")
	if _, _, err := s.Create(ctx, "operator", "project", "other-source", one.TemplateID); err != nil {
		t.Fatal(err)
	}
	other, err := s.NextCommand(ctx, cert)
	if err != nil || other == nil || other.MachineID == source.MachineID {
		t.Fatal("other source", err)
	}
	if _, err = s.AckCommand(ctx, cert, other.OperationID, other.SHA256()); err != nil {
		t.Fatal(err)
	}
	snapshotStopFixture(t, s, ctx, cert, other, "operator", "project", true)
	head, _, err := s.DeleteSnapshot(ctx, "operator", "project", one.ID, "first-delete")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.DeleteSnapshot(ctx, "operator", "project", two.ID, "second-delete"); err != nil {
		t.Fatal(err)
	}
	capture, _, err := s.CreateSnapshot(ctx, "operator", "project", other.MachineID, "independent")
	if err != nil {
		t.Fatal(err)
	}
	for label, edits := range map[string][2]string{
		"missing charge":           {`UPDATE snapshot_reservations SET released_at=clock_timestamp() WHERE snapshot_id=$1`, `UPDATE snapshot_reservations SET released_at=NULL WHERE snapshot_id=$1`},
		"invalid operation digest": {`UPDATE snapshot_operations SET command_sha256=repeat('0',64) WHERE snapshot_id=$1 AND action='delete'`, `UPDATE snapshot_operations SET command_sha256=$2 WHERE snapshot_id=$1 AND action='delete'`},
	} {
		t.Run(label, func(t *testing.T) {
			if _, err := db.ExecContext(ctx, edits[0], one.ID); err != nil {
				t.Fatal(err)
			}
			if next, err := s.NextSnapshot(ctx, cert); err != nil || next == nil || next.OperationID != capture.CreateOperationID {
				t.Error("blocked deletion starved independent capture", err)
			}
			// A conflict retries in a fresh transaction. An unconfirmed
			// commit there must still withhold the independent operation.
			for _, commit := range []bool{false, true} {
				got, err := unconfirmedRelease(t, ctx, s, commit).NextSnapshot(ctx, cert)
				checkRecoveryError(t, "independent capture", err, got)
			}
			hints := [2]string{other.MachineID, "untouched"}
			if next, err := s.NextSnapshotOutside(ctx, cert, hints[:1]); !errors.Is(err, ErrConflict) || next != nil {
				t.Error("same source overtook blocked head", err)
			}
			if hints[1] != "untouched" {
				t.Error("poll modified caller hints")
			}
			if _, err := s.AuthorizeSnapshot(ctx, cert, head.OperationID, head.CommandSHA256); !errors.Is(err, ErrConflict) {
				t.Error("invalid deletion authorized", err)
			}
			if _, err := s.AuthorizeSnapshot(ctx, cert, capture.CreateOperationID, capture.Command.SHA256()); err != nil {
				t.Fatal("independent grant", err)
			}
			args := []any{one.ID}
			if label == "invalid operation digest" {
				args = append(args, head.CommandSHA256)
			}
			if _, err := db.ExecContext(ctx, edits[1], args...); err != nil {
				t.Fatal(err)
			}
			if next, err := s.NextSnapshot(ctx, cert); err != nil || next == nil || next.OperationID != head.OperationID {
				t.Fatal("repaired FIFO head", err)
			}
			var untouched bool
			if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM snapshot_operations WHERE completed_at IS NULL)=3 AND
 (SELECT count(*) FROM snapshot_reservations WHERE released_at IS NULL)=3`).Scan(&untouched); err != nil || !untouched {
				t.Fatal("queue mutated on poll", err)
			}
		})
	}

	// A self-consistent command digest does not bind the operation to
	// the capture. A missing source must not turn a conflict into a
	// database error that also prevents unrelated work.
	for _, name := range []string{"other machine", "missing machine", "different assignment"} {
		t.Run(name, func(t *testing.T) {
			c := head.Command
			switch name {
			case "other machine":
				c.SourceMachineID = other.MachineID
			case "missing machine":
				c.SourceMachineID = strings.Repeat("0", 32)
			case "different assignment":
				c.SourceAssignmentEpoch++
			}
			if !c.Valid() || c.SHA256() == head.CommandSHA256 {
				t.Fatal("bad fixture")
			}
			put := func(command hostruntime.SnapshotCommand) {
				t.Helper()
				raw, err := json.Marshal(command)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := db.ExecContext(ctx, `UPDATE snapshot_operations SET command=$2,command_sha256=$3 WHERE operation_id=$1`, head.OperationID, string(raw), command.SHA256()); err != nil {
					t.Fatal(err)
				}
			}
			put(c)
			if got, replay, err := s.DeleteSnapshot(ctx, "operator", "project", one.ID, "first-delete"); !errors.Is(err, ErrConflict) || replay || got.OperationID != "" {
				t.Error("wrong source replayed", err)
			}
			if next, err := s.NextSnapshot(ctx, cert); err != nil || next == nil || next.OperationID != capture.CreateOperationID {
				t.Error("wrong candidate behind inconsistent deletion", err)
			}
			if _, err := s.AuthorizeSnapshot(ctx, cert, head.OperationID, c.SHA256()); !errors.Is(err, ErrConflict) {
				t.Error("wrong source authorized", err)
			}
			put(head.Command)
			if next, err := s.NextSnapshot(ctx, cert); err != nil || next == nil || next.OperationID != head.OperationID {
				t.Fatal("repaired FIFO head", err)
			}
		})
	}
}
