//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A stopped-disk chain ends at the runtime that supplied the first
// checkpoint. Its predecessors need their own ordinary stop receipts.
func TestCollectedCheckpointAfterOrdinaryRestart(t *testing.T) {
	for _, kind := range []string{"valid", "two-starts", "missing-stop", "missing-launch", "wrong-hash", "wrong-owner", "checkpoint-as-stop", "unrelated-tail", "resumed-tail", "extra-source", "overlap"} {
		t.Run(kind, func(t *testing.T) {
			m, r := restartFixture(t)
			ws := m.p.Workspace
			var stopped PersistentStatus
			path := filepath.Join(ws, "persistent", r.Spec.PreviousOperationID+".stopped.json")
			if err := execRead(path, &stopped); err != nil {
				t.Fatal(err)
			}
			// Replace the initial intent to put synthetic timestamps in actual order.
			if err := os.Remove(filepath.Join(ws, "persistent-lineage", r.Spec.OperationID+".intent.json")); err != nil {
				t.Fatal(err)
			}
			r.PreparedAt = stopped.StoppedAt.Add(time.Second)
			writePhases := func(r restartRecord) {
				t.Helper()
				for _, file := range []string{r.Spec.OperationID + ".intent.json", r.Spec.OperationID + ".prepared.json", r.Spec.PreviousOperationID + ".successor.json", r.Spec.PreviousOperationID + ".retired.json", r.Spec.OperationID + ".launch.json"} {
					if kind == "missing-launch" && strings.HasSuffix(file, ".launch.json") {
						continue
					}
					if err := writeRestartPhase(ws, file, r); err != nil {
						t.Fatal(err)
					}
				}
			}
			writePhases(r)
			var intermediate PersistentStatus
			if kind == "two-starts" {
				intermediate = stopped
				intermediate.OperationID = r.Spec.OperationID
				intermediate.CommandSHA256 = r.Spec.CommandSHA256
				intermediate.StartedAt = r.PreparedAt
				end := r.PreparedAt.Add(time.Second)
				intermediate.StoppedAt = &end
				if err := writeExclusive(filepath.Join(ws, "persistent"), intermediate.OperationID+".stopped.json", intermediate); err != nil {
					t.Fatal(err)
				}
				r.Spec.PreviousOperationID = intermediate.OperationID
				r.Spec.PreviousCommandSHA256 = intermediate.CommandSHA256
				r.Spec.OperationID = strings.Repeat("d", 32)
				r.Spec.CommandSHA256 = strings.Repeat("e", 64)
				r.Spec.Generation++
				r.PreparedAt = end.Add(time.Second)
				writePhases(r)
			}
			tail := CheckpointDrainedOperation{r.Spec.CommandSHA256, r.ProfileSHA256, r.PreparedAt, r.PreparedAt.Add(time.Second)}
			h := CheckpointDrainHistory{Operations: map[string]CheckpointDrainedOperation{r.Spec.OperationID: tail}, DiskOwnerOperationID: r.Spec.DiskOwnerOperationID, ProfileSHA256: r.ProfileSHA256, CheckpointResumed: map[string]bool{}}
			switch kind {
			case "missing-stop", "checkpoint-as-stop":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if kind == "checkpoint-as-stop" {
					h.Operations[stopped.OperationID] = CheckpointDrainedOperation{stopped.CommandSHA256, r.ProfileSHA256, stopped.StartedAt, *stopped.StoppedAt}
				}
			case "wrong-hash":
				tail.CommandSHA256 = strings.Repeat("e", 64)
				h.Operations[r.Spec.OperationID] = tail
			case "wrong-owner":
				h.DiskOwnerOperationID = strings.Repeat("f", 32)
			case "unrelated-tail":
				delete(h.Operations, r.Spec.OperationID)
				h.Operations[strings.Repeat("e", 32)] = tail
				fakeStoppedRestart(t, m, r)
			case "extra-source":
				h.Operations[strings.Repeat("e", 32)] = tail
			case "overlap":
				tail.StartedAt = stopped.StartedAt
				h.Operations[r.Spec.OperationID] = tail
			case "resumed-tail":
				h.CheckpointResumed[r.Spec.OperationID] = true
			}
			result := CheckpointCleanupResult{CompletedAt: tail.ExitedAt.Add(time.Second)}
			err := addCollectedPredecessors(context.Background(), ws, checkpointProjection{}, result, &h)
			if kind != "valid" && kind != "two-starts" {
				if err == nil {
					t.Fatal("unproven restart history accepted")
				}
				return
			}
			if kind == "two-starts" {
				if h.Operations[intermediate.OperationID] != (CheckpointDrainedOperation{intermediate.CommandSHA256, r.ProfileSHA256, intermediate.StartedAt, *intermediate.StoppedAt}) {
					t.Fatal("lost intermediate ordinary stop", err)
				}
				delete(h.Operations, intermediate.OperationID)
			}
			if err != nil || len(h.Operations) != 2 || h.Operations[r.Spec.OperationID] != tail || h.Operations[stopped.OperationID] != (CheckpointDrainedOperation{stopped.CommandSHA256, r.ProfileSHA256, stopped.StartedAt, *stopped.StoppedAt}) {
				t.Fatal("lost stopped parent or checkpoint interval", err)
			}
		})
	}
}

// A collected source other than its owner still needs the ordinary restart
// journals even if the entire lineage directory is absent.
func TestCollectedCheckpointRequiresRestartJournals(t *testing.T) {
	for _, generation := range []int64{2, 3} {
		p, result := checkpointDrainFixtureWith(t, checkpointFixtureOptions{profile: func(_ *Profile, c *SuspendCommand) {
			c.Source.StartOperationID = strings.Repeat("6", 32)
			c.Source.Generation = generation
		}})
		ctx := context.Background()
		if _, err := VerifyCollectedCheckpointHistory(ctx, p.Workspace); err == nil {
			t.Fatal("accepted a non-owner first source without restart journals")
		}
		src := result.Manifest.Source
		parent := stoppedObservation(observationFixture())
		parent.OperationID = src.DiskOwnerOperationID
		parent.ProfileSHA256 = src.ProfileSHA256
		parent.RuntimeProfile = p.RuntimeProfile
		parent.RuntimeProfileSHA256 = p.RuntimeProfileSHA256
		parent.CommandSHA256 = strings.Repeat("3", 64)
		if err := writeExclusive(filepath.Join(p.Workspace, "persistent"), parent.OperationID+".stopped.json", parent); err != nil {
			t.Fatal(err)
		}
		_, restart := restartFixture(t)
		restart.ProfileSHA256 = src.ProfileSHA256
		restart.RuntimeProfile = p.RuntimeProfile
		restart.RuntimeProfileSHA256 = p.RuntimeProfileSHA256
		restart.PreparedAt = parent.StoppedAt.Add(time.Second)
		restart.Spec = RestartSpec{OperationID: src.StartOperationID, CommandSHA256: src.StartCommandSHA256, PreviousOperationID: parent.OperationID, PreviousCommandSHA256: parent.CommandSHA256, DiskOwnerOperationID: parent.OperationID, Generation: 2}
		for _, file := range []string{src.StartOperationID + ".intent.json", src.StartOperationID + ".prepared.json", parent.OperationID + ".successor.json", parent.OperationID + ".retired.json", src.StartOperationID + ".launch.json"} {
			if err := writeRestartPhase(p.Workspace, file, restart); err != nil {
				t.Fatal(err)
			}
		}
		history, err := VerifyCollectedCheckpointHistory(ctx, p.Workspace)
		if generation == 2 {
			if err != nil || len(history.Operations) != 3 || history.Operations[parent.OperationID].CommandSHA256 != parent.CommandSHA256 {
				t.Fatal("missing verified owner, restart or resume", err)
			}
		} else if err == nil {
			t.Fatal("accepted inconsistent generation for restart and checkpoint source")
		}
	}
}
