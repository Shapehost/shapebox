//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// CKP-25. Stop a separate writer holding the workspace lock before any
// runtime intent, ownership record or launch can be produced.
func TestCheckpointColdMarkerInterruption(t *testing.T) {
	const exitAtMarker = 74
	if point := os.Getenv("SHAPEBOX_TEST_COLD_MARKER_EXIT"); point != "" {
		workspace, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		lock, err := persistentLock(workspace)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		dir := filepath.Join(workspace, "checkpoint-cold-recovery")
		var prepared checkpointColdPrepared
		if err := execRead(filepath.Join(dir, "prepared.json"), &prepared); err != nil {
			t.Fatal(err)
		}
		durableHook = func(op durableOp) error {
			if op.Done && op.Err == nil && op.Label == "exclusive:launch.json" && op.Kind == point {
				os.Exit(exitAtMarker)
			}
			return nil
		}
		if err := writeExclusive(dir, "launch.json", prepared); err != nil {
			t.Fatal(err)
		}
		if point == "published" {
			os.Exit(exitAtMarker)
		}
		t.Fatal("writer missed interruption point")
	}
	for _, point := range []string{"create", "write", "fsync", "published"} {
		t.Run(point, func(t *testing.T) {
			f, d, p, disks := coldAllocatedWithSeals(t)
			cold := d.Cold
			prepared := checkpointColdPrepared{1, cold.SHA256(), profileHash(p), disks}
			dir := filepath.Join(p.Workspace, "checkpoint-cold-recovery")
			if err := writeExclusive(dir, "prepared.json", prepared); err != nil {
				t.Fatal(err)
			}
			if err := verifyCheckpointColdDisks(t.Context(), p, cold, disks); err != nil {
				t.Fatal(err)
			}
			bin, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, "-test.run=^TestCheckpointColdMarkerInterruption$")
			cmd.Dir = p.Workspace
			cmd.Env = append(cmd.Environ(), "SHAPEBOX_TEST_COLD_MARKER_EXIT="+point)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != exitAtMarker {
				t.Fatalf("marker writer: %v, %s", err, out)
			}
			marker, err := os.ReadFile(filepath.Join(dir, "launch.json"))
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join(dir, "prepared.json"))
			if err != nil {
				t.Fatal(err)
			}
			if point == "create" {
				want = nil
			}
			if !bytes.Equal(marker, want) {
				t.Fatal("unexpected marker contents")
			}
			checkColdMarkerHeld(t, f, d)
			entries, err := f.entries()
			if err != nil {
				t.Fatal(err)
			}
			active, retained, usage, err := f.resourceUsage(entries)
			if err != nil || active != 2 || retained != 2 || usage.DiskMiB < 2*cold.Abort.Command.Resume.Manifest.Resources.DiskBudgetMiB() || usage.MemoryMiB <= 0 || usage.VCPUs <= 0 {
				t.Fatal("unexpected hold accounting", active, retained, usage, err)
			}
		})
	}
}

func checkColdMarkerHeld(t *testing.T, f *PersistentFleet, d CheckpointColdDisposalCommand) {
	t.Helper()
	cold := d.Cold
	launch := CheckpointColdLaunchRecoveryCommand{Version: 1, OperationID: strings.Repeat("6", 32), Cold: cold, IssuedAt: time.Now().UTC(), TargetDataLossAcknowledged: true}
	contained := CheckpointColdContainedRecoveryCommand{Version: 1, OperationID: strings.Repeat("7", 32), Cold: cold, IssuedAt: time.Now().UTC(), TargetDataLossAcknowledged: true, TerminationAcknowledged: true}
	if !launch.Valid() || !contained.Valid() {
		t.Fatal("invalid recovery commands")
	}
	before := inventoryTree(t, f.dir)
	check := func(operation string, err error) {
		t.Helper()
		if !errors.Is(err, ErrRecoveryRequired) || errors.Is(err, os.ErrNotExist) {
			t.Fatal(operation, "did not refuse ambiguous launch", err)
		}
	}
	for range 2 {
		_, err := f.ColdRecoverCheckpoint(t.Context(), cold)
		check("relaunch", err)
		_, err = f.disposeCheckpointCold(t.Context(), d, disposalObserve(d))
		check("disposal", err)
		_, err = f.recoverCheckpointColdLaunch(t.Context(), launch, noColdLaunchResources, noColdLaunchResources)
		check("launch recovery", err)
		_, err = f.recoverCheckpointColdContained(t.Context(), contained, noContainedResources, recordedContainedDrain)
		check("contained recovery", err)
	}
	if !maps.Equal(before, inventoryTree(t, f.dir)) {
		t.Fatal("refusal changed source or target")
	}
}

// A containment attestation can outlast the prepared owner it names.
// Neither the attestation nor the marker proves a safe cleanup on its own.
func TestCheckpointColdMarkerOrphanContainment(t *testing.T) {
	f, c, p, prepared, _ := coldContainedFixture(t)
	if err := verifyColdPreparedMetadata(p.Workspace, c.Cold, profileHash(p)); err != nil {
		t.Fatal("intact ownership", err)
	}
	if err := os.Remove(filepath.Join(p.Workspace, "persistent-ownership", prepared.OperationID+".prepared.json")); err != nil {
		t.Fatal(err)
	}
	if err := verifyColdPreparedMetadata(p.Workspace, c.Cold, profileHash(p)); !errors.Is(err, ErrRecoveryRequired) || errors.Is(err, os.ErrNotExist) {
		t.Error("orphaned containment did not require recovery", err)
	}
	d := CheckpointColdDisposalCommand{Version: 1, OperationID: strings.Repeat("5", 32), Cold: c.Cold, IssuedAt: c.Cold.IssuedAt}
	checkColdMarkerHeld(t, f, d)

	// The unfinished runtime intent also blocks accounting. A failed
	// projection cannot authorize reuse of either owner's resources.
	entries, err := f.entries()
	if err != nil || len(entries) != 2 {
		t.Fatal("missing fleet entries", err)
	}
	if _, _, _, err := f.resourceUsage(entries); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("accounting accepted orphaned containment", err)
	}
}
