package hostruntime

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Disposal history is used to accept a completed cleanup. Even when the
// original execution is still readable, a repaired result needs its own
// durable execution record as well as the plan shared by both generations.
func TestSEC82OrdinaryDisposalRepairReadBarriers(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"ordinary-resume-disposals", "persistent-disks", "ordinary-resume-quarantine"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(root, "ordinary-resume-disposals")
	cmd, original, result := ordinaryDisposalFixture()
	id := cmd.Recovery.Command.Resume.Identity.OperationID
	plan := ordinaryDisposalPlan{
		Version: 1, Command: cmd,
		Objects:   []resumeRetirementObject{{Name: "."}},
		Preserved: []resumeRetirementObject{{Name: "."}},
	}
	if err := writeExclusive(dir, id+".json", plan); err != nil {
		t.Fatal(err)
	}
	original.Preparation.QuarantineSHA256 = snapshotHash(plan)
	repair := OrdinaryResumeDisposalRepair{Generation: 1, OperationID: strings.Repeat("9", 32), PriorExecutionSHA256: original.SHA256()}
	request := OrdinaryResumeDisposalPreparationRequest{
		Version: 1, Command: cmd, Repair: repair,
		IssuedAt: cmd.IssuedAt, ExpiresAt: original.Preparation.ExpiresAt,
	}
	repaired := original
	repaired.Preparation.Repair = repair
	repaired.Preparation.RequestSHA256 = request.SHA256()
	result.Preparation = repaired.Preparation
	result.ExecutionSHA256 = repaired.SHA256()
	result.QuarantineSHA256 = repaired.Preparation.QuarantineSHA256
	if !request.Valid() || !repaired.AcceptsResult(result) || original.AcceptsResult(result) {
		t.Fatal("repair fixture did not bind the new execution")
	}
	writeExecution := func(name string, execution OrdinaryResumeDisposalExecution) {
		t.Helper()
		record := map[string]any{"version": 1, "execution": execution, "prior_execution_absent": false}
		if err := writeExclusive(dir, name, record); err != nil {
			t.Fatal(err)
		}
	}
	writeExecution(id+".execution-00.json", original)
	verify := func() error { return verifyOrdinaryDisposalHistory(root, result) }
	if err := verify(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing repair with original present: %v", err)
	}
	name := id + ".execution-01.json"
	writeExecution(name, original)
	if err := verify(); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("original execution in the repair slot: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
	writeExecution(name, repaired)
	const syncDirLabel = "dirfsync:dir:ordinary-resume-disposals"
	want := []string{"fsync:read:" + id + ".json", syncDirLabel, "fsync:read:" + name, syncDirLabel}
	check := func(fail int) {
		t.Helper()
		if durableHook != nil {
			t.Fatal("durability hook already installed")
		}
		defer func() { durableHook = nil }()
		var seen []string
		durableHook = func(op durableOp) error {
			if !op.Done {
				seen = append(seen, op.Kind+":"+op.Label)
				if len(seen) == fail {
					return unix.EIO
				}
			}
			return nil
		}
		err := verify()
		if fail > 0 {
			if !errors.Is(err, unix.EIO) || !slices.Equal(seen, want[:fail]) {
				t.Fatalf("failure at barrier %d: trace=%v err=%v", fail, seen, err)
			}
		} else if err != nil || !slices.Equal(seen, want) {
			t.Fatalf("replay: trace=%v err=%v", seen, err)
		}
	}
	check(0)
	for i := range want {
		check(i + 1)
		check(0)
	}
}
