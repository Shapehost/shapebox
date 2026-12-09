//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// settledFailureRetirementFixture is the recovery fixture of an owner whose
// only checkpoint history is a suspend settled as failed by the S5b R4
// residue disposal: the retained suspend intent, the disposal intent and the
// failed receipt.
func settledFailureRetirementFixture(t *testing.T) (*PersistentManager, RecoveryRequest, string, SuspendCommand, SuspendResidueDisposalResult) {
	t.Helper()
	m, r := recoveryFixture(t)
	s, _, _ := checkpointCommandFixture()
	c, receipt := disposedRecords(t, s)
	dir := filepath.Join(m.p.Workspace, "persistent-checkpoints")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	id := s.Source.SuspendOperationID
	for name, v := range map[string]any{id + suspendIntentSuffix: s, id + suspendDisposeIntentSuffix: c, id + suspendFailedSuffix: receipt} {
		if e := writeExclusive(dir, name, v); e != nil {
			t.Fatal(e)
		}
	}
	return m, r, dir, s, receipt
}

// The runbook's first delete step (alerts.md: `shapebox node runtime-recover`)
// retires the dead R4 owner beside its settled failure: the dead-owner
// retirement passes the retirement fence and completes, while the lifecycle
// fence (start, restart) stays shut (owner decision Q6).
func TestSuspendResidueDisposalDeadOwnerRetirement(t *testing.T) {
	m, r, _, _, _ := settledFailureRetirementFixture(t)
	if e := checkpointLifecycleFence(m.p.Workspace); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("lifecycle fence lifted for a settled failure", e)
	}
	receipt, e := m.recoverStopped(context.Background(), r, recoveryOK, recoveryOK)
	if e != nil || !receipt.Valid() {
		t.Fatal("dead-owner retirement beside a settled failure", e)
	}
	if e = checkpointLifecycleFence(m.p.Workspace); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("lifecycle fence lifted after the retirement", e)
	}
}

// The retirement fence accepts the settled failure exactly: a forged or
// mismatched record, or any extra journal name beside it, keeps the fence.
func TestSuspendResidueDisposalRetirementFenceExactShape(t *testing.T) {
	for name, mutate := range map[string]func(*testing.T, string, SuspendCommand, SuspendResidueDisposalResult){
		"forged receipt": func(t *testing.T, dir string, s SuspendCommand, receipt SuspendResidueDisposalResult) {
			path := filepath.Join(dir, s.Source.SuspendOperationID+suspendFailedSuffix)
			if e := os.Remove(path); e != nil {
				t.Fatal(e)
			}
			receipt.Removed = receipt.Removed[:1]
			if e := writeExclusive(dir, filepath.Base(path), receipt); e != nil {
				t.Fatal(e)
			}
		},
		"receipt of another disposal": func(t *testing.T, dir string, s SuspendCommand, _ SuspendResidueDisposalResult) {
			other := s
			other.CheckpointID = strings.Repeat("2", 32)
			_, r := disposedRecords(t, other)
			path := filepath.Join(dir, s.Source.SuspendOperationID+suspendFailedSuffix)
			if e := os.Remove(path); e != nil {
				t.Fatal(e)
			}
			if e := writeExclusive(dir, filepath.Base(path), r); e != nil {
				t.Fatal(e)
			}
		},
		"disposal without receipt": func(t *testing.T, dir string, s SuspendCommand, _ SuspendResidueDisposalResult) {
			if e := os.Remove(filepath.Join(dir, s.Source.SuspendOperationID+suspendFailedSuffix)); e != nil {
				t.Fatal(e)
			}
		},
		"suspend receipt beside the failure": func(t *testing.T, dir string, s SuspendCommand, _ SuspendResidueDisposalResult) {
			if e := writeExclusive(dir, s.Source.SuspendOperationID+".suspended.json", map[string]int{"version": 1}); e != nil {
				t.Fatal(e)
			}
		},
		"records renamed to another suspend": func(t *testing.T, dir string, s SuspendCommand, _ SuspendResidueDisposalResult) {
			id, other := s.Source.SuspendOperationID, strings.Repeat("5", 32)
			for _, suffix := range []string{suspendIntentSuffix, suspendDisposeIntentSuffix, suspendFailedSuffix} {
				if e := os.Rename(filepath.Join(dir, id+suffix), filepath.Join(dir, other+suffix)); e != nil {
					t.Fatal(e)
				}
			}
		},
		"another record beside the failure": func(t *testing.T, dir string, _ SuspendCommand, _ SuspendResidueDisposalResult) {
			if e := writeExclusive(dir, strings.Repeat("3", 32)+".resume-intent.json", map[string]int{"version": 1}); e != nil {
				t.Fatal(e)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, r, dir, s, receipt := settledFailureRetirementFixture(t)
			if e := checkpointRetirementFence(m.p.Workspace); e != nil {
				t.Fatal("baseline", e)
			}
			mutate(t, dir, s, receipt)
			if e := checkpointRetirementFence(m.p.Workspace); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal("retirement fence accepted", e)
			}
			if _, e := m.recoverStopped(context.Background(), r, recoveryOK, recoveryOK); e == nil {
				t.Fatal("dead-owner retirement accepted")
			}
		})
	}
}
