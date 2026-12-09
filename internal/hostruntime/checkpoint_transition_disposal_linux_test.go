//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func transitionDisposalFixture(t *testing.T) (*PersistentFleet, TransitionDisposalCommand) {
	t.Helper()
	f, c := transitionNeverFixture(t)
	e := prepareTransitionNeverFixture(t, f, c)
	r, err := f.executeTransitionNeverTerminal(context.Background(), e, nil)
	if err != nil {
		t.Fatal(err)
	}
	command := TransitionDisposalCommand{Version: 1, OperationID: strings.Repeat("8", 32), Retirement: r, IssuedAt: time.Now().UTC()}
	if !command.Valid() {
		t.Fatal("invalid transition disposal")
	}
	return f, command
}
func prepareTransitionDisposalFixture(t *testing.T, f *PersistentFleet, c TransitionDisposalCommand) TransitionDisposalExecution {
	t.Helper()
	now := time.Now().UTC()
	q := TransitionDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	p, err := f.PrepareTransitionDisposal(context.Background(), q)
	if err != nil {
		t.Fatal("prepare disposal", err)
	}
	return TransitionDisposalExecution{Command: c, Preparation: p}
}
func TestTransitionDisposalPhysicalCopyAndRepair(t *testing.T) {
	for _, boundary := range []string{"none", "intent_published", "after_unlink_jails/firecracker/55555555555555555555555555555555/root/checkpoint-memory.bin", "objects_absent", "receipt_published"} {
		t.Run(boundary, func(t *testing.T) {
			f, c := transitionDisposalFixture(t)
			m := f.managers[c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID]
			e := prepareTransitionDisposalFixture(t, f, c)
			interrupted := false
			result, err := f.disposeTransitionCopy(context.Background(), e, func(point string) error {
				if point == boundary {
					interrupted = true
					return ErrRecoveryRequired
				}
				return nil
			})
			if boundary == "none" {
				if err != nil || !result.ValidFor(c) {
					t.Fatal("disposal", err)
				}
			} else if err == nil || !interrupted {
				t.Fatal("boundary not interrupted", err)
			}
			repair := prepareTransitionDisposalFixture(t, f, c)
			result, err = f.DisposeTransitionCopy(context.Background(), repair)
			if err != nil || !result.ValidFor(c) || result.ReleasedCopyDiskMiB != c.CopyBudgetMiB() {
				t.Fatal("repair", err)
			}
			if _, err = os.Stat(filepath.Join(m.p.Workspace, "checkpoint-transition-quarantine", c.Retirement.Command.Resume.Identity.OperationID)); !os.IsNotExist(err) {
				t.Fatal("copy remains")
			}
			store, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if _, err = store.Verify(context.Background(), c.Retirement.Command.Resume.Manifest.CheckpointID, c.Retirement.Command.Resume.ManifestSHA256); err != nil {
				t.Fatal("source changed", err)
			}
			if found, ok, err := f.LookupTransitionDisposal(context.Background(), c); err != nil || !ok || found.SHA256() != result.SHA256() {
				t.Fatal("lookup", err)
			}
		})
	}
}

func TestTransitionQuarantineDisposalThenFullCleanupUsesHistoricalAnchor(t *testing.T) {
	f, disposal := transitionDisposalFixture(t)
	e := prepareTransitionDisposalFixture(t, f, disposal)
	disposed, err := f.DisposeTransitionCopy(context.Background(), e)
	if err != nil {
		t.Fatal(err)
	}
	resume := disposal.Retirement.Command.Resume
	m := f.managers[resume.Manifest.Source.DiskOwnerOperationID]
	graph, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	owner := graph.transitionOwners[resume.Manifest.Source.SuspendOperationID]
	refs, complete := checkpointOwnerDisposalRefs(graph, owner.PriorOwnership)
	if !complete {
		t.Fatal("prior disposal missing")
	}
	want := 2 * (resume.Manifest.Resources.MemoryMiB + resume.Manifest.Resources.DiskMiB + 64)
	if graph.active || graph.diskMiB != want {
		t.Fatal("disposed quarantine remains charged", graph.active, graph.diskMiB, want)
	}
	source := resume.Manifest.Source
	terminal := disposal.Retirement
	c := TransitionCleanupCommand{Version: 1, OperationID: strings.Repeat("b", 32), NodeGenerationSHA256: resume.Identity.NodeGenerationSHA256, MachineID: source.MachineID, NodeID: source.NodeID, StartOperationID: source.StartOperationID, StartCommandSHA256: source.StartCommandSHA256, DiskOwnerOperationID: source.DiskOwnerOperationID, ProfileSHA256: source.ProfileSHA256, Checkpoints: []CheckpointPin{{resume.Manifest.CheckpointID, resume.ManifestSHA256}}, Transitions: []TransitionCleanupEdge{{Resume: resume, Ownership: owner, Terminal: &terminal, Disposal: &disposed}}, ResumeDisposals: refs, IssuedAt: time.Now().UTC()}
	raw, _ := json.Marshal(c)
	t.Log("complete cleanup command bytes", len(raw))
	if !c.Valid() || !transitionCleanupMatches(c, profileHash(m.p), graph) {
		t.Fatal("historical-anchor cleanup refused", c.Valid(), "edge", c.Transitions[0].Valid(), "owner", owner.ValidFor(resume.Manifest), "terminal", terminal.ValidFor(terminal.Command), "disposal", disposed.ValidFor(disposed.Command), "ref", refs, "issued", c.IssuedAt, "retired", terminal.StoreRetirement() == *owner.UnlaunchedRetirement, "bounded", checkpointPrelaunchBounded(c), "distinct", transitionOperationDistinct(c.OperationID, resume, owner), "source", source.StartOperationID, source.DiskOwnerOperationID)
	}
	result, err := f.CleanupTransitionCheckpoint(context.Background(), c)
	if err != nil || !result.ValidFor(c) {
		t.Fatal("quarantine full cleanup", err)
	}
	if _, err = os.Stat(filepath.Join(m.p.Workspace, "checkpoint-artifacts", resume.Manifest.CheckpointID)); !os.IsNotExist(err) {
		t.Fatal("source payload not collected")
	}
	if replay, found, err := f.LookupTransitionCheckpointCleanup(context.Background(), c); err != nil || !found || snapshotHash(replay) != snapshotHash(result) {
		t.Fatal("typed cleanup lookup", err)
	}
}
