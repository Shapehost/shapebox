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

func transitionAmbiguousDisposalFixture(t *testing.T) (*PersistentFleet, TransitionAmbiguousDisposalCommand, string) {
	t.Helper()
	f, c, public := transitionAmbiguousFixture(t)
	e := prepareTransitionAmbiguousFixture(t, f, c, public)
	r, err := f.ExecuteTransitionAmbiguous(context.Background(), e)
	if err != nil {
		t.Fatal(err)
	}
	command := TransitionAmbiguousDisposalCommand{Version: 1, OperationID: strings.Repeat("8", 32), Retirement: r, IssuedAt: time.Now().UTC()}
	if !command.Valid() {
		t.Fatal("invalid ambiguous disposal")
	}
	return f, command, public
}
func prepareTransitionAmbiguousDisposalFixture(t *testing.T, f *PersistentFleet, c TransitionAmbiguousDisposalCommand, public string) TransitionAmbiguousDisposalExecution {
	t.Helper()
	now := time.Now().UTC()
	q := TransitionAmbiguousDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	resources := func(ctx context.Context, p Profile, command TransitionAmbiguousDisposalCommand, drain bool) error {
		// The privileged cgroup/network drain is injected; actual snapshot bytes,
		// protected receipts and unlink operations remain real.
		release, err := pinCheckpointRecoveryBackingLocation(ctx, p, command.Retirement.Command.Prepared, command.Retirement.Command.Execution.Request.Command.Manifest, true)
		if err != nil {
			return err
		}
		release()
		return nil
	}
	prep, err := f.prepareTransitionAmbiguousDisposal(context.Background(), q, public, resources)
	if err != nil {
		t.Fatal("prepare ambiguous disposal", err)
	}
	return TransitionAmbiguousDisposalExecution{Command: c, Preparation: prep}
}
func TestTransitionAmbiguousDisposalPhysicalCopyAndRepair(t *testing.T) {
	for _, boundary := range []string{"none", "intent_published", "resources_absent", "drain_published", "after_unlink_jails/firecracker/55555555555555555555555555555555/root/checkpoint-memory.bin", "objects_absent", "receipt_published"} {
		t.Run(boundary, func(t *testing.T) {
			f, c, public := transitionAmbiguousDisposalFixture(t)
			m := f.managers[c.Retirement.Command.Execution.Request.Command.Manifest.Source.DiskOwnerOperationID]
			e := prepareTransitionAmbiguousDisposalFixture(t, f, c, public)
			interrupted := false
			result, err := f.disposeTransitionAmbiguousCopy(context.Background(), e, func(point string) error {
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
			repair := prepareTransitionAmbiguousDisposalFixture(t, f, c, public)
			result, err = f.DisposeTransitionAmbiguousCopy(context.Background(), repair)
			if err != nil || !result.ValidFor(c) || result.ReleasedCopyDiskMiB != c.CopyBudgetMiB() {
				t.Fatal("repair", err)
			}
			if _, err = os.Stat(filepath.Join(m.p.Workspace, "checkpoint-transition-ambiguous-quarantine", c.Retirement.Command.Execution.Request.Command.Identity.OperationID)); !os.IsNotExist(err) {
				t.Fatal("copy remains")
			}
			store, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if _, err = store.Verify(context.Background(), c.Retirement.Command.Execution.Request.Command.Manifest.CheckpointID, c.Retirement.Command.Execution.Request.Command.ManifestSHA256); err != nil {
				t.Fatal("source changed", err)
			}
			if found, ok, err := f.LookupTransitionAmbiguousDisposal(context.Background(), c); err != nil || !ok || found.SHA256() != result.SHA256() {
				t.Fatal("lookup", err)
			}
		})
	}
}

func TestTransitionAmbiguousDisposalThenFullCleanupUsesHistoricalAnchor(t *testing.T) {
	f, disposal, public := transitionAmbiguousDisposalFixture(t)
	e := prepareTransitionAmbiguousDisposalFixture(t, f, disposal, public)
	disposed, err := f.DisposeTransitionAmbiguousCopy(context.Background(), e)
	if err != nil {
		t.Fatal(err)
	}
	resume := disposal.Retirement.Command.Execution.Request.Command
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
	c := TransitionCleanupCommand{Version: 1, OperationID: strings.Repeat("b", 32), NodeGenerationSHA256: resume.Identity.NodeGenerationSHA256, MachineID: source.MachineID, NodeID: source.NodeID, StartOperationID: source.StartOperationID, StartCommandSHA256: source.StartCommandSHA256, DiskOwnerOperationID: source.DiskOwnerOperationID, ProfileSHA256: source.ProfileSHA256, Checkpoints: []CheckpointPin{{resume.Manifest.CheckpointID, resume.ManifestSHA256}}, Transitions: []TransitionCleanupEdge{{Resume: resume, Ownership: owner, Ambiguous: &terminal, AmbiguousDisposal: &disposed}}, ResumeDisposals: refs, IssuedAt: time.Now().UTC()}
	raw, _ := json.Marshal(c)
	t.Log("complete cleanup command bytes", len(raw))
	if !c.Valid() || !transitionCleanupMatches(c, profileHash(m.p), graph) {
		t.Fatal("historical-anchor cleanup refused", c.Valid(), "edge", c.Transitions[0].Valid(), "owner", owner.ValidFor(resume.Manifest), "terminal", terminal.ValidFor(terminal.Command), "disposal", disposed.ValidFor(disposed.Command), "ref", refs, "issued", c.IssuedAt, "retired", terminal.StoreRetirement() == *owner.AmbiguousRetirement, "bounded", checkpointPrelaunchBounded(c), "distinct", transitionOperationDistinct(c.OperationID, resume, owner), "source", source.StartOperationID, source.DiskOwnerOperationID)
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
