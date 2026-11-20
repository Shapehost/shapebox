package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// G15 review: K.2's collection and K.3's final cleanup of a settled
// transition successor (the M5 runbook order, on the G3 shape) as HJ
// sequences. Both remove host payload (the consumed capture's files, the
// transition's backing) after a store collection that a retry must replay,
// never repeat: an injected fault after that collection used to leave a
// retry refusing on the removed store payload.
//
// The runtime trees below persistent-disks are excluded from the model:
// removePersistentOwned (persistent_delete_linux.go) unlinks them and fsyncs
// persistent-disks with raw unix calls outside the durableHook seam, so the
// model cannot see that barrier and would report the removal as not durable.

func hjTransitionCollect(t *testing.T) *hjFixture {
	c := transitionSuccessorChainFixture(t, m5G3ChainDiskMiB)
	c.reopened(t)
	ctx := context.Background()
	g, err := readCheckpointAccountingProjection(ctx, c.m.p)
	if err != nil {
		t.Fatal(err)
	}
	refs, complete := checkpointOwnerDisposalRefs(g, c.owner.PriorOwnership)
	if !complete {
		t.Fatal("predecessor disposal absent")
	}
	collect := TransitionCollectCommand{Version: 1, OperationID: strings.Repeat("c3", 16), Resume: c.r, ExpectedOwnership: c.owner, Successor: c.successor, PriorDisposals: refs, IssuedAt: c.successor.CompletedAt.Add(time.Second)}
	intent, _ := transitionCollectPaths(c.m.p.Workspace, c.r.Command.Manifest.CheckpointID)
	return &hjFixture{
		roots:   []string{c.m.p.Workspace},
		exclude: []string{filepath.Join(c.m.p.Workspace, "checkpoint-artifacts"), filepath.Join(c.m.p.Workspace, "persistent-disks", c.r.Command.Identity.OperationID)},
		payload: hjExistingDirs(t, filepath.Join(c.m.p.Workspace, "checkpoint-captures", c.r.Command.Manifest.CheckpointID)),
		intents: []string{intent},
		attempt: func(bool) (string, error) {
			r, err := c.m.CollectTransitionCheckpoint(ctx, collect)
			if err == nil && !r.ValidFor(collect) {
				err = errors.New("invalid collection result")
			}
			return r.SHA256(), err
		},
		lookup: func() (string, bool, error) {
			r, found, err := readTransitionCollected(ctx, c.m.p, collect)
			return r.SHA256(), found, err
		},
		refused: hjRefusedRecovery,
	}
}

func hjTransitionCleanup(t *testing.T) *hjFixture {
	c := transitionSuccessorChainFixture(t, m5G3ChainDiskMiB)
	c.reopened(t)
	ctx := context.Background()
	g, err := readCheckpointAccountingProjection(ctx, c.m.p)
	if err != nil {
		t.Fatal(err)
	}
	refs, complete := checkpointOwnerDisposalRefs(g, c.owner.PriorOwnership)
	if !complete {
		t.Fatal("predecessor disposal absent")
	}
	r := c.r.Command
	src := r.Manifest.Source
	pins := []CheckpointPin{{r.Manifest.CheckpointID, r.ManifestSHA256}, {c.successor.Manifest.CheckpointID, c.successor.Manifest.SHA256()}}
	sort.Slice(pins, func(i, j int) bool { return pins[i].CheckpointID < pins[j].CheckpointID })
	cleanup := TransitionCleanupCommand{Version: 1, OperationID: strings.Repeat("e5", 16), NodeGenerationSHA256: r.Identity.NodeGenerationSHA256, MachineID: src.MachineID, NodeID: src.NodeID, StartOperationID: r.Identity.OperationID, StartCommandSHA256: r.SHA256(), DiskOwnerOperationID: src.DiskOwnerOperationID, ProfileSHA256: r.ProfileSHA256, Checkpoints: pins, Transitions: []TransitionCleanupEdge{{Resume: r, Ownership: c.owner}}, ResumeDisposals: refs, IssuedAt: time.Now().UTC()}
	if !cleanup.Valid() || !transitionCleanupMatches(cleanup, profileHash(c.m.p), g) {
		t.Fatal("cleanup command does not bind the lineage")
	}
	return &hjFixture{
		roots:   []string{c.m.p.Workspace},
		exclude: []string{filepath.Join(c.m.p.Workspace, "checkpoint-artifacts"), filepath.Join(c.m.p.Workspace, "persistent-disks")},
		payload: hjExistingDirs(t, filepath.Join(c.m.p.Workspace, "checkpoint-captures")),
		intents: []string{filepath.Join(c.m.p.Workspace, "checkpoint-transition-deletions", "intent.json")},
		attempt: func(bool) (string, error) {
			done, err := c.m.CleanupTransitionCheckpoint(ctx, cleanup)
			if err == nil && !done.ValidFor(cleanup) {
				err = errors.New("invalid cleanup result")
			}
			return snapshotHash(done), err
		},
		lookup: func() (string, bool, error) {
			g, err := readCheckpointAccountingProjection(ctx, c.m.p)
			if err != nil {
				return "", false, err
			}
			done, found, err := transitionCleanupCompleted(c.m.p, g)
			return snapshotHash(done), found, err
		},
		refused: hjRefusedRecovery,
	}
}

// hjExistingDirs requires every payload directory to exist at the start, so
// the payload invariant is never vacuous.
func hjExistingDirs(t *testing.T, dirs ...string) []string {
	t.Helper()
	for _, d := range dirs {
		if info, err := os.Lstat(d); err != nil || !info.IsDir() {
			t.Fatal("payload directory absent", d, err)
		}
	}
	return dirs
}
