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

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// storeCollectTransition is the store half of a typed collection, as the
// helper's collector and cleanup make it: retire the consumed capture, then
// collect (and unlink) its payload. A crash right after it leaves the store
// receipt without the helper's capture/backing removal or completion record.
func storeCollectTransition(t *testing.T, m *PersistentManager, r TransitionResumeResult, refs []checkpoint.ResumeRetirementDisposalReference) checkpoint.TransitionOwnership {
	t.Helper()
	ctx := context.Background()
	store, err := checkpoint.Open(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	id, pin := r.Command.Manifest.CheckpointID, r.Command.ManifestSHA256
	retired, err := store.RetireTransition(ctx, id, pin, r.Command.ResumeIdentity(), refs, nil)
	if err != nil {
		t.Fatal("store retirement", err)
	}
	if _, err = store.CollectTransition(ctx, id, pin, retired.SHA256()); err != nil {
		t.Fatal("store collection", err)
	}
	// The retirement replay the helper used to require now fails closed on the
	// removed payload; the retry must not depend on it.
	if _, err = store.RetireTransition(ctx, id, pin, r.Command.ResumeIdentity(), refs, nil); err == nil {
		t.Fatal("retirement replay over a collected payload succeeded; the crash state is not reproduced")
	}
	return retired
}

// K.2 retried after a crash that followed the store collection but preceded
// the helper's completion record converges on the same collection.
func TestTransitionCollectionRetryAfterStoreCollection(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected checkpoint fixtures require Linux root")
	}
	ctx := context.Background()
	c := transitionSuccessorChainFixture(t, m5G3ChainDiskMiB)
	c.suspendedLive()
	g, err := readCheckpointAccountingProjection(ctx, c.m.p)
	if err != nil {
		t.Fatal(err)
	}
	refs, complete := checkpointOwnerDisposalRefs(g, c.owner.PriorOwnership)
	if !complete {
		t.Fatal("predecessor disposal absent")
	}
	collect := TransitionCollectCommand{Version: 1, OperationID: strings.Repeat("c3", 16), Resume: c.r, ExpectedOwnership: c.owner, Successor: c.successor, PriorDisposals: refs, IssuedAt: c.successor.CompletedAt.Add(time.Second)}
	dir, err := checkpointDirectory(c.m.p.Workspace, "checkpoint-transition-collections")
	if err != nil {
		t.Fatal(err)
	}
	intent, _ := transitionCollectPaths(c.m.p.Workspace, c.r.Command.Manifest.CheckpointID)
	if err = writeExclusive(dir, filepath.Base(intent), collect); err != nil {
		t.Fatal(err)
	}
	retired := storeCollectTransition(t, c.m, c.r, refs)
	result, err := c.m.CollectTransitionCheckpoint(ctx, collect)
	if err != nil || !result.ValidFor(collect) || result.Collection.Ownership.SHA256() != retired.SHA256() {
		t.Fatal("collection retry after the store collection", err)
	}
	if replay, err := c.m.CollectTransitionCheckpoint(ctx, collect); err != nil || replay.SHA256() != result.SHA256() {
		t.Fatal("collection replay", err)
	}
	if active, r := c.usage(t); active != 0 || r.VCPUs != 0 || r.DiskMiB != c.machine+2*c.copyMiB {
		t.Fatal("retried collection accounting", active, r)
	}
	// A command naming other prior disposals is still refused after the
	// store collection: the retired owner binds the exact ones.
	forged := collect
	forged.OperationID = strings.Repeat("c4", 16)
	forged.PriorDisposals = nil
	if _, err = c.m.CollectTransitionCheckpoint(ctx, forged); err == nil {
		t.Fatal("collection with other prior disposals accepted")
	}
}

// K.3 retried after a crash that followed its own store collection of the
// consumed capture (there is no K.2 record) completes the same cleanup.
func TestTransitionCleanupRetryAfterOwnStoreCollection(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected checkpoint fixtures require Linux root")
	}
	for _, crashed := range []bool{false, true} {
		name := "uninterrupted"
		if crashed {
			name = "store-collected-before-receipt"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			c := transitionSuccessorChainFixture(t, m5G3ChainDiskMiB)
			c.reopened(t)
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
				t.Fatal("cleanup command does not bind the lineage", cleanup.Valid())
			}
			if crashed {
				dir, err := checkpointDirectory(c.m.p.Workspace, "checkpoint-transition-deletions")
				if err != nil {
					t.Fatal(err)
				}
				if err = writeExclusive(dir, "intent.json", cleanup); err != nil {
					t.Fatal(err)
				}
				storeCollectTransition(t, c.m, c.r, refs)
			}
			done, err := c.m.CleanupTransitionCheckpoint(ctx, cleanup)
			if err != nil || !done.ValidFor(cleanup) {
				t.Fatal("cleanup", err)
			}
			if again, err := c.m.CleanupTransitionCheckpoint(ctx, cleanup); err != nil || snapshotHash(again) != snapshotHash(done) {
				t.Fatal("cleanup replay", err)
			}
			if active, r := c.usage(t); active != 0 || r != (fleetResources{}) {
				t.Fatal("cleaned machine still accounted", active, r)
			}
		})
	}
}

// Helper shutdown with no session over a settled successor reports a clean
// close, as the live helper's suspended state does; an unsettled transition
// still reports recovery.
func TestTransitionSettledShutdownWithoutSession(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected checkpoint fixtures require Linux root")
	}
	c := transitionSuccessorChainFixture(t, m5G3ChainDiskMiB)
	c.reopened(t)
	if handled, err := c.m.stopCheckpointLocked(); !handled || err != nil {
		t.Fatal("settled successor shutdown", handled, err)
	}
	// A claimed successor resume holds compute; after a restart without its
	// session the shutdown reports recovery, as for any ordinary claim.
	claimed := transitionSuccessorChainFixture(t, m5G3ChainDiskMiB)
	claimed.suspendedLive()
	if _, err := claimed.fleet.resume(context.Background(), claimed.resume, observeSuccessorCompatibility(claimed.resume)); resumeStage(err) != "backend_start" {
		t.Fatal("successor resume claim", err)
	}
	claimed.reopened(t)
	if handled, err := claimed.m.stopCheckpointLocked(); !handled || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("claimed successor resume shutdown reported clean", handled, err)
	}
	unsettled := transitionSuccessorChainFixture(t, m5G3ChainDiskMiB)
	unsettled.reopened(t)
	// Suspend crashed after the transition exit but before its receipt.
	if err := os.Remove(filepath.Join(unsettled.m.p.Workspace, "persistent-checkpoints", unsettled.successor.Command.Source.SuspendOperationID+".suspended.json")); err != nil {
		t.Fatal(err)
	}
	if handled, err := unsettled.m.stopCheckpointLocked(); !handled || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("unsettled transition shutdown reported clean", handled, err)
	}
}
