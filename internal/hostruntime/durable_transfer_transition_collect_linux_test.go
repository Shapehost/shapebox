package hostruntime

import (
	"context"
	"encoding/json"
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
// transition's backing and runtime tree) after a store collection that a
// retry must replay, never repeat: an injected fault after that collection
// used to leave a retry refusing on the removed store payload.
//
// The runtime trees below persistent-disks are modelled and are payload:
// removePersistentOwned (persistent_delete_linux.go) reports every unlink,
// rmdir and directory fsync through the durableHook seam, so a removal is
// durable in the model exactly when its barriers ran.

// transitionCollectCase is a K.2 collection or a K.3 cleanup of one chain.
type transitionCollectCase struct {
	Profile Profile                   `json:"profile"`
	Collect *TransitionCollectCommand `json:"collect,omitempty"`
	Cleanup *TransitionCleanupCommand `json:"cleanup,omitempty"`
}

func transitionCollectCaseFor(t *testing.T, cleanup bool) (transitionSuccessorChain, transitionCollectCase) {
	t.Helper()
	c := transitionSuccessorChainFixture(t, m5G3ChainDiskMiB)
	c.reopened(t)
	g, err := readCheckpointAccountingProjection(context.Background(), c.m.p)
	if err != nil {
		t.Fatal(err)
	}
	refs, complete := checkpointOwnerDisposalRefs(g, c.owner.PriorOwnership)
	if !complete {
		t.Fatal("predecessor disposal absent")
	}
	out := transitionCollectCase{Profile: c.m.p}
	if !cleanup {
		collect := TransitionCollectCommand{Version: 1, OperationID: strings.Repeat("c3", 16), Resume: c.r, ExpectedOwnership: c.owner, Successor: c.successor, PriorDisposals: refs, IssuedAt: c.successor.CompletedAt.Add(time.Second)}
		out.Collect = &collect
		return c, out
	}
	r := c.r.Command
	src := r.Manifest.Source
	pins := []CheckpointPin{{r.Manifest.CheckpointID, r.ManifestSHA256}, {c.successor.Manifest.CheckpointID, c.successor.Manifest.SHA256()}}
	sort.Slice(pins, func(i, j int) bool { return pins[i].CheckpointID < pins[j].CheckpointID })
	command := TransitionCleanupCommand{Version: 1, OperationID: strings.Repeat("e5", 16), NodeGenerationSHA256: r.Identity.NodeGenerationSHA256, MachineID: src.MachineID, NodeID: src.NodeID, StartOperationID: r.Identity.OperationID, StartCommandSHA256: r.SHA256(), DiskOwnerOperationID: src.DiskOwnerOperationID, ProfileSHA256: r.ProfileSHA256, Checkpoints: pins, Transitions: []TransitionCleanupEdge{{Resume: r, Ownership: c.owner}}, ResumeDisposals: refs, IssuedAt: time.Now().UTC()}
	if !command.Valid() || !transitionCleanupMatches(command, profileHash(c.m.p), g) {
		t.Fatal("cleanup command does not bind the lineage")
	}
	out.Cleanup = &command
	return c, out
}

// run executes the case once on m (the helper's manager, or a fresh one in a
// crash child).
func (k transitionCollectCase) run(ctx context.Context, m *PersistentManager) (string, error) {
	if k.Collect != nil {
		r, err := m.CollectTransitionCheckpoint(ctx, *k.Collect)
		if err == nil && !r.ValidFor(*k.Collect) {
			err = errors.New("invalid collection result")
		}
		return r.SHA256(), err
	}
	done, err := m.CleanupTransitionCheckpoint(ctx, *k.Cleanup)
	if err == nil && !done.ValidFor(*k.Cleanup) {
		err = errors.New("invalid cleanup result")
	}
	return snapshotHash(done), err
}

func (k transitionCollectCase) lookup(ctx context.Context, p Profile) (string, bool, error) {
	if k.Collect != nil {
		r, found, err := readTransitionCollected(ctx, p, *k.Collect)
		return r.SHA256(), found, err
	}
	g, err := readCheckpointAccountingProjection(ctx, p)
	if err != nil {
		return "", false, err
	}
	done, found, err := transitionCleanupCompleted(p, g)
	return snapshotHash(done), found, err
}

func hjTransitionCollect(t *testing.T) *hjFixture {
	c, k := transitionCollectCaseFor(t, false)
	return hjTransitionCollectFrom(t, c.m, k)
}
func hjTransitionCleanup(t *testing.T) *hjFixture {
	c, k := transitionCollectCaseFor(t, true)
	return hjTransitionCollectFrom(t, c.m, k)
}

// hjTransitionCollectFrom drives one collection or cleanup on m, the
// helper's manager (no session, no lock).
func hjTransitionCollectFrom(t *testing.T, m *PersistentManager, k transitionCollectCase) *hjFixture {
	t.Helper()
	ctx := context.Background()
	ws := m.p.Workspace
	fx := &hjFixture{
		roots:   []string{ws},
		exclude: []string{filepath.Join(ws, "checkpoint-artifacts")},
		attempt: func(bool) (string, error) { return k.run(ctx, m) },
		lookup:  func() (string, bool, error) { return k.lookup(ctx, m.p) },
		refused: hjRefusedRecovery,
	}
	if k.Collect != nil {
		r := k.Collect.Resume.Command
		intent, _ := transitionCollectPaths(ws, r.Manifest.CheckpointID)
		fx.payload = hjExistingDirs(t, filepath.Join(ws, "checkpoint-captures", r.Manifest.CheckpointID), filepath.Join(ws, "persistent-disks", r.Identity.OperationID))
		fx.intents = []string{intent}
	} else {
		fx.payload = hjExistingDirs(t, filepath.Join(ws, "checkpoint-captures"), filepath.Join(ws, "persistent-disks"))
		fx.intents = []string{filepath.Join(ws, "checkpoint-transition-deletions", "intent.json")}
	}
	return fx
}

const transitionCollectCrashEnv = "SHAPEBOX_TRANSITION_COLLECT_CRASH"

// TestTransitionCollectCrashChild runs one K.2 collection or K.3 cleanup in
// a fresh helper process (no session, no lock) for the process-death matrix.
func TestTransitionCollectCrashChild(t *testing.T) {
	path := os.Getenv(transitionCollectCrashEnv)
	if path == "" {
		t.Skip("subprocess-only child")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var k transitionCollectCase
	if err = json.Unmarshal(raw, &k); err != nil || (k.Collect == nil) == (k.Cleanup == nil) {
		t.Fatal("invalid child input", err)
	}
	ctx := context.Background()
	armJournalDeath(t)
	_, err = k.run(ctx, &PersistentManager{ctx: ctx, p: k.Profile})
	t.Fatalf("crash boundary not reached: %v", err)
}

func hjTransitionCollectDeath(cleanup bool) func(t *testing.T) hjDeathCase {
	return func(t *testing.T) hjDeathCase {
		c, k := transitionCollectCaseFor(t, cleanup)
		return hjDeathCase{k, transitionCollectCrashEnv, "TestTransitionCollectCrashChild", t.TempDir(), hjTransitionCollectFrom(t, c.m, k)}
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
