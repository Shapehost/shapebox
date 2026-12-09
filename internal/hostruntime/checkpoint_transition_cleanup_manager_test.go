package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func transitionFullCleanupFixture(t *testing.T) (*PersistentManager, TransitionCleanupCommand) {
	t.Helper()
	m, r, _ := transitionExecutionOnDiskFixture(t, true)
	backend := &transitionTerminalBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}, runtime: r.Runtime}
	m.session = backend
	m.active = r.Status
	if handled, err := m.stopCheckpointLocked(); !handled || err != nil {
		t.Fatal("terminal fixture", err)
	}
	g, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	o := g.transitionOwners[r.Command.Manifest.Source.SuspendOperationID]
	refs, complete := checkpointOwnerDisposalRefs(g, o.PriorOwnership)
	if !complete {
		t.Fatal("predecessor disposal absent")
	}
	s := r.Command.Manifest.Source
	c := TransitionCleanupCommand{Version: 1, OperationID: strings.Repeat("e", 32), NodeGenerationSHA256: r.Command.Identity.NodeGenerationSHA256, MachineID: s.MachineID, NodeID: s.NodeID, StartOperationID: r.Command.Identity.OperationID, StartCommandSHA256: r.Command.SHA256(), DiskOwnerOperationID: s.DiskOwnerOperationID, ProfileSHA256: r.Command.ProfileSHA256, Checkpoints: []CheckpointPin{{r.Command.Manifest.CheckpointID, r.Command.ManifestSHA256}}, Transitions: []TransitionCleanupEdge{{Resume: r.Command, Ownership: o}}, ResumeDisposals: refs, IssuedAt: time.Now().UTC()}
	if !c.Valid() || !transitionCleanupMatches(c, profileHash(m.p), g) {
		t.Fatal("invalid complete cleanup fixture", c.Valid())
	}
	return m, c
}
func TestTransitionFullCleanupCollectsAndReplaysExactLineage(t *testing.T) {
	m, c := transitionFullCleanupFixture(t)
	result, err := m.CleanupTransitionCheckpoint(context.Background(), c)
	if err != nil || !result.ValidFor(c) {
		t.Fatal("cleanup", err)
	}
	replay, err := m.CleanupTransitionCheckpoint(context.Background(), c)
	if err != nil || snapshotHash(replay) != snapshotHash(result) {
		t.Fatal("cleanup replay", err)
	}
	store, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	receipt, found, err := store.ReadTransitionCollectionMetadata(context.Background(), c.Checkpoints[0].CheckpointID, c.Checkpoints[0].ManifestSHA256)
	if err != nil || !found || !receipt.Valid() {
		t.Fatal("collection receipt", err)
	}
	if _, err = os.Stat(filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Checkpoints[0].CheckpointID)); !os.IsNotExist(err) {
		t.Fatal("payload retained")
	}
	fleet := &PersistentFleet{ctx: context.Background(), p: m.p, dir: m.p.Workspace, managers: map[string]*PersistentManager{c.DiskOwnerOperationID: m}}
	entries := map[string]fleetEntry{c.StartOperationID: {OperationID: c.StartOperationID, CommandSHA256: c.StartCommandSHA256, Owner: c.DiskOwnerOperationID, RuntimeProfile: m.p.RuntimeProfile, RuntimeProfileSHA256: m.p.RuntimeProfileSHA256}}
	active, retained, resources, err := fleet.resourceUsage(entries)
	if err != nil || active != 0 || retained != 0 || resources != (fleetResources{}) {
		t.Fatal("completed storage still accounted", active, retained, resources, err)
	}
	unexpected := filepath.Join(m.p.Workspace, "persistent-disks", strings.Repeat("4", 32))
	if err = os.Mkdir(unexpected, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = m.CleanupTransitionCheckpoint(context.Background(), c); err == nil {
		t.Fatal("unknown runtime tree hidden by completion")
	}
	if err = os.Remove(unexpected); err != nil {
		t.Fatal(err)
	}
	// Completed replay must not hide a substituted/reintroduced runtime tree.
	if err = os.Mkdir(filepath.Join(m.p.Workspace, "persistent-disks"), 0700); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	if err = os.Mkdir(filepath.Join(m.p.Workspace, "persistent-disks", c.StartOperationID), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = m.CleanupTransitionCheckpoint(context.Background(), c); err == nil {
		t.Fatal("reintroduced runtime accepted as deleted")
	}
}
func TestTransitionFullCleanupRefusesChangedScopeBeforeDeletion(t *testing.T) {
	m, c := transitionFullCleanupFixture(t)
	c.NodeGenerationSHA256 = c.Transitions[0].Resume.Manifest.Source.NodeGenerationSHA256
	if _, err := m.CleanupTransitionCheckpoint(context.Background(), c); err == nil {
		t.Fatal("historical authority accepted for current cleanup")
	}
	store, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err = store.Verify(context.Background(), c.Checkpoints[0].CheckpointID, c.Checkpoints[0].ManifestSHA256); err != nil {
		t.Fatal("scope refusal changed payload", err)
	}
	if _, err = os.Stat(filepath.Join(m.p.Workspace, "checkpoint-transition-deletions")); !os.IsNotExist(err) {
		t.Fatal("scope refusal wrote intent")
	}
}
