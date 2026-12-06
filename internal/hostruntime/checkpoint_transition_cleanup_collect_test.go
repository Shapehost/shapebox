package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTransitionSuccessorCollectionRemovesOnlyConsumedEdge(t *testing.T) {
	m, r, _ := transitionExecutionOnDiskFixture(t, true)
	successor, o := writeTransitionSuccessor(t, m, r)
	next, manifest := successor.Command, successor.Manifest
	now := next.IssuedAt
	payload := filepath.Join(m.p.Workspace, "checkpoint-artifacts", next.CheckpointID)
	graph, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	refs, complete := checkpointOwnerDisposalRefs(graph, o.PriorOwnership)
	if !complete {
		t.Fatal("missing old disposal")
	}
	c := TransitionCollectCommand{Version: 1, OperationID: strings.Repeat("e", 32), Resume: r, ExpectedOwnership: o, Successor: successor, PriorDisposals: refs, IssuedAt: now.Add(4 * time.Second)}
	original := filepath.Join(m.p.Workspace, "persistent-disks", r.Command.Manifest.Source.DiskOwnerOperationID, "jails", "firecracker", r.Command.Manifest.Source.DiskOwnerOperationID, "root", "data.ext4")
	before, err := os.Stat(original)
	if err != nil {
		t.Fatal(err)
	}
	// The collection takes the owner lock itself when the manager does not
	// hold it (CKP-16); the replay below runs with the lock already held.
	m.releaseLock()
	result, err := m.CollectTransitionCheckpoint(context.Background(), c)
	if err != nil || !result.ValidFor(c) {
		t.Fatal("collection", err)
	}
	after, err := os.Stat(original)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("original disk changed", err)
	}
	if _, err = os.Stat(payload); err != nil {
		t.Fatal("successor metadata removed", err)
	}
	replay, err := m.CollectTransitionCheckpoint(context.Background(), c)
	if err != nil || replay.SHA256() != result.SHA256() {
		t.Fatal("collection replay", err)
	}
	graph, err = readCheckpointAccountingProjection(context.Background(), m.p)
	want := 2 * (manifest.Resources.MemoryMiB + manifest.Resources.DiskMiB + 64)
	if err != nil || graph.active || graph.diskMiB != want {
		t.Fatal("wrong remaining debt", graph.active, graph.diskMiB, want, err)
	}
}

// writeTransitionSuccessor records the successor capture of r's running
// transition runtime in the order Suspend does: intent, published payload and
// source-exited ownership (with the backend's capture files), RecordTransitionExit, the transition's resume-exited
// proof, then the suspended receipt. The payload is sparse zeros of the source
// artifact sizes, so the store verifies it (it is never restored).
func writeTransitionSuccessor(t *testing.T, m *PersistentManager, r TransitionResumeResult) (SuspendResult, checkpoint.TransitionOwnership) {
	t.Helper()
	return writeTransitionSuccessorAs(t, m, r, strings.Repeat("2", 32), strings.Repeat("3", 32), time.Now().UTC().Add(-time.Minute))
}

// writeTransitionSuccessorAs suspends the transition runtime r into the
// successor capture checkpointID (suspend operation suspendID) at now.
func writeTransitionSuccessorAs(t *testing.T, m *PersistentManager, r TransitionResumeResult, checkpointID, suspendID string, now time.Time) (SuspendResult, checkpoint.TransitionOwnership) {
	t.Helper()
	next := SuspendCommand{Version: 1, CheckpointID: checkpointID, Source: r.Command.Manifest.Source, Compatibility: r.Command.CurrentCompatibility, Resources: r.Command.Manifest.Resources, IssuedAt: now}
	next.Source.SuspendCommandSHA256 = ""
	next.Source.SuspendOperationID = suspendID
	next.Source.StartOperationID = r.Command.Identity.OperationID
	next.Source.StartCommandSHA256 = r.Command.SHA256()
	next.Source.Generation = r.Command.Identity.MachineGeneration
	next.Source.AssignmentID = r.Command.Identity.AssignmentID
	next.Source.AssignmentEpoch = r.Command.Identity.AssignmentEpoch
	next.Source.NodeGenerationSHA256 = r.Command.Identity.NodeGenerationSHA256
	next.Source.ArtifactPolicyID = r.Command.TargetArtifactPolicyID
	manifest := r.Command.Manifest
	manifest.CheckpointID = next.CheckpointID
	manifest.Source = next.ManifestSource()
	manifest.CreatedAt = now.Add(time.Second)
	exit := checkpoint.ExitProof{Runtime: r.Runtime, ReceiptSHA256: strings.Repeat("4", 64), ExitedAt: now.Add(2 * time.Second)}
	successor := SuspendResult{Version: 1, Command: next, Manifest: manifest, SourceExit: exit, CompletedAt: now.Add(3 * time.Second)}
	if !successor.ValidFor(next) {
		t.Fatal("invalid successor")
	}
	dir := filepath.Join(m.p.Workspace, "persistent-checkpoints")
	if err := writeExclusive(dir, next.Source.SuspendOperationID+".suspend-intent.json", next); err != nil {
		t.Fatal(err)
	}
	// The backend capture's files, then the published payload.
	capture := filepath.Join(m.p.Workspace, "checkpoint-captures", next.CheckpointID)
	if err := os.MkdirAll(capture, 0700); err != nil {
		t.Fatal(err)
	}
	payload := filepath.Join(m.p.Workspace, "checkpoint-artifacts", next.CheckpointID)
	if err := os.Mkdir(payload, 0700); err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]checkpoint.Artifact{checkpoint.RootFileName: manifest.Artifacts.Root, checkpoint.DataFileName: manifest.Artifacts.Data, checkpoint.MemoryFileName: manifest.Artifacts.Memory, checkpoint.StateFileName: manifest.Artifacts.State} {
		transitionSparseFile(t, filepath.Join(capture, name), a.Bytes, 0600)
		transitionSparseFile(t, filepath.Join(payload, name), a.Bytes, 0600)
	}
	raw, _ := json.Marshal(manifest.Canonical())
	if err := os.WriteFile(filepath.Join(payload, "manifest.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	writeFixturePublicationProvenance(t, filepath.Dir(payload), manifest)
	owner := checkpoint.Ownership{Version: 1, CheckpointID: manifest.CheckpointID, ManifestSHA256: manifest.SHA256(), Revision: 1, Phase: "source_exited", SourceExit: &exit}
	raw, _ = json.Marshal(owner)
	if err := os.WriteFile(filepath.Join(m.p.Workspace, "checkpoint-artifacts", manifest.CheckpointID+".ownership.json"), append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := m.openTestOwnedCheckpointStore()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	o, err := store.RecordTransitionExit(context.Background(), r.Command.Manifest.CheckpointID, r.Command.ManifestSHA256, r.Command.ResumeIdentity(), exit)
	if err != nil {
		t.Fatal(err)
	}
	if err = writeExclusive(dir, r.Command.Identity.OperationID+".resume-exited.json", exit); err != nil {
		t.Fatal(err)
	}
	if err = writeExclusive(dir, next.Source.SuspendOperationID+".suspended.json", successor); err != nil {
		t.Fatal(err)
	}
	return successor, o
}
