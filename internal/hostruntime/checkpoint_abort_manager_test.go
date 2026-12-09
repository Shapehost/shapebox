package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func prelaunchManagerFixture(t *testing.T, requested ...string) (*PersistentManager, CheckpointAbortCommand) {
	t.Helper()
	m, cleanup, g := deadResumeFixture(t, requested...)
	r := g.resumed[cleanup.StartOperationID]
	c := r.Command
	for _, name := range []string{c.Identity.OperationID + ".resume-intent.json", c.Identity.OperationID + ".resumed.json"} {
		if e := os.Remove(filepath.Join(m.p.Workspace, "persistent-checkpoints", name)); e != nil {
			t.Fatal(e)
		}
	}
	for _, suffix := range []string{".prepared.json", ".launched.json"} {
		if e := os.Remove(filepath.Join(m.p.Workspace, "persistent-ownership", c.Identity.OperationID+suffix)); e != nil {
			t.Fatal(e)
		}
	}
	source := g.suspended[c.Manifest.Source.SuspendOperationID].SourceExit
	owner := checkpoint.Ownership{Version: 1, CheckpointID: c.Manifest.CheckpointID, ManifestSHA256: c.ManifestSHA256, Revision: 1, Phase: "source_exited", SourceExit: &source}
	raw, _ := json.Marshal(owner)
	if e := os.WriteFile(filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Manifest.CheckpointID+".ownership.json"), append(raw, '\n'), 0600); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	q := CheckpointResumeRefusalProbe{Version: 1, ChallengeID: strings.Repeat("8", 32), Resume: c, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(20 * time.Second)}
	current := c.CurrentCompatibility
	current.MicrocodeFingerprintSHA256 = strings.Repeat("3", 64)
	refused := CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: current, SourceExit: source, OwnershipRevision: 1, ObservedAt: now, Classification: CheckpointResumeRefusalClassification}
	abort := CheckpointAbortCommand{Version: 1, OperationID: strings.Repeat("9", 32), Resume: c, Refusal: refused, IssuedAt: now}
	if !abort.Valid() {
		t.Fatal("invalid abort fixture")
	}
	m.active = PersistentStatus{State: "suspended", OperationID: c.Manifest.Source.StartOperationID}
	return m, abort
}
func TestCheckpointAbortDurableFenceReplayAndCapacity(t *testing.T) {
	m, c := prelaunchManagerFixture(t)
	observe := func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return c.Resume.CurrentCompatibility, nil
	}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	now := time.Now().UTC()
	grant, e := signer.SignCheckpoint(executiongrant.CheckpointResumeScope, c.Resume.SHA256(), c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.Resume.Identity.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	first, e := m.abortCheckpoint(context.Background(), c, observe)
	if e != nil || !first.ValidFor(c) {
		t.Fatal("abort", e)
	}
	again, e := m.abortCheckpoint(context.Background(), c, observe)
	if e != nil || snapshotHash(first) != snapshotHash(again) {
		t.Fatal("replay", e)
	}
	g, e := readCheckpointProjection(context.Background(), m.p)
	if e != nil || g.active {
		t.Fatal("projection", e)
	}
	if checkpointRoutePending(fleetEntry{OperationID: c.Resume.Identity.OperationID, Owner: c.Resume.Manifest.Source.DiskOwnerOperationID, CommandSHA256: c.Resume.SHA256()}, g) {
		t.Fatal("aborted alias still pending")
	}
	if e = executiongrant.VerifyCheckpointFor(signer.PublicKey(), grant, executiongrant.CheckpointResumeScope, c.Resume.SHA256(), c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.Resume.Identity.OperationID, time.Now().UTC()); e != nil {
		t.Fatal("old signed authority expired unexpectedly", e)
	}
	if e = checkpointResumeFence(filepath.Join(m.p.Workspace, "persistent-checkpoints"), c.Resume.Identity.OperationID); e != ErrRecoveryRequired {
		t.Fatal("valid signed resume bypassed durable fence", e)
	}
	if _, e = m.Resume(context.Background(), c.Resume); e == nil {
		t.Fatal("old resume accepted")
	}
	if _, ok := g.resumes[c.Resume.Identity.OperationID]; ok {
		t.Fatal("abort invented launch intent")
	}
	// A crash after durable intent retains capacity; retry repairs the same fence.
	if e = os.Remove(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".aborted.json")); e != nil {
		t.Fatal(e)
	}
	g, e = readCheckpointProjection(context.Background(), m.p)
	if e != nil || !g.active {
		t.Fatal("partial abort freed capacity", e)
	}
	if e = checkpointResumeFence(filepath.Join(m.p.Workspace, "persistent-checkpoints"), c.Resume.Identity.OperationID); e != ErrRecoveryRequired {
		t.Fatal("partial intent bypassed fence", e)
	}
	if _, e = m.Resume(context.Background(), c.Resume); e == nil {
		t.Fatal("partial fence allowed old resume")
	}
	if _, e = m.abortCheckpoint(context.Background(), c, observe); e != nil {
		t.Fatal("repair", e)
	}
}
func TestCheckpointAbortRefusesClaimCorruptionAndCancellation(t *testing.T) {
	for _, kind := range []string{"claim", "corrupt", "oldboot", "cancel", "changed_source"} {
		t.Run(kind, func(t *testing.T) {
			m, c := prelaunchManagerFixture(t)
			if kind == "changed_source" {
				c.Refusal.SourceExit.ReceiptSHA256 = strings.Repeat("2", 64)
				if !c.Valid() {
					t.Fatal("changed source not structurally valid")
				}
			}
			before := probeTree(t, m.p.Workspace)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			observe := func(context.Context, Profile) (checkpoint.Compatibility, error) {
				v := c.Resume.CurrentCompatibility
				if kind == "oldboot" {
					v.HostBootID = "01234567-89ab-cdef-0123-456789abcdaa"
				}
				if kind == "cancel" {
					cancel()
				}
				return v, nil
			}
			if kind == "claim" {
				store, e := m.openTestOwnedCheckpointStore()
				if e != nil {
					t.Fatal(e)
				}
				_, _, e = store.ClaimResume(ctx, c.Resume.Manifest.CheckpointID, c.Resume.ManifestSHA256, c.Resume.ResumeIdentity(), c.Resume.CurrentCompatibility)
				store.Close() // release a fixture-taken owner lock before the manager runs
				if e != nil {
					t.Fatal(e)
				}
			}
			if kind == "corrupt" {
				if e := os.WriteFile(filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Resume.Manifest.CheckpointID, checkpoint.StateFileName), []byte("wrong"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := m.abortCheckpoint(ctx, c, observe); e == nil {
				t.Fatal("unsafe abort accepted")
			}
			if _, e := os.Lstat(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".abort-intent.json")); !os.IsNotExist(e) {
				t.Fatal("refusal mutated fence", e)
			}
			if kind == "changed_source" && !reflect.DeepEqual(before, probeTree(t, m.p.Workspace)) {
				t.Fatal("changed source mutated filesystem")
			}
		})
	}
}

func TestCheckpointRefusalProbeDoesNotWriteAndRequiresMismatch(t *testing.T) {
	m, c := prelaunchManagerFixture(t)
	before := probeTree(t, m.p.Workspace)
	r, e := m.probeCheckpointResumeRefusal(context.Background(), c.Refusal.Probe, func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return c.Refusal.CurrentCompatibility, nil
	})
	if e != nil || !r.ValidFor(c.Refusal.Probe) {
		t.Fatal("refusal", e)
	}
	after := probeTree(t, m.p.Workspace)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("read-only probe mutated workspace")
	}
	if _, e = m.probeCheckpointResumeRefusal(context.Background(), c.Refusal.Probe, func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return c.Resume.CurrentCompatibility, nil
	}); e == nil {
		t.Fatal("compatible host classified as refusal")
	}
}
