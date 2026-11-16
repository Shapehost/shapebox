//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func transitionPredecessorDiskFixture(t *testing.T) (*PersistentFleet, TransitionPredecessorDisposalCommand) {
	m, r, _ := transitionExecutionOnDiskFixture(t, false, false, true)
	g, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	var retirement CheckpointResumeRetirementResult
	for _, value := range g.resumeRetired {
		retirement = value
	}
	c := TransitionPredecessorDisposalCommand{Version: 1, OperationID: strings.Repeat("e", 32), Transition: r.Command, Retirement: retirement, IssuedAt: time.Now().UTC()}
	if !c.Valid() {
		t.Fatal("invalid predecessor command")
	}
	f := &PersistentFleet{ctx: context.Background(), p: m.p, dir: t.TempDir(), limits: FleetLimits{UIDBase: m.p.UID, GIDBase: m.p.GID}, managers: map[string]*PersistentManager{r.Command.Manifest.Source.DiskOwnerOperationID: m}}
	for _, identity := range []struct{ id, hash string }{{r.Command.Manifest.Source.StartOperationID, r.Command.Manifest.Source.StartCommandSHA256}, {r.Command.Identity.OperationID, r.Command.SHA256()}} {
		entry := fleetEntry{Version: 1, OperationID: identity.id, CommandSHA256: identity.hash, Owner: r.Command.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: profileHash(f.p), RuntimeUID: m.p.UID, RuntimeGID: m.p.GID, NetworkMode: "isolated_no_nic", RuntimeProfile: m.p.RuntimeProfile, RuntimeProfileSHA256: m.p.RuntimeProfileSHA256}
		if err = writeExclusive(f.dir, identity.id+".json", entry); err != nil {
			t.Fatal(err)
		}
	}
	return f, c
}
func prepareTransitionPredecessorFixture(t *testing.T, f *PersistentFleet, c TransitionPredecessorDisposalCommand) TransitionPredecessorDisposalExecution {
	now := time.Now().UTC()
	q := TransitionPredecessorDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	p, err := f.PrepareTransitionPredecessorDisposal(context.Background(), q)
	if err != nil {
		t.Fatal("predecessor prepare", err)
	}
	return TransitionPredecessorDisposalExecution{Command: c, Preparation: p}
}
func TestTransitionPredecessorDisposalPhysicalReplay(t *testing.T) {
	for _, boundary := range []string{"intent_published", "after_unlink_root.ext4", "objects_absent", "receipt_published"} {
		t.Run(boundary, func(t *testing.T) {
			f, c := transitionPredecessorDiskFixture(t)
			m := f.managers[c.Transition.Manifest.Source.DiskOwnerOperationID]
			before, err := readCheckpointAccountingProjection(context.Background(), m.p)
			if err != nil {
				t.Fatal(err)
			}
			ownerBefore := before.transitionOwners[c.Transition.Manifest.Source.SuspendOperationID].SHA256()
			e := prepareTransitionPredecessorFixture(t, f, c)
			if _, err = f.disposeTransitionPredecessorCopy(context.Background(), e, func(stage string) error {
				if stage == boundary {
					return errors.New("interrupted physical disposal")
				}
				return nil
			}); err == nil {
				t.Fatal("boundary missed")
			}
			e = prepareTransitionPredecessorFixture(t, f, c)
			result, err := f.DisposeTransitionPredecessorCopy(context.Background(), e)
			if err != nil || !result.ValidFor(c) {
				t.Fatal("typed physical disposal", err)
			}
			after, err := readCheckpointAccountingProjection(context.Background(), m.p)
			if err != nil || !after.active || after.diskMiB != before.diskMiB-c.CopyBudgetMiB() || after.transitionOwners[c.Transition.Manifest.Source.SuspendOperationID].SHA256() != ownerBefore || len(after.resumeDisposed) != 0 || len(after.transitionPredecessorDisposed) != 1 {
				t.Fatal("accounting/history changed", err, before.diskMiB, after.diskMiB)
			}
			refs, ok := checkpointOwnerDisposalRefs(after, c.Transition.PriorOwnership)
			if !ok || len(refs) != 1 || refs[0] != result.StoreDisposal() {
				t.Fatal("typed collection reference")
			}
			replay, found, err := f.LookupTransitionPredecessorDisposal(context.Background(), c)
			if err != nil || !found || replay.SHA256() != result.SHA256() {
				t.Fatal("typed lookup", err)
			}
		})
	}
}
func TestTransitionPredecessorDisposalBridgesExactLegacyIntent(t *testing.T) {
	for _, kind := range []string{"issued-not-delivered", "partial-with-intent", "partial-without-intent"} {
		t.Run(kind, func(t *testing.T) {
			f, c := transitionPredecessorDiskFixture(t)
			m := f.managers[c.Transition.Manifest.Source.DiskOwnerOperationID]
			old := CheckpointResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("7", 32), Retirement: c.Retirement, IssuedAt: c.Retirement.CompletedAt.Add(time.Second)}
			c.PreviousDisposal = &old
			if !c.Valid() {
				t.Fatal("invalid old intent bridge")
			}
			id := c.Retirement.Command.Resume.Identity.OperationID
			var prior []byte
			if kind == "partial-with-intent" {
				if _, err := checkpointDirectory(m.p.Workspace, "checkpoint-resume-disposals"); err != nil {
					t.Fatal(err)
				}
				intent := resumeDisposalIntent{Version: 1, Command: old, QuarantineSHA256: c.Retirement.QuarantineSHA256}
				prior, _ = json.Marshal(intent)
				if err := os.WriteFile(filepath.Join(m.p.Workspace, "checkpoint-resume-disposals", id+".json"), prior, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if kind != "issued-not-delivered" {
				if err := os.Remove(filepath.Join(m.p.Workspace, "checkpoint-resume-quarantine", id, "root.ext4")); err != nil {
					t.Fatal(err)
				}
			}
			now := time.Now().UTC()
			q := TransitionPredecessorDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			p, err := f.PrepareTransitionPredecessorDisposal(context.Background(), q)
			if kind == "partial-without-intent" {
				if err == nil {
					t.Fatal("partial copy without intent accepted")
				}
				return
			}
			if err != nil {
				t.Fatal("explicit bridge prepare", err)
			}
			result, err := f.DisposeTransitionPredecessorCopy(context.Background(), TransitionPredecessorDisposalExecution{Command: c, Preparation: p})
			if err != nil || !result.ValidFor(c) {
				t.Fatal("bridge disposal", err)
			}
			if prior != nil {
				after, err := os.ReadFile(filepath.Join(m.p.Workspace, "checkpoint-resume-disposals", id+".json"))
				if err != nil || string(after) != string(prior) {
					t.Fatal("old intent changed", err)
				}
			}
		})
	}
}

func TestTransitionPredecessorDisposalFeedsFullPhysicalCleanup(t *testing.T) {
	f, c := transitionPredecessorDiskFixture(t)
	m := f.managers[c.Transition.Manifest.Source.DiskOwnerOperationID]
	e := prepareTransitionPredecessorFixture(t, f, c)
	disposed, err := f.DisposeTransitionPredecessorCopy(context.Background(), e)
	if err != nil {
		t.Fatal(err)
	}
	g, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	resumed := g.transitionResumed[c.Transition.Identity.OperationID]
	m.session = &transitionTerminalBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}, runtime: resumed.Runtime}
	m.active = resumed.Status
	if handled, err := m.stopCheckpointLocked(); !handled || err != nil {
		t.Fatal("typed stop", err)
	}
	g, err = readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	owner := g.transitionOwners[c.Transition.Manifest.Source.SuspendOperationID]
	refs, complete := checkpointOwnerDisposalRefs(g, owner.PriorOwnership)
	if !complete || len(refs) != 1 || refs[0] != disposed.StoreDisposal() {
		t.Fatal("typed predecessor ref absent")
	}
	source := c.Transition.Manifest.Source
	cleanup := TransitionCleanupCommand{Version: 1, OperationID: strings.Repeat("ab", 16), NodeGenerationSHA256: c.Transition.Identity.NodeGenerationSHA256, MachineID: source.MachineID, NodeID: source.NodeID, StartOperationID: c.Transition.Identity.OperationID, StartCommandSHA256: c.Transition.SHA256(), DiskOwnerOperationID: source.DiskOwnerOperationID, ProfileSHA256: c.Transition.ProfileSHA256, Checkpoints: []CheckpointPin{{c.Transition.Manifest.CheckpointID, c.Transition.ManifestSHA256}}, Transitions: []TransitionCleanupEdge{{Resume: c.Transition, Ownership: owner}}, ResumeDisposals: refs, IssuedAt: time.Now().UTC()}
	if !cleanup.Valid() || !transitionCleanupMatches(cleanup, profileHash(m.p), g) {
		t.Fatal("typed cleanup authority refused", cleanup.Valid(), transitionCleanupMatches(cleanup, profileHash(m.p), g))
	}
	result, err := m.CleanupTransitionCheckpoint(context.Background(), cleanup)
	if err != nil || !result.ValidFor(cleanup) {
		t.Fatal("typed predecessor full cleanup", err)
	}
	replay, err := m.CleanupTransitionCheckpoint(context.Background(), cleanup)
	if err != nil || snapshotHash(replay) != snapshotHash(result) {
		t.Fatal("full cleanup replay", err)
	}
}

func TestTransitionPredecessorDisposalRefusesLateQuarantineReplacement(t *testing.T) {
	f, c := transitionPredecessorDiskFixture(t)
	m := f.managers[c.Transition.Manifest.Source.DiskOwnerOperationID]
	e := prepareTransitionPredecessorFixture(t, f, c)
	parent := filepath.Join(m.p.Workspace, "checkpoint-resume-quarantine")
	original := parent + "-original"
	if err := os.Rename(parent, original); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	id := c.Retirement.Command.Resume.Identity.OperationID
	if _, err := f.DisposeTransitionPredecessorCopy(context.Background(), e); err == nil {
		t.Fatal("replaced quarantine accepted")
	}
	if _, err := os.Stat(filepath.Join(original, id, "root.ext4")); err != nil {
		t.Fatal("held original removed", err)
	}
	if _, err := os.Lstat(filepath.Join(m.p.Workspace, "persistent-checkpoints", id+".transition-predecessor-disposed.json")); !os.IsNotExist(err) {
		t.Fatal("replacement granted storage credit", err)
	}
}
