package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func transitionProjectionFixture(t *testing.T, requested ...string) (Profile, SuspendResult, checkpoint.TransitionOwnership, func(checkpoint.TransitionOwnership)) {
	t.Helper()
	p, s, resume, _ := checkpointProjectionFixture(t, requested...)
	c, r := retirementFixture(resume, s.SourceExit)
	prior, err := c.ExpectedOwnership.WithUnlaunchedRetirement(s.Manifest, r.StoreRetirement())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(p.Workspace, "persistent-checkpoints")
	for name, v := range map[string]any{resume.Identity.OperationID + ".resume-intent.json": resume, resume.Identity.OperationID + ".resume-retirement-intent.json": c, resume.Identity.OperationID + ".resume-retired.json": r} {
		if err := writeExclusive(dir, name, v); err != nil {
			t.Fatal(err)
		}
	}
	identity := resume.ResumeIdentity()
	identity.OperationID = strings.Repeat("5", 32)
	identity.AssignmentID = strings.Repeat("6", 32)
	identity.CommandSHA256 = strings.Repeat("7", 64)
	identity.MachineGeneration++
	identity.NodeGenerationSHA256 = strings.Repeat("8", 64)
	identity.PreviousRetirementSHA256 = r.StoreRetirement().SHA256()
	proof := checkpoint.ResumeTransitionProof{Version: 1, TransitionID: strings.Repeat("9", 32), ManifestSHA256: s.Manifest.SHA256(), PriorOwnershipSHA256: checkpoint.OwnershipSHA256(prior), PriorRevision: prior.Revision, SourceNodeGenerationSHA256: s.Manifest.Source.NodeGenerationSHA256, TargetNodeGenerationSHA256: identity.NodeGenerationSHA256, PolicySHA256: strings.Repeat("a", 64), EvidenceSHA256: strings.Repeat("b", 64), OperationID: identity.OperationID, AssignmentID: identity.AssignmentID, AssignmentEpoch: identity.AssignmentEpoch, MachineGeneration: identity.MachineGeneration}
	o := checkpoint.TransitionOwnership{Version: 3, CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256(), Revision: prior.Revision + 1, Phase: "transition_claimed", PriorOwnership: prior, Transition: proof, Resume: identity}
	put := func(o checkpoint.TransitionOwnership) {
		t.Helper()
		raw, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(p.Workspace, "checkpoint-artifacts", s.Manifest.CheckpointID+".ownership.json"), append(raw, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if !o.ValidFor(s.Manifest) {
		t.Fatal("invalid transition fixture")
	}
	put(o)
	return p, s, o, put
}

func TestTransitionProjectionRetainsTypedHistoryAndAllDebt(t *testing.T) {
	for _, phase := range []string{"claimed", "running", "exited", "quarantined", "retired", "collected"} {
		t.Run(phase, func(t *testing.T) {
			p, s, o, put := transitionProjectionFixture(t)
			runtime := checkpointRuntimeFixture(o.Resume.OperationID, o.Resume.CommandSHA256, s.Manifest.Compatibility.HostBootID)
			at := o.PriorOwnership.RetiredAttempts[0].RetiredAt.Add(time.Second)
			if phase == "running" {
				o.Phase = "transition_running"
				o.Revision++
				o.Runtime = &runtime
			}
			if phase == "exited" || phase == "retired" || phase == "collected" {
				o.Phase = "transition_exited"
				o.Revision++
				o.ResumeExit = &checkpoint.ExitProof{Runtime: runtime, ReceiptSHA256: strings.Repeat("c", 64), ExitedAt: at}
			}
			if phase == "quarantined" {
				o.Phase = "transition_quarantined"
				o.Revision++
				o.UnlaunchedRetirement = &checkpoint.TransitionResumeRetirement{Version: 1, ClaimSHA256: o.ClaimSHA256(), ReceiptSHA256: strings.Repeat("c", 64), QuarantineSHA256: strings.Repeat("d", 64), RetainedDiskMiB: 64, RetiredAt: at}
			}
			if phase == "retired" || phase == "collected" {
				o.Phase = "transition_retired"
				o.Revision++
				o.PriorDisposals = []checkpoint.ResumeRetirementDisposalReference{{Version: 1, OperationID: strings.Repeat("0", 32), RetirementSHA256: o.PriorOwnership.RetiredAttempts[0].SHA256(), ReceiptSHA256: strings.Repeat("d", 64), DisposedAt: at}}
			}
			if !o.ValidFor(s.Manifest) {
				t.Fatal("invalid phase", phase)
			}
			put(o)
			if phase == "collected" {
				receipt := checkpoint.TransitionCollectionReceipt{Version: 3, Manifest: s.Manifest, Ownership: o, CollectedAt: at.Add(time.Second)}
				raw, _ := json.Marshal(receipt)
				root := filepath.Join(p.Workspace, "checkpoint-artifacts")
				if err := os.WriteFile(filepath.Join(root, s.Manifest.CheckpointID+".collected.json"), append(raw, '\n'), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.RemoveAll(filepath.Join(root, s.Manifest.CheckpointID)); err != nil {
					t.Fatal(err)
				}
			}
			g, err := readCheckpointAccountingProjection(context.Background(), p)
			want := 4 * (s.Manifest.Resources.MemoryMiB + s.Manifest.Resources.DiskMiB + 64)
			if err != nil || !g.active || g.diskMiB != want {
				t.Fatalf("debt: active=%v got=%d want=%d err=%v", g.active, g.diskMiB, want, err)
			}
			id := s.Command.Source.SuspendOperationID
			if g.transitionOwners[id].SHA256() != o.SHA256() || checkpoint.OwnershipSHA256(g.historicalOwner(id)) != o.Transition.PriorOwnershipSHA256 {
				t.Fatal("lost typed history")
			}
			if _, exists := g.owners[id]; exists {
				t.Fatal("transition exposed as legacy ownership")
			}
			if _, err := readCheckpointProjection(context.Background(), p); err == nil {
				t.Fatal("legacy consumer accepted v3")
			}
			m := &PersistentManager{ctx: context.Background(), p: p}
			if _, found, err := m.LookupSuspend(context.Background(), s.Command); err != nil || !found {
				t.Fatal("history unavailable", err)
			}
			if err := m.checkpointOpenLocked(context.Background()); err == nil {
				t.Fatal("legacy admission permitted")
			}
			if m.lock != nil {
				m.lock.Close()
			}
		})
	}
}

func TestTransitionProjectionRejectsMissingOrSubstitutedHistory(t *testing.T) {
	for _, mode := range []string{"missing-retirement", "changed-proof", "changed-source-exit", "unknown-schema", "retirement-id-collision", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			p, s, o, put := transitionProjectionFixture(t)
			ctx := context.Background()
			switch mode {
			case "missing-retirement":
				if err := os.Remove(filepath.Join(p.Workspace, "persistent-checkpoints", o.PriorOwnership.RetiredAttempts[0].Resume.OperationID+".resume-retired.json")); err != nil {
					t.Fatal(err)
				}
			case "changed-proof":
				o.Transition.PriorOwnershipSHA256 = strings.Repeat("e", 64)
				put(o)
			case "changed-source-exit":
				o.PriorOwnership.SourceExit.ReceiptSHA256 = strings.Repeat("e", 64)
				put(o)
			case "retirement-id-collision":
				o.Transition.TransitionID = strings.Repeat("1", 32)
				if !o.ValidFor(s.Manifest) {
					t.Fatal("collision fixture must pass store shape")
				}
				put(o)
			case "unknown-schema":
				o.Version = 4
				put(o)
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, err := readCheckpointAccountingProjection(ctx, p); err == nil {
				t.Fatal("accepted", mode, s.Manifest.CheckpointID)
			}
		})
	}
}

func TestTransitionProjectionFleetAccountingConsumesTypedClaim(t *testing.T) {
	p, s, o, _ := transitionProjectionFixture(t)
	owner := s.Manifest.Source.DiskOwnerOperationID
	f := &PersistentFleet{ctx: context.Background(), p: p, dir: filepath.Join(p.Workspace, "fleet"), managers: map[string]*PersistentManager{owner: {ctx: context.Background(), p: p}}}
	source := fleetEntry{Version: 1, Owner: owner, OperationID: owner, CommandSHA256: s.Manifest.Source.StartCommandSHA256, RuntimeProfile: p.RuntimeProfile, RuntimeProfileSHA256: p.RuntimeProfileSHA256}
	target := source
	target.OperationID = o.Resume.OperationID
	target.CommandSHA256 = o.Resume.CommandSHA256
	entries := map[string]fleetEntry{source.OperationID: source, target.OperationID: target}
	active, retained, resources, err := f.resourceUsage(entries)
	base := sumFleetResources(entries, map[string]bool{owner: true}, map[string]bool{owner: true})
	want := base.DiskMiB + 4*(s.Manifest.Resources.MemoryMiB+s.Manifest.Resources.DiskMiB+64)
	if err != nil || active != 1 || retained != 1 || resources.DiskMiB != want || resources.MemoryMiB != base.MemoryMiB {
		t.Fatalf("fleet debt active=%d retained=%d resources=%+v wantDisk=%d err=%v", active, retained, resources, want, err)
	}
	target.CommandSHA256 = strings.Repeat("f", 64)
	entries[target.OperationID] = target
	if _, _, _, err := f.resourceUsage(entries); err == nil {
		t.Fatal("substituted fleet route accepted")
	}
}
