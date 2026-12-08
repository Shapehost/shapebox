package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"strings"
	"testing"
	"time"
)

func transitionWarmFixture(t *testing.T) (guestfilestream.WarmCleanup, checkpointProjection, string) {
	t.Helper()
	collect, _ := transitionCollectFixture(t)
	r := collect.Resume
	c := r.Command
	o := collect.ExpectedOwnership
	o.Phase = "transition_running"
	o.Revision--
	o.ResumeExit = nil
	epoch := strings.Repeat("e", 32)
	command := guestfilestream.Command{Version: 2, Runtime: warmSource(c.Manifest.Source, epoch), TransferID: strings.Repeat("1", 32), Action: "get", Name: "owned.bin", MaxBytes: 1024, IssuedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Minute)}
	target := command.Runtime
	target.MachineGeneration = o.Resume.MachineGeneration
	target.AssignmentID = o.Resume.AssignmentID
	target.AssignmentEpoch = o.Resume.AssignmentEpoch
	target.StartOperationID = o.Resume.OperationID
	target.StartCommandSHA256 = o.Resume.CommandSHA256
	target.NodeGenerationSHA256 = o.Resume.NodeGenerationSHA256
	hop := guestfilestream.WarmCleanupHop{Transition: &guestfilestream.WarmTransition{Manifest: c.Manifest, Ownership: o}, RetiredAttempts: o.PriorOwnership.RetiredAttempts, Source: command.Runtime, Target: target, CheckpointID: c.Manifest.CheckpointID, ManifestSHA256: c.ManifestSHA256}
	w := guestfilestream.WarmCleanup{Version: 2, Command: command, Target: target, Chain: []guestfilestream.WarmCleanupHop{hop}}
	_, _, old := checkpointCommandFixture()
	old.Manifest = c.Manifest
	old.ManifestSHA256 = c.ManifestSHA256
	old.CurrentCompatibility = c.CurrentCompatibility
	old.Identity.NodeGenerationSHA256 = c.Manifest.Source.NodeGenerationSHA256
	retirement, retired := retirementFixture(old, *c.PriorOwnership.SourceExit)
	if retired.StoreRetirement() != o.PriorOwnership.RetiredAttempts[0] {
		t.Fatal("prior retirement fixture mismatch")
	}
	sid := c.Manifest.Source.SuspendOperationID
	suspended := SuspendResult{Manifest: c.Manifest, SourceExit: *o.PriorOwnership.SourceExit}
	g := checkpointProjection{present: true, suspends: map[string]SuspendCommand{sid: {}}, suspended: map[string]SuspendResult{sid: suspended}, resumes: map[string]ResumeCommand{old.Identity.OperationID: old}, resumed: map[string]ResumeResult{}, resumeRetirements: map[string]CheckpointResumeRetirementCommand{old.Identity.OperationID: retirement}, resumeRetired: map[string]CheckpointResumeRetirementResult{old.Identity.OperationID: retired}, transitionOwners: map[string]checkpoint.TransitionOwnership{sid: o}, transitionResumes: map[string]TransitionResumeCommand{c.Identity.OperationID: c}, transitionResumed: map[string]TransitionResumeResult{c.Identity.OperationID: r}}
	if w.Validate() != nil || validateWarmGraph(w, g, c.Manifest.Source.DiskOwnerOperationID) != nil {
		t.Fatal("invalid warm transition fixture", w.Validate(), validateWarmGraph(w, g, c.Manifest.Source.DiskOwnerOperationID))
	}
	return w, g, c.Manifest.Source.DiskOwnerOperationID
}
func TestTransitionWarmCleanupRequiresExplicitV2ProtectedEdge(t *testing.T) {
	w, g, owner := transitionWarmFixture(t)
	before := snapshotHash(w.Chain[0].Transition.Manifest)
	for _, kind := range []string{"legacy-version", "missing-proof", "different-target", "changed-owner", "missing-runtime", "missing-retired", "unlaunched"} {
		t.Run(kind, func(t *testing.T) {
			w, g, owner := transitionWarmFixture(t)
			switch kind {
			case "legacy-version":
				w.Version = 1
			case "missing-proof":
				w.Chain[0].Transition = nil
			case "different-target":
				w.Target.NodeGenerationSHA256 = w.Command.NodeGenerationSHA256
			case "changed-owner":
				o := g.transitionOwners[w.Chain[0].Transition.Manifest.Source.SuspendOperationID]
				o.Revision++
				g.transitionOwners[w.Chain[0].Transition.Manifest.Source.SuspendOperationID] = o
			case "missing-runtime":
				delete(g.transitionResumed, w.Target.StartOperationID)
			case "missing-retired":
				g.resumeRetired = nil
			case "unlaunched":
				w.Chain[0].Transition.Ownership.Runtime = nil
			}
			if validateWarmGraph(w, g, owner) == nil {
				t.Fatal("unbound transition warm release accepted")
			}
		})
	}
	if before != snapshotHash(w.Chain[0].Transition.Manifest) || validateWarmGraph(w, g, owner) != nil {
		t.Fatal("source mutated")
	}
}

func TestTransitionWarmRuntimeUsesExactTypedReceipt(t *testing.T) {
	w, g, _ := transitionWarmFixture(t)
	r := g.transitionResumed[w.Target.StartOperationID]
	if !warmRuntimeMatches(g, w.Target.StartOperationID, r.Runtime) {
		t.Fatal("typed runtime refused")
	}
	changed := r.Runtime
	changed.StartTicks++
	if warmRuntimeMatches(g, w.Target.StartOperationID, changed) {
		t.Fatal("different runtime accepted")
	}
	delete(g.transitionResumed, w.Target.StartOperationID)
	if warmRuntimeMatches(g, w.Target.StartOperationID, r.Runtime) {
		t.Fatal("missing target receipt accepted")
	}
}
