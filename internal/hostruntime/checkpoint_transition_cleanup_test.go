package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"strings"
	"testing"
	"time"
)

func transitionCollectFixture(t *testing.T) (TransitionCollectCommand, TransitionCollectResult) {
	t.Helper()
	terminal, _ := transitionTerminalFixture(t, "dead_exit")
	c := terminal.Resume
	status := observationFixture()
	status.RuntimeProfile = &c.Manifest.Resources
	status.RuntimeProfileSHA256 = c.Manifest.Resources.SHA256()
	status.OperationID = c.Identity.OperationID
	status.CommandSHA256 = c.SHA256()
	status.ProfileSHA256 = c.ProfileSHA256
	status.StartedAt = c.IssuedAt.Add(time.Second)
	r := TransitionResumeResult{Version: 1, ExecutionSHA256: transitionPreparedExecutionFixture(c).SHA256(), Command: c, Status: status, Runtime: *terminal.ExpectedOwnership.Runtime, CompletedAt: status.StartedAt.Add(time.Second)}
	if !r.ValidFor(c) {
		t.Fatal("invalid resumed fixture")
	}
	next, _, _ := checkpointCommandFixture()
	next.Source = c.Manifest.Source
	next.Source.SuspendCommandSHA256 = ""
	next.Compatibility = c.CurrentCompatibility
	next.CheckpointID = strings.Repeat("2", 32)
	next.Source.SuspendOperationID = strings.Repeat("3", 32)
	next.Source.StartOperationID = c.Identity.OperationID
	next.Source.StartCommandSHA256 = c.SHA256()
	next.Source.Generation = c.Identity.MachineGeneration
	next.Source.AssignmentID = c.Identity.AssignmentID
	next.Source.AssignmentEpoch = c.Identity.AssignmentEpoch
	next.Source.NodeGenerationSHA256 = c.Identity.NodeGenerationSHA256
	next.Source.ArtifactPolicyID = c.TargetArtifactPolicyID
	next.IssuedAt = r.CompletedAt.Add(time.Second)
	manifest := c.Manifest
	manifest.CheckpointID = next.CheckpointID
	manifest.Source = next.ManifestSource()
	manifest.CreatedAt = next.IssuedAt.Add(time.Second)
	successor := SuspendResult{Version: 1, Command: next, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: r.Runtime, ReceiptSHA256: strings.Repeat("4", 64), ExitedAt: manifest.CreatedAt.Add(time.Second)}, CompletedAt: manifest.CreatedAt.Add(2 * time.Second)}
	owner := terminal.ExpectedOwnership
	owner.Phase = "transition_exited"
	owner.Revision++
	owner.ResumeExit = &successor.SourceExit
	refs := []checkpoint.ResumeRetirementDisposalReference{{Version: 1, OperationID: strings.Repeat("7", 32), RetirementSHA256: owner.PriorOwnership.RetiredAttempts[0].SHA256(), ReceiptSHA256: strings.Repeat("8", 64), DisposedAt: successor.CompletedAt}}
	command := TransitionCollectCommand{Version: 1, OperationID: strings.Repeat("1", 32), Resume: r, ExpectedOwnership: owner, Successor: successor, PriorDisposals: refs, IssuedAt: successor.CompletedAt.Add(time.Second)}
	retired := owner
	retired.Phase = "transition_retired"
	retired.Revision++
	retired.PriorDisposals = refs
	collection := checkpoint.TransitionCollectionReceipt{Version: 3, Manifest: c.Manifest, Ownership: retired, CollectedAt: command.IssuedAt.Add(time.Second)}
	result := TransitionCollectResult{Version: 1, Command: command, Collection: collection, ArtifactsRemoved: true, BackingRemoved: true, CompletedAt: collection.CollectedAt.Add(time.Second)}
	if !command.Valid() || !result.ValidFor(command) {
		t.Fatal("invalid transition collection fixture", command.Valid(), result.ValidFor(command), successor.ValidFor(next))
	}
	return command, result
}
func TestTransitionCollectionPreservesSourceAndTargetGenerations(t *testing.T) {
	c, r := transitionCollectFixture(t)
	if c.Resume.Command.Manifest.Source.NodeGenerationSHA256 == c.Successor.Manifest.Source.NodeGenerationSHA256 {
		t.Fatal("not a transition")
	}
	for _, kind := range []string{"source-generation", "target-generation", "successor-exit", "prior-disposal", "runtime", "backing", "artifacts", "over-revision"} {
		t.Run(kind, func(t *testing.T) {
			bad := r
			switch kind {
			case "source-generation":
				bad.Command.Resume.Command.Manifest.Source.NodeGenerationSHA256 = c.Successor.Manifest.Source.NodeGenerationSHA256
			case "target-generation":
				bad.Command.Successor.Manifest.Source.NodeGenerationSHA256 = c.Resume.Command.Manifest.Source.NodeGenerationSHA256
			case "successor-exit":
				bad.Command.Successor.SourceExit.Runtime.PID++
			case "prior-disposal":
				bad.Command.PriorDisposals = nil
			case "runtime":
				bad.Command.Resume.Runtime.StartTicks++
			case "backing":
				bad.BackingRemoved = false
			case "artifacts":
				bad.ArtifactsRemoved = false
			case "over-revision":
				bad.Collection.Ownership.Revision++
			}
			if bad.ValidFor(c) {
				t.Fatal("unbound collection accepted")
			}
		})
	}
}

func TestTransitionFullCleanupRequiresEveryTypedTerminalEdge(t *testing.T) {
	collect, _ := transitionCollectFixture(t)
	resume := collect.Resume.Command
	c := TransitionCleanupCommand{Version: 1, OperationID: strings.Repeat("e", 32), NodeGenerationSHA256: resume.Identity.NodeGenerationSHA256, MachineID: resume.Manifest.Source.MachineID, NodeID: resume.Manifest.Source.NodeID, StartOperationID: resume.Identity.OperationID, StartCommandSHA256: resume.SHA256(), DiskOwnerOperationID: resume.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: resume.ProfileSHA256, Checkpoints: []CheckpointPin{{resume.Manifest.CheckpointID, resume.ManifestSHA256}}, Transitions: []TransitionCleanupEdge{{Resume: resume, Ownership: collect.ExpectedOwnership}}, ResumeDisposals: collect.PriorDisposals, IssuedAt: collect.IssuedAt}
	if !c.Valid() {
		t.Fatal("valid full cleanup command rejected")
	}
	for _, kind := range []string{"missing-edge", "running-edge", "wrong-pin", "wrong-project-machine", "wrong-profile", "early"} {
		t.Run(kind, func(t *testing.T) {
			bad := c
			bad.Transitions = append([]TransitionCleanupEdge(nil), c.Transitions...)
			bad.Checkpoints = append([]CheckpointPin(nil), c.Checkpoints...)
			switch kind {
			case "missing-edge":
				bad.Transitions = nil
			case "running-edge":
				bad.Transitions[0].Ownership.Phase = "transition_running"
				bad.Transitions[0].Ownership.ResumeExit = nil
				bad.Transitions[0].Ownership.Revision--
			case "wrong-pin":
				bad.Checkpoints[0].ManifestSHA256 = strings.Repeat("f", 64)
			case "wrong-project-machine":
				bad.MachineID = strings.Repeat("f", 32)
			case "wrong-profile":
				bad.ProfileSHA256 = strings.Repeat("f", 64)
			case "early":
				bad.IssuedAt = resume.IssuedAt
			}
			if bad.Valid() {
				t.Fatal("unsafe cleanup accepted")
			}
		})
	}
}
