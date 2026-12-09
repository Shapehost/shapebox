package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"testing"
)

func TestTransitionSuccessorRequiresActualTargetRuntime(t *testing.T) {
	collect, _ := transitionCollectFixture(t)
	c := collect.Resume.Command
	owner := collect.ExpectedOwnership
	owner.Phase = "transition_running"
	owner.Revision--
	owner.ResumeExit = nil
	g := checkpointProjection{transitionResumed: map[string]TransitionResumeResult{c.Identity.OperationID: collect.Resume}, transitionOwners: map[string]checkpoint.TransitionOwnership{c.Manifest.Source.SuspendOperationID: owner}}
	next := collect.Successor.Command
	if _, e := transitionSuspendParent(g, next); e != nil {
		t.Fatal("target successor refused", e)
	}
	for _, kind := range []string{"historical-generation", "artifact-policy", "assignment", "machine", "disk-owner", "runtime", "exited", "missing-receipt"} {
		t.Run(kind, func(t *testing.T) {
			altered := next
			graph := g
			own := owner
			graph.transitionOwners = map[string]checkpoint.TransitionOwnership{c.Manifest.Source.SuspendOperationID: own}
			switch kind {
			case "historical-generation":
				altered.Source.NodeGenerationSHA256 = c.Manifest.Source.NodeGenerationSHA256
			case "artifact-policy":
				altered.Source.ArtifactPolicyID = c.Manifest.Source.ArtifactPolicyID
			case "assignment":
				altered.Source.AssignmentID = c.Manifest.Source.AssignmentID
			case "machine":
				altered.Source.MachineID = "ffffffffffffffffffffffffffffffff"
			case "disk-owner":
				altered.Source.DiskOwnerOperationID = c.Identity.OperationID
			case "runtime":
				runtime := *owner.Runtime
				runtime.StartTicks++
				own.Runtime = &runtime
				graph.transitionOwners[c.Manifest.Source.SuspendOperationID] = own
			case "exited":
				own.Phase = "transition_exited"
				graph.transitionOwners[c.Manifest.Source.SuspendOperationID] = own
			case "missing-receipt":
				graph.transitionResumed = nil
			}
			if _, e := transitionSuspendParent(graph, altered); e == nil {
				t.Fatal("uncertain parent accepted")
			}
		})
	}
}
