package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"testing"
)

func TestTransitionSuccessorBindsTargetPolicyWithoutRewritingSource(t *testing.T) {
	c, _ := transitionCollectFixture(t)
	resume := c.Resume.Command
	original := resume.Manifest.SHA256()
	if resume.TargetArtifactPolicyID == resume.Manifest.Source.ArtifactPolicyID || c.Successor.Manifest.Source.ArtifactPolicyID != resume.TargetArtifactPolicyID {
		t.Fatal("fixture policy did not transition")
	}
	g := checkpointProjection{transitionResumed: map[string]TransitionResumeResult{resume.Identity.OperationID: c.Resume}, transitionOwners: map[string]checkpoint.TransitionOwnership{resume.Manifest.Source.SuspendOperationID: c.ExpectedOwnership}}
	if !c.Valid() || !transitionSuccessorJournalMatches(g, c.Successor.Command) {
		t.Fatal("approved target policy refused")
	}
	changed := c
	changed.Successor.Command.Source.ArtifactPolicyID = resume.Manifest.Source.ArtifactPolicyID
	changed.Successor.Manifest.Source = changed.Successor.Command.ManifestSource()
	if !changed.Successor.ValidFor(changed.Successor.Command) {
		t.Fatal("invalid negative inner successor")
	}
	if changed.Valid() || transitionSuccessorJournalMatches(g, changed.Successor.Command) {
		t.Fatal("historical source policy accepted for target successor")
	}
	if resume.Manifest.SHA256() != original {
		t.Fatal("historical manifest changed")
	}
}
