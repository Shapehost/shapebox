package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"strings"
	"testing"
	"time"
)

func transitionExecutionFixture(t *testing.T) TransitionResumeCommand {
	t.Helper()
	c, _ := transitionExecutionAndRetirementFixture(t)
	return c
}
func transitionExecutionAndRetirementFixture(t *testing.T) (TransitionResumeCommand, CheckpointResumeRetirementResult) {
	t.Helper()
	return transitionExecutionAndRetirementFixtureWith(t, nil)
}

// transitionExecutionAndRetirementFixtureWith lets a test change the source
// manifest (for example its network) before every derived hash is bound.
func transitionExecutionAndRetirementFixtureWith(t *testing.T, manifestChange func(*checkpoint.Manifest)) (TransitionResumeCommand, CheckpointResumeRetirementResult) {
	t.Helper()
	policy, evidence := transitionFixture()
	_, manifest, resume := checkpointCommandFixture()
	if manifestChange != nil {
		manifestChange(&manifest)
	}
	manifest.Compatibility = evidence.Source.Compatibility
	manifest.Source.NodeGenerationSHA256 = evidence.SourceNodeGenerationSHA256
	manifest.Source.NodeID = evidence.NodeID
	resume.Manifest = manifest
	resume.ManifestSHA256 = manifest.SHA256()
	resume.CurrentCompatibility = manifest.Compatibility
	resume.Identity.NodeGenerationSHA256 = manifest.Source.NodeGenerationSHA256
	exit := checkpoint.ExitProof{Runtime: checkpointRuntimeFixture(manifest.Source.StartOperationID, manifest.Source.StartCommandSHA256, manifest.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("b", 64), ExitedAt: manifest.CreatedAt.Add(time.Second)}
	retired, result := retirementFixture(resume, exit)
	prior, err := retired.ExpectedOwnership.WithUnlaunchedRetirement(manifest, result.StoreRetirement())
	if err != nil {
		t.Fatal(err)
	}
	policy.NotBefore = result.CompletedAt
	policy.ExpiresAt = result.CompletedAt.Add(time.Hour)
	evidence.PolicySHA256 = policy.SHA256()
	evidence.CheckpointID = manifest.CheckpointID
	evidence.ManifestSHA256 = manifest.SHA256()
	evidence.ExpectedOwnershipSHA256 = checkpoint.OwnershipSHA256(prior)
	identity := resume.Identity
	identity.OperationID = strings.Repeat("5", 32)
	identity.AssignmentID = strings.Repeat("6", 32)
	identity.MachineGeneration++
	identity.NodeGenerationSHA256 = evidence.TargetNodeGenerationSHA256
	identity.PreviousRetirementSHA256 = result.StoreRetirement().SHA256()
	proof := checkpoint.ResumeTransitionProof{Version: 1, TransitionID: strings.Repeat("9", 32), ManifestSHA256: manifest.SHA256(), PriorOwnershipSHA256: checkpoint.OwnershipSHA256(prior), PriorRevision: prior.Revision, SourceNodeGenerationSHA256: evidence.SourceNodeGenerationSHA256, TargetNodeGenerationSHA256: evidence.TargetNodeGenerationSHA256, PolicySHA256: policy.SHA256(), EvidenceSHA256: evidence.SHA256(), OperationID: identity.OperationID, AssignmentID: identity.AssignmentID, AssignmentEpoch: identity.AssignmentEpoch, MachineGeneration: identity.MachineGeneration}
	c := TransitionResumeCommand{Version: 1, TargetArtifactPolicyID: "target-policy", MachineCommandSHA256: strings.Repeat("7", 64), PreparationID: strings.Repeat("0", 32), ProfileSHA256: manifest.Source.ProfileSHA256, Manifest: manifest, ManifestSHA256: manifest.SHA256(), Identity: identity, PriorOwnership: prior, Proof: proof, Policy: policy, Evidence: evidence, CurrentCompatibility: manifest.Compatibility, IssuedAt: result.CompletedAt.Add(time.Second)}
	if !c.Valid() {
		t.Fatal("invalid transition execution fixture")
	}
	return c, result
}
func TestTransitionExecutionDistinctIdentity(t *testing.T) {
	c := transitionExecutionFixture(t)
	before := snapshotHash(c)
	r := c.ResumeIdentity()
	if r.CommandSHA256 != c.SHA256() || !c.Proof.ValidFor(c.Manifest, c.PriorOwnership, r) || snapshotHash(c) != before {
		t.Fatal("transition identity mutated or not bound")
	}
	if r.NodeGenerationSHA256 == c.Manifest.Source.NodeGenerationSHA256 {
		t.Fatal("fixture not a transition")
	}
	for _, mutate := range []func(*TransitionResumeCommand){func(v *TransitionResumeCommand) { v.Identity.CommandSHA256 = c.SHA256() }, func(v *TransitionResumeCommand) { v.Proof.EvidenceSHA256 = strings.Repeat("f", 64) }, func(v *TransitionResumeCommand) { v.Evidence.ManifestSHA256 = strings.Repeat("f", 64) }, func(v *TransitionResumeCommand) {
		v.Identity.NodeGenerationSHA256 = v.Manifest.Source.NodeGenerationSHA256
	}, func(v *TransitionResumeCommand) { v.Proof.PriorRevision++ }, func(v *TransitionResumeCommand) { v.Version++ }} {
		copy := c
		mutate(&copy)
		if copy.Valid() || copy.SHA256() != "" {
			t.Fatal("invalid substituted command accepted")
		}
	}
}

func transitionPreparedExecutionFixture(c TransitionResumeCommand) TransitionResumeExecution {
	q := TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(time.Minute)}
	p := TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("1", 32), SourceProvenanceSHA256: c.Evidence.Source.ProvenanceSHA256, TargetProvenanceSHA256: c.Evidence.Target.ProvenanceSHA256, CurrentRootSHA256: c.Evidence.Target.Root.hash(), CurrentLaneSHA256: c.Evidence.Target.Qualification.hash(), PayloadInventorySHA256: strings.Repeat("2", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	return TransitionResumeExecution{Version: 1, Request: q, Preparation: p}
}
func TestTransitionPreparedExecutionBindsSessionAndProvenance(t *testing.T) {
	c := transitionExecutionFixture(t)
	e := transitionPreparedExecutionFixture(c)
	if !e.Valid() || !e.ValidAt(c.IssuedAt) {
		t.Fatal("invalid prepared execution")
	}
	for _, kind := range []string{"source", "target", "root", "lane", "command", "request", "session", "expiry"} {
		t.Run(kind, func(t *testing.T) {
			bad := e
			switch kind {
			case "source":
				bad.Preparation.SourceProvenanceSHA256 = strings.Repeat("f", 64)
			case "target":
				bad.Preparation.TargetProvenanceSHA256 = strings.Repeat("f", 64)
			case "root":
				bad.Preparation.CurrentRootSHA256 = strings.Repeat("f", 64)
			case "lane":
				bad.Preparation.CurrentLaneSHA256 = strings.Repeat("f", 64)
			case "command":
				bad.Preparation.CommandSHA256 = strings.Repeat("f", 64)
			case "request":
				bad.Preparation.RequestSHA256 = strings.Repeat("f", 64)
			case "session":
				bad.Preparation.SessionID = ""
			case "expiry":
				bad.Preparation.ExpiresAt = bad.Preparation.ExpiresAt.Add(time.Second)
			}
			if bad.Valid() {
				t.Fatal("unbound session accepted")
			}
		})
	}
}
