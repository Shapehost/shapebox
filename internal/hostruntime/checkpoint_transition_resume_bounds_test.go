package hostruntime

import (
	"encoding/json"
	"fmt"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"strings"
	"testing"
	"time"
)

func transitionNetworkExecutionFixture(t *testing.T) (TransitionResumeCommand, CheckpointResumeRetirementResult) {
	t.Helper()
	policy, evidence := transitionFixture()
	// Maximize accepted text lengths and JSON escaping in the free-form fields.
	for _, env := range []*CheckpointTransitionEnvironment{&evidence.Source, &evidence.Target} {
		env.Compatibility.HostKernel = strings.Repeat("<", 256)
		env.Compatibility.FirecrackerVersion = strings.Repeat("<", 128)
		env.Compatibility.JailerVersion = strings.Repeat("<", 128)
		env.Root.Kernel = env.Compatibility.HostKernel
		env.Qualification.Kernel = env.Compatibility.HostKernel
	}
	transitionPins(&evidence)
	resume, _ := networkRestoreProofFixture()
	manifest := resume.Manifest
	manifest.Source.ArtifactPolicyID = strings.Repeat("<", 128)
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
	c := TransitionResumeCommand{Version: 1, TargetArtifactPolicyID: strings.Repeat("<", 128), MachineCommandSHA256: strings.Repeat("7", 64), PreparationID: strings.Repeat("0", 32), ProfileSHA256: manifest.Source.ProfileSHA256, Manifest: manifest, ManifestSHA256: manifest.SHA256(), Identity: identity, PriorOwnership: prior, Proof: proof, Policy: policy, Evidence: evidence, CurrentCompatibility: manifest.Compatibility, IssuedAt: result.CompletedAt.Add(time.Second)}
	if !c.Valid() {
		t.Fatal("invalid transition execution fixture")
	}
	return c, result
}

func TestTransitionResumeResultBound(t *testing.T) {
	c, _ := transitionNetworkExecutionFixture(t)
	// Exercise the maximum retained retirement lineage with ordinary network proof.
	prior := &c.PriorOwnership
	for i := 1; i < checkpoint.MaxRetiredResumeAttempts-1; i++ {
		r := prior.RetiredAttempts[0]
		r.Resume.OperationID = fmt.Sprintf("%032x", 1000+i)
		r.Resume.AssignmentID = fmt.Sprintf("%032x", 2000+i)
		r.Resume.MachineGeneration = c.Manifest.Source.Generation + int64(i) + 1
		r.Resume.PreviousRetirementSHA256 = prior.RetiredAttempts[i-1].SHA256()
		prior.RetiredAttempts = append(prior.RetiredAttempts, r)
	}
	prior.Revision = 1 + 2*len(prior.RetiredAttempts)
	c.Identity.MachineGeneration = c.Manifest.Source.Generation + int64(len(prior.RetiredAttempts)) + 1
	c.Identity.PreviousRetirementSHA256 = prior.RetiredAttempts[len(prior.RetiredAttempts)-1].SHA256()
	c.Evidence.ExpectedOwnershipSHA256 = checkpoint.OwnershipSHA256(*prior)
	c.Proof.PriorOwnershipSHA256 = checkpoint.OwnershipSHA256(*prior)
	c.Proof.PriorRevision = prior.Revision
	c.Proof.MachineGeneration = c.Identity.MachineGeneration
	c.Proof.EvidenceSHA256 = c.Evidence.SHA256()
	e := transitionPreparedExecutionFixture(c)
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	g, _ := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, e.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, e.Preparation.PreparedAt, e.Preparation.PreparedAt.Add(20*time.Second))
	a := TransitionExecutionAuthorization{Version: 1, Execution: e, Grant: g}
	if !a.Valid(signer.PublicKey()) {
		t.Fatal("invalid maximum-lineage signed authority")
	}
	_, p := networkRestoreProofFixture()
	p.Stage.OperationID = c.Identity.OperationID
	p.Stage.Config = persistentPoolAddresses(p.Request.TargetConfig.Slot).PersistentNetworkConfig
	p.Activation.Stage = p.Stage
	p.Request.ResumeOperationID = c.Identity.OperationID
	p.Request.RuntimeID = c.Identity.OperationID
	p.Request.ResumeCommandSHA256 = c.SHA256()
	p.Acknowledgement.RequestSHA256 = p.Request.SHA256()
	s := observationFixture()
	s.RuntimeProfile = &c.Manifest.Resources
	s.RuntimeProfileSHA256 = c.Manifest.Resources.SHA256()
	s.OperationID = c.Identity.OperationID
	s.CommandSHA256 = c.SHA256()
	s.ProfileSHA256 = c.ProfileSHA256
	s.StartedAt = c.IssuedAt.Add(time.Second)
	s.NetworkMode = "restricted_ipv4_egress"
	s.Evidence.Network = networkPassedFixture()
	s.Evidence.NetworkRebind = true
	s.Evidence.CheckpointNetwork = &p
	r := TransitionResumeResult{Version: 1, ExecutionSHA256: e.SHA256(), Command: c, Status: s, Runtime: checkpointRuntimeFixture(c.Identity.OperationID, c.SHA256(), c.CurrentCompatibility.HostBootID), CompletedAt: s.StartedAt.Add(time.Second)}
	if !r.ValidForExecution(e) {
		t.Fatal("result", transitionNetworkResumeValid(c, s.Evidence))
	}
	b, _ := json.Marshal(r)
	ab, _ := json.Marshal(a)
	t.Logf("max retirement lineage: authorization=%d result=%d bytes", len(ab), len(b))
	if len(b) >= 64<<10 || r.SHA256() == "" {
		t.Fatal("normal network receipt lost its hash")
	}
	r.Status.Evidence.Network.Counters[strings.Repeat("x", 65536)] = 1
	b, _ = json.Marshal(r)
	if len(b) <= 64<<10 || r.ValidForExecution(e) || r.SHA256() != "" {
		t.Fatal("oversized network receipt accepted")
	}
	isolated, _ := transitionCollectFixture(t)
	if !isolated.Resume.ValidFor(isolated.Resume.Command) || isolated.Resume.SHA256() == "" {
		t.Fatal("ordinary isolated receipt rejected")
	}
}
