package machines

import (
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

func TestCheckpointDamageRecoveryGrant(t *testing.T) {
	resume := transitiontest.OrdinaryResume()
	resume.MachineCommandSHA256 = strings.Repeat("a", 64)
	_, fence := transitiontest.DamageFence(resume, strings.Repeat("e", 32), strings.Repeat("ef", 16))
	next := resume.Identity
	next.OperationID = strings.Repeat("9a", 16)
	next.AssignmentID = strings.Repeat("9b", 16)
	next.MachineGeneration++
	now := fence.CompletedAt.Add(time.Second)
	c := hostruntime.CheckpointDamageRecoveryCommand{Version: 1, MachineCommandSHA256: strings.Repeat("7", 64), Candidate: hostruntime.CheckpointDamageCandidate{
		Version: 1, Fence: fence, FenceSHA256: fence.SHA256(), Source: checkpoint.DamageSourceOwnerDisks, Identity: next, IssuedAt: now, ProcessLossAcknowledged: true, DiskConsistency: hostruntime.CheckpointColdDiskConsistency}}
	hash := c.SHA256()
	if hash == "" || hash == fence.SHA256() || hash == resume.SHA256() {
		t.Fatal("invalid recovery command")
	}
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	node, gen := resume.Manifest.Source.NodeID, next.NodeGenerationSHA256
	sign := func(scope, op string, at time.Time) executiongrant.Grant {
		t.Helper()
		g, err := signer.SignCheckpoint(scope, hash, node, gen, op, at, at.Add(30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	scope := executiongrant.CheckpointDamageRecoveryScope
	public := signer.PublicKey()
	g := sign(scope, next.OperationID, now)
	if err := c.VerifyGrant(public, node, gen, g, now); err != nil {
		t.Fatal(err)
	}
	for name, other := range map[string]executiongrant.Grant{
		"fence":       sign(executiongrant.CheckpointDamageFenceScope, next.OperationID, now),
		"resume":      sign(executiongrant.CheckpointResumeScope, next.OperationID, now),
		"abort":       sign(executiongrant.CheckpointColdRecoveryScope, next.OperationID, now),
		"predecessor": sign(scope, resume.Identity.OperationID, now),
		"early":       sign(scope, next.OperationID, now.Add(-time.Second)),
	} {
		if c.VerifyGrant(public, node, gen, other, now) == nil {
			t.Fatal("accepted", name)
		}
	}
	if c.VerifyGrant(public, node, gen, g, g.Payload.ExpiresAt) == nil || c.VerifyGrant(public, "foreign", gen, g, now) == nil || c.VerifyGrant(public, node, strings.Repeat("8", 64), g, now) == nil {
		t.Fatal("accepted expired or foreign grant")
	}
	other := c
	other.MachineCommandSHA256 = strings.Repeat("6", 64)
	if !other.Valid() || other.VerifyGrant(public, node, gen, g, now) == nil {
		t.Fatal("changed machine envelope")
	}
	other = c
	other.Candidate.ProcessLossAcknowledged = false
	if other.SHA256() != "" || other.VerifyGrant(public, node, gen, g, now) == nil {
		t.Fatal("missing process-loss acknowledgement")
	}
}
