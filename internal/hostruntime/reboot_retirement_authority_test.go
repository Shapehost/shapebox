package hostruntime

import (
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestRebootRetirementPolicyCannotEnlargeRootAuthority(t *testing.T) {
	graph, command, _ := rebootFixture()
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	now := command.IssuedAt
	grant, e := signer.SignCheckpoint(executiongrant.RebootRetirementScope, command.SHA256For(graph), command.Registration.NodeID, command.Registration.CurrentGenerationSHA256, command.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	current := GenerationObservation{Version: 1, Scope: "generation_observation", Generation: command.Registration.CurrentGeneration, SHA256: command.Registration.CurrentGenerationSHA256}
	policy := RebootRecoveryPolicy{StateDirectory: "/var/lib/agents-cloud-recovery", StateDirectoryIdentity: ObjectIdentity{99, 99}, NodeID: command.Registration.NodeID, PublicKey: signer.PublicKey(), AllowedParents: []string{command.Registration.Root.AllowedParent.Path}}
	if e = policy.authorize(command, graph, grant, current, now); e != nil {
		t.Fatal(e)
	}
	for _, test := range []struct {
		name   string
		change func(*RebootRecoveryPolicy)
	}{
		{"retained registry alias", func(p *RebootRecoveryPolicy) {
			p.StateDirectoryIdentity = command.Registration.Root.Components[0].Identity
		}},
		{"wrong node", func(p *RebootRecoveryPolicy) { p.NodeID = "other" }},
		{"no parents", func(p *RebootRecoveryPolicy) { p.AllowedParents = nil }},
		{"different parent", func(p *RebootRecoveryPolicy) { p.AllowedParents = []string{"/other"} }},
		{"root parent", func(p *RebootRecoveryPolicy) { p.AllowedParents = []string{"/"} }},
		{"relative state", func(p *RebootRecoveryPolicy) { p.StateDirectory = "relative" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := policy
			test.change(&p)
			if p.authorize(command, graph, grant, current, now) == nil {
				t.Fatal("authority enlarged")
			}
		})
	}
	if policy.authorize(command, graph, grant, current, grant.Payload.ExpiresAt) == nil {
		t.Fatal("expired grant")
	}
	current.SHA256 = command.Registration.OldGenerationSHA256
	current.Generation = command.Registration.OldGeneration
	if policy.authorize(command, graph, grant, current, now) == nil {
		t.Fatal("old boot accepted")
	}
}

func TestRebootRetirementSupersessionRequiresExactExpiredOrRebootedPredecessor(t *testing.T) {
	g, prior, _ := rebootFixture()
	next := prior
	next.OperationID = strings.Repeat("9", 32)
	next.FenceEpoch++
	next.Predecessor = &RebootRetirementPredecessor{OperationID: prior.OperationID, CommandSHA256: prior.SHA256For(g)}
	next.Registration.RegistrationID = strings.Repeat("8", 32)
	next.RegistrationSHA256 = next.Registration.SHA256()
	if next.Supersedes(prior, g) {
		t.Fatal("live same-boot predecessor superseded")
	}
	next.Registration.CurrentGeneration.HelperSHA256 = strings.Repeat("7", 64)
	next.Registration.CurrentGenerationSHA256 = next.Registration.CurrentGeneration.hash()
	next.RegistrationSHA256 = next.Registration.SHA256()
	if next.Supersedes(prior, g) {
		t.Fatal("same boot helper drift accepted")
	}
	next.Registration.CurrentGeneration = prior.Registration.CurrentGeneration
	next.Registration.CurrentGenerationSHA256 = prior.Registration.CurrentGenerationSHA256
	next.Registration.IssuedAt = prior.Registration.ExpiresAt.Add(time.Second)
	next.Registration.ExpiresAt = next.Registration.IssuedAt.Add(time.Minute)
	next.IssuedAt = next.Registration.IssuedAt
	next.RegistrationSHA256 = next.Registration.SHA256()
	if !next.Supersedes(prior, g) {
		t.Fatal("expired exact predecessor refused")
	}
	next.Predecessor.CommandSHA256 = strings.Repeat("0", 64)
	if next.Supersedes(prior, g) {
		t.Fatal("wrong predecessor digest accepted")
	}
}
