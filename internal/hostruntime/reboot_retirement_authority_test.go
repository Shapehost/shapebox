package hostruntime

import (
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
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
	policy := RebootRecoveryPolicy{StateDirectory: "/var/lib/agents-cloud-recovery", NodeID: command.Registration.NodeID, PublicKey: signer.PublicKey(), AllowedParents: []string{command.Registration.Root.AllowedParent.Path}}
	if e = policy.authorize(command, graph, grant, current, now); e != nil {
		t.Fatal(e)
	}
	for _, test := range []struct {
		name   string
		change func(*RebootRecoveryPolicy)
	}{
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
