//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestRebootRetirementExecutorDurableReceiptAndFence(t *testing.T) {
	t.Run("completed-predecessor", func(t *testing.T) { rebootExecutorSupersessionFixture(t, false) })
	t.Run("intent-only-predecessor", func(t *testing.T) { rebootExecutorSupersessionFixture(t, true) })
}
func rebootExecutorSupersessionFixture(t *testing.T, intentOnly bool) {
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	g, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	current := q.OldGeneration
	current.BootID = "11234567-89ab-cdef-0123-456789abcdef"
	observation := GenerationObservation{Version: 1, Scope: "generation_observation", Generation: current, SHA256: current.hash()}
	registration := RecoveryRootRegistration{Version: 1, RegistrationID: strings.Repeat("b", 32), NodeID: q.NodeID, OldGeneration: q.OldGeneration, CurrentGeneration: current, OldGenerationSHA256: q.OldGeneration.hash(), CurrentGenerationSHA256: current.hash(), Root: q.Root, RootDescriptorSHA256: q.Root.SHA256(), GraphSHA256: g.SHA256(), IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	c := RebootRetirementCommand{Version: 1, ProjectID: q.Owners[0].ProjectID, MachineID: q.Owners[0].MachineID, OperationID: strings.Repeat("f", 32), SelectedOwnerIDs: []string{owner}, SelectedOperationIDs: []string{owner}, Registration: registration, RegistrationSHA256: registration.SHA256(), FenceEpoch: 1, FenceSHA256: strings.Repeat("b", 64), IssuedAt: now, ProcessStateLossAcknowledged: true}
	if !c.ValidFor(g) {
		t.Fatal("invalid fixture")
	}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	grant, e := signer.SignCheckpoint(executiongrant.RebootRetirementScope, c.SHA256For(g), q.NodeID, current.hash(), c.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	state := filepath.Join(q.Root.AllowedParent.Path, "recovery-state")
	if e = os.Mkdir(state, 0700); e != nil {
		t.Fatal(e)
	}
	identity, e := RecoveryRegistryIdentity(state)
	if e != nil {
		t.Fatal(e)
	}
	policy := RebootRecoveryPolicy{StateDirectory: state, StateDirectoryIdentity: identity, NodeID: q.NodeID, PublicKey: signer.PublicKey(), AllowedParents: []string{q.Root.AllowedParent.Path}}
	input := RebootRetirementExecution{Command: c, Graph: g, Grant: grant}
	observe := func(context.Context) (GenerationObservation, error) { return observation, nil }
	result, e := RetireRegisteredRoot(context.Background(), policy, input, observe)
	if e != nil {
		t.Fatal(e)
	}
	if !result.ValidFor(c, g) {
		t.Fatal("invalid result")
	}
	again, e := RetireRegisteredRoot(context.Background(), policy, input, observe)
	a, _ := json.Marshal(again)
	b, _ := json.Marshal(result)
	if e != nil || string(a) != string(b) {
		t.Fatal("unstable exact replay", e)
	}
	after, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil || after.SHA256() != g.SHA256() {
		t.Fatal("retained graph mutated", e)
	}
	profile := WithRecoveryState(q.FleetProfile, state, policy.StateDirectoryIdentity)
	if e = recoveryAdmissionFence(profile); e == nil {
		t.Fatal("ordinary admission ignored fence")
	}
	dir := filepath.Join(state, rebootRootKey(q.FleetProfile.Workspace))

	// Lost CP delivery may require a new registration after another reboot.
	// The new signed command binds the exact predecessor; old journal survives.
	if intentOnly {
		// Construct the exact durable state present after intent fsync but before
		// result publication; this fixture deliberately omits the previous result.
		if e = os.Remove(filepath.Join(dir, c.OperationID+".result.json")); e != nil {
			t.Fatal(e)
		}
	}
	successor := c
	successor.OperationID = strings.Repeat("1", 32)
	successor.FenceEpoch++
	successor.Predecessor = &RebootRetirementPredecessor{OperationID: c.OperationID, CommandSHA256: c.SHA256For(g)}
	successor.Registration.RegistrationID = strings.Repeat("2", 32)
	successor.Registration.CurrentGeneration.BootID = "21234567-89ab-cdef-0123-456789abcdef"
	successor.Registration.CurrentGenerationSHA256 = successor.Registration.CurrentGeneration.hash()
	successor.RegistrationSHA256 = successor.Registration.SHA256()
	successorGrant, e := signer.SignCheckpoint(executiongrant.RebootRetirementScope, successor.SHA256For(g), q.NodeID, successor.Registration.CurrentGenerationSHA256, successor.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	successorInput := RebootRetirementExecution{Command: successor, Graph: g, Grant: successorGrant}
	successorObserve := func(context.Context) (GenerationObservation, error) {
		return GenerationObservation{Version: 1, Scope: "generation_observation", Generation: successor.Registration.CurrentGeneration, SHA256: successor.Registration.CurrentGenerationSHA256}, nil
	}
	if got, e := RetireRegisteredRoot(context.Background(), policy, successorInput, successorObserve); e != nil || !got.ValidFor(successor, g) {
		t.Fatal("signed successor failed", e)
	}
	if _, e = RetireRegisteredRoot(context.Background(), policy, input, observe); e == nil {
		t.Fatal("superseded journal replay accepted")
	}
	if e = os.WriteFile(filepath.Join(dir, "foreign"), []byte("x"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = RetireRegisteredRoot(context.Background(), policy, input, observe); e == nil {
		t.Fatal("unknown journal accepted")
	}
}
