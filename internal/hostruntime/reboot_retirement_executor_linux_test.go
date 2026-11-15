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

	"github.com/ccycv/agents-cloud/internal/executiongrant"
)

func TestRebootRetirementExecutorDurableReceiptAndFence(t *testing.T) {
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
	policy := RebootRecoveryPolicy{StateDirectory: state, NodeID: q.NodeID, PublicKey: signer.PublicKey(), AllowedParents: []string{q.Root.AllowedParent.Path}}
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
	profile := WithRecoveryState(q.FleetProfile, state)
	if e = recoveryAdmissionFence(profile); e == nil {
		t.Fatal("ordinary admission ignored fence")
	}
	dir := filepath.Join(state, rebootRootKey(q.FleetProfile.Workspace))
	if e = os.WriteFile(filepath.Join(dir, "foreign"), []byte("x"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = RetireRegisteredRoot(context.Background(), policy, input, observe); e == nil {
		t.Fatal("unknown journal accepted")
	}
}
