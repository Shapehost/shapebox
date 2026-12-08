//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type rebootCrashInput struct {
	Policy      RebootRecoveryPolicy
	Execution   RebootRetirementExecution
	Observation GenerationObservation
}

func rebootCrashFixture(t *testing.T) rebootCrashInput {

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
	return rebootCrashInput{policy, input, observation}
}

func TestRebootRetirementCrashChild(t *testing.T) {
	path := os.Getenv("AGENTS_CLOUD_REBOOT_CRASH_INPUT")
	if path == "" {
		t.Skip("subprocess only")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var input rebootCrashInput
	if e = json.Unmarshal(raw, &input); e != nil {
		t.Fatal(e)
	}
	target := os.Getenv("AGENTS_CLOUD_REBOOT_CRASH_TARGET")
	stage := os.Getenv("AGENTS_CLOUD_REBOOT_CRASH_STAGE")
	observe := func(context.Context) (GenerationObservation, error) { return input.Observation, nil }
	hook := func(name, point string) {
		matches := name == "root.json" && target == "root" || strings.HasSuffix(name, ".intent.json") && target == "intent" || strings.HasSuffix(name, ".result.json") && target == "result"
		if matches && point == stage {
			os.Exit(77)
		}
	}
	armJournalDeath(t)
	if _, e = retireRegisteredRootWithJournalHook(context.Background(), input.Policy, input.Execution, observe, hook); e != nil {
		t.Fatal(e)
	}
	t.Fatal("crash boundary not reached")
}

func TestRebootRetirementCrashReplayAtJournalBoundaries(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned recovery journal requires root")
	}
	for _, target := range []string{"root", "intent", "result"} {
		for _, stage := range []string{"opened", "written", "file_synced", "linked", "directory_synced"} {
			t.Run(target+"/"+stage, func(t *testing.T) {
				input := rebootCrashFixture(t)
				raw, e := json.Marshal(input)
				if e != nil {
					t.Fatal(e)
				}
				path := filepath.Join(t.TempDir(), "request.json")
				if e = os.WriteFile(path, raw, 0600); e != nil {
					t.Fatal(e)
				}
				child := exec.Command(os.Args[0], "-test.run=^TestRebootRetirementCrashChild$", "-test.v")
				child.Env = append(os.Environ(), "AGENTS_CLOUD_REBOOT_CRASH_INPUT="+path, "AGENTS_CLOUD_REBOOT_CRASH_TARGET="+target, "AGENTS_CLOUD_REBOOT_CRASH_STAGE="+stage)
				output, e := child.CombinedOutput()
				exit, ok := e.(*exec.ExitError)
				if !ok || exit.ExitCode() != 77 {
					t.Fatalf("child did not stop at boundary: %v %s", e, output)
				}
				observe := func(context.Context) (GenerationObservation, error) { return input.Observation, nil }
				result, e := RetireRegisteredRoot(context.Background(), input.Policy, input.Execution, observe)
				if e != nil || !result.ValidFor(input.Execution.Command, input.Execution.Graph) {
					t.Fatal("exact replay after crash", e)
				}
				again, e := RetireRegisteredRoot(context.Background(), input.Policy, input.Execution, observe)
				a, _ := json.Marshal(result)
				b, _ := json.Marshal(again)
				if e != nil || string(a) != string(b) {
					t.Fatal("unstable receipt replay", e)
				}
				q := recoveryInventoryFromCommand(input.Execution.Command, input.Execution.Graph)
				graph, e := InspectRecoveryInventory(context.Background(), q)
				if e != nil || graph.SHA256() != input.Execution.Graph.SHA256() {
					t.Fatal("retained root changed", e)
				}
				if e = recoveryAdmissionFence(WithRecoveryState(q.FleetProfile, input.Policy.StateDirectory, input.Policy.StateDirectoryIdentity)); e == nil {
					t.Fatal("crash reopened ordinary admission")
				}
			})
		}
	}
}

func TestRebootRetirementMissingRootFenceRefusesNonemptyRegistry(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned registry requires root")
	}
	input := rebootCrashFixture(t)
	root := input.Execution.Graph.FleetProfile.Workspace
	dir := filepath.Join(input.Policy.StateDirectory, rebootRootKey(root))
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "unidentified"), []byte("retained"), 0600); e != nil {
		t.Fatal(e)
	}
	observe := func(context.Context) (GenerationObservation, error) { return input.Observation, nil }
	if _, e := RetireRegisteredRoot(context.Background(), input.Policy, input.Execution, observe); e == nil {
		t.Fatal("nonempty unbound registry adopted")
	}
	if _, e := os.Stat(filepath.Join(dir, "root.json")); !os.IsNotExist(e) {
		t.Fatal("refusal published root authority", e)
	}
	raw, e := os.ReadFile(filepath.Join(dir, "unidentified"))
	if e != nil || string(raw) != "retained" {
		t.Fatal("unknown contents changed", e)
	}
}

func TestRebootRetirementRegistryReplacementCannotReopenAdmission(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned registry requires root")
	}
	input := rebootCrashFixture(t)
	profile := WithRecoveryState(input.Execution.Graph.FleetProfile, input.Policy.StateDirectory, input.Policy.StateDirectoryIdentity)
	if e := recoveryAdmissionFence(profile); e != nil {
		t.Fatal("empty original registry refused", e)
	}
	if e := os.Rename(input.Policy.StateDirectory, input.Policy.StateDirectory+".retained"); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(input.Policy.StateDirectory, 0700); e != nil {
		t.Fatal(e)
	}
	if e := recoveryAdmissionFence(profile); e == nil {
		t.Fatal("replacement registry reopened admission")
	}
	observe := func(context.Context) (GenerationObservation, error) { return input.Observation, nil }
	if _, e := RetireRegisteredRoot(context.Background(), input.Policy, input.Execution, observe); e == nil {
		t.Fatal("replacement registry accepted retirement")
	}
}
