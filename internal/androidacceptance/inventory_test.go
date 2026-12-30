package androidacceptance

import (
	"encoding/json"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
)

func TestInventoryStopHold(t *testing.T) {
	const prefix = `{"machines":[{"id":"source","observed_state":"stopped","desired_state":"stopped","runtime_current":true`
	for _, field := range []string{"", `,"checkpoint_held":null`, `,"checkpoint_held":"false"`, `,"checkpoint_held":false,"checkpoint_held":false`} {
		if _, err := inventoryMachine([]byte(prefix+field+"}]}"), "source"); err == nil {
			t.Fatalf("accepted stopped row with missing or ambiguous reservation %q", field)
		}
	}
	for _, state := range []bool{false, true} {
		raw, err := json.Marshal(map[string]any{"machines": []machines.Machine{{ID: "source", ObservedState: "stopped", DesiredState: "stopped", RuntimeCurrent: true, CheckpointHeld: state}}})
		if err != nil {
			t.Fatal(err)
		}
		m, err := inventoryMachine(raw, "source")
		if err != nil || m.CheckpointHeld != state {
			t.Fatalf("held=%t: %v", state, err)
		}
	}
}

func TestInventoryDeletionHold(t *testing.T) {
	for _, held := range []bool{false, true} {
		m := machines.Machine{ID: "source", DesiredState: "deleted", ObservedState: "deleted", RuntimeCurrent: true, CheckpointHeld: held}
		raw, err := json.Marshal(map[string]any{"machines": []machines.Machine{{ID: "peer"}, m}})
		if err != nil {
			t.Fatal(err)
		}
		got, err := inventoryMachine(raw, m.ID)
		if err != nil || got.CheckpointHeld != held || deletionConfirmed(got) == held {
			t.Fatalf("held=%t: %v", held, err)
		}
	}
	const row = `{"id":"source","observed_state":"deleted","desired_state":"deleted","runtime_current":true`
	for _, end := range []string{`}`, `,"checkpoint_held":null}`, `,"checkpoint_held":"false"}`, `,"checkpoint_held":true,"checkpoint_held":false}`, `,"checkpoint_held":false},{"id":"source","checkpoint_held":true}`} {
		if _, err := inventoryMachine([]byte(`{"machines":[`+row+end+`]}`), "source"); err == nil {
			t.Fatalf("accepted %s", end)
		}
	}
}
