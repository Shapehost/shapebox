//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestTransitionLaunchSourceFenceExactHistory(t *testing.T) {
	m, result, owner := transitionExecutionOnDiskFixture(t, true)
	c := result.Command
	owner.Phase = "transition_claimed"
	owner.Runtime = nil
	owner.Revision--
	raw, _ := json.Marshal(owner)
	ownerPath := filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Manifest.CheckpointID+".ownership.json")
	if err := os.WriteFile(ownerPath, append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Identity.OperationID+".transition-resumed.json")); err != nil {
		t.Fatal(err)
	}
	if err := transitionLaunchSourceFence(context.Background(), m.p, c, true); err != nil {
		t.Fatal("exact claimed source", err)
	}
	if err := transitionLaunchSourceFence(context.Background(), m.p, c, false); err == nil {
		t.Fatal("claimed source accepted as unclaimed")
	}
	raw, _ = json.Marshal(c.PriorOwnership)
	if err := os.WriteFile(ownerPath, append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".transition-resume-intent.json", ".transition-execution.json"} {
		if err := os.Remove(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Identity.OperationID+suffix)); err != nil {
			t.Fatal(err)
		}
	}
	if err := transitionLaunchSourceFence(context.Background(), m.p, c, false); err != nil {
		t.Fatal("exact prior source", err)
	}
	if err := transitionLaunchSourceFence(context.Background(), m.p, c, true); err == nil {
		t.Fatal("missing durable claim accepted")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := transitionLaunchSourceFence(cancelled, m.p, c, false); err == nil {
		t.Fatal("cancelled fence accepted")
	}
}
