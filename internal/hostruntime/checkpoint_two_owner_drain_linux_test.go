//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestDrainFleetWithOrdinaryAndTransitionCleanedOwners builds the installed
// workspace shape the M5 r4 teardown drains at step 03 after W3c (runbook "W3
// rerun after the missed fault"): one fleet owner whose lineage ended in an
// ordinary checkpoint cleanup after its resumed runtime was stopped (W3b's
// machine: suspend, resume launched, stop, checkpoint-delete), with its two
// fleet routes (the create operation and the warm resume alias) and the
// resume's checkpoint-network record, beside a second owner whose lineage
// ended in a typed transition cleanup (the rerun's success path, #501).
//
// Each owner is judged by its own verifier. With AGENTS_CLOUD_DRAIN_TEST_BINARY
// (a `go test -c` binary of internal/serviceinstall) the installed consumer,
// drainedWorkspace, runs over the whole workspace root
// (TestTwoOwnerDrainFixture).
func TestDrainFleetWithOrdinaryAndTransitionCleanedOwners(t *testing.T) {
	requireRootOwnedNamespace(t)
	m, tc := transitionCleanedWorkspace(t)
	if m.lock != nil {
		if err := m.lock.Close(); err != nil {
			t.Fatal(err)
		}
		m.lock = nil
	}
	root := t.TempDir()
	fleet := filepath.Join(root, "fleet")
	if err := os.Mkdir(fleet, 0700); err != nil {
		t.Fatal(err)
	}
	// Both fixtures derive from checkpointCommandFixture and so share one
	// disk owner ID; the transition owner gets another directory name (the
	// verifiers do not bind it) and no routes, which the single-owner
	// transition tests cover.
	ordinaryOwner := tc.DiskOwnerOperationID
	transitionOwner := strings.Repeat("7", 32)
	transitionPath := filepath.Join(fleet, transitionOwner)
	if err := os.Rename(m.p.Workspace, transitionPath); err != nil {
		t.Fatal(err)
	}
	ordinaryPath := filepath.Join(fleet, ordinaryOwner)
	_, s := checkpointDrainFixture(t, ordinaryPath)
	if s.Manifest.Source.DiskOwnerOperationID != ordinaryOwner {
		t.Fatal("fixture owner", s.Manifest.Source.DiskOwnerOperationID)
	}
	// W3b's resume created checkpoint-network/ in the machine directory. The
	// drain skips that family only under a verified history, and the verifier
	// admits exactly the request/ack/active records of a networked resume
	// (verifyCheckpointNetworkHistory); this fixture's resume has no network,
	// so any record there is refused.
	network := filepath.Join(ordinaryPath, "checkpoint-network")
	if err := os.Mkdir(network, 0700); err != nil {
		t.Fatal(err)
	}
	forged := filepath.Join(network, strings.Repeat("f", 32)+".request.json")
	if err := os.WriteFile(forged, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCollectedCheckpointHistory(context.Background(), ordinaryPath); err == nil {
		t.Fatal("collected verifier accepted an unbound checkpoint-network record")
	}
	if err := os.Remove(forged); err != nil {
		t.Fatal(err)
	}

	ordinary, err := VerifyCollectedCheckpointHistory(context.Background(), ordinaryPath)
	if err != nil {
		t.Fatal("ordinary-cleaned owner", err)
	}
	if _, err = VerifyTransitionCleanedCheckpointHistory(context.Background(), transitionPath); err != nil {
		t.Fatal("transition-cleaned owner", err)
	}
	if _, err = VerifyCollectedCheckpointHistory(context.Background(), transitionPath); err == nil {
		t.Fatal("collected verifier accepted the transition owner")
	}
	if _, err = VerifyTransitionCleanedCheckpointHistory(context.Background(), ordinaryPath); err == nil {
		t.Fatal("transition verifier accepted the ordinary owner")
	}
	// W3b's fleet routes: the create operation and the warm resume alias,
	// each naming the ordinary owner.
	ids := make([]string, 0, len(ordinary.Operations))
	for id := range ordinary.Operations {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) != 2 || !ordinary.CheckpointResumed[strings.Repeat("f", 32)] {
		t.Fatalf("ordinary history operations %v resumed %v", ids, ordinary.CheckpointResumed)
	}
	for _, id := range ids {
		raw, err := json.Marshal(map[string]string{"owner": ordinaryOwner, "operation_id": id, "command_sha256": ordinary.Operations[id].CommandSHA256})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(fleet, id+".json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	binary := os.Getenv("AGENTS_CLOUD_DRAIN_TEST_BINARY")
	if binary == "" {
		t.Log("AGENTS_CLOUD_DRAIN_TEST_BINARY unset: drainedWorkspace not run")
		return
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("absolute drain test binary required")
	}
	command := exec.Command(binary, "-test.run", "^TestTwoOwnerDrainFixture$", "-test.v", "-test.count=1")
	command.Env = append(os.Environ(), "AGENTS_CLOUD_TWO_OWNER_DRAIN_ROOT="+root, "AGENTS_CLOUD_TWO_OWNER_DRAIN_ORDINARY="+ordinaryOwner, "AGENTS_CLOUD_TWO_OWNER_DRAIN_TRANSITION="+transitionOwner)
	output, err := command.CombinedOutput()
	t.Logf("serviceinstall two-owner drain fixture: %s", output)
	if err != nil || !strings.Contains(string(output), "--- PASS: TestTwoOwnerDrainFixture") {
		t.Fatal("serviceinstall two-owner drain fixture", err)
	}
}
