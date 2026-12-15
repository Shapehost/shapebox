package hostruntime

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Use the production stop and delete writers, without creating any snapshot
// or restore journal. The isolated child receives only synthetic observations.
func TestTeardownOrdinaryFixture(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" {
		t.Skip("requires isolated teardown fixture")
	}
	if os.Geteuid() != 0 {
		t.Fatal("requires disposable Linux root")
	}
	for _, restart := range []bool{false, true} {
		name := "initial"
		if restart {
			name = "restarted"
		}
		t.Run(name, func(t *testing.T) {
			q, owner, head := deletedOwnerFixtureWith(t, restart, true)
			peer := teardownMachine(t, q, collectionPeer)
			stopped, err := peer.StopAuthorized(t.Context(), collectionPeer, peer.active.CommandSHA256, strings.Repeat("3", 32))
			deletedPairCheck(t, err)
			_, err = peer.Delete(t.Context(), collectionPeer, stopped.CommandSHA256, strings.Repeat("4", 32))
			deletedPairCheck(t, err)
			_, err = deleteInFixture(t, q, owner, head)
			deletedPairCheck(t, err)
			public, receipt := teardownComparatorQualification(t, &q)
			before := deletedOwnerTree(t, q.FleetProfile.Workspace)
			_, err = InspectTeardownInventory(t.Context(), q)
			deletedPairCheck(t, err)
			ws, err := os.Open(q.FleetProfile.Workspace)
			deletedPairCheck(t, err)
			defer ws.Close()
			deletedPairCheck(t, VerifyNoPairedHistoryAt(t.Context(), ws))
			raw, err := json.Marshal(struct {
				Request                    RecoveryInventoryRequest
				Public, Challenge, Receipt string
			}{q, public, testID, receipt})
			deletedPairCheck(t, err)
			bin, err := os.Executable()
			deletedPairCheck(t, err)
			child := exec.CommandContext(t.Context(), filepath.Join(filepath.Dir(bin), "nodeteardown.test"), "-test.v", "-test.run=^TestTeardownOrdinaryComparator$")
			child.Stdin = bytes.NewReader(raw)
			out, err := child.CombinedOutput()
			t.Logf("%s", out)
			if err != nil || !bytes.Contains(out, []byte("--- PASS: TestTeardownOrdinaryComparator (")) {
				t.Fatal("missing ordinary comparator pass", err)
			}
			if before != deletedOwnerTree(t, q.FleetProfile.Workspace) {
				t.Fatal("comparator modified retained history")
			}

			// Preserve the absolute paths and inodes signed by the qualification.
			// Only the new child enters the disposable installation root.
			data := q.Root.AllowedParent.Path
			jail, err := os.MkdirTemp(filepath.Dir(data), ".ordinary-install-")
			deletedPairCheck(t, err)
			defer func() { deletedPairCheck(t, os.RemoveAll(jail)) }()
			target := filepath.Join(jail, data)
			deletedPairCheck(t, os.MkdirAll(filepath.Dir(target), 0700))
			deletedPairCheck(t, os.Rename(data, target))
			composed := exec.CommandContext(t.Context(), filepath.Join(filepath.Dir(bin), "nodeteardown.test"), "-test.v", "-test.run=^TestTeardownOrdinaryComposed$")
			composed.Dir = jail
			composed.Stdin = bytes.NewReader(raw)
			out, err = composed.CombinedOutput()
			deletedPairCheck(t, os.Rename(target, data))
			t.Logf("%s", out)
			if err != nil || !bytes.Contains(out, []byte("--- PASS: TestTeardownOrdinaryComposed (")) {
				t.Fatal("missing composed ordinary pass", err)
			}
			if before != deletedOwnerTree(t, q.FleetProfile.Workspace) {
				t.Fatal("comparator modified retained history")
			}
		})
	}
}
