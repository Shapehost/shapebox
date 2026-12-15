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
	ordinaryFixture(t, "TestTeardownOrdinaryComparator")
}

// The install planner requires the config directory on its parent's
// filesystem. Use private 0700 tmpfs mounts at /etc, /opt, /var/lib and
// /root in a separate read-only container for this fixture.
func TestTeardownOrdinaryComposedFixture(t *testing.T) {
	ordinaryFixture(t, "TestTeardownOrdinaryComposed")
}

func ordinaryFixture(t *testing.T, childTest string) {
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
			child := exec.CommandContext(t.Context(), filepath.Join(filepath.Dir(bin), "nodeteardown.test"), "-test.v", "-test.run=^"+childTest+"$")
			child.Stdin = bytes.NewReader(raw)
			out, err := child.CombinedOutput()
			t.Logf("%s", out)
			if err != nil || !bytes.Contains(out, []byte("--- PASS: "+childTest+" (")) {
				t.Fatal("missing ordinary comparator pass", err)
			}
			if before != deletedOwnerTree(t, q.FleetProfile.Workspace) {
				t.Fatal("comparator modified retained history")
			}
		})
	}
}
