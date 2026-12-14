// Package assignmenttest provides one fixed offline comparison for the private
// control plane and node tests. It has no production authority.
package assignmenttest

import (
	"fmt"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Mixed returns the sorted ordinary assignments and the independently frozen
// audit tip for TestTeardownAssignmentDigest/mixed. The audit admits the
// restarted owner before the plain owner and also covers a capture and fork.
// The generation comes from reboot-v3-contract.json.
func Mixed() (teardownproof.Assignments, teardownproof.AssignmentHead) {
	id := func(n int) string { return fmt.Sprintf("%032x", n) }
	set := teardownproof.Assignments{
		Kind: "shapebox-teardown-ordinary-assignments-v1", NodeID: "node",
		InstallPlanSHA256: "64879f7d6b960a01909762d911a32d4582c20010c5641ee90278b644a9e3b525",
		GenerationSHA256:  "6cd883645db491ca50c0725f88e902c4ec887ef1ac33d928c08fc0b019635758",
		Owners: []teardownproof.Assignment{
			{OwnerOperationID: id(12), ProjectID: id(11), MachineID: id(10), HeadOperationID: id(12),
				CommandSHA256: "3adaa05e49845ac41b2050f9672f0e6d5abb2a81c9e79bdf523235c602d934c0"},
			{OwnerOperationID: id(22), ProjectID: id(21), MachineID: id(20), HeadOperationID: id(25),
				CommandSHA256: "5a3cbd5f77d6e45380eb240697dc1282bb18eda71beac6bbcdbd545b24230409"},
		},
	}
	return set, teardownproof.AssignmentHead{
		Anchor: teardownproof.AssignmentAnchor{
			NodeID: set.NodeID, InstallPlanSHA256: set.InstallPlanSHA256, GenerationSHA256: set.GenerationSHA256,
			Seq: 23, Hash: [32]byte{11, 56, 27, 207, 33, 181, 5, 40, 69, 99, 133, 82, 192, 72, 183, 157, 199, 39, 30, 0, 168, 84, 3, 128, 80, 128, 97, 193, 35, 96, 195, 29},
		},
		AssignmentsSHA256: "958ae4e63acacd2097cb8498edbd02b34cc0da545a29890862f54cbee47fce1a",
	}
}
