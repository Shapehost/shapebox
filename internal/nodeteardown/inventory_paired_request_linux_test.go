package nodeteardown

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Exercise the request pin independently of the graph digest. These are
// encoding fixtures only. The comparator tests use actual workspace walks.
func TestPairedRequestPin(t *testing.T) {
	root := hostruntime.RecoveryRootDescriptor{Version: 1, Components: []hostruntime.RecoveryRootComponent{{Path: "/data/fixture"}}}
	profile := hostruntime.Profile{Workspace: "/data/fixture"}
	limits := hostruntime.FleetLimits{VCPUs: 4, DiskMiB: 4096}
	v := inventoryPreview{Version: 2, GenerationWorkspaceRole: hostruntime.RecoveryQualificationLane, NodeID: "node",
		OldGeneration: hostruntime.HostGeneration{Artifacts: &hostruntime.RuntimeArtifacts{Architecture: "amd64"}},
		Owners:        []hostruntime.RecoveryOwnerClaim{{OwnerOperationID: "a"}, {OwnerOperationID: "b"}}}
	want := hostruntime.RecoveryInventoryRequest{Version: 2, GenerationWorkspaceRole: hostruntime.RecoveryQualificationLane, NodeID: v.NodeID, Root: root, FleetProfile: profile, FleetLimits: limits, OldGeneration: v.OldGeneration, Owners: v.Owners}
	digest := FileSHA256(dvJSON(t, want))
	var pin pairedRequestPin
	for i := 1; i <= 3; i++ {
		q, ok := pin.compose(v, root, profile, limits)
		if !ok || pin.digest != digest || pin.walks != i || !reflect.DeepEqual(q, want) {
			t.Fatalf("wrong request or exact-byte digest on walk %d", i)
		}
		q.Owners[0].ProjectID = "changed"
		q.Root.Components[0].Path = "/changed"
		q.OldGeneration.Artifacts.Architecture = "changed"
	}
	if _, ok := pin.compose(v, root, profile, limits); ok {
		t.Fatal("extra walk accepted")
	}
	for name, mutate := range map[string]func(*hostruntime.RecoveryInventoryRequest){
		"role":       func(q *hostruntime.RecoveryInventoryRequest) { q.GenerationWorkspaceRole = "fleet_base" },
		"version":    func(q *hostruntime.RecoveryInventoryRequest) { q.Version = 3 },
		"order":      func(q *hostruntime.RecoveryInventoryRequest) { slices.Reverse(q.Owners) },
		"duplicate":  func(q *hostruntime.RecoveryInventoryRequest) { q.Owners[1] = q.Owners[0] },
		"lossy":      func(q *hostruntime.RecoveryInventoryRequest) { q.NodeID = "\xff" },
		"oversize":   func(q *hostruntime.RecoveryInventoryRequest) { q.FleetProfile.Workspace = strings.Repeat("x", 4<<20) },
		"capacity":   func(q *hostruntime.RecoveryInventoryRequest) { q.FleetLimits.DiskMiB++ },
		"root":       func(q *hostruntime.RecoveryInventoryRequest) { q.Root.Components[0].Identity.Inode++ },
		"profile":    func(q *hostruntime.RecoveryInventoryRequest) { q.FleetProfile.Workspace = "/other" },
		"generation": func(q *hostruntime.RecoveryInventoryRequest) { q.OldGeneration.Kernel = "other" },
		"project":    func(q *hostruntime.RecoveryInventoryRequest) { q.Owners[1].ProjectID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := strictRequest(t, want)
			mutate(&changed)
			scope := inventoryPreview{Version: changed.Version, GenerationWorkspaceRole: changed.GenerationWorkspaceRole, NodeID: changed.NodeID, OldGeneration: changed.OldGeneration, Owners: changed.Owners}
			start := pairedRequestPin{digest: digest, walks: 2}
			switch name {
			case "role", "version", "order", "duplicate", "lossy", "oversize":
				start = pairedRequestPin{}
			}
			current := start
			got, ok := current.compose(scope, changed.Root, changed.FleetProfile, changed.FleetLimits)
			if ok || current != start || !reflect.DeepEqual(got, hostruntime.RecoveryInventoryRequest{}) {
				t.Fatal("invalid or changed request accepted or retained")
			}
		})
	}
}
