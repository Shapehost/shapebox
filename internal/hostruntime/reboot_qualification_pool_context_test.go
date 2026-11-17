package hostruntime

import (
	"strings"
	"testing"
)

func TestRecoveryQualificationPoolNonselectedContext(t *testing.T) {
	for _, bad := range []string{"valid", "tenant_owner", "unknown_phase", "wrong_directory", "missing_qualification", "missing_pool"} {
		t.Run(bad, func(t *testing.T) {
			g, c, _ := rebootFixture()
			for i, name := range qualificationDirectoryNames {
				g.QualificationDirectories = append(g.QualificationDirectories, RecoveryRootComponent{Path: g.FleetProfile.Workspace + "/" + name, Identity: ObjectIdentity{1, uint64(100 + i)}, Mode: 0700})
			}
			g.NetworkDirectory = &RecoveryRootComponent{Path: g.FleetProfile.Workspace + "/persistent-network", Identity: ObjectIdentity{1, 105}, Mode: 0700}
			node := RecoveryGraphNode{Kind: "qualification-network", Path: "persistent-network/" + strings.Repeat("8", 32) + ".released.json", Identity: ObjectIdentity{1, 106}, Mode: 0600, Links: 1, Size: 400, ContentSHA256: strings.Repeat("d", 64)}
			switch bad {
			case "tenant_owner":
				node.OwnerOperationID = g.Owners[0].OwnerOperationID
			case "unknown_phase":
				node.Path = strings.Replace(node.Path, "released", "staged", 1)
			case "wrong_directory":
				node.Path = "qualification/" + strings.Repeat("8", 32) + ".released.json"
			case "missing_qualification":
				g.QualificationDirectories = nil
			case "missing_pool":
				g.NetworkDirectory = nil
			}
			g.Nodes = append(g.Nodes, node)
			c.Registration.GraphSHA256 = g.SHA256()
			if c.Registration.ValidFor(g) != (bad == "valid") {
				t.Fatal("incorrect context binding", bad)
			}
		})
	}
}
