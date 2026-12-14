package hostruntime

import (
	"slices"
	"strings"
	"testing"
)

func qualificationGraphRecords(g *RecoveryGraph, id string) []RecoveryGraphNode {
	for i, name := range qualificationDirectoryNames {
		g.QualificationDirectories = append(g.QualificationDirectories, RecoveryRootComponent{Path: g.FleetProfile.Workspace + "/" + name, Identity: ObjectIdentity{1, uint64(100 + i)}, Mode: 0700})
	}
	g.NetworkDirectory = &RecoveryRootComponent{Path: g.FleetProfile.Workspace + "/persistent-network", Identity: ObjectIdentity{1, 105}, Mode: 0700}
	op, pool := "qualification/operations/"+id+".", "persistent-network/"+id+"."
	var records []RecoveryGraphNode
	for i, name := range []string{op + "receipt.json", op + "intent.json", pool + "intent.json", pool + "active.json", pool + "released.json"} {
		n := RecoveryGraphNode{Kind: "qualification-network", Path: name, Identity: ObjectIdentity{1, uint64(106 + i)}, Mode: 0600, Links: 1, Size: 400, ContentSHA256: strings.Repeat("d", 64)}
		if strings.HasPrefix(name, op) {
			n.Kind = "qualification"
		}
		records = append(records, n)
	}
	return records
}

func TestRecoveryQualificationPoolNonselectedContext(t *testing.T) {
	for _, bad := range []string{"valid", "tenant_owner", "unknown_phase", "wrong_directory", "missing_qualification", "missing_pool"} {
		t.Run(bad, func(t *testing.T) {
			g, c, _ := rebootFixture()
			records := qualificationGraphRecords(&g, strings.Repeat("8", 32))
			node := records[4]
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
			g.Nodes = append(g.Nodes, records[0], node)
			sortRecoveryGraph(&g)
			c.Registration.GraphSHA256 = g.SHA256()
			if c.Registration.ValidFor(g) != (bad == "valid") {
				t.Fatal("incorrect context binding", bad)
			}
		})
	}
}

// The Linux inventory refuses a qualification claim whose operation ID is
// also a tenant route. The portable graph must preserve that exclusion even
// when the tenant's route already has a retired copy.
func TestRecoveryQualificationPoolRejectsTenantCollision(t *testing.T) {
	for _, state := range []string{"T0", "T1", "T2"} {
		t.Run(state, func(t *testing.T) {
			g, _, op := retiredRouteGraph(t, state)
			owner := g.Owners[0].OwnerOperationID
			restrictedGraphOwner(t, &g, owner)
			other := strings.Repeat("8", 32)
			for _, id := range []string{other, owner, op} {
				test := g
				records := qualificationGraphRecords(&test, id)
				test.Nodes = append(slices.Clone(g.Nodes), records...)
				sortRecoveryGraph(&test)
				if test.Valid() != (id == other) {
					t.Errorf("unexpected qualification pool verdict for %s", id)
				}
			}
		})
	}
}

// A prune removes the qualification intent first and the released claim
// last. The graph must preserve that ordering even after re-encoding.
func TestRecoveryQualificationPoolClosure(t *testing.T) {
	for _, name := range []string{
		"complete", "lone receipt and release", "missing receipt", "foreign receipt", "missing release",
		"missing active", "missing intent", "changed release", "changed size", "wrong group", "wrong owner",
		"wrong mode", "empty", "oversize",
	} {
		t.Run(name, func(t *testing.T) {
			g, c, _ := rebootFixture()
			id := strings.Repeat("8", 32)
			records := qualificationGraphRecords(&g, id)
			release := &records[4]
			switch name {
			case "lone receipt and release":
				records = slices.Delete(records, 1, 4)
			case "missing receipt":
				records = records[1:]
			case "foreign receipt":
				for i := range records[:2] {
					records[i].Path = strings.Replace(records[i].Path, id, strings.Repeat("7", 32), 1)
				}
			case "missing release":
				records = records[:4]
			case "missing active":
				records = slices.Delete(records, 3, 4)
			case "missing intent":
				records = slices.Delete(records, 2, 3)
			case "changed release":
				release.ContentSHA256 = strings.Repeat("e", 64)
			case "changed size":
				release.Size++
			case "wrong group":
				release.GID++
			case "wrong owner":
				release.UID++
			case "wrong mode":
				release.Mode = 0644
			case "empty":
				release.Size = 0
			case "oversize":
				release.Size = 65537
			}
			g.Nodes = append(g.Nodes, records...)
			sortRecoveryGraph(&g)
			c.Registration.GraphSHA256 = rebootHash("graph", g)
			want := name == "complete" || name == "lone receipt and release"
			if g.Valid() != want || c.Registration.ValidFor(g) != want {
				t.Fatal("unexpected graph or registration verdict")
			}
		})
	}
}
