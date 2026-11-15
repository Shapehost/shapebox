package hostruntime

import (
	"sort"
	"strings"
	"testing"
)

func contextGraph(t *testing.T) RecoveryGraph {
	g, _ := capturedLaneGraph(t)
	owner := g.Owners[0]
	op := owner.OwnerOperationID
	c := RecoveryRuntimeContext{OwnerOperationID: op, OperationID: op, PreparedSHA256: strings.Repeat("2", 64), LaunchedSHA256: strings.Repeat("3", 64)}
	for i, suffix := range []string{"", "/dev", "/dev/net", "/run"} {
		c.Directories = append(c.Directories, RecoveryRootComponent{Path: g.FleetProfile.Workspace + "/" + c.jail() + suffix, Identity: ObjectIdentity{g.FleetDirectory.Identity.Device, uint64(2000 + i)}, UID: owner.RuntimeUID, GID: owner.RuntimeGID, Mode: 0700})
	}
	c.Objects = []RecoverySpecialObject{{Path: c.jail() + "/dev/userfaultfd", Type: "character_device", Identity: ObjectIdentity{g.FleetDirectory.Identity.Device, 3000}, UID: owner.RuntimeUID, GID: owner.RuntimeGID, Mode: 0600, Links: 1, DeviceMajor: 10, DeviceMinor: 257, Mapping: "observed_dynamic_minor_unverified"}}
	for i, suffix := range []string{".prepared.json", ".launched.json"} {
		hash := c.PreparedSHA256
		if i == 1 {
			hash = c.LaunchedSHA256
		}
		g.Nodes = append(g.Nodes, RecoveryGraphNode{Kind: "ownership", OwnerOperationID: op, Path: "fleet/" + op + "/persistent-ownership/" + op + suffix, Identity: ObjectIdentity{g.FleetDirectory.Identity.Device, uint64(4000 + i)}, Mode: 0600, Links: 1, Size: 200, ContentSHA256: hash})
	}
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].key() < g.Nodes[j].key() })
	g.RuntimeContexts = []RecoveryRuntimeContext{c}
	return g
}
func TestRebootNonregularContextGraphBinding(t *testing.T) {
	g := contextGraph(t)
	if !g.Valid() {
		t.Fatal("valid observed context")
	}
	before := g.SHA256()
	g.RuntimeContexts[0].Objects[0].Identity.Inode++
	if !g.Valid() || g.SHA256() == before {
		t.Fatal("metadata identity not hashed")
	}
}
func TestRebootNonregularContextRejectsForeignMetadata(t *testing.T) {
	cases := map[string]func(*RecoveryGraph){
		"owner": func(g *RecoveryGraph) { g.RuntimeContexts[0].OwnerOperationID = strings.Repeat("9", 32) }, "runtime": func(g *RecoveryGraph) { g.RuntimeContexts[0].OperationID = strings.Repeat("9", 32) }, "proof": func(g *RecoveryGraph) { g.RuntimeContexts[0].PreparedSHA256 = strings.Repeat("9", 64) }, "jail": func(g *RecoveryGraph) { g.RuntimeContexts[0].Directories[0].Path += "-foreign" }, "directory alias": func(g *RecoveryGraph) { g.RuntimeContexts[0].Directories[0].Identity = g.FleetDirectory.Identity }, "object alias": func(g *RecoveryGraph) { g.RuntimeContexts[0].Objects[0].Identity = g.Nodes[0].Identity }, "path": func(g *RecoveryGraph) { g.RuntimeContexts[0].Objects[0].Path += "-unknown" }, "type": func(g *RecoveryGraph) { g.RuntimeContexts[0].Objects[0].Type = "block_device" }, "mode": func(g *RecoveryGraph) { g.RuntimeContexts[0].Objects[0].Mode = 0666 }, "uid": func(g *RecoveryGraph) { g.RuntimeContexts[0].Objects[0].UID++ }, "gid": func(g *RecoveryGraph) { g.RuntimeContexts[0].Objects[0].GID++ }, "major": func(g *RecoveryGraph) { g.RuntimeContexts[0].Objects[0].DeviceMajor = 1 }, "dynamic inferred": func(g *RecoveryGraph) { g.RuntimeContexts[0].Objects[0].Mapping = "linux_fixed" }, "hardlink": func(g *RecoveryGraph) { g.RuntimeContexts[0].Objects[0].Links = 2 }, "fixed device wrong minor": func(g *RecoveryGraph) {
			o := &g.RuntimeContexts[0].Objects[0]
			o.Path = strings.Replace(o.Path, "userfaultfd", "kvm", 1)
			o.Mapping = "linux_fixed"
		}}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			g := contextGraph(t)
			mutate(&g)
			if g.Valid() {
				t.Fatal("accepted foreign context")
			}
		})
	}
}
