package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"
)

func rebootFixture() (RecoveryGraph, RebootRetirementCommand, RebootRetirementResult) {
	artifact := Artifact{Path: "/images/image", SHA256: strings.Repeat("b", 64)}
	base := Profile{Version: 1, Workspace: "/retained/root", UID: 61001, GID: 61001, Firecracker: artifact, Jailer: artifact, Kernel: artifact, RootFS: artifact, DataDisk: artifact}
	old, _ := fixedGeneration(context.Background(), base)
	current := old
	current.BootID = "11234567-89ab-cdef-0123-456789abcdef"
	current.WorkspaceInode = 9
	root := RecoveryRootDescriptor{Version: 1, AllowedParent: RecoveryRootComponent{Path: "/retained", Identity: ObjectIdentity{1, 1}, Mode: 0700}, Components: []RecoveryRootComponent{{Path: "/retained/root", Identity: ObjectIdentity{1, 2}, Mode: 0700}}, FilesystemType: 3}
	graph := RecoveryGraph{Version: 1, RootDescriptorSHA256: root.SHA256(), OldProfileSHA256: old.ProfileSHA256, Nodes: []RecoveryGraphNode{{Kind: "ownership", OwnerOperationID: strings.Repeat("a", 32), Path: "fleet/" + strings.Repeat("a", 32) + "/ownership/record.json", Identity: ObjectIdentity{1, 3}, Mode: 0600, Links: 1, Size: 20, ContentSHA256: strings.Repeat("a", 64)}}, Edges: []RecoveryGraphEdge{}}
	graph.FleetDirectory = RecoveryRootComponent{Path: base.Workspace + "/fleet", Identity: ObjectIdentity{1, 40}, Mode: 0700}
	graph.FleetProfile = base
	graph.FleetLimits = FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 8192}
	derived := base
	derived.Workspace = base.Workspace + "/fleet/" + strings.Repeat("a", 32)
	derived.UID = 65536
	derived.GID = 65536
	derived.PersistentNetworkMode = "isolated_no_nic"
	graph.Owners = []RecoveryOwnerProfile{{Directory: RecoveryRootComponent{Path: base.Workspace + "/fleet/" + strings.Repeat("a", 32), Identity: ObjectIdentity{1, 41}, Mode: 0700}, ProjectID: strings.Repeat("d", 32), MachineID: strings.Repeat("f", 32), OwnerOperationID: strings.Repeat("a", 32), RuntimeUID: 65536, RuntimeGID: 65536, NetworkMode: "isolated_no_nic", ProfileSHA256: profileHash(derived), RouteSHA256: strings.Repeat("a", 64)}}
	graph.Nodes = append([]RecoveryGraphNode{{Kind: "fleet", OwnerOperationID: strings.Repeat("a", 32), Path: "fleet/" + strings.Repeat("a", 32) + ".json", Identity: ObjectIdentity{1, 4}, Mode: 0600, Links: 1, Size: 20, ContentSHA256: strings.Repeat("a", 64)}}, graph.Nodes...)
	graph.Nodes[0].Route = &RecoveryFleetRoute{Version: 1, Owner: graph.Owners[0].OwnerOperationID, OperationID: graph.Owners[0].OwnerOperationID, CommandSHA256: strings.Repeat("a", 64), ProfileSHA256: graph.OldProfileSHA256, RuntimeUID: 65536, RuntimeGID: 65536, NetworkMode: "isolated_no_nic"}
	at := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	registration := RecoveryRootRegistration{Version: 1, RegistrationID: strings.Repeat("b", 32), NodeID: strings.Repeat("c", 32), OldGeneration: old, CurrentGeneration: current, OldGenerationSHA256: old.hash(), CurrentGenerationSHA256: current.hash(), Root: root, RootDescriptorSHA256: root.SHA256(), GraphSHA256: graph.SHA256(), IssuedAt: at, ExpiresAt: at.Add(time.Minute)}
	command := RebootRetirementCommand{ProjectID: strings.Repeat("d", 32), SelectedOwnerIDs: []string{strings.Repeat("a", 32)}, SelectedOperationIDs: []string{strings.Repeat("a", 32)}, Version: 1, OperationID: strings.Repeat("e", 32), MachineID: strings.Repeat("f", 32), Registration: registration, RegistrationSHA256: registration.SHA256(), FenceEpoch: 1, FenceSHA256: strings.Repeat("b", 64), IssuedAt: at, ProcessStateLossAcknowledged: true}
	result := RebootRetirementResult{Version: 1, CommandSHA256: command.SHA256For(graph), RetirementJournalSHA256: command.RetirementJournalSHA256For(graph), CurrentGeneration: current, TerminationBasis: "authenticated_same_node_boot_transition", ProcessStateLost: true, CompletedAt: at.Add(time.Second)}
	return graph, command, result
}
func TestRebootRetirementCanonicalRoundTrip(t *testing.T) {
	g, c, r := rebootFixture()
	if !g.Valid() || !c.ValidFor(g) || !r.ValidFor(c, g) {
		t.Fatal("invalid fixture")
	}
	raw, _ := json.Marshal(g)
	decoded, e := DecodeRecoveryGraph(bytes.NewReader(raw))
	if e != nil || decoded.SHA256() != g.SHA256() {
		t.Fatal(e)
	}
	var copyCommand RebootRetirementCommand
	raw, _ = json.Marshal(c)
	if e = json.Unmarshal(raw, &copyCommand); e != nil || copyCommand.SHA256For(decoded) != c.SHA256For(g) {
		t.Fatal(e)
	}
	// Signing/envelope timestamps do not feed back into the root/graph digest.
	changed := c.Registration
	changed.ExpiresAt = changed.ExpiresAt.Add(time.Second)
	if changed.SHA256() == c.Registration.SHA256() || changed.Root.SHA256() != g.RootDescriptorSHA256 || !changed.ValidFor(g) {
		t.Fatal("hash dependency cycle")
	}
	if rebootHash("graph", g) == rebootHash("root", g) {
		t.Fatal("missing domain separation")
	}
}
func TestRebootGraphRefusesMalformedInventory(t *testing.T) {
	cases := map[string]func(*RecoveryGraph){
		"route owner":        func(g *RecoveryGraph) { g.Nodes[0].Route.Owner = strings.Repeat("b", 32) },
		"route path":         func(g *RecoveryGraph) { g.Nodes[0].Route.OperationID = strings.Repeat("9", 32) },
		"route base profile": func(g *RecoveryGraph) { g.Nodes[0].Route.ProfileSHA256 = g.Owners[0].ProfileSHA256 },
		"route uid":          func(g *RecoveryGraph) { g.Nodes[0].Route.RuntimeUID++ },
		"traversal":          func(g *RecoveryGraph) { g.Nodes[0].Path = "../foreign" },
		"noncanonical path":  func(g *RecoveryGraph) { g.Nodes[0].Path = "a/../record" },
		"unknown kind":       func(g *RecoveryGraph) { g.Nodes[0].Kind = "other" },
		"hard link":          func(g *RecoveryGraph) { g.Nodes[0].Links = 2 },
		"writable":           func(g *RecoveryGraph) { g.Nodes[0].Mode = 0666 },
		"missing digest":     func(g *RecoveryGraph) { g.Nodes[0].ContentSHA256 = "" },
		"duplicate":          func(g *RecoveryGraph) { g.Nodes = append(g.Nodes, g.Nodes[0]) },
		"inode alias": func(g *RecoveryGraph) {
			n := g.Nodes[0]
			n.Path = "ownership/second.json"
			g.Nodes = append(g.Nodes, n)
		},
		"dangling edge": func(g *RecoveryGraph) {
			g.Edges = []RecoveryGraphEdge{{Kind: "backing", From: g.Nodes[0].Path, To: "missing"}}
		},
		"missing manifest": func(g *RecoveryGraph) { g.Nodes[0].Kind = "manifest" },
		"node bound":       func(g *RecoveryGraph) { g.Nodes = make([]RecoveryGraphNode, MaxRebootGraphNodes+1) },
		"edge bound":       func(g *RecoveryGraph) { g.Edges = make([]RecoveryGraphEdge, MaxRebootGraphEdges+1) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			g, _, _ := rebootFixture()
			change(&g)
			if g.Valid() || g.SHA256() != "" {
				t.Fatal("accepted invalid inventory")
			}
		})
	}
}
func TestRebootRegistrationRejectsChangedAuthority(t *testing.T) {
	cases := map[string]func(*RebootRetirementCommand){
		"same boot": func(c *RebootRetirementCommand) {
			c.Registration.CurrentGeneration.BootID = c.Registration.OldGeneration.BootID
			c.Registration.CurrentGenerationSHA256 = c.Registration.CurrentGeneration.hash()
		},
		"different host": func(c *RebootRetirementCommand) {
			c.Registration.CurrentGeneration.MachineIDHash = strings.Repeat("e", 64)
			c.Registration.CurrentGenerationSHA256 = c.Registration.CurrentGeneration.hash()
		},
		"root inode":             func(c *RebootRetirementCommand) { c.Registration.Root.Components[0].Identity.Inode++ },
		"mount":                  func(c *RebootRetirementCommand) { c.Registration.Root.Components[0].Identity.Device++ },
		"ancestor skip":          func(c *RebootRetirementCommand) { c.Registration.Root.Components[0].Path = "/retained/skipped/root" },
		"writable ancestor":      func(c *RebootRetirementCommand) { c.Registration.Root.AllowedParent.Mode = 0777 },
		"expired command":        func(c *RebootRetirementCommand) { c.IssuedAt = c.Registration.ExpiresAt },
		"unbounded registration": func(c *RebootRetirementCommand) { c.Registration.ExpiresAt = c.Registration.IssuedAt.Add(time.Hour) },
		"no acknowledgment":      func(c *RebootRetirementCommand) { c.ProcessStateLossAcknowledged = false },
		"missing fence":          func(c *RebootRetirementCommand) { c.FenceSHA256 = "" },
		"reused operation":       func(c *RebootRetirementCommand) { c.OperationID = strings.Repeat("a", 32) },
		"graph substitution":     func(c *RebootRetirementCommand) { c.Registration.GraphSHA256 = strings.Repeat("f", 64) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			g, c, r := rebootFixture()
			change(&c)
			if c.ValidFor(g) || c.SHA256For(g) != "" || r.ValidFor(c, g) {
				t.Fatal("accepted changed authority")
			}
		})
	}
}
func TestRebootResultCannotInventTermination(t *testing.T) {
	for _, change := range []func(*RebootRetirementResult){func(r *RebootRetirementResult) { r.TerminationBasis = "pid_absent" }, func(r *RebootRetirementResult) { r.ProcessStateLost = false }, func(r *RebootRetirementResult) { r.CurrentGeneration.BootID = "21234567-89ab-cdef-0123-456789abcdef" }, func(r *RebootRetirementResult) { r.CompletedAt = r.CompletedAt.Add(time.Hour) }, func(r *RebootRetirementResult) { r.CommandSHA256 = strings.Repeat("d", 64) }} {
		g, c, r := rebootFixture()
		change(&r)
		if r.ValidFor(c, g) {
			t.Fatal("accepted false termination")
		}
	}
}
func TestRebootGraphDecoderBoundsAndCanonicalBytes(t *testing.T) {
	g, _, _ := rebootFixture()
	raw, _ := json.Marshal(g)
	for _, bad := range [][]byte{append(append([]byte{}, raw...), '\n'), []byte(strings.Replace(string(raw), `"version":1`, `"version":1,"version":1`, 1)), []byte(strings.Replace(string(raw), `"version":1`, `"version":1,"unknown":1`, 1)), bytes.Repeat([]byte{' '}, MaxRebootContractBytes+1)} {
		if _, e := DecodeRecoveryGraph(bytes.NewReader(bad)); e == nil {
			t.Fatal("accepted noncanonical/bounded input")
		}
	}
}

func TestRebootManifestUsesExistingCheckpointValidation(t *testing.T) {
	g, c, _ := rebootFixture()
	_, m, _ := checkpointCommandFixture()
	m.Source.ProfileSHA256 = g.Owners[0].ProfileSHA256
	m.Source.NodeID = "lab-node"
	m.Source.ProjectID = c.ProjectID
	m.Source.MachineID = c.MachineID
	m.Compatibility.HostBootID = c.Registration.OldGeneration.BootID
	g.Nodes[1].Kind = "manifest"
	g.Nodes[1].Manifest = &m
	c.Registration.NodeID = m.Source.NodeID
	c.Registration.GraphSHA256 = g.SHA256()
	c.RegistrationSHA256 = c.Registration.SHA256()
	if !c.ValidFor(g) {
		t.Fatal("existing valid manifest refused")
	}
	m.Source.MachineID = strings.Repeat("1", 32)
	c.Registration.GraphSHA256 = g.SHA256()
	c.RegistrationSHA256 = c.Registration.SHA256()
	if c.ValidFor(g) {
		t.Fatal("foreign machine accepted")
	}
	m.Source.MachineID = c.MachineID
	m.Source.NodeID = "foreign"
	c.Registration.GraphSHA256 = g.SHA256()
	c.RegistrationSHA256 = c.Registration.SHA256()
	if c.ValidFor(g) {
		t.Fatal("foreign node accepted")
	}
}

func TestRebootPathRejectsUTF8HashAliases(t *testing.T) {
	_, command, _ := rebootFixture()
	command.Registration.CurrentGeneration.Kernel = string([]byte{0xff})
	command.Registration.CurrentGenerationSHA256 = command.Registration.CurrentGeneration.hash()
	if command.Registration.SHA256() != "" {
		t.Fatal("hashed invalid generation UTF8")
	}

	invalid := "record-" + string([]byte{0xff})
	replacement := "record-\ufffd"
	a, _ := json.Marshal(invalid)
	b, _ := json.Marshal(replacement)
	if !bytes.Equal(a, b) {
		t.Fatal("fixture no longer demonstrates JSON replacement")
	}
	for _, p := range []string{invalid, "/retained/" + invalid} {
		if rebootPath(p, strings.HasPrefix(p, "/")) {
			t.Fatal("accepted UTF8 alias")
		}
	}
	g, _, _ := rebootFixture()
	g.Nodes[0].Path = invalid
	if g.SHA256() != "" {
		t.Fatal("hashed invalid UTF8")
	}
}

func TestRebootGraphBindsMultipleDerivedFleetOwners(t *testing.T) {
	g, c, _ := rebootFixture()
	second := g.Owners[0]
	second.OwnerOperationID = strings.Repeat("b", 32)
	second.Directory.Path = g.FleetDirectory.Path + "/" + second.OwnerOperationID
	second.Directory.Identity.Inode = 42
	second.RuntimeUID++
	second.RuntimeGID++
	second.RouteSHA256 = strings.Repeat("d", 64)
	p := g.FleetProfile
	p.Workspace += "/fleet/" + second.OwnerOperationID
	p.UID = second.RuntimeUID
	p.GID = second.RuntimeGID
	p.PersistentNetworkMode = second.NetworkMode
	second.ProfileSHA256 = profileHash(p)
	g.Owners = append(g.Owners, second)
	route := g.Nodes[0]
	route.OwnerOperationID = second.OwnerOperationID
	route.Path = "fleet/" + second.OwnerOperationID + ".json"
	route.Identity.Inode = 5
	route.ContentSHA256 = second.RouteSHA256
	copiedRoute := *route.Route
	route.Route = &copiedRoute
	route.Route.Owner = second.OwnerOperationID
	route.Route.OperationID = second.OwnerOperationID
	route.Route.RuntimeUID = second.RuntimeUID
	route.Route.RuntimeGID = second.RuntimeGID
	g.Nodes = append(g.Nodes, route)
	for i, owner := range g.Owners {
		_, m, _ := checkpointCommandFixture()
		m.Source.ProfileSHA256 = owner.ProfileSHA256
		m.Source.DiskOwnerOperationID = owner.OwnerOperationID
		m.Source.NodeID = c.Registration.NodeID
		m.Source.ProjectID = c.ProjectID
		m.Source.MachineID = c.MachineID
		m.Compatibility.HostBootID = c.Registration.OldGeneration.BootID
		g.Nodes = append(g.Nodes, RecoveryGraphNode{Kind: "manifest", OwnerOperationID: owner.OwnerOperationID, Path: "fleet/" + owner.OwnerOperationID + "/checkpoint-artifacts/manifest.json", Identity: ObjectIdentity{1, uint64(10 + i)}, Mode: 0600, Links: 1, Size: 4096, ContentSHA256: strings.Repeat("f", 64), Manifest: &m})
	}
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].key() < g.Nodes[j].key() })
	c.Registration.GraphSHA256 = g.SHA256()
	c.RegistrationSHA256 = c.Registration.SHA256()
	c.SelectedOwnerIDs = append(c.SelectedOwnerIDs, second.OwnerOperationID)
	c.SelectedOperationIDs = append(c.SelectedOperationIDs, second.OwnerOperationID)
	if g.Owners[0].ProfileSHA256 == g.Owners[1].ProfileSHA256 || !c.ValidFor(g) {
		t.Fatal("actual derived owner profiles refused")
	}
	raw, _ := json.Marshal(g)
	round, e := DecodeRecoveryGraph(bytes.NewReader(raw))
	if e != nil || round.SHA256() != g.SHA256() {
		t.Fatal(e)
	}
	for i := range g.Nodes {
		if g.Nodes[i].Manifest != nil && g.Nodes[i].OwnerOperationID == second.OwnerOperationID {
			g.Nodes[i].Manifest.Source.ProfileSHA256 = g.Owners[0].ProfileSHA256
		}
	}
	if g.Valid() {
		t.Fatal("cross-owner profile accepted")
	}
}

func TestRebootFullFleetInventorySelectedMachineAndRoutes(t *testing.T) {
	g, c, _ := rebootFixture()
	// A peer belongs to a different project/machine in the same registered fleet.
	peer := g.Owners[0]
	peer.OwnerOperationID = strings.Repeat("b", 32)
	peer.Directory.Path = g.FleetDirectory.Path + "/" + peer.OwnerOperationID
	peer.Directory.Identity.Inode = 42
	peer.ProjectID = strings.Repeat("1", 32)
	peer.MachineID = strings.Repeat("2", 32)
	peer.RuntimeUID++
	peer.RuntimeGID++
	peer.RouteSHA256 = strings.Repeat("d", 64)
	p := g.FleetProfile
	p.Workspace += "/fleet/" + peer.OwnerOperationID
	p.UID = peer.RuntimeUID
	p.GID = peer.RuntimeGID
	p.PersistentNetworkMode = peer.NetworkMode
	peer.ProfileSHA256 = profileHash(p)
	g.Owners = append(g.Owners, peer)
	peerRoute := g.Nodes[0]
	route := *peerRoute.Route
	peerRoute.Route = &route
	route.Owner = peer.OwnerOperationID
	route.OperationID = peer.OwnerOperationID
	route.RuntimeUID = peer.RuntimeUID
	route.RuntimeGID = peer.RuntimeGID
	peerRoute.OwnerOperationID = peer.OwnerOperationID
	peerRoute.Path = "fleet/" + peer.OwnerOperationID + ".json"
	peerRoute.Identity.Inode = 20
	peerRoute.ContentSHA256 = peer.RouteSHA256
	g.Nodes = append(g.Nodes, peerRoute)
	_, manifest, _ := checkpointCommandFixture()
	manifest.Source.DiskOwnerOperationID = peer.OwnerOperationID
	manifest.Source.ProfileSHA256 = peer.ProfileSHA256
	manifest.Source.ProjectID = peer.ProjectID
	manifest.Source.MachineID = peer.MachineID
	manifest.Source.NodeID = c.Registration.NodeID
	manifest.Compatibility.HostBootID = c.Registration.OldGeneration.BootID
	g.Nodes = append(g.Nodes, RecoveryGraphNode{Kind: "manifest", OwnerOperationID: peer.OwnerOperationID, Path: "fleet/" + peer.OwnerOperationID + "/checkpoint-artifacts/manifest.json", Identity: ObjectIdentity{1, 21}, Mode: 0600, Links: 1, Size: 4096, ContentSHA256: strings.Repeat("f", 64), Manifest: &manifest})
	// Restart and warm-resume route operations preserve the original disk owner.
	for i, id := range []string{strings.Repeat("8", 32), strings.Repeat("9", 32)} {
		node := g.Nodes[0]
		copyRoute := *node.Route
		node.Route = &copyRoute
		copyRoute.OperationID = id
		if i == 1 {
			copyRoute.RestoreManifestSHA256 = strings.Repeat("7", 64)
		}
		node.Path = "fleet/" + id + ".json"
		node.Identity.Inode = uint64(30 + i)
		node.ContentSHA256 = strings.Repeat("6", 64)
		g.Nodes = append(g.Nodes, node)
		c.SelectedOperationIDs = append(c.SelectedOperationIDs, id)
	}
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].key() < g.Nodes[j].key() })
	sort.Strings(c.SelectedOperationIDs)
	c.Registration.GraphSHA256 = g.SHA256()
	c.RegistrationSHA256 = c.Registration.SHA256()
	if !c.ValidFor(g) {
		t.Fatal("complete fleet with peer and multiple routes refused")
	}
	// A genuine peer operation cannot supply a selected owner's pool record.
	mixed := g
	mixed.Owners = append([]RecoveryOwnerProfile(nil), g.Owners...)
	mixed.Nodes = append([]RecoveryGraphNode(nil), g.Nodes...)
	restrictedGraphOwner(t, &mixed, c.SelectedOwnerIDs[0])
	mixed.NetworkDirectory = &RecoveryRootComponent{Path: g.FleetProfile.Workspace + "/persistent-network", Identity: ObjectIdentity{1, 80}, Mode: 0700}
	mixed.Nodes = append(mixed.Nodes, RecoveryGraphNode{
		Kind: "network", OwnerOperationID: c.SelectedOwnerIDs[0], Path: "persistent-network/" + peer.OwnerOperationID + ".staged.json",
		Identity: ObjectIdentity{1, 81}, Mode: 0600, Links: 1, Size: 10, ContentSHA256: strings.Repeat("c", 64),
	})
	sortRecoveryGraph(&mixed)
	if mixed.Valid() {
		t.Fatal("foreign network allocation accepted")
	}
	before := g.SHA256()
	omitted := c
	omitted.SelectedOperationIDs = append([]string{}, c.SelectedOperationIDs[1:]...)
	if omitted.ValidFor(g) {
		t.Fatal("omitted selected route accepted")
	}
	foreign := c
	foreign.SelectedOwnerIDs = append(append([]string{}, c.SelectedOwnerIDs...), peer.OwnerOperationID)
	if foreign.ValidFor(g) {
		t.Fatal("foreign selected owner accepted")
	}
	foreign = c
	foreign.SelectedOperationIDs = append(append([]string{}, c.SelectedOperationIDs...), peer.OwnerOperationID)
	if foreign.ValidFor(g) {
		t.Fatal("foreign selected route accepted")
	}
	if g.SHA256() != before {
		t.Fatal("selection mutated unrelated inventory")
	}
	// When the second owner is another ancestor of the target machine it cannot
	// be omitted merely because the first owner's route closure is complete.
	g.Owners[1].ProjectID = c.ProjectID
	g.Owners[1].MachineID = c.MachineID
	manifest.Source.ProjectID = c.ProjectID
	manifest.Source.MachineID = c.MachineID
	c.Registration.GraphSHA256 = g.SHA256()
	c.RegistrationSHA256 = c.Registration.SHA256()
	if !g.Valid() || c.ValidFor(g) {
		t.Fatal("matching ancestor omission not refused")
	}
	c.SelectedOwnerIDs = append(c.SelectedOwnerIDs, peer.OwnerOperationID)
	c.SelectedOperationIDs = append(c.SelectedOperationIDs, peer.OwnerOperationID)
	sort.Strings(c.SelectedOperationIDs)
	if !c.ValidFor(g) {
		t.Fatal("full matching owner closure refused")
	}
}

func TestRebootDirectoryAncestryIdentityBinding(t *testing.T) {
	for name, change := range map[string]func(*RecoveryGraph){
		"ownerinode": func(g *RecoveryGraph) { g.Owners[0].Directory.Identity.Inode++ },
		"fleetinode": func(g *RecoveryGraph) { g.FleetDirectory.Identity.Inode++ },
	} {
		t.Run(name, func(t *testing.T) {
			g, c, _ := rebootFixture()
			before := g.SHA256()
			change(&g)
			if g.SHA256() == before || c.ValidFor(g) {
				t.Fatal("directory replacement preserved authority")
			}
		})
	}
	for name, change := range map[string]func(*RecoveryGraph){
		"wrongpath":  func(g *RecoveryGraph) { g.Owners[0].Directory.Path += "/extra" },
		"mount":      func(g *RecoveryGraph) { g.Owners[0].Directory.Identity.Device++ },
		"aliasfleet": func(g *RecoveryGraph) { g.Owners[0].Directory.Identity = g.FleetDirectory.Identity },
		"aliasroot":  func(g *RecoveryGraph) { g.Owners[0].Directory.Identity = ObjectIdentity{1, 2} },
		"foreignuid": func(g *RecoveryGraph) { g.Owners[0].Directory.UID = 65536 },
		"writable":   func(g *RecoveryGraph) { g.FleetDirectory.Mode = 0777 },
	} {
		t.Run(name, func(t *testing.T) {
			g, c, _ := rebootFixture()
			change(&g)
			c.Registration.GraphSHA256 = g.SHA256()
			c.RegistrationSHA256 = c.Registration.SHA256()
			if c.ValidFor(g) {
				t.Fatal("invalid directory ancestry accepted")
			}
		})
	}
}

func TestRebootRetirementReceiptBindsJournalIntent(t *testing.T) {
	g, c, r := rebootFixture()
	if !r.ValidFor(c, g) {
		t.Fatal("fixture")
	}
	r.RetirementJournalSHA256 = strings.Repeat("c", 64)
	if r.ValidFor(c, g) {
		t.Fatal("unbound journal accepted")
	}
}

func TestRebootGraphRejectsMixedDeviceRecords(t *testing.T) {
	base, _, _ := rebootFixture()
	lane, _ := capturedLaneGraph(t)
	for _, g := range []RecoveryGraph{base, lane} {
		before := g.SHA256()
		if before == "" {
			t.Fatal("invalid inventory fixture")
		}
		for i := range g.Nodes {
			bad := g
			bad.Nodes = append([]RecoveryGraphNode(nil), g.Nodes...)
			bad.Nodes[i].Identity.Device++
			raw, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeRecoveryGraph(bytes.NewReader(raw)); err == nil || bad.SHA256() != "" {
				t.Errorf("v%d accepted a foreign device for %s", g.Version, bad.Nodes[i].Path)
			}
		}
		if g.SHA256() != before {
			t.Fatal("validation changed retained evidence")
		}
	}
}

func restrictedGraphOwner(t *testing.T, g *RecoveryGraph, id string) {
	t.Helper()
	for i, owner := range g.Owners {
		if owner.OwnerOperationID != id {
			continue
		}
		profile, ok := owner.derived(g.FleetProfile, g.FleetLimits)
		if !ok {
			t.Fatal("invalid original profile")
		}
		profile.PersistentNetworkMode = "restricted_ipv4_egress"
		g.Owners[i].NetworkMode = profile.PersistentNetworkMode
		g.Owners[i].ProfileSHA256 = profileHash(profile)
		for j, n := range g.Nodes {
			if n.Route != nil && n.Route.Owner == id {
				route := *n.Route
				route.NetworkMode = profile.PersistentNetworkMode
				g.Nodes[j].Route = &route
			}
		}
		if !g.Valid() {
			t.Fatal("invalid restricted fixture")
		}
		return
	}
	t.Fatal("missing owner")
}

func TestRebootNetworkRecordRequiresOwnerRoute(t *testing.T) {
	for _, state := range []string{"T0", "T1", "T2"} {
		t.Run(state, func(t *testing.T) {
			g, _, op := retiredRouteGraph(t, state)
			owner := g.Owners[0].OwnerOperationID
			g.NetworkDirectory = &RecoveryRootComponent{Path: g.FleetProfile.Workspace + "/persistent-network", Identity: ObjectIdentity{1, 80}, Mode: 0700}
			record := RecoveryGraphNode{Kind: "network", OwnerOperationID: owner, Identity: ObjectIdentity{1, 81}, Mode: 0600, Links: 1, Size: 10, ContentSHA256: strings.Repeat("c", 64)}
			tombstones := "fleet/" + owner + "/persistent-network-released/"
			record.Path = tombstones + op + ".json"
			noNIC := g
			noNIC.Nodes = append(append([]RecoveryGraphNode(nil), g.Nodes...), record)
			sortRecoveryGraph(&noNIC)
			if noNIC.Valid() {
				t.Error("network record accepted for isolated owner")
			}
			restrictedGraphOwner(t, &g, owner)
			paths := map[string]bool{
				"persistent-network/" + op + ".staged.json":                                         state == "T0",
				"persistent-network/" + op + ".activation-intent.json":                              state == "T0",
				tombstones + op + ".json":                                                           true,
				"persistent-network/" + op + ".unknown.json":                                        false,
				"persistent-network/" + strings.Repeat("6", 32) + ".active.json":                    false,
				tombstones + strings.Repeat("6", 32) + ".json":                                      false,
				"fleet/" + strings.Repeat("6", 32) + "/persistent-network-released/" + op + ".json": false,
			}
			for name, want := range paths {
				record.Path = name
				test := g
				test.Nodes = append(append([]RecoveryGraphNode(nil), g.Nodes...), record)
				sortRecoveryGraph(&test)
				if test.Valid() != want {
					t.Errorf("record %s: want valid=%v", name, want)
				}
			}
		})
	}
}

func TestRebootRetirementBindsLossToOneBoot(t *testing.T) {
	base, first, _ := rebootFixture()
	lane, second := capturedLaneGraph(t)
	for _, tc := range []struct {
		name    string
		graph   RecoveryGraph
		command RebootRetirementCommand
	}{{"fleet", base, first}, {"lane", lane, second}} {
		t.Run(tc.name, func(t *testing.T) {
			g, prior := tc.graph, tc.command
			receipt := RebootRetirementResult{
				Version: prior.Version, CommandSHA256: prior.SHA256For(g), RetirementJournalSHA256: prior.RetirementJournalSHA256For(g),
				CurrentGeneration: prior.Registration.CurrentGeneration, CompletedAt: prior.IssuedAt.Add(time.Second),
				TerminationBasis: "authenticated_same_node_boot_transition", ProcessStateLost: true,
			}
			if !receipt.ValidFor(prior, g) {
				t.Fatal("original loss evidence refused")
			}
			for _, step := range []struct {
				boot string
				want bool
			}{
				{prior.Registration.OldGeneration.BootID, false},
				{prior.Registration.CurrentGeneration.BootID, false},
				{"31234567-89ab-cdef-0123-456789abcdef", true},
			} {
				next := prior
				next.OperationID = strings.Repeat("9", 32)
				next.FenceEpoch++
				next.Predecessor = &RebootRetirementPredecessor{OperationID: prior.OperationID, CommandSHA256: receipt.CommandSHA256}
				next.Registration.RegistrationID = strings.Repeat("8", 32)
				next.Registration.CurrentGeneration.BootID = step.boot
				next.Registration.CurrentGenerationSHA256 = next.Registration.CurrentGeneration.hash()
				next.RegistrationSHA256 = next.Registration.SHA256()
				if next.Supersedes(prior, g) != step.want || receipt.ValidFor(next, g) || !receipt.ValidFor(prior, g) {
					t.Fatalf("incorrect supersession or loss attribution on boot %s", step.boot)
				}
			}
		})
	}
}
