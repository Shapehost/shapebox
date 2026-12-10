package hostruntime

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type capturedLane struct {
	FleetProfile             Profile        `json:"fleet_profile"`
	QualifiedGeneration      HostGeneration `json:"qualified_generation"`
	AcceptedGenerationSHA256 string         `json:"accepted_generation_sha256"`
	ObservedRootDevice       uint64         `json:"observed_root_device"`
	ObservedRootInode        uint64         `json:"observed_root_inode"`
	SourceEvidenceSHA256     string         `json:"source_evidence_sha256"`
}

func capturedLaneGraph(t *testing.T) (RecoveryGraph, RebootRetirementCommand) {
	t.Helper()
	raw, e := os.ReadFile("testdata/reboot-qualified-lane-442922.json")
	if e != nil {
		t.Fatal(e)
	}
	var fixture capturedLane
	if decode(raw, &fixture) != nil || fixture.QualifiedGeneration.hash() != fixture.AcceptedGenerationSHA256 {
		t.Fatal("captured accepted hash changed")
	}
	g, c, _ := rebootFixture()
	g.Version = 2
	g.GenerationWorkspaceRole = RecoveryQualificationLane
	// The lane was captured on lab02 before the on-host rename (rename slice
	// R8): its fleet profile names the pre-rename helper cgroup root, and the
	// qualified generation binds that profile's lane hash. The live helper
	// accepts only its own delegated root (a pre-rename install is torn down
	// and reinstalled, Q3), so the capture is translated here: the profile
	// takes the live root and the generation the lane hash of that profile.
	// Every other captured fact (identities, artifacts, boot, host) is used
	// as recorded, and the file itself is checked against its accepted hash
	// above.
	fixture.FleetProfile.CgroupRoot = DelegatedCgroupRoot
	fixture.QualifiedGeneration.ProfileSHA256 = profileHash(qualificationLaneProfile(fixture.FleetProfile))
	fixture.AcceptedGenerationSHA256 = fixture.QualifiedGeneration.hash()
	g.QualifiedGeneration = &fixture.QualifiedGeneration
	g.FleetProfile = fixture.FleetProfile
	g.FleetProfileSHA256 = profileHash(g.FleetProfile)
	g.OldProfileSHA256 = ""
	root := c.Registration.Root
	root.AllowedParent.Path = "/var/lib/agents-cloud/runs/managed-service-split-442922f5ee3c"
	root.AllowedParent.Identity = ObjectIdentity{fixture.ObservedRootDevice, 1}
	root.Components[0].Path = g.FleetProfile.Workspace
	root.Components[0].Identity = ObjectIdentity{fixture.ObservedRootDevice, fixture.ObservedRootInode}
	root.FilesystemType = fixture.QualifiedGeneration.FilesystemType
	g.RootDescriptorSHA256 = root.SHA256()
	g.FleetDirectory.Path = g.FleetProfile.Workspace + "/fleet"
	g.FleetDirectory.Identity.Device = fixture.ObservedRootDevice
	g.FleetDirectory.GID = 61002
	for i, name := range qualificationDirectoryNames {
		identity := ObjectIdentity{fixture.ObservedRootDevice, uint64(100 + i)}
		if i == 0 {
			identity.Inode = fixture.QualifiedGeneration.WorkspaceInode
		}
		g.QualificationDirectories = append(g.QualificationDirectories, RecoveryRootComponent{Path: g.FleetProfile.Workspace + "/" + name, Identity: identity, GID: 61002, Mode: 0700})
	}
	owner := &g.Owners[0]
	owner.Directory.Path = g.FleetDirectory.Path + "/" + owner.OwnerOperationID
	owner.Directory.Identity.Device = fixture.ObservedRootDevice
	owner.RuntimeProfile = g.FleetProfile.RuntimeProfile
	owner.RuntimeProfileSHA256 = g.FleetProfile.RuntimeProfileSHA256
	p := g.FleetProfile
	p.Workspace = owner.Directory.Path
	p.UID = owner.RuntimeUID
	p.GID = owner.RuntimeGID
	p.PersistentNetworkMode = owner.NetworkMode
	owner.ProfileSHA256 = profileHash(p)
	for i := range g.Nodes {
		g.Nodes[i].Identity.Device = fixture.ObservedRootDevice
		if r := g.Nodes[i].Route; r != nil {
			r.ProfileSHA256 = g.FleetProfileSHA256
			r.RuntimeProfile = owner.RuntimeProfile
			r.RuntimeProfileSHA256 = owner.RuntimeProfileSHA256
		}
	}
	c.Version = 2
	c.Registration.Version = 2
	c.Registration.GenerationWorkspaceRole = RecoveryQualificationLane
	c.Registration.OldGeneration = fixture.QualifiedGeneration
	c.Registration.OldGenerationSHA256 = fixture.AcceptedGenerationSHA256
	c.Registration.CurrentGeneration = fixture.QualifiedGeneration
	c.Registration.CurrentGeneration.BootID = "b0a6125a-cb90-4700-a5a9-fcc03f5e1243"
	c.Registration.CurrentGeneration.WorkspaceInode = 900
	c.Registration.CurrentGenerationSHA256 = c.Registration.CurrentGeneration.hash()
	c.Registration.Root = root
	c.Registration.RootDescriptorSHA256 = root.SHA256()
	c.Registration.GraphSHA256 = g.SHA256()
	c.RegistrationSHA256 = c.Registration.SHA256()
	return g, c
}
func TestRebootQualifiedLaneCapturedCPBinding(t *testing.T) {
	g, c := capturedLaneGraph(t)
	if !g.Valid() || !c.ValidFor(g) {
		t.Fatal("actual captured lane relationship refused")
	}
	if g.QualifiedGeneration.WorkspaceInode == c.Registration.Root.Components[0].Identity.Inode || g.QualifiedGeneration.ProfileSHA256 == g.FleetProfileSHA256 {
		t.Fatal("fixture lost actual distinction")
	}
	raw, _ := json.Marshal(g)
	if strings.Contains(string(raw), "old_profile_sha256") {
		t.Fatal("ambiguous base field")
	}
	var copy RecoveryGraph
	if json.Unmarshal(raw, &copy) != nil || copy.SHA256() != g.SHA256() {
		t.Fatal("canonical graph")
	}
}
func TestRebootQualifiedLaneRefusesCrossBindings(t *testing.T) {
	cases := map[string]func(*RecoveryGraph, *RebootRetirementCommand){
		"nil artifacts":       func(g *RecoveryGraph, c *RebootRetirementCommand) { g.QualifiedGeneration.Artifacts = nil },
		"nil runtime profile": func(g *RecoveryGraph, c *RebootRetirementCommand) { g.QualifiedGeneration.RuntimeProfile = nil },
		"role":                func(g *RecoveryGraph, c *RebootRetirementCommand) { g.GenerationWorkspaceRole = "fleet_base" }, "downgrade": func(g *RecoveryGraph, c *RebootRetirementCommand) { g.Version = 1 }, "registration downgrade": func(g *RecoveryGraph, c *RebootRetirementCommand) { c.Registration.Version = 1 }, "command downgrade": func(g *RecoveryGraph, c *RebootRetirementCommand) { c.Version = 1 },
		"missing lane": func(g *RecoveryGraph, c *RebootRetirementCommand) { g.QualificationDirectories = nil }, "lane inode": func(g *RecoveryGraph, c *RebootRetirementCommand) { g.QualificationDirectories[0].Identity.Inode++ }, "base profile": func(g *RecoveryGraph, c *RebootRetirementCommand) { g.FleetProfile.UID++ }, "lane profile": func(g *RecoveryGraph, c *RebootRetirementCommand) {
			g.QualifiedGeneration.ProfileSHA256 = g.FleetProfileSHA256
		}, "artifact": func(g *RecoveryGraph, c *RebootRetirementCommand) {
			g.QualifiedGeneration.Artifacts.Kernel = strings.Repeat("1", 64)
		},
		"boot": func(g *RecoveryGraph, c *RebootRetirementCommand) {
			g.QualifiedGeneration.BootID = c.Registration.CurrentGeneration.BootID
		}, "host": func(g *RecoveryGraph, c *RebootRetirementCommand) {
			g.QualifiedGeneration.MachineIDHash = strings.Repeat("1", 64)
		}, "cgroup": func(g *RecoveryGraph, c *RebootRetirementCommand) { g.QualifiedGeneration.CgroupInode++ }, "base inode": func(g *RecoveryGraph, c *RebootRetirementCommand) { c.Registration.Root.Components[0].Identity.Inode++ }}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			g, c := capturedLaneGraph(t)
			mutate(&g, &c)
			c.Registration.GraphSHA256 = g.SHA256()
			c.RegistrationSHA256 = c.Registration.SHA256()
			if c.ValidFor(g) {
				t.Fatal("accepted foreign relationship")
			}
		})
	}
}
func TestRebootLegacyRoleBytesRemainUnchanged(t *testing.T) {
	g, c, r := rebootFixture()
	// Preserve the historical serialization vector independently of the newer
	// intent-hash validation rule. This old receipt is not execution authority.
	r.RetirementJournalSHA256 = strings.Repeat("c", 64)
	if g.SHA256() != "ada6c8c96efcd1906da3c92840b4d422955d9e8a45b4862e30b01ad7d7d15fc1" || c.Registration.SHA256() != "b34f96df29f2c833a634a0a9cb74d841ad9087d3ed220d6f8aa44033b47bc86a" || c.SHA256For(g) != "71f94a7a0efef6fc62285abb1c31bccccf3fb1f89109cdb202706058ae06f84a" || rebootHash("result", r) != "0df865a493437b1d9d2fecdd10c4fecd00170c93368c4b8f241f37baddf2d552" {
		t.Fatal("legacy canonical bytes changed from pre-role revision")
	}
	raw, _ := json.Marshal(g)
	for _, field := range []string{"generation_workspace_role", "qualified_generation", "fleet_profile_sha256"} {
		if strings.Contains(string(raw), field) {
			t.Fatal(field)
		}
	}
	if !g.Valid() || !c.ValidFor(g) {
		t.Fatal("legacy invalid")
	}
	g.GenerationWorkspaceRole = "fleet_base"
	if g.Valid() {
		t.Fatal("v1 ambiguous role")
	}
}
