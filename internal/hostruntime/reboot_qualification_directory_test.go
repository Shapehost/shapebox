package hostruntime

import "testing"

func TestRecoveryQualificationDirectoryBinding(t *testing.T) {
	for _, mode := range []string{"valid", "missing", "path", "mode", "uid", "device", "fleet_alias", "owner_alias", "file_alias", "root_alias", "network_alias", "self_alias"} {
		t.Run(mode, func(t *testing.T) {
			g, c, _ := rebootFixture()
			for i, name := range qualificationDirectoryNames {
				g.QualificationDirectories = append(g.QualificationDirectories, RecoveryRootComponent{Path: g.FleetProfile.Workspace + "/" + name, Identity: ObjectIdentity{1, uint64(100 + i)}, GID: 61002, Mode: 0700})
			}
			d := &g.QualificationDirectories[0]
			switch mode {
			case "missing":
				g.QualificationDirectories = g.QualificationDirectories[:2]
			case "path":
				d.Path += "/nested"
			case "mode":
				d.Mode = 0755
			case "uid":
				d.UID = 1
			case "device":
				d.Identity.Device = 2
			case "fleet_alias":
				d.Identity = g.FleetDirectory.Identity
			case "owner_alias":
				d.Identity = g.Owners[0].Directory.Identity
			case "file_alias":
				d.Identity = g.Nodes[0].Identity
			case "root_alias":
				d.Identity = c.Registration.Root.Components[0].Identity
			case "network_alias":
				g.NetworkDirectory = &RecoveryRootComponent{Path: g.FleetProfile.Workspace + "/persistent-network", Identity: d.Identity, Mode: 0700}
			case "self_alias":
				d.Identity = g.QualificationDirectories[1].Identity
			}
			c.Registration.GraphSHA256 = g.SHA256()
			if c.Registration.ValidFor(g) != (mode == "valid") {
				t.Fatal("directory binding differs", mode)
			}
			if mode == "valid" {
				d.Identity.Inode += 10
				if c.Registration.ValidFor(g) {
					t.Fatal("replaced directory retained registration")
				}
			}
		})
	}
}
