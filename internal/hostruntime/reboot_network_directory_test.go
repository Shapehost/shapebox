package hostruntime

import "testing"

func TestRecoveryNetworkDirectoryBinding(t *testing.T) {
	for _, mode := range []string{"valid", "path", "mode", "uid", "gid", "device", "fleet_alias", "owner_alias", "file_alias", "root_alias"} {
		t.Run(mode, func(t *testing.T) {
			g, c, _ := rebootFixture()
			d := RecoveryRootComponent{Path: g.FleetProfile.Workspace + "/persistent-network", Identity: ObjectIdentity{1, 99}, Mode: 0700}
			switch mode {
			case "path":
				d.Path += "/nested"
			case "mode":
				d.Mode = 0755
			case "uid":
				d.UID = 1
			case "gid":
				d.GID = 1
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
			}
			g.NetworkDirectory = &d
			c.Registration.GraphSHA256 = g.SHA256()
			if c.Registration.ValidFor(g) != (mode == "valid") {
				t.Fatal("directory provenance validation differs", mode)
			}
			if mode == "valid" {
				d.Identity.Inode++
				if c.Registration.ValidFor(g) {
					t.Fatal("changed directory inode retained old authority")
				}
			}
		})
	}
}
