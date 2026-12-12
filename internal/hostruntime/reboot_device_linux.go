package hostruntime

import (
	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
)

func workspaceMatchesFD(fd int, g HostGeneration, live uint64) bool {
	if g.WorkspaceFilesystemUUID == "" {
		return g.WorkspaceDevice == live
	}
	now, e := fsidentity.ObserveFD(fd, live)
	return e == nil && g.workspaceStamp().Matches(g.WorkspaceDevice, live, now)
}

func (s *recoveryInventorySnapshot) componentMatches(q RecoveryInventoryRequest, fd int, live, recorded ObjectIdentity, observe func(int, uint64) (fsidentity.Stamp, error)) bool {
	if live.Inode != recorded.Inode {
		return false
	}
	if s.liveDevice == 0 {
		now, e := observe(fd, live.Device)
		if e != nil || !q.OldGeneration.workspaceStamp().Matches(q.OldGeneration.WorkspaceDevice, live.Device, now) {
			return false
		}
		s.liveStamp, s.liveDevice = now, live.Device
	}
	if live.Device != s.liveDevice {
		return false
	}
	if g := q.registrationGeneration; g != nil {
		return g.workspaceStamp().Matches(recorded.Device, live.Device, s.liveStamp)
	}
	return recorded.Device == live.Device
}

// projectDevice is restricted to the single-device snapshot after the walk.
// Restore live stat values before the second walk and metadata revalidation.
func (s *recoveryInventorySnapshot) projectDevice(device uint64) {
	for _, f := range s.files {
		f.node.Identity.Device = device
		f.stat.Dev = device
	}
	for name, d := range s.dirs {
		d.Identity.Device = device
		s.dirs[name] = d
	}
	for name, st := range s.directoryStats {
		st.Dev = device
		s.directoryStats[name] = st
	}
	for _, o := range s.special {
		o.object.Identity.Device = device
		o.stat.Dev = device
	}
}

// Project only observed identities. In particular, never change the generation
// or digests that authenticate the old boot's on-disk records.
func (g *RecoveryGraph) projectDevice(device uint64) {
	g.FleetDirectory.Identity.Device = device
	if g.NetworkDirectory != nil {
		g.NetworkDirectory.Identity.Device = device
	}
	for i := range g.QualificationDirectories {
		g.QualificationDirectories[i].Identity.Device = device
	}
	for i := range g.Owners {
		g.Owners[i].Directory.Identity.Device = device
	}
	for i := range g.Nodes {
		g.Nodes[i].Identity.Device = device
	}
	for _, c := range g.RuntimeContexts {
		for i := range c.Directories {
			c.Directories[i].Identity.Device = device
		}
		for i := range c.Objects {
			c.Objects[i].Identity.Device = device
		}
	}
}

// Use the same live identities for /proc absence, quarantine validation
// and deletion. Keep intent bytes unchanged for the receipt and replay.
func collectionLiveResources(rootfd int, recorded []RebootCollectionResource) ([]RebootCollectionResource, error) {
	var st unix.Stat_t
	if len(recorded) == 0 || unix.Fstat(rootfd, &st) != nil {
		return nil, ErrRecoveryRequired
	}
	live := append([]RebootCollectionResource(nil), recorded...)
	for i := range live {
		live[i].Identity.Device = st.Dev
	}
	return live, nil
}
