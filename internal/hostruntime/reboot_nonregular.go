package hostruntime

import (
	"path"
	"strings"
)

// RecoverySpecialObject is metadata-only context. It has no content digest and
// makes no claim about a listener, device usability, or historical device mapping.
type RecoverySpecialObject struct {
	Path        string         `json:"path"`
	Type        string         `json:"type"`
	Identity    ObjectIdentity `json:"identity"`
	UID         uint32         `json:"uid"`
	GID         uint32         `json:"gid"`
	Mode        uint32         `json:"mode"`
	Links       uint64         `json:"links"`
	DeviceMajor uint32         `json:"device_major"`
	DeviceMinor uint32         `json:"device_minor"`
	Mapping     string         `json:"mapping"`
}
type RecoveryRuntimeContext struct {
	OwnerOperationID string                  `json:"owner_operation_id"`
	OperationID      string                  `json:"operation_id"`
	PreparedSHA256   string                  `json:"prepared_sha256"`
	LaunchedSHA256   string                  `json:"launched_sha256"`
	Directories      []RecoveryRootComponent `json:"directories"`
	Objects          []RecoverySpecialObject `json:"objects"`
}

func (c RecoveryRuntimeContext) jail() string {
	return "fleet/" + c.OwnerOperationID + "/persistent-disks/" + c.OperationID + "/jails/firecracker/" + c.OperationID + "/root"
}
func specialObjectValid(o RecoverySpecialObject, jail string, uid, gid uint32, device uint64) bool {
	if !o.Identity.Valid() || o.Identity.Device != device || o.UID != uid || o.GID != gid || o.Links != 1 || !rebootPath(o.Path, false) {
		return false
	}
	name := strings.TrimPrefix(o.Path, jail+"/")
	if o.Path != jail+"/"+name {
		return false
	}
	if o.Type == "unix_socket" {
		return (name == "api.socket" || name == "vsock.sock" || name == "vsock.sock_52") && o.Mode == 0700 && o.DeviceMajor == 0 && o.DeviceMinor == 0 && o.Mapping == "none"
	}
	if o.Type != "character_device" || o.Mode != 0600 {
		return false
	}
	switch name {
	case "dev/kvm":
		return o.DeviceMajor == 10 && o.DeviceMinor == 232 && o.Mapping == "linux_fixed"
	case "dev/net/tun":
		return o.DeviceMajor == 10 && o.DeviceMinor == 200 && o.Mapping == "linux_fixed"
	case "dev/urandom":
		return o.DeviceMajor == 1 && o.DeviceMinor == 9 && o.Mapping == "linux_fixed"
	case "dev/userfaultfd":
		return o.DeviceMajor == 10 && o.DeviceMinor <= 1048575 && o.Mapping == "observed_dynamic_minor_unverified"
	}
	return false
}

// Validate references and global aliasing against the complete regular graph.
func (g RecoveryGraph) validRuntimeContexts() bool {
	if len(g.RuntimeContexts) == 0 {
		return true
	}
	if g.Version != 2 || len(g.RuntimeContexts) > 1024 {
		return false
	}
	owners := map[string]RecoveryOwnerProfile{}
	for _, o := range g.Owners {
		owners[o.OwnerOperationID] = o
	}
	nodes := map[string]RecoveryGraphNode{}
	ids := map[ObjectIdentity]bool{}
	paths := map[string]bool{}
	for _, n := range g.Nodes {
		nodes[n.Path] = n
		ids[n.Identity] = true
		paths[n.Path] = true
	}
	dirs := append([]RecoveryRootComponent{g.FleetDirectory}, g.QualificationDirectories...)
	if g.NetworkDirectory != nil {
		dirs = append(dirs, *g.NetworkDirectory)
	}
	for _, o := range g.Owners {
		dirs = append(dirs, o.Directory)
	}
	for _, d := range dirs {
		ids[d.Identity] = true
		paths[strings.TrimPrefix(d.Path, g.FleetProfile.Workspace+"/")] = true
	}
	total := len(g.Nodes)
	last := ""
	for _, c := range g.RuntimeContexts {
		total += len(c.Directories) + len(c.Objects)
		if total > MaxRebootGraphNodes {
			return false
		}
		key := c.OwnerOperationID + "/" + c.OperationID
		o, ok := owners[c.OwnerOperationID]
		if !ok || !operationPattern.MatchString(c.OperationID) || key <= last || len(c.Directories) != 4 || len(c.Objects) < 1 || len(c.Objects) > 7 {
			return false
		}
		last = key
		base := "fleet/" + c.OwnerOperationID + "/persistent-ownership/" + c.OperationID
		for _, pair := range []struct{ suffix, hash string }{{".prepared.json", c.PreparedSHA256}, {".launched.json", c.LaunchedSHA256}} {
			n, ok := nodes[base+pair.suffix]
			if !ok || n.Kind != "ownership" || n.OwnerOperationID != c.OwnerOperationID || !digestPattern.MatchString(pair.hash) || n.ContentSHA256 != pair.hash {
				return false
			}
		}
		for i, suffix := range []string{"", "dev", "dev/net", "run"} {
			d := c.Directories[i]
			relative := path.Join(c.jail(), suffix)
			if d.Path != path.Join(g.FleetProfile.Workspace, relative) || !d.Identity.Valid() || d.Identity.Device != g.FleetDirectory.Identity.Device || d.UID != o.RuntimeUID || d.GID != o.RuntimeGID || d.Mode != 0700 || ids[d.Identity] || paths[relative] {
				return false
			}
			ids[d.Identity] = true
			paths[relative] = true
		}
		previous := ""
		for _, object := range c.Objects {
			if object.Path <= previous || !specialObjectValid(object, c.jail(), o.RuntimeUID, o.RuntimeGID, g.FleetDirectory.Identity.Device) || ids[object.Identity] || paths[object.Path] {
				return false
			}
			previous = object.Path
			ids[object.Identity] = true
			paths[object.Path] = true
		}
	}
	return true
}
