// Package recoveryreview checks the optional format-4 lab directory layout.
// It does not open target paths or establish the current state of a directory.
package recoveryreview

import "github.com/shapehost/shapebox/internal/serviceinstall"

// Pins come from independent observation of the approved data mount.
type Pins struct {
	StateInode  uint64 `json:"state_inode"`
	ParentInode uint64 `json:"parent_inode"`
}

// Matches requires an already validated service plan. ValidatePlan binds the directory records to the configured paths, checks
// ownership and rejects aliases. Fresh lab records must also match the XFS
// snapshot and the two independently reviewed inodes, even across a reseal.
func Matches(p serviceinstall.Plan, pins *Pins) bool {
	c, r, s := p.Config.RebootRecovery, p.RebootRecovery, p.Snapshot
	if pins == nil {
		return c == nil && r == nil
	}
	if c == nil || r == nil || len(r.Parents) != 1 || s.Filesystem != "xfs" ||
		s.BootID == "" || s.FilesystemUUID == "" {
		return false
	}
	state, parent := r.State, r.Parents[0]
	return state.Path == s.DataDir+"/recovery-registry" && parent.Path == s.DataDir+"/release-n-runtime" &&
		parent.Mode == 0700 && parent.GID == 0 &&
		state.Inode == pins.StateInode && parent.Inode == pins.ParentInode &&
		state.Inode != s.DataInode && parent.Inode != s.DataInode &&
		state.Device == s.DataDevice && parent.Device == s.DataDevice &&
		state.BootID == s.BootID && state.FilesystemUUID == s.FilesystemUUID && parent.Stamp == state.Stamp
}
