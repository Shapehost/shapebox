package serviceinstall

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Recovery installation references pre-provisioned protected directories. It
// never creates, clears, recursively chowns, or adopts retained runtime roots.
type RebootRecoveryConfig struct {
	StateDirectory string   `json:"state_directory"`
	AllowedParents []string `json:"allowed_parents"`
}
type RebootRecoveryPlan struct {
	State   record   `json:"state"`
	Parents []record `json:"parents"`
}

func recoveryPathsValid(c *RebootRecoveryConfig) bool {
	if c == nil || !safePathText(c.StateDirectory) || c.StateDirectory == "/" || len(c.AllowedParents) == 0 || len(c.AllowedParents) > 16 {
		return false
	}
	prior := ""
	for i, parent := range c.AllowedParents {
		if !safePathText(parent) || parent == "/" || parent <= prior || parent == c.StateDirectory || strings.HasPrefix(c.StateDirectory, parent+"/") || strings.HasPrefix(parent, c.StateDirectory+"/") {
			return false
		}
		for _, other := range c.AllowedParents[:i] {
			if strings.HasPrefix(parent, other+"/") || strings.HasPrefix(other, parent+"/") {
				return false
			}
		}
		prior = parent
	}
	return true
}
func validateRebootRecoveryPlan(p Plan) error {
	c, r := p.Config.RebootRecovery, p.RebootRecovery
	if c == nil {
		if r != nil {
			return errors.New("unexpected recovery registry plan")
		}
		return nil
	}
	if !recoveryPathsValid(c) || p.Config.Runtime == nil || p.RuntimeTrust == nil || p.SmokeProfile == nil || r == nil || len(r.Parents) != len(c.AllowedParents) {
		return errors.New("invalid recovery install authority")
	}
	if !r.State.Stamp.Valid() || r.State.Path != c.StateDirectory || r.State.UID != 0 || r.State.GID != GID || r.State.Mode != 0700 || r.State.Inode == 0 || r.State.Device == 0 || r.State.SHA256 != "" {
		return errors.New("invalid recovery registry binding")
	}
	seen := map[[2]uint64]bool{{r.State.Device, r.State.Inode}: true}
	for i, parent := range r.Parents {
		identity := [2]uint64{parent.Device, parent.Inode}
		if seen[identity] {
			return errors.New("aliased recovery directories")
		}
		seen[identity] = true
		if !parent.Stamp.Valid() || parent.Path != c.AllowedParents[i] || parent.UID != 0 || parent.Inode == 0 || parent.Device == 0 || parent.Mode&0022 != 0 || parent.Mode&^0777 != 0 || parent.SHA256 != "" {
			return errors.New("invalid recovery parent binding")
		}
	}
	return nil
}
func recoveryDirectoryRecord(path string) (record, error) {
	if e := rootPath(path, true); e != nil {
		return record{}, e
	}
	info, e := os.Lstat(path)
	if e != nil {
		return record{}, e
	}
	return recordPath(path, info.Mode().Perm(), true)
}
func buildRebootRecoveryPlan(c *RebootRecoveryConfig) (*RebootRecoveryPlan, error) {
	if c == nil {
		return nil, nil
	}
	if !recoveryPathsValid(c) {
		return nil, errors.New("recovery directories require bounded disjoint protected paths")
	}
	state, e := recoveryDirectoryRecord(c.StateDirectory)
	if e != nil {
		return nil, e
	}
	if state.Mode != 0700 || state.UID != 0 || state.GID != GID {
		return nil, errors.New("pre-provision recovery state root:61002 mode0700")
	}
	if !emptyRecoveryRegistry(state) {
		return nil, errors.New("fresh recovery installation requires empty external registry")
	}
	r := &RebootRecoveryPlan{State: state}
	for _, parent := range c.AllowedParents {
		entry, e := recoveryDirectoryRecord(parent)
		if e != nil {
			return nil, e
		}
		r.Parents = append(r.Parents, entry)
	}
	return r, nil
}
func verifyRebootRecoveryDirectories(p Plan) error {
	if e := validateRebootRecoveryPlan(p); e != nil {
		return e
	}
	if p.RebootRecovery == nil {
		return nil
	}
	records := append([]record{p.RebootRecovery.State}, p.RebootRecovery.Parents...)
	for _, expected := range records {
		current, e := recoveryDirectoryRecord(filepath.Clean(expected.Path))
		if e != nil || !expected.Stamp.Matches(expected.Device, current.Device, current.Stamp) {
			return ErrRecoveryRequired
		}
		current.Stamp, current.Device = expected.Stamp, expected.Device
		if current != expected {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// Only fresh installation requires an empty registry. Replaying a completed
// installation must allow the helper's own journals to have appeared.
func verifyFreshRebootRecoveryDirectories(p Plan) error {
	if err := verifyRebootRecoveryDirectories(p); err != nil {
		return err
	}
	if p.RebootRecovery != nil && !emptyRecoveryRegistry(p.RebootRecovery.State) {
		return ErrRecoveryRequired
	}
	return nil
}
