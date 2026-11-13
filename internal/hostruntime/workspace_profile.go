package hostruntime

import (
	"github.com/ccycv/agents-cloud/internal/runtimeprofile"
	"os"
	"path/filepath"
)

type workspaceProfileBinding struct {
	Version       int    `json:"version"`
	ProfileSHA256 string `json:"profile_sha256"`
}

// Explicit base profiles can claim only an empty workspace. Once bound, even an
// empty/deleted fleet retains its original artifact and shape identity. Legacy
// workspaces without a binding retain their historical behavior.
func bindFleetWorkspace(p Profile) error {
	lock, e := persistentLock(p.Workspace)
	if e != nil {
		return e
	}
	defer lock.Close()
	path := filepath.Join(p.Workspace, "runtime-base-profile.json")
	raw, e := readJournalMode(path, true)
	if e == nil {
		var b workspaceProfileBinding
		if decode(raw, &b) != nil || b.Version != 1 || b.ProfileSHA256 != profileHash(p) {
			return ErrProfileConflict
		}
		return nil
	}
	if !os.IsNotExist(e) {
		return e
	}
	if p.RuntimeProfile == nil {
		return nil
	}
	entries, e := os.ReadDir(p.Workspace)
	if e != nil {
		return e
	}
	for _, entry := range entries {
		if entry.Name() != "fleet" || !entry.IsDir() {
			return ErrRecoveryRequired
		}
		children, e := os.ReadDir(filepath.Join(p.Workspace, "fleet"))
		if e != nil || len(children) != 0 {
			return ErrRecoveryRequired
		}
	}
	return writeExclusive(p.Workspace, "runtime-base-profile.json", workspaceProfileBinding{1, profileHash(p)})
}
func (p Profile) supportsRuntimeProfile(shape *runtimeprofile.Shape) bool {
	return validRuntimeProfile(p.RuntimeProfile, p.RuntimeProfileSHA256) && effectiveRuntimeProfile(shape) == p.RuntimeShape() && (p.RuntimeProfile == nil || shape != nil)
}
