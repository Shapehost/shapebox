package hostruntime

import (
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"os"
)

type workspaceProfileBinding struct {
	Version       int    `json:"version"`
	ProfileSHA256 string `json:"profile_sha256"`
}

// Explicit base profiles can claim only an empty workspace. Once bound, even an
// empty/deleted fleet retains its original artifact and shape identity. Legacy
// workspaces without a binding retain their historical behavior.
//
// The profile lock is the workspace opened without following a final symlink
// (persistentLock): the binding is read and written, and the workspace and
// its fleet directory listed, relative to that descriptor (SEC-86).
func bindFleetWorkspace(p Profile) error {
	lock, e := persistentProfileLock(p)
	if e != nil {
		return e
	}
	defer lock.Close()
	raw, e := readJournalAt(lock, "runtime-base-profile.json", true)
	if e == nil {
		if e = syncJournalDir(lock); e != nil {
			return e
		}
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
	entries, e := lock.ReadDir(-1)
	if e != nil {
		return e
	}
	for _, entry := range entries {
		if entry.Name() != "fleet" || !entry.IsDir() {
			return ErrRecoveryRequired
		}
		fleet, e := openJournalBeneath(lock, "fleet")
		if e != nil {
			return ErrRecoveryRequired
		}
		children, e := fleet.ReadDir(-1)
		fleet.Close()
		if e != nil || len(children) != 0 {
			return ErrRecoveryRequired
		}
	}
	return writeExclusiveAt(lock, "runtime-base-profile.json", workspaceProfileBinding{1, profileHash(p)})
}
func (p Profile) supportsRuntimeProfile(shape *runtimeprofile.Shape) bool {
	return validRuntimeProfile(p.RuntimeProfile, p.RuntimeProfileSHA256) && effectiveRuntimeProfile(shape) == p.RuntimeShape() && (p.RuntimeProfile == nil || shape != nil)
}
