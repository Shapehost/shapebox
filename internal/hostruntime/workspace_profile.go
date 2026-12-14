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
	return checkFleetBinding(lock, p, true)
}

func checkFleetBinding(lock *os.File, p Profile, bind bool) error {
	raw, e := readJournalAt(lock, "runtime-base-profile.json", bind)
	if e == nil {
		if bind {
			if e = syncJournalDir(lock); e != nil {
				return e
			}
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
	if !bind {
		return nil
	}
	return writeExclusiveAt(lock, "runtime-base-profile.json", workspaceProfileBinding{1, profileHash(p)})
}
func (p Profile) supportsRuntimeProfile(shape *runtimeprofile.Shape) bool {
	return validRuntimeProfile(p.RuntimeProfile, p.RuntimeProfileSHA256) && effectiveRuntimeProfile(shape) == p.RuntimeShape() && (p.RuntimeProfile == nil || shape != nil)
}

// VerifyFleetWorkspace checks the selected workspace before a split service
// installation. Terminal routes still bind the base and UID/GID allocation.
// Use the startup route reader (including its durability barriers), without
// creating a fleet or claiming an unbound workspace. Startup checks again.
func VerifyFleetWorkspace(p Profile, limits FleetLimits) error {
	p = copyPreviewPolicy(p)
	if !limits.Valid() {
		return ErrInvalid
	}
	if e := validateInspectionProfile(p); e != nil {
		return e
	}
	// A configured qualification lane holds the workspace lease even
	// when idle. Pin the directory for inspection without taking that lease.
	root, e := pinPersistentWorkspace(nil, p.Workspace)
	if e != nil {
		return e
	}
	defer root.Close()
	if e = checkFleetBinding(root, p, false); e != nil {
		return e
	}
	fleet, e := openJournalBeneath(root, "fleet")
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	defer fleet.Close()
	st, e := fleet.Stat()
	if e != nil || st.Mode().Perm() != 0700 || checkFleetPin(fleet) != nil {
		return ErrRecoveryRequired
	}
	f := PersistentFleet{p: p, limits: limits}
	_, e = f.entriesAt(fleet)
	return e
}
