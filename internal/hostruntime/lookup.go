package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	protected "github.com/shapehost/shapebox/internal/config"
	"os"
	"path/filepath"
	"syscall"
)

var ErrNotFound = errors.New("smoke receipt not found")

// Lookup returns historical completed evidence, not current qualification. It
// never launches a runtime, reads artifacts, creates paths, or repairs journals.
func Lookup(ctx context.Context, p Profile, id string) (Receipt, error) {
	if !operationPattern.MatchString(id) {
		return Receipt{}, ErrInvalid
	}
	if e := validateInspectionProfile(p); e != nil {
		return Receipt{}, e
	}
	return lookup(ctx, p, id)
}
func validateInspectionProfile(p Profile) error {
	if !validRuntimeProfile(p.RuntimeProfile, p.RuntimeProfileSHA256) || !validCgroupProfile(p) {
		return ErrInvalid
	}
	if p.Version != 1 || p.UID == 0 || p.GID == 0 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, a := range profileArtifacts(p) {
		if !filepath.IsAbs(a.Path) || filepath.Clean(a.Path) != a.Path || seen[a.Path] || !digestPattern.MatchString(a.SHA256) {
			return ErrInvalid
		}
		seen[a.Path] = true
	}
	if e := trusted(p.Workspace, true); e != nil {
		return e
	}
	st, e := os.Lstat(p.Workspace)
	if e != nil {
		return e
	}
	if st.Mode().Perm() != 0700 {
		return ErrInvalid
	}
	return nil
}
func lookup(ctx context.Context, p Profile, id string) (Receipt, error) {
	if !operationPattern.MatchString(id) {
		return Receipt{}, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return Receipt{}, e
	}
	fd, e := syscall.Open(p.Workspace, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return Receipt{}, e
	}
	defer syscall.Close(fd)
	if e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return Receipt{}, ErrBusy
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)
	if operationsWorkspaceLockedHook != nil {
		operationsWorkspaceLockedHook()
	}
	// SEC-90: the journal is read below the workspace this call pinned and
	// locked (operations_journal.go).
	root, e := pinOperationsWorkspace(fd, p.Workspace)
	if e != nil {
		return Receipt{}, e
	}
	defer root.Close()
	dir, e := openOperationsJournal(root)
	if os.IsNotExist(e) {
		return Receipt{}, ErrNotFound
	} else if e != nil {
		return Receipt{}, ErrRecoveryRequired
	}
	defer dir.Close()
	journal, e := scanJournalAt(ctx, dir, false, false, journalScopeOf(p))
	if e != nil {
		return Receipt{}, e
	}
	if _, ok := journal.Fences[id]; ok {
		return Receipt{}, ErrFenced
	}
	r, ok := journal.Receipts[id]
	if !ok {
		return Receipt{}, ErrNotFound
	}
	return r, nil
}

// LoadProfileForInspection loads metadata for historical lookup only. It does
// not authorize runtime execution; execution must validate current artifacts.
func LoadProfileForInspection(path string) (Profile, error) {
	return loadProfileForInspection(path, nil)
}

// LoadPinnedProfileForInspection checks the plan's SHA-256 against the exact
// protected bytes being decoded before inspecting the workspace. Like
// LoadProfileForInspection, it does not authorize runtime execution.
func LoadPinnedProfileForInspection(path, expectedSHA256 string) (Profile, error) {
	return loadProfileForInspection(path, &expectedSHA256)
}

func loadProfileForInspection(path string, expectedSHA256 *string) (Profile, error) {
	var p Profile
	if e := trusted(path, false); e != nil {
		return p, e
	}
	b, e := protected.ReadSecret(path)
	if e != nil {
		return p, e
	}
	if expectedSHA256 != nil {
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != *expectedSHA256 {
			return p, errors.New("smoke profile differs from the plan")
		}
	}
	if e = decode(b, &p); e != nil {
		return p, e
	}
	return p, validateInspectionProfile(p)
}
