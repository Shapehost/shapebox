package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var ErrFenced = errors.New("smoke operation fenced")
var ErrOperationConflict = errors.New("smoke operation already completed")

type FenceReceipt struct {
	Version       int       `json:"version"`
	Scope         string    `json:"scope"`
	OperationID   string    `json:"operation_id"`
	ProfileSHA256 string    `json:"profile_sha256"`
	CreatedAt     time.Time `json:"created_at"`
	Ready         bool      `json:"ready"`
}

func (f FenceReceipt) Valid() bool {
	return f.Version == 1 && f.Scope == "linux_smoke_fence" && operationPattern.MatchString(f.OperationID) && digestPattern.MatchString(f.ProfileSHA256) && !f.CreatedAt.IsZero() && !f.Ready
}

// Fence durably forbids a never-started operation. It never deletes runtime state.
func Fence(ctx context.Context, p Profile, id string) (FenceReceipt, error) {
	if !operationPattern.MatchString(id) {
		return FenceReceipt{}, ErrInvalid
	}
	if e := validateInspectionProfile(p); e != nil {
		return FenceReceipt{}, e
	}
	return fence(ctx, p, id, checkFenceResidue)
}
func fence(ctx context.Context, p Profile, id string, residue func(Profile) error) (FenceReceipt, error) {
	var empty FenceReceipt
	if !operationPattern.MatchString(id) {
		return empty, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return empty, e
	}
	fd, e := syscall.Open(p.Workspace, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return empty, e
	}
	defer syscall.Close(fd)
	if e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return empty, ErrBusy
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)
	if e := recoveryAdmissionFence(p); e != nil {
		return empty, e
	}
	if operationsWorkspaceLockedHook != nil {
		operationsWorkspaceLockedHook()
	}
	// SEC-90: the journal is checked, read, created and written below the
	// workspace this call pinned and locked (operations_journal.go).
	root, e := pinOperationsWorkspace(fd, p.Workspace)
	if e != nil {
		return empty, e
	}
	defer root.Close()
	dir, e := openOperationsJournal(root)
	missing := os.IsNotExist(e)
	if e != nil && !missing {
		return empty, ErrRecoveryRequired
	}
	if !missing {
		defer dir.Close()
		journal, e := scanJournalAt(ctx, dir, false, true, journalScopeOf(p))
		if e != nil {
			return empty, e
		}
		if f, ok := journal.Fences[id]; ok {
			if e = syncJournalDir(dir); e != nil {
				return empty, e
			}
			return f, nil
		}
		if _, ok := journal.Receipts[id]; ok {
			return empty, ErrOperationConflict
		}
	}
	if e = residue(p); e != nil {
		return empty, e
	}
	if e = ctx.Err(); e != nil {
		return empty, e
	}
	if missing {
		if e = mkdirJournalAt(root, operationsJournalName); e != nil {
			return empty, e
		}
		if e = syncJournalDir(root); e != nil {
			return empty, e
		}
		if dir, e = openOperationsJournal(root); e != nil {
			return empty, ErrRecoveryRequired
		}
		defer dir.Close()
	}
	f := FenceReceipt{Version: 1, Scope: "linux_smoke_fence", OperationID: id, ProfileSHA256: profileHash(p), CreatedAt: time.Now().UTC()}
	if e = writeExclusiveAt(dir, id+".fence.json", f); e != nil {
		return empty, e
	}
	return f, nil
}
func checkFenceResidue(p Profile) error {
	runs := filepath.Join(p.Workspace, "runs")
	st, e := os.Lstat(runs)
	if e == nil {
		if !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
			return ErrRecoveryRequired
		}
		entries, e := os.ReadDir(runs)
		if e != nil || len(entries) != 0 {
			return ErrRecoveryRequired
		}
	} else if !os.IsNotExist(e) {
		return ErrRecoveryRequired
	}
	for _, dir := range []string{cgroupParent, legacySmokeCgroup, "/run/netns"} {
		st, e := os.Lstat(dir)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || !ownedByCurrentUser(st) || st.Mode().Perm()&0022 != 0 {
			return ErrRecoveryRequired
		}
		entries, e := os.ReadDir(dir)
		if e != nil {
			return ErrRecoveryRequired
		}
		for _, entry := range entries {
			if dir == "/run/netns" {
				if strings.HasPrefix(entry.Name(), "ac-smoke-") {
					return ErrRecoveryRequired
				}
			} else if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				return ErrRecoveryRequired
			}
		}
	}
	return nil
}
