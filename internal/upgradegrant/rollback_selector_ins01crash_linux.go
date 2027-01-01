//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package upgradegrant

import (
	"os"

	"golang.org/x/sys/unix"
)

// RetireINS01Swapped is confined to the disposable crash rehearsal. Only
// the parent that published the selector may call it, under continuous
// exclusion. verify must reread the synced receipt while checking the live
// processes, generation, owner and selector. Never retry an uncertain unlink.
func (s *RollbackSelector) RetireINS01Swapped(receipt RollbackReceipt, confirmation RollbackHeartbeatConfirmation, invocation string, verify func() error) error {
	return s.retireINS01Swapped(receipt, confirmation, invocation, verify, unix.Fsync)
}

func (s *RollbackSelector) retireINS01Swapped(receipt RollbackReceipt, confirmation RollbackHeartbeatConfirmation, invocation string, verify func() error, syncDir func(int) error) error {
	if s == nil || s.policy.clock == nil || verify == nil || syncDir == nil ||
		os.Geteuid() != int(s.policy.owner) || os.Getegid() != int(s.policy.group) ||
		len(receipt.Stages) != 8 || !receipt.matchesRollbackForm() {
		return errRollbackSelector
	}
	r, e := s.registration, receipt.Evidence
	if !confirmation.Matches(r, invocation) || confirmation.Registration != r ||
		receipt.Binding != r.Binding || receipt.LastStageSHA256 != r.RollbackIntentSHA256 ||
		e.FromGenerationSHA256 != r.SourceGeneration || e.ToGenerationSHA256 != r.Generation ||
		!e.StageTimes[0].Equal(r.Intent) || !e.StageTimes[7].Equal(r.RollbackIntent) ||
		receipt.VerifiedAt.Before(confirmation.AcceptedAt) || !receipt.VerifiedAt.Before(r.Expires) ||
		receipt.VerifiedAt.After(s.policy.clock()) || !s.Intact() {
		return errRollbackSelector
	}
	dir, d, err := s.policy.openDirectory()
	if err != nil {
		return errRollbackSelector
	}
	defer unix.Close(dir)
	if d != s.directory {
		return errRollbackSelector
	}
	fd, err := openSelectorFile(dir, unix.O_PATH, 0)
	if err != nil {
		return errRollbackSelector
	}
	defer unix.Close(fd)
	pinned := func() bool {
		stamp, err := s.policy.fileStamp(fd, d)
		if err != nil || stamp != s.file || !s.policy.sameDirectory(dir, d) || !s.Intact() {
			return false
		}
		var st unix.Stat_t
		if unix.Fstatat(dir, rollbackSelectorName, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			return false
		}
		named, err := s.policy.stamp(st, d)
		return err == nil && named == s.file
	}
	if !pinned() || verify() != nil || receipt.VerifiedAt.After(s.policy.clock()) || !pinned() {
		return errRollbackSelector
	}
	var st unix.Stat_t
	if unix.Unlinkat(dir, rollbackSelectorName, 0) != nil || syncDir(dir) != nil ||
		unix.Fstat(fd, &st) != nil || st.Nlink != 0 || !s.policy.sameDirectory(dir, d) ||
		unix.Fstatat(dir, rollbackSelectorName, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return errRollbackSelector
	}
	return nil
}
