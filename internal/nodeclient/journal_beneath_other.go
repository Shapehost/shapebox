//go:build !linux

package nodeclient

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// The journals are opened beneath the pinned state directory with openat2
// (SEC-86, journal_beneath_linux.go). Elsewhere every journal open refuses.
var errJournalRequiresLinux = errors.New("journal directories require Linux openat2")

func openJournalAt(*os.File, string, int, uint32) (*os.File, error) {
	return nil, errJournalRequiresLinux
}
func openStateRoot(string) (*os.File, error) { return nil, errJournalRequiresLinux }
func openPrivateBeneath(*os.File, string, error) (*os.File, error) {
	return nil, errJournalRequiresLinux
}
func openCommandJournal(string) (*os.File, error) { return nil, errJournalRequiresLinux }
func lstatJournalAt(*os.File, string) (unix.Stat_t, error) {
	return unix.Stat_t{}, errJournalRequiresLinux
}
func unlinkJournalAt(*os.File, string) error         { return errJournalRequiresLinux }
func mkdirJournalAt(*os.File, string, uint32) error  { return errJournalRequiresLinux }
func linkJournalAt(*os.File, string, string) error   { return errJournalRequiresLinux }
func renameJournalAt(*os.File, string, string) error { return errJournalRequiresLinux }
func journalStat(*os.File) (unix.Stat_t, error)      { return unix.Stat_t{}, errJournalRequiresLinux }

func (c *Client) ownsExecRoot(*os.File) bool { return false }
