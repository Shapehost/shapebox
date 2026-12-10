//go:build !linux

package hostruntime

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// The journals are opened beneath a pinned root with openat2 (SEC-86,
// journal_beneath_linux.go). Elsewhere every journal open refuses.
var errJournalRequiresLinux = errors.New("journal directories require Linux openat2")

func openJournalAt(*os.File, string, int) (*os.File, error) { return nil, errJournalRequiresLinux }
func openJournalBeneath(*os.File, string) (*os.File, error) { return nil, errJournalRequiresLinux }
func openTrustedJournal(string, string) (*os.File, error)   { return nil, errJournalRequiresLinux }
func createTrustedJournalAt(string, string) (*os.File, error) {
	return nil, errJournalRequiresLinux
}
func createTrustedBeneath(*os.File, string) (*os.File, error) { return nil, errJournalRequiresLinux }
func openFleetJournal(string) (*os.File, error)               { return nil, errJournalRequiresLinux }
func readJournalAt(*os.File, string, bool) ([]byte, error)    { return nil, errJournalRequiresLinux }
func syncJournalDir(*os.File) error                           { return errJournalRequiresLinux }
func writeExclusiveAt(*os.File, string, any) error            { return errJournalRequiresLinux }
func unlinkJournalAt(*os.File, string) error                  { return errJournalRequiresLinux }
func lstatJournalAt(*os.File, string) (unix.Stat_t, error) {
	return unix.Stat_t{}, errJournalRequiresLinux
}
func openJournalRoot(string) (*os.File, error)                { return nil, errJournalRequiresLinux }
func openCheckpointJournalBeneath(*os.File) (*os.File, error) { return nil, errJournalRequiresLinux }
func openPrivateJournalBeneath(*os.File, string) (*os.File, error) {
	return nil, errJournalRequiresLinux
}
func dupJournalRoot(int) (int, error)                   { return -1, errJournalRequiresLinux }
func mkdirJournalAt(*os.File, string) error             { return errJournalRequiresLinux }
func sameJournalEntry(*os.File, string, *os.File) error { return errJournalRequiresLinux }
func listJournalAt(*os.File, int) ([]string, error)     { return nil, errJournalRequiresLinux }
func renameJournalAt(*os.File, string, string) error    { return errJournalRequiresLinux }
func journalStat(*os.File) (unix.Stat_t, error)         { return unix.Stat_t{}, errJournalRequiresLinux }
func journalTrustedDirectory(unix.Stat_t) bool          { return false }
func journalPrivateDirectory(unix.Stat_t) bool          { return false }
func journalLinkRefused(error) bool                     { return false }
