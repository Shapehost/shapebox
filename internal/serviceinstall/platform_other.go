//go:build !linux

package serviceinstall

import (
	"errors"
	"os"
)

func rootPath(string, bool) error { return errors.New("Linux required") }
func fileIdentity(string) (uint64, uint64, uint32, uint32, error) {
	return 0, 0, 0, 0, errors.New("Linux required")
}
func lockData(string) (*os.File, error)           { return nil, errors.New("Linux required") }
func readRegular(string, int64) (*os.File, error) { return nil, errors.New("Linux required") }

func requireNoUpgradeJournal(*os.File) error { return errors.New("Linux required") }

func emptyRecoveryRegistry(record) bool { return false }
