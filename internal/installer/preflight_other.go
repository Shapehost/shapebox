//go:build !linux

package installer

import (
	"errors"
	"os"
)

func openArtifact(path string) (*os.File, error)            { return os.Open(path) }
func probeKVM() error                                       { return errors.New("Linux required") }
func identity(os.FileInfo) (uint64, uint64)                 { return 0, 0 }
func owner(os.FileInfo) (uint32, bool)                      { return 0, false }
func storage(string) (uint64, string, error)                { return 0, "", errors.New("Linux required") }
func cgroupV2() bool                                        { return false }
func filesystemUUID(string, uint64, uint64) (string, error) { return "", errors.New("Linux required") }
