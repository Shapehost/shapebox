//go:build !linux

package m3teardown

import (
	"errors"
	"os"
)

func fileTimes(os.FileInfo) (int64, int64, error) { return 0, 0, errors.New("Linux required") }
