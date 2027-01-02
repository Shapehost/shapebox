//go:build !linux

package serviceinstall

import (
	"context"
	"errors"
	"os"
)

func recoverReboot(_ context.Context, _ RebootRecovery, observer *os.File) ([]byte, error) {
	observer.Close()
	return nil, errors.New("installed reboot recovery requires Linux")
}
