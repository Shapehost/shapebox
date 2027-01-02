//go:build !linux

package serviceinstall

import (
	"context"
	"errors"
)

func checkRebootRollback(context.Context, string, string, RebootVerification) (VerifiedReboot, error) {
	return VerifiedReboot{}, errors.New("installed reboot verification requires Linux")
}
