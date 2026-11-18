//go:build !linux

package serviceinstall

import (
	"context"
	"errors"
)

func runtimeUpgradePreflight(context.Context, string) error { return errors.New("Linux required") }
