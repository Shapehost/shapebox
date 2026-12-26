//go:build !linux

package nodeclient

import (
	"context"
	"errors"
)

func (*Client) StartServiceUpgrade(context.Context) error {
	return errors.New("controlled service upgrades require Linux")
}
