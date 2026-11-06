//go:build !linux

package localhelper

import (
	"errors"
	"net"
)

func clientPeerUID(net.Conn) (uint32, error) { return 0, errors.New("Linux peer credentials required") }
