//go:build !linux

package localhelper

import (
	"errors"
	"net"
)

func clientIdentity(net.Conn) (clientPeer, error) {
	return clientPeer{}, errors.New("Linux peer credentials required")
}
