//go:build !linux

package localhelper

import (
	"errors"
	"net"
	"os"
)

func ownedByRoot(os.FileInfo) bool { return false }
func peerUID(*net.UnixConn) (uint32, error) {
	return 0, errors.New("local helper requires Linux peer credentials")
}
