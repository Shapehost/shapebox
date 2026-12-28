//go:build !linux && !darwin

package main

import (
	"errors"
	"net"
	"os"
)

func inheritedUpgradeObserver(f *os.File) (*net.UnixConn, error) {
	if f != nil {
		f.Close()
	}
	return nil, errors.New("upgrade observer descriptor unsupported on this platform")
}
