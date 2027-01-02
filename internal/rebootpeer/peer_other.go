//go:build !linux

package rebootpeer

import (
	"context"
	"os"
)

type process struct{}

func (*process) pidFile() *os.File { return nil }
func Inherit(f *os.File) (*Peer, error) {
	if f != nil {
		f.Close()
	}
	return nil, errPeer
}
func (*Peer) exchange(context.Context, string, bool) error { return errPeer }
func (*Peer) intact() bool                                 { return false }
