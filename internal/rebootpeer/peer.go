// Package rebootpeer binds a private inherited Linux stream to a live
// supervisor and two reviewed sibling executables. It conveys no authority
// to modify an installation.
package rebootpeer

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

var errPeer = errors.New("reboot observation peer unavailable")

// Peer is single use. The owner stops all reads and writes before Close.
type Peer struct {
	conn     *net.UnixConn
	parent   int
	parentFD *os.File
	mu       sync.Mutex
	remote   *process
	lost     bool
}

func ValidDigest(pin string) bool {
	if len(pin) != 64 || pin == strings.Repeat("0", 64) {
		return false
	}
	b, err := hex.DecodeString(pin)
	return err == nil && hex.EncodeToString(b) == pin
}

// Authenticate consumes the initial credential exchange. On success both
// parties switch to the bounded, single-scope observation protocol.
func (p *Peer) Authenticate(ctx context.Context, expected string, server bool) (*net.UnixConn, error) {
	if p == nil {
		return nil, errPeer
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lost || p.remote != nil || p.conn == nil || !ValidDigest(expected) || ctx == nil || ctx.Err() != nil {
		p.lost = true
		return nil, errPeer
	}
	p.lost = true
	until, ok := ctx.Deadline()
	if !ok || !time.Now().Before(until) || p.conn.SetDeadline(until) != nil {
		return nil, errPeer
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { p.conn.SetDeadline(time.Now()); close(done) })
	err := p.exchange(ctx, expected, server)
	if !stop() {
		<-done
	}
	if err != nil || ctx.Err() != nil || p.conn.SetDeadline(time.Time{}) != nil {
		return nil, errPeer
	}
	p.lost = false
	return p.conn, nil
}

// Live is called only between complete frames. EOF, extra bytes, descriptor
// loss, reparenting, or a different executable permanently ends the session.
func (p *Peer) Live() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lost || p.remote == nil || p.conn == nil || !p.intact() {
		p.lost = true
		return false
	}
	return true
}

func (p *Peer) Close() error {
	if p == nil {
		return errPeer
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil {
		return errPeer
	}
	failed := p.conn.Close() != nil
	p.conn = nil
	for _, f := range []*os.File{p.parentFD, p.remote.pidFile()} {
		if f != nil && f.Close() != nil {
			failed = true
		}
	}
	p.parentFD = nil
	p.remote = nil
	p.lost = true
	if failed {
		return errPeer
	}
	return nil
}
