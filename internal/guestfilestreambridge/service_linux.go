//go:build linux

package guestfilestreambridge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestfilestreamidentity"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"os"
	"strings"
)

// Run serves only the fixed host-CID-only vsock endpoint. This separate explicit
// root guest service does not change the ordinary control-agent listener.
func Run(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return guestfilestream.ErrInvalid
	}
	raw, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return e
	}
	boot := strings.TrimSpace(string(raw))
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	epoch := hex.EncodeToString(nonce[:])
	provider := func(context.Context) (string, string, error) { return boot, epoch, nil }
	engine, e := guestfilestream.NewEngine("/data", provider)
	if e != nil {
		return e
	}
	defer engine.Close(context.Background())
	bridge, e := New(engine, provider)
	if e != nil {
		return e
	}
	listener, e := guestprotocol.ListenVSock(Port)
	if e != nil {
		return e
	}
	defer listener.Close()
	closeIdentity, e := guestfilestreamidentity.Serve(ctx, boot, epoch)
	if e != nil {
		return e
	}
	defer closeIdentity()
	return bridge.Serve(ctx, listener)
}
