//go:build linux && (amd64 || arm64)

package guestpreviewbridge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"os"
	"strings"
)

// Run serves only the fixed host-CID-only vsock endpoint. This separate explicit
// root guest service does not change the ordinary control-agent listener.
func Run(ctx context.Context, ports []uint16) error {
	if os.Geteuid() != 0 {
		return guestpreview.ErrInvalid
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
	provider := func(context.Context) (guestpreview.Epochs, error) {
		return guestpreview.Epochs{GuestBootID: boot, AgentEpoch: epoch}, nil
	}
	bridge, e := New(ctx, provider, ports)
	if e != nil {
		return e
	}
	defer bridge.Close(context.Background())
	listener, e := guestprotocol.ListenVSock(guestpreview.VSockPort)
	if e != nil {
		return e
	}
	return bridge.Serve(ctx, listener)
}
