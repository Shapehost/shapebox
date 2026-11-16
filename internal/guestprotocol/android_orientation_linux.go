//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"image/png"
	"time"
)

func orientationOwner(boot, incarnation string) string {
	sum := sha256.Sum256([]byte(boot + ":" + incarnation))
	return hex.EncodeToString(sum[:])
}
func (b *linuxAndroidBackend) rotateDisplay(ctx context.Context, container, orientation string, width, height int, check func() error) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	rotation := "0"
	if orientation == "landscape" {
		rotation = "1"
	}
	for _, args := range [][]string{{"/system/bin/wm", "set-ignore-orientation-request", "true"}, {"/system/bin/wm", "user-rotation", "lock", rotation}} {
		if check() != nil {
			return errAndroid
		}
		if _, e := b.run(ctx, "/usr/bin/docker", append([]string{"exec", "--user", "0", container}, args...)...); e != nil {
			return errAndroid
		}
		if check() != nil {
			return errAndroid
		}
	}
	for {
		if b.screen == nil {
			return errAndroid
		}
		raw, e := b.screen(ctx)
		if e == nil && len(raw) <= 4<<20 {
			cfg, e := png.DecodeConfig(bytes.NewReader(raw))
			if e == nil && cfg.Width == width && cfg.Height == height {
				if _, e = png.Decode(bytes.NewReader(raw)); e == nil && check() == nil {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return errAndroid
		case <-time.After(100 * time.Millisecond):
		}
	}
}
