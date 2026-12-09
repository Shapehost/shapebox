//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"github.com/shapehost/shapebox/internal/androidorientation"
	"image/png"
	"time"
)

func orientationOwner(boot, incarnation string) string {
	sum := sha256.Sum256([]byte(boot + ":" + incarnation))
	return hex.EncodeToString(sum[:])
}
func (b *linuxAndroidBackend) rotateDisplay(ctx context.Context, container, orientation string, width, height int, check func() error) error {
	w, h := androidorientation.Dimensions(orientation)
	if w == 0 || width != w || height != h {
		return errAndroid
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	fenced := func(ctx context.Context, binary string, args ...string) ([]byte, error) {
		if check() != nil {
			return nil, errAndroid
		}
		raw, e := b.run(ctx, binary, args...)
		if e != nil || check() != nil {
			return nil, errAndroid
		}
		return raw, nil
	}
	if androidorientation.Configure(ctx, fenced, container, orientation) != nil {
		return errAndroid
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
