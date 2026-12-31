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
func (b *linuxAndroidBackend) rotateDisplay(ctx context.Context, container, orientation string, width, height int, check func(context.Context) error) error {
	w, h := androidorientation.Dimensions(orientation)
	if w == 0 || width != w || height != h {
		return errAndroid
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	current := func(step context.Context) bool {
		return step.Err() == nil && check(step) == nil && step.Err() == nil
	}
	fenced := func(ctx context.Context, binary string, args ...string) ([]byte, error) {
		if !current(ctx) {
			return nil, errAndroid
		}
		raw, e := b.run(ctx, binary, args...)
		if e != nil || !current(ctx) {
			return nil, errAndroid
		}
		return raw, nil
	}
	if androidorientation.Configure(ctx, fenced, container, orientation) != nil {
		return errAndroid
	}
	for {
		if b.screen == nil || ctx.Err() != nil {
			return errAndroid
		}
		raw, e := b.screen(ctx)
		if e == nil && ctx.Err() == nil && len(raw) <= 4<<20 {
			cfg, e := png.DecodeConfig(bytes.NewReader(raw))
			if e == nil && cfg.Width == width && cfg.Height == height {
				if _, e = png.Decode(bytes.NewReader(raw)); e == nil {
					// Retry transient frames only. Refuse immediately if
					// the incarnation check fails or the window ends.
					if !current(ctx) {
						return errAndroid
					}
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
