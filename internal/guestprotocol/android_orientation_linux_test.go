//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"image"
	"image/png"
	"strings"
	"testing"
)

func TestAndroidRotationFixedCommandsGeometryAndIncarnation(t *testing.T) {
	id := strings.Repeat("a", 64)
	var out bytes.Buffer
	png.Encode(&out, image.NewRGBA(image.Rect(0, 0, 1280, 720)))
	commands := []string{}
	b := &linuxAndroidBackend{screen: func(context.Context) ([]byte, error) { return out.Bytes(), nil }}
	b.run = func(_ context.Context, binary string, args ...string) ([]byte, error) {
		if binary != "/usr/bin/docker" || strings.Join(args[:5], " ") != "exec --user 0 "+id+" /system/bin/wm" {
			t.Fatal(binary, args)
		}
		cmd := strings.Join(args[5:], " ")
		commands = append(commands, cmd)
		switch cmd {
		case "fixed-to-user-rotation":
			return []byte("enabled"), nil
		case "user-rotation":
			return []byte("lock 1"), nil
		case "get-ignore-orientation-request":
			return []byte("ignoreOrientationRequest true for displayId=0"), nil
		}
		return nil, nil
	}
	if e := b.rotateDisplay(context.Background(), id, "landscape", 1280, 720, func(context.Context) error { return nil }); e != nil {
		t.Fatal(e)
	}
	if len(commands) != 6 {
		t.Fatal(commands)
	}
	commands = nil
	if b.rotateDisplay(context.Background(), id, "landscape", 720, 1280, func(context.Context) error { return nil }) == nil || len(commands) != 0 {
		t.Fatal("mismatched target reached runner")
	}
	if b.rotateDisplay(context.Background(), id, "landscape", 1280, 720, func(context.Context) error { return errAndroid }) == nil || len(commands) != 0 {
		t.Fatal("changed incarnation reached runner")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b.screen = func(context.Context) ([]byte, error) { return []byte("not PNG"), nil }
	if b.rotateDisplay(ctx, id, "landscape", 1280, 720, func(context.Context) error { return nil }) == nil {
		t.Fatal("invalid capture confirmed rotation")
	}

	var portrait bytes.Buffer
	if err := png.Encode(&portrait, image.NewRGBA(image.Rect(0, 0, 720, 1280))); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"settling", "incomplete", "incarnation", "cancel-capture", "cancel-check"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			commands = nil
			captures := 0
			var probe context.Context
			b.screen = func(step context.Context) ([]byte, error) {
				captures++
				probe = step
				if name == "settling" && captures == 1 {
					return portrait.Bytes(), nil
				}
				if name == "incomplete" && captures == 1 {
					return out.Bytes()[:out.Len()-16], nil
				}
				if name == "cancel-capture" {
					cancel()
				}
				return out.Bytes(), nil
			}
			check := func(step context.Context) error {
				if step == ctx {
					t.Fatal("inspection escaped the rotation window")
				}
				if probe == nil {
					return nil
				}
				if step != probe {
					t.Fatal("confirmation used a different deadline")
				}
				if name == "incarnation" && captures == 1 {
					return errAndroid
				}
				if name == "cancel-check" {
					cancel()
				}
				return nil
			}
			err := b.rotateDisplay(ctx, id, "landscape", 1280, 720, check)
			if len(commands) != 6 {
				t.Fatal("repeated or incomplete configuration")
			}
			if name == "settling" || name == "incomplete" {
				if err != nil || captures != 2 {
					t.Fatal("did not await the fresh landscape frame")
				}
			} else if err != errAndroid || captures != 1 {
				t.Fatal("retried or accepted a lost confirmation")
			}
		})
	}
}
