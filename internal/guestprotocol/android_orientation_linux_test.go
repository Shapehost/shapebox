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
		case "user-rotation":
			return []byte("lock 1"), nil
		case "get-ignore-orientation-request":
			return []byte("ignoreOrientationRequest true for displayId=0"), nil
		}
		return nil, nil
	}
	if e := b.rotateDisplay(context.Background(), id, "landscape", 1280, 720, func() error { return nil }); e != nil {
		t.Fatal(e)
	}
	if len(commands) != 4 {
		t.Fatal(commands)
	}
	commands = nil
	if b.rotateDisplay(context.Background(), id, "landscape", 720, 1280, func() error { return nil }) == nil || len(commands) != 0 {
		t.Fatal("mismatched target reached runner")
	}
	if b.rotateDisplay(context.Background(), id, "landscape", 1280, 720, func() error { return errAndroid }) == nil || len(commands) != 0 {
		t.Fatal("changed incarnation reached runner")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b.screen = func(context.Context) ([]byte, error) { return []byte("not PNG"), nil }
	if b.rotateDisplay(ctx, id, "landscape", 1280, 720, func() error { return nil }) == nil {
		t.Fatal("invalid capture confirmed rotation")
	}
}
