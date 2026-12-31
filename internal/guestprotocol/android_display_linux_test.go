//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/androiddisplay"
	"github.com/shapehost/shapebox/internal/androidorientation"
	"image"
	"image/png"
	"strings"
	"testing"
)

func TestAndroidDisplayFencesContainerRestartAndFixedInput(t *testing.T) {
	p, q := androidFixture()
	identity := androidDisplayIdentity{ID: q.ContainerID, Image: p.ImageID}
	identity.State.Running = true
	identity.State.Pid = 42
	identity.State.StartedAt = "2026-11-15T10:00:00Z"
	current := identity
	inputs := 0
	locked := true
	b := &linuxAndroidBackend{read: func(string) ([]byte, error) { return []byte(q.GuestBootID), nil }}
	b.run = func(_ context.Context, binary string, args ...string) ([]byte, error) {
		if binary != "/usr/bin/docker" {
			t.Fatal(binary)
		}
		if args[0] == "inspect" {
			return json.Marshal([]androidDisplayIdentity{current})
		}
		if args[len(args)-1] == "fixed-to-user-rotation" {
			return []byte("enabled"), nil
		}
		if args[len(args)-1] == "user-rotation" {
			if !locked {
				return []byte("free"), nil
			}
			return []byte("lock 0"), nil
		}
		if args[len(args)-1] == "get-ignore-orientation-request" {
			return []byte("ignoreOrientationRequest true for displayId=0"), nil
		}
		inputs++
		if strings.Join(args, " ") != "exec "+identity.ID+" /system/bin/input tap 10 20" {
			t.Fatal(args)
		}
		return nil, nil
	}
	b.screen = func(context.Context) ([]byte, error) {
		var out bytes.Buffer
		png.Encode(&out, image.NewRGBA(image.Rect(0, 0, 720, 1280)))
		return out.Bytes(), nil
	}
	state := &fakeOrientationState{snapshot: androidorientation.Snapshot{Epoch: strings.Repeat("e", 32), Orientation: "portrait", Width: 720, Height: 1280, Ready: true}}
	d := &AndroidDisplay{backend: b, profile: p, identity: identity, boot: q.GuestBootID, store: state, snapshot: state.snapshot, bound: true}
	boot, epoch, e := d.Binding(context.Background())
	if e != nil || boot != q.GuestBootID || len(epoch) != 32 {
		t.Fatal(boot, epoch, e)
	}
	if e = d.Input(context.Background(), androiddisplay.Input{Action: "tap", X: 10, Y: 20}); e != nil || inputs != 1 {
		t.Fatal(e, inputs)
	}
	locked = false
	if e = d.Input(context.Background(), androiddisplay.Input{Action: "tap", X: 10, Y: 20}); e == nil || inputs != 1 {
		t.Fatal("unlocked display input accepted")
	}
	locked = true
	old := state.snapshot
	state.snapshot.Epoch = strings.Repeat("f", 32)
	if _, _, e = d.Binding(context.Background()); e == nil {
		t.Fatal("stale rotation epoch accepted")
	}
	if e = d.Input(context.Background(), androiddisplay.Input{Action: "tap", X: 10, Y: 20}); e == nil || inputs != 1 {
		t.Fatal("old frame input executed")
	}
	state.snapshot = old
	for _, mutate := range []func(*androidDisplayIdentity){func(c *androidDisplayIdentity) { c.ID = strings.Repeat("e", 64) }, func(c *androidDisplayIdentity) { c.State.Pid++ }, func(c *androidDisplayIdentity) { c.State.StartedAt = "2026-11-15T10:01:00Z" }, func(c *androidDisplayIdentity) { c.State.Running = false }, func(c *androidDisplayIdentity) { c.State.StartedAt = "0001-01-01T00:00:00Z" }} {
		current = identity
		mutate(&current)
		if _, _, e = d.Binding(context.Background()); e == nil {
			t.Fatal("stale display accepted")
		}
		if e = d.Input(context.Background(), androiddisplay.Input{Action: "tap", X: 10, Y: 20}); e == nil || inputs != 1 {
			t.Fatal("stale input applied", e, inputs)
		}
	}
}

type fakeOrientationState struct{ snapshot androidorientation.Snapshot }

func (s *fakeOrientationState) Current(string) (androidorientation.Snapshot, error) {
	return s.snapshot, nil
}
func (s *fakeOrientationState) Lease(ctx context.Context, owner string, expected androidorientation.Snapshot, fn func() error) error {
	if s.snapshot != expected || !s.snapshot.Ready {
		return errAndroid
	}
	return fn()
}
