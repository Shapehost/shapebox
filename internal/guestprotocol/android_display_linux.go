//go:build linux

package guestprotocol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/androiddisplay"
	"github.com/shapehost/shapebox/internal/androidorientation"
	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/guestdesktop"
)

type androidDisplayIdentity struct {
	ID    string
	Image string
	State struct {
		Running   bool
		Pid       int
		StartedAt string
	}
}

// AndroidDisplay is constructed only by the explicitly selected Android guest
// service. Container restart/replacement changes its immutable display identity.
type orientationReader interface {
	Current(string) (androidorientation.Snapshot, error)
	Lease(context.Context, string, androidorientation.Snapshot, func() error) error
}
type AndroidDisplay struct {
	store    orientationReader
	snapshot androidorientation.Snapshot
	bound    bool
	backend  *linuxAndroidBackend
	profile  AndroidProfile
	identity androidDisplayIdentity
	boot     string
}

func NewAndroidDisplay(ctx context.Context) (*AndroidDisplay, error) {
	if os.Getuid() != 0 {
		return nil, errAndroid
	}
	raw, e := androidRead("/proc/sys/kernel/random/boot_id")
	boot := strings.TrimSpace(string(raw))
	if e != nil || !shutdownBoot.MatchString(boot) {
		return nil, errAndroid
	}
	p := AndroidProfile{Version: 1, ImageID: androidruntime.ImageID, Container: androidruntime.Container, RootDevice: "/dev/vda", DataDevice: "/dev/vdb"}
	b := &linuxAndroidBackend{run: networkCommand, read: androidRead, screen: androidScreen, paths: androidBackingPaths, storage: androidruntime.VerifyStorageMounts}
	d := &AndroidDisplay{backend: b, profile: p, boot: boot}
	identity, e := d.inspect(ctx)
	if e != nil {
		return nil, e
	}
	d.identity = identity
	q := AndroidObserveRequest{Version: 1, GuestBootID: boot, AgentEpoch: strings.Repeat("0", 32), ProfileSHA256: p.SHA256(), ContainerID: identity.ID}
	ready, e := b.Observe(ctx, p, q)
	if e != nil || ready.ValidateFor(q, p) != nil || !ready.Ready || !androiddisplay.Geometry(ready.Width, ready.Height) {
		return nil, errAndroid
	}
	store := androidorientation.System()
	snapshot, e := store.Init(ctx, d.owner(), ready.Width, ready.Height)
	if e != nil {
		return nil, e
	}
	d.store = store
	d.snapshot = snapshot
	return d, nil
}
func (d *AndroidDisplay) inspect(ctx context.Context) (androidDisplayIdentity, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var empty androidDisplayIdentity
	raw, e := d.backend.run(ctx, "/usr/bin/docker", "inspect", "--type", "container", d.profile.Container)
	var list []androidDisplayIdentity
	if e != nil || json.Unmarshal(raw, &list) != nil || len(list) != 1 {
		return empty, errAndroid
	}
	c := list[0]
	started, parseErr := time.Parse(time.RFC3339Nano, c.State.StartedAt)
	if parseErr != nil || started.IsZero() || !androidDigest.MatchString(c.ID) || c.Image != d.profile.ImageID || !c.State.Running || c.State.Pid <= 1 || c.State.StartedAt == "" || len(c.State.StartedAt) > 64 {
		return empty, errAndroid
	}
	return c, nil
}
func (d *AndroidDisplay) Binding(ctx context.Context) (string, string, error) {
	current, e := d.inspect(ctx)
	raw, re := d.backend.read("/proc/sys/kernel/random/boot_id")
	if e != nil || re != nil || strings.TrimSpace(string(raw)) != d.boot || current != d.identity {
		return "", "", errAndroid
	}
	if d.store == nil {
		return "", "", errAndroid
	}
	snapshot, e := d.store.Current(d.owner())
	if e != nil || !snapshot.Ready || !snapshot.Valid() || (d.bound && snapshot != d.snapshot) {
		return "", "", errAndroid
	}
	return d.boot, snapshot.Epoch, nil
}
func (d *AndroidDisplay) owner() string {
	raw := d.identity.ID + "\n" + strconv.Itoa(d.identity.State.Pid) + "\n" + d.identity.State.StartedAt
	sum := sha256.Sum256([]byte(raw))
	return orientationOwner(d.boot, hex.EncodeToString(sum[:]))
}
func (d *AndroidDisplay) Policy(ctx context.Context) (guestdesktop.Policy, error) {
	if _, _, e := d.Binding(ctx); e != nil {
		return guestdesktop.Policy{}, e
	}
	s, e := d.store.Current(d.owner())
	if e != nil {
		return guestdesktop.Policy{}, e
	}
	if s.Orientation == "landscape" {
		return guestdesktop.AndroidLandscapePolicy(), nil
	}
	return guestdesktop.AndroidPolicy(), nil
}
func (d *AndroidDisplay) Snapshot(ctx context.Context, id guestdesktop.Identity) (*AndroidDisplay, error) {
	boot, epoch, e := d.Binding(ctx)
	policy, pe := d.Policy(ctx)
	if e != nil || pe != nil || boot != id.GuestBootID || epoch != id.DesktopEpoch || policy != id.Policy {
		return nil, errAndroid
	}
	state, e := d.store.Current(d.owner())
	if e != nil || state.Epoch != epoch || !state.Ready {
		return nil, errAndroid
	}
	copy := *d
	copy.snapshot = state
	copy.bound = true
	return &copy, nil
}
func (d *AndroidDisplay) Capture(ctx context.Context) ([]byte, error) {
	if !d.bound || d.store == nil {
		return nil, errAndroid
	}
	var raw []byte
	err := d.store.Lease(ctx, d.owner(), d.snapshot, func() error { var e error; raw, e = d.capture(ctx); return e })
	return raw, err
}

func (d *AndroidDisplay) capture(ctx context.Context) ([]byte, error) {
	if androidorientation.Verify(ctx, d.backend.run, d.identity.ID, d.snapshot.Orientation) != nil {
		return nil, errAndroid
	}
	if _, _, e := d.Binding(ctx); e != nil {
		return nil, e
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/docker", "exec", d.identity.ID, "/system/bin/screencap", "-p")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.WaitDelay = time.Second
	var out androidScreenOutput
	cmd.Stdout = &out
	cmd.Stderr = nil
	if e := cmd.Run(); e != nil || out.overflow {
		return nil, errAndroid
	}
	if _, _, e := d.Binding(ctx); e != nil {
		return nil, e
	}
	if _, e := androiddisplay.DecodeFor(out.Bytes(), d.snapshot.Width, d.snapshot.Height); e != nil {
		return nil, e
	}
	return out.Bytes(), nil
}
func (d *AndroidDisplay) Input(ctx context.Context, q androiddisplay.Input) error {
	if !d.bound || d.store == nil {
		return errAndroid
	}
	return d.store.Lease(ctx, d.owner(), d.snapshot, func() error { return d.input(ctx, q) })
}
func (d *AndroidDisplay) input(ctx context.Context, q androiddisplay.Input) error {
	if !q.ValidFor(d.snapshot.Width, d.snapshot.Height) {
		return errAndroid
	}
	if _, _, e := d.Binding(ctx); e != nil {
		return e
	}
	if androidorientation.Verify(ctx, d.backend.run, d.identity.ID, d.snapshot.Orientation) != nil {
		return errAndroid
	}
	if d.backend.screen == nil {
		return errAndroid
	}
	raw, e := d.backend.screen(ctx)
	if e != nil {
		return errAndroid
	}
	if _, e = androiddisplay.DecodeFor(raw, d.snapshot.Width, d.snapshot.Height); e != nil {
		return errAndroid
	}
	if _, _, e = d.Binding(ctx); e != nil {
		return e
	}
	args := []string{"exec", d.identity.ID, "/system/bin/input"}
	switch q.Action {
	case "tap":
		args = append(args, "tap", strconv.Itoa(q.X), strconv.Itoa(q.Y))
	case "swipe":
		args = append(args, "swipe", strconv.Itoa(q.X), strconv.Itoa(q.Y), strconv.Itoa(q.EndX), strconv.Itoa(q.EndY), strconv.Itoa(q.DurationMS))
	case "key":
		args = append(args, "keyevent", strconv.Itoa(q.KeyCode))
	default:
		return errAndroid
	}
	_, e = d.backend.run(ctx, "/usr/bin/docker", args...)
	if e != nil {
		return e
	}
	_, _, e = d.Binding(ctx)
	if e == nil {
		e = androidorientation.Verify(ctx, d.backend.run, d.identity.ID, d.snapshot.Orientation)
	}
	return e
}
