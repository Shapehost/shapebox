package guestprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/androidruntime"
	"strings"
	"testing"
)

type androidFake struct {
	calls   int
	foreign bool
}

func (f *androidFake) Observe(_ context.Context, p AndroidProfile, q AndroidObserveRequest) (AndroidReadiness, error) {
	f.calls++
	if f.foreign {
		q.ContainerID = strings.Repeat("e", 64)
	}
	return AndroidReadiness{Version: 1, Binding: q, ImageID: p.ImageID, Stage: "ready", Ready: true, Width: 720, Height: 1280}, nil
}
func androidFixture() (AndroidProfile, AndroidObserveRequest) {
	p := AndroidProfile{Version: 1, ImageID: "sha256:" + strings.Repeat("a", 64), Container: "agents-cloud-android", RootDevice: "/dev/vda", DataDevice: "/dev/vdb"}
	return p, AndroidObserveRequest{1, "11111111-2222-3333-4444-555555555555", strings.Repeat("b", 32), p.SHA256(), strings.Repeat("c", 64)}
}
func TestAndroidBindingAndPayloadIsolation(t *testing.T) {
	p, q := androidFixture()
	f := &androidFake{}
	a := androidCoordinator{boot: q.GuestBootID, epoch: q.AgentEpoch, profile: p, backend: f}
	next := func(context.Context, Request) Response { return Response{Version: 1} }
	req := Request{Version: 1, ID: "observe", Op: "android_observe", Android: &q}
	r := a.handle(context.Background(), req, next)
	if r.Error != "" || r.Android == nil || r.Android.ValidateFor(q, p) != nil {
		t.Fatal(r)
	}
	for _, mutate := range []func(*AndroidObserveRequest){func(q *AndroidObserveRequest) { q.AgentEpoch = strings.Repeat("d", 32) }, func(q *AndroidObserveRequest) { q.ProfileSHA256 = strings.Repeat("d", 64) }, func(q *AndroidObserveRequest) { q.GuestBootID = "22222222-2222-3333-4444-555555555555" }} {
		bad := q
		mutate(&bad)
		req.Android = &bad
		if got := a.handle(context.Background(), req, next); got.Error != "stale_incarnation" {
			t.Fatal(got)
		}
	}
	if f.calls != 1 {
		t.Fatal("foreign request reached backend")
	}
	req.Android = &q
	req.Exec = &ExecRequest{}
	if a.handle(context.Background(), req, next).Error != "invalid_android_observe" {
		t.Fatal("mixed payload accepted")
	}
	req.Exec = nil
	req.NetworkObserve = &NetworkObserveRequest{}
	if a.handle(context.Background(), req, next).Error != "invalid_android_observe" {
		t.Fatal("network observation mixed with Android")
	}
	req.NetworkObserve = nil
	f.foreign = true
	if a.handle(context.Background(), req, next).Error != "android_observation_unconfirmed" {
		t.Fatal("foreign response accepted")
	}
	ready := a.handle(context.Background(), Request{Version: 1, Op: "ready"}, next)
	if len(ready.Capabilities) != 1 || ready.AndroidProfileSHA256 != p.SHA256() {
		t.Fatal(ready)
	}
}
func TestAndroidStagesCannotClaimReadiness(t *testing.T) {
	p, q := androidFixture()
	for _, stage := range []string{"container", "storage", "android", "binder", "adb", "display"} {
		r := AndroidReadiness{Version: 1, Binding: q, ImageID: p.ImageID, Stage: stage}
		if r.ValidateFor(q, p) != nil {
			t.Fatal(stage)
		}
		r.Ready = true
		if r.ValidateFor(q, p) == nil {
			t.Fatal("premature ready", stage)
		}
	}
}

// The guest profile loader decodes strictly; this mirrors its admission.
func decodeAndroidProfile(raw string) (AndroidProfile, bool) {
	var p AndroidProfile
	d := json.NewDecoder(bytes.NewReader([]byte(raw)))
	d.DisallowUnknownFields()
	return p, d.Decode(&p) == nil && p.Valid()
}

func TestAndroidProfileRefusesWritableMountsOutsideSnapshotSet(t *testing.T) {
	base, _ := androidFixture()
	canonical := base
	canonical.WritableMounts = androidruntime.WritableMounts()
	if !canonical.Valid() || canonical.SHA256() != base.SHA256() {
		t.Fatal("explicit template mount set must equal the implicit pinned profile")
	}
	raw, _ := json.Marshal(base)
	if _, ok := decodeAndroidProfile(string(raw)); !ok || bytes.Contains(raw, []byte("writable_mounts")) {
		t.Fatal("pinned image profile changed", string(raw))
	}
	extra := func(m androidruntime.WritableMount) []androidruntime.WritableMount {
		return append(androidruntime.WritableMounts(), m)
	}
	for name, mounts := range map[string][]androidruntime.WritableMount{
		"third-disk":       extra(androidruntime.WritableMount{Path: "/data/extra", Disk: "scratch", Device: "/dev/vdc"}),
		"wrong-device":     extra(androidruntime.WritableMount{Path: "/data/extra", Disk: "data", Device: "/dev/vdc"}),
		"outside-data":     extra(androidruntime.WritableMount{Path: "/srv/android", Disk: "data", Device: "/dev/vdb"}),
		"root-submount":    extra(androidruntime.WritableMount{Path: "/var/lib/android", Disk: "root", Device: "/dev/vda"}),
		"escape":           extra(androidruntime.WritableMount{Path: "/data/../srv", Disk: "data", Device: "/dev/vdb"}),
		"extra-container":  extra(androidruntime.WritableMount{Path: "/data/media", Disk: "data", Device: "/dev/vdb", ContainerPath: "/sdcard"}),
		"missing-android":  androidruntime.WritableMounts()[:2],
		"empty":            {},
		"moved-android":    {androidruntime.WritableMounts()[0], androidruntime.WritableMounts()[1], {Path: "/data/other", Disk: "data", Device: "/dev/vdb", ContainerPath: "/data"}},
		"android-not-data": {androidruntime.WritableMounts()[0], androidruntime.WritableMounts()[1], {Path: "/data/android", Disk: "data", Device: "/dev/vdb", ContainerPath: "/data/user"}},
	} {
		t.Run(name, func(t *testing.T) {
			p := base
			p.WritableMounts = mounts
			if p.Valid() {
				t.Fatal("profile with writable mounts outside the snapshot set admitted")
			}
			declared, _ := json.Marshal(mounts)
			if mounts == nil {
				declared = []byte("[]")
			}
			if _, ok := decodeAndroidProfile(strings.TrimSuffix(string(raw), "}") + `,"writable_mounts":` + string(declared) + "}"); ok {
				t.Fatal("profile loader admitted declared mounts outside the snapshot set")
			}
		})
	}
	if _, ok := decodeAndroidProfile(strings.TrimSuffix(string(raw), "}") + `,"volumes":["/cache"]}`); ok {
		t.Fatal("unknown storage declaration accepted")
	}
}
