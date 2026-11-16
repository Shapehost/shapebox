package guestprotocol

import (
	"context"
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
	p := AndroidProfile{1, "sha256:" + strings.Repeat("a", 64), "agents-cloud-android", "/dev/vda", "/dev/vdb"}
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
