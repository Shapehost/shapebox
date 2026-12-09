package guestprotocol

import (
	"context"
	"github.com/shapehost/shapebox/internal/androidops"
	"strings"
	"testing"
)

type actionFake struct {
	androidFake
	actions int
}

func (f *actionFake) Action(_ context.Context, _ AndroidProfile, q androidops.Request, b androidops.Binding, id string) (androidops.Result, error) {
	f.actions++
	b.ContainerID = strings.Repeat("c", 64)
	b.ContainerEpoch = strings.Repeat("f", 64)
	return androidops.Result{Version: 1, OperationID: id, DeviceID: q.DeviceID, Action: q.Action, Binding: b}, nil
}
func TestAndroidActionFencesAndOldBackend(t *testing.T) {
	p, b := androidFixture()
	f := &actionFake{}
	a := androidCoordinator{boot: b.GuestBootID, epoch: b.AgentEpoch, profile: p, backend: f}
	q := Request{Version: 1, ID: strings.Repeat("a", 32), Op: "android_action", AndroidAction: &androidops.Request{Version: 1, DeviceID: strings.Repeat("d", 32), Action: "describe"}}
	next := func(context.Context, Request) Response { return Response{Version: 1} }
	if r := a.handle(context.Background(), q, next); r.Error != "" || r.Exec == nil {
		t.Fatal(r)
	}
	q.Exec = &ExecRequest{}
	if r := a.handle(context.Background(), q, next); r.Error != "invalid_android_action" {
		t.Fatal(r)
	}
	q.Exec = nil
	binding := androidops.Binding{Version: 2, GuestBootID: b.GuestBootID, AgentEpoch: b.AgentEpoch, ProfileSHA256: b.ProfileSHA256, ContainerID: b.ContainerID, ContainerEpoch: strings.Repeat("f", 64)}
	binding.AgentEpoch = strings.Repeat("e", 32)
	q.AndroidAction = &androidops.Request{Version: 1, DeviceID: strings.Repeat("d", 32), Action: "list", Binding: &binding}
	if r := a.handle(context.Background(), q, next); r.Error != "stale_incarnation" || f.actions != 1 {
		t.Fatal(r, f.actions)
	}
	a.backend = &androidFake{}
	if r := a.handle(context.Background(), q, next); r.Error != "unsupported_android_action" {
		t.Fatal(r)
	}
}
