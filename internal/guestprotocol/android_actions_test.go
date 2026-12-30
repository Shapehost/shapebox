package guestprotocol

import (
	"context"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/androidorientation"
	"github.com/shapehost/shapebox/internal/androidtext"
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

// A definite refusal uses a normal, nonzero execution result. It is
// distinct from the guest protocol's transport or unconfirmed error.
type refusedAndroidAction struct {
	androidFake
	reason error
	change string
}

func (f *refusedAndroidAction) Action(_ context.Context, _ AndroidProfile, q androidops.Request, _ androidops.Binding, id string) (androidops.Result, error) {
	r := androidops.Result{Version: 1, OperationID: id, DeviceID: q.DeviceID, Action: q.Action, Binding: *q.Binding}
	switch f.change {
	case "id":
		r.OperationID = strings.Repeat("0", 32)
	case "binding":
		r.Binding.ContainerEpoch = strings.Repeat("0", 64)
	case "target":
		r.DeviceID = strings.Repeat("0", 32)
	case "action":
		r.Action = "list"
	}
	return r, f.reason
}

func TestAndroidDefiniteRefusal(t *testing.T) {
	p, b := androidFixture()
	binding := androidops.Binding{Version: 2, GuestBootID: b.GuestBootID, AgentEpoch: b.AgentEpoch, ProfileSHA256: b.ProfileSHA256, ContainerID: b.ContainerID, ContainerEpoch: strings.Repeat("f", 64)}
	for _, tc := range []struct {
		name, action, change string
		reason               error
		refused              bool
	}{
		{"no editor", "text", "", androidtext.ErrNoEditor, true},
		{"stale orientation", "orientation", "", androidorientation.ErrStaleEpoch, true},
		{"unknown text", "text", "", androidtext.ErrUnconfirmed, false},
		{"uncertain rotation", "orientation", "", androidorientation.ErrInvalid, false},
		{"wrong reason", "text", "", androidorientation.ErrStaleEpoch, false},
		{"wrong action", "orientation", "", androidtext.ErrNoEditor, false},
		{"wrong operation", "text", "id", androidtext.ErrNoEditor, false},
		{"restarted", "orientation", "binding", androidorientation.ErrStaleEpoch, false},
		{"wrong device", "text", "target", androidtext.ErrNoEditor, false},
		{"changed action", "text", "action", androidtext.ErrNoEditor, false},
		{"deadline", "text", "cancel", androidtext.ErrNoEditor, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &refusedAndroidAction{reason: tc.reason, change: tc.change}
			a := androidCoordinator{boot: b.GuestBootID, epoch: b.AgentEpoch, profile: p, backend: f}
			q := Request{Version: 1, ID: strings.Repeat("a", 32), Op: "android_action", AndroidAction: &androidops.Request{Version: 1, DeviceID: strings.Repeat("d", 32), Action: tc.action, Binding: &binding, DisplayEpoch: strings.Repeat("e", 32)}}
			if tc.action == "orientation" {
				q.AndroidAction.Orientation = "portrait"
			} else {
				q.AndroidAction.Text = "literal"
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.change == "cancel" {
				cancel()
			}
			r := a.action(ctx, q)
			if tc.refused {
				if r.Error != "" || r.ID != q.ID || r.Version != 1 || r.Exec == nil || r.Exec.ExitCode != 1 || len(r.Exec.Stdout)+len(r.Exec.Stderr) != 0 || r.Exec.Canceled || r.Exec.TimedOut || r.Exec.Truncated {
					t.Fatal("missing definite refusal", r)
				}
			} else if r.Error != "android_action_unconfirmed" || r.Exec != nil {
				t.Fatal("credited an ambiguous failure", r)
			}
		})
	}
}
