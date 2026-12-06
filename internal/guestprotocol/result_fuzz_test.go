package guestprotocol

import (
	"bytes"
	"encoding/json"
	"testing"
)

// guestResultCase is one host-side validator of a guest result: the host
// builds the request, the guest answers in one frame, and the host reads it
// with ReadFrame and accepts the result only through ValidateFor.
type guestResultCase struct {
	name string
	// valid builds the guest's correct answer to the host's fixed request.
	valid func() Response
	// validate runs the product validator on the decoded response.
	validate func(Response) error
	// oracle restates, field by field, what an accepted result must bind.
	oracle func(Response) bool
	// rebind changes one binding of an accepted result; the validator must
	// then refuse it.
	rebind func(*Response)
}

func guestResultCases() []guestResultCase {
	sq := shutdownFixture()
	oq := NetworkObserveRequest{Version: 1, GuestBootID: sq.GuestBootID, AgentEpoch: sq.AgentEpoch}
	rq := rebindFixture()
	ap, aq := androidFixture()
	observed := func(c NetworkConfig) NetworkObservation {
		return NetworkObservation{IfIndex: 2, Config: c, Up: true, IPv6Disabled: true, DNS: "1.1.1.1"}
	}
	return []guestResultCase{
		{
			name: "shutdown",
			valid: func() Response {
				return Response{Version: 1, ID: "shutdown", Shutdown: &ShutdownResult{Version: 1, RequestSHA256: sq.SHA256(), StopOperationID: sq.StopOperationID, StartOperationID: sq.StartOperationID, GuestBootID: sq.GuestBootID, AgentEpoch: sq.AgentEpoch, Accepted: true, Drained: true, Synced: true}}
			},
			validate: func(r Response) error { return r.Shutdown.ValidateFor(sq) },
			oracle: func(r Response) bool {
				s := r.Shutdown
				return s.Version == 1 && s.RequestSHA256 == sq.SHA256() && s.StopOperationID == sq.StopOperationID && s.StartOperationID == sq.StartOperationID && s.GuestBootID == sq.GuestBootID && s.AgentEpoch == sq.AgentEpoch && s.Accepted && s.Drained && s.Synced
			},
			rebind: func(r *Response) { r.Shutdown.StopOperationID = sq.StartOperationID },
		},
		{
			name: "network_state",
			valid: func() Response {
				return Response{Version: 1, ID: "observe", NetworkState: &NetworkState{Version: 1, GuestBootID: oq.GuestBootID, AgentEpoch: oq.AgentEpoch, RebindSequence: 1, Observed: observed(rebindConfig(1))}}
			},
			validate: func(r Response) error { return r.NetworkState.ValidateFor(oq) },
			oracle: func(r Response) bool {
				s := r.NetworkState
				o := s.Observed
				return s.Version == 1 && s.GuestBootID == oq.GuestBootID && s.AgentEpoch == oq.AgentEpoch && s.RebindSequence <= 1024 && o.Config.Valid() && o.IfIndex > 0 && o.Up && o.IPv6Disabled && o.DNS == "1.1.1.1"
			},
			rebind: func(r *Response) { r.NetworkState.Observed.DNS = "8.8.8.8" },
		},
		{
			name: "network_rebind",
			valid: func() Response {
				return Response{Version: 1, ID: "rebind", Network: &NetworkRebindResult{Version: 1, RequestSHA256: rq.SHA256(), GuestBootID: rq.GuestBootID, AgentEpoch: rq.AgentEpoch, Generation: rq.Generation, Observed: observed(rq.TargetConfig)}}
			},
			validate: func(r Response) error { return r.Network.ValidateFor(rq) },
			oracle: func(r Response) bool {
				n := r.Network
				o := n.Observed
				return n.Version == 1 && n.RequestSHA256 == rq.SHA256() && n.GuestBootID == rq.GuestBootID && n.AgentEpoch == rq.AgentEpoch && n.Generation == rq.Generation && o.Config == rq.TargetConfig && o.IfIndex > 0 && o.Up && o.IPv6Disabled && o.DNS == "1.1.1.1"
			},
			rebind: func(r *Response) { r.Network.Observed.Config = rq.SourceConfig },
		},
		{
			name: "android_readiness",
			valid: func() Response {
				return Response{Version: 1, ID: "android", Android: &AndroidReadiness{Version: 1, Binding: aq, ImageID: ap.ImageID, Stage: "ready", Ready: true, Width: 720, Height: 1280}}
			},
			validate: func(r Response) error { return r.Android.ValidateFor(aq, ap) },
			oracle: func(r Response) bool {
				a := r.Android
				if a.Version != 1 || a.Binding != aq || a.ImageID != ap.ImageID {
					return false
				}
				switch a.Stage {
				case "container", "storage", "android", "binder", "adb", "display":
					return !a.Ready
				case "ready":
					return a.Ready && a.Width >= 1 && a.Width <= 4096 && a.Height >= 1 && a.Height <= 4096
				}
				return false
			},
			rebind: func(r *Response) { r.Android.Binding.ContainerID = ap.SHA256() },
		},
	}
}

// FuzzGuestResultValidators feeds guest-controlled frames to the host-side
// validators of the guest's shutdown acknowledgement, network observation,
// network rebind acknowledgement and Android readiness. Properties: no panic;
// at most one frame read; an accepted result binds exactly what the oracle
// restates, survives an encode/decode round trip, and is refused once one
// binding changes.
func FuzzGuestResultValidators(f *testing.F) {
	cases := guestResultCases()
	for i, c := range cases {
		r := c.valid()
		raw, _ := json.Marshal(r)
		f.Add(uint8(i), frame(raw))
		c.rebind(&r)
		raw, _ = json.Marshal(r)
		f.Add(uint8(i), frame(raw))
	}
	notReady := cases[3].valid()
	notReady.Android.Stage, notReady.Android.Width, notReady.Android.Height = "adb", 0, 0
	raw, _ := json.Marshal(notReady)
	f.Add(uint8(3), frame(raw))
	f.Add(uint8(0), frame([]byte(`{"version":1,"shutdown":{"version":1},"unknown":1}`)))
	f.Fuzz(func(t *testing.T, which uint8, stream []byte) {
		c := cases[int(which)%len(cases)]
		src := &countingReader{r: bytes.NewReader(stream)}
		var got Response
		if ReadFrame(src, &got) != nil {
			return
		}
		if src.n > 4+MaxFrame {
			t.Fatalf("read %d bytes, past one frame", src.n)
		}
		// The host reads only its own result member; a response without it
		// is refused before ValidateFor.
		switch {
		case c.name == "shutdown" && got.Shutdown == nil,
			c.name == "network_state" && got.NetworkState == nil,
			c.name == "network_rebind" && got.Network == nil,
			c.name == "android_readiness" && got.Android == nil:
			return
		}
		if c.validate(got) != nil {
			return
		}
		if !c.oracle(got) {
			t.Fatalf("%s: validator accepted a result the oracle refuses: %s", c.name, stream[4:])
		}
		raw, e := json.Marshal(got)
		if e != nil {
			t.Fatalf("%s: accepted result does not encode: %v", c.name, e)
		}
		var again Response
		if ReadFrame(bytes.NewReader(frame(raw)), &again) != nil || c.validate(again) != nil {
			t.Fatalf("%s: accepted result refused after a round trip: %s", c.name, raw)
		}
		c.rebind(&again)
		if c.validate(again) == nil {
			t.Fatalf("%s: validator accepted a changed binding", c.name)
		}
	})
}
