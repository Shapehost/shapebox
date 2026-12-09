package nodeclient

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPreviewRelayDefaultDisabledAndNoLegacyWireChange(t *testing.T) {
	raw, e := json.Marshal(Config{})
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(raw), "preview_relay") {
		t.Fatal("legacy config changed")
	}
	c := &Client{}
	calls := 0
	c.RunPreviewRelay(context.Background(), func() { calls++ })
	if calls != 0 {
		t.Fatal("disabled relay retried")
	}
	if e := c.previewRelayOnce(context.Background(), relayLink{}); e == nil {
		t.Fatal("disabled relay connected")
	}
}

func TestPreviewSessionDuplicateAndForeignNodeNeverReachHelper(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		t.Run(fmt.Sprint(foreign), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var calls atomic.Int32
			helpers := PreviewHelpers{Discover: func(_ context.Context, _ string, d guestpreview.Discovery, _ executiongrant.Grant) (guestpreview.DiscoveryResult, error) {
				calls.Add(1)
				hash, _ := d.SHA256()
				return guestpreview.DiscoveryResult{Version: 1, Discovery: d, RequestSHA256: hash, Epochs: guestpreview.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("a", 32)}}, nil
			}}
			done := make(chan error, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
				if e != nil {
					done <- e
					return
				}
				defer conn.CloseNow()
				done <- (&Client{}).previewRelaySession(ctx, relayLink{}, conn, "node-a", "/unused", "", nil, helpers)
			}))
			defer server.Close()
			conn, _, err := websocket.Dial(ctx, server.URL, &websocket.DialOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.CloseNow()
			d := guestpreview.Discovery{Version: 1, Runtime: guestpreview.Runtime{ProjectID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), AssignmentID: strings.Repeat("c", 32), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("a", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("b", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Target: guestpreview.Target{Port: 8080, Protocol: guestpreview.ProtocolHTTP}, RouteID: strings.Repeat("e", 32), ChallengeID: strings.Repeat("f", 32)}
			if foreign {
				d.NodeID = "other"
			}
			q := previewrelay.Request{ID: strings.Repeat("1", 32), Sequence: 1, Discovery: &d}
			if err = previewrelay.WriteJSON(ctx, conn, q); err != nil {
				t.Fatal(err)
			}
			if !foreign {
				var r previewrelay.Response
				if err = previewrelay.ReadJSON(ctx, conn, &r); err != nil || !r.OK || r.Discovery == nil || !r.Discovery.ValidFor(d) {
					t.Fatal("invalid discovery", err)
				}
				if err = previewrelay.WriteJSON(ctx, conn, q); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("invalid sequence did not close")
			}
			want := int32(1)
			if foreign {
				want = 0
			}
			if calls.Load() != want {
				t.Fatal(calls.Load(), want)
			}
		})
	}
}
