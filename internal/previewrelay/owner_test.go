package previewrelay

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestpreview"
)

func TestCloseOwnedDuringReplacement(t *testing.T) {
	for _, scenario := range []string{"draining", "lost", "busy close", "refused", "wrong attachment"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			b, old, owner := reviewNode(t, ctx)
			d := testDiscovery()
			id := strings.Repeat("b", 32)
			open := guestpreview.Open{
				Version: 1, ExpiresAt: time.Now().UTC().Add(time.Second),
				Identity: guestpreview.Identity{
					Runtime: d.Runtime, Target: d.Target, RouteID: d.RouteID, AttachmentID: id,
					Epochs: guestpreview.Epochs{GuestBootID: "12345678-1234-1234-1234-123456789abc", AgentEpoch: strings.Repeat("1", 32)},
				},
			}
			done := make(chan error, 1)
			go func() {
				_, _, err := b.Call(ctx, d.NodeID, Request{Open: &open, Nonce: strings.Repeat("2", 64)})
				done <- err
			}()
			var q Request
			if err := ReadJSON(ctx, old, &q); err != nil || q.Open == nil {
				t.Fatal("expected open", err)
			}
			// The replacement will acknowledge any Close, even for an ID
			// it never opened. No close can be credited while Open is pending.
			headroomNode(t, ctx, b, d.NodeID, nil)
			if err := b.CloseOwned(ctx, d.NodeID, id); !Unsent(err) {
				t.Fatal("closed pending open", err)
			}
			answer(t, ctx, old, q)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if scenario == "busy close" {
				for range cap(b.slots) {
					b.slots <- struct{}{}
				}
				err := b.CloseOwned(ctx, d.NodeID, id)
				for range cap(b.slots) {
					<-b.slots
				}
				b.mu.Lock()
				retained := b.owners[d.NodeID+"/"+id] != nil
				b.mu.Unlock()
				if !Unsent(err) || retained {
					t.Fatal("terminal close did not retire the owner", err, retained)
				}
			} else if scenario == "lost" {
				old.CloseNow()
				select {
				case <-owner.done:
				case <-ctx.Done():
					t.Fatal("original connection did not shut down")
				}
			} else {
				go func() { done <- b.CloseOwned(ctx, d.NodeID, id) }()
				var closeReq Request
				if err := ReadJSON(ctx, old, &closeReq); err != nil || closeReq.Close != id {
					t.Fatal("expected close on draining owner", err)
				}
				response := Response{ID: closeReq.ID, RequestSHA256: id, OK: scenario != "refused"}
				if scenario == "wrong attachment" {
					response.RequestSHA256 = strings.Repeat("c", 32)
				}
				if err := WriteJSON(ctx, old, response); err != nil {
					t.Fatal(err)
				}
				if err := <-done; (err == nil) != (scenario == "draining") {
					t.Fatal("unexpected close result", err)
				}
			}
			if err := b.CloseOwned(ctx, d.NodeID, id); !Unsent(err) {
				t.Fatal("ownerless close reached replacement", err)
			}
			if _, _, err := b.Call(ctx, d.NodeID, Request{Close: id}); err != nil {
				t.Fatal("generic call failed on replacement", err)
			}
		})
	}
}

// An Open response read just before its connection ended must not record the
// ended connection as the stream's owner: its owner entries were already
// removed, so the record would never be cleaned and would send the stream's
// renewals and close to a dead connection.
func TestOwnerRecordedOnlyForLiveConnections(t *testing.T) {
	b := New(context.Background())
	current, draining, ended := &peer{}, &peer{}, &peer{}
	b.peers["node-a"] = current
	b.draining["node-a"] = []*peer{draining}
	open := Request{Open: &guestpreview.Open{}}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ownLocked("node-a", "node-a/ended", ended, open, true)
	if _, ok := b.owners["node-a/ended"]; ok {
		t.Fatal("ended connection recorded as owner")
	}
	b.ownLocked("node-b", "node-b/current", current, open, true)
	if _, ok := b.owners["node-b/current"]; ok {
		t.Fatal("another node's connection recorded as owner")
	}
	b.ownLocked("node-a", "node-a/failed", current, open, false)
	if _, ok := b.owners["node-a/failed"]; ok {
		t.Fatal("failed open recorded as owner")
	}
	b.ownLocked("node-a", "node-a/current", current, open, true)
	b.ownLocked("node-a", "node-a/draining", draining, open, true)
	if b.owners["node-a/current"] != current || b.owners["node-a/draining"] != draining {
		t.Fatal("live connection not recorded as owner")
	}
	b.ownLocked("node-a", "node-a/current", draining, Request{Close: "current"}, true)
	if b.owners["node-a/current"] != current {
		t.Fatal("close on another connection forgot the owner")
	}
	b.ownLocked("node-a", "node-a/current", current, Request{Close: "current"}, true)
	if _, ok := b.owners["node-a/current"]; ok {
		t.Fatal("close did not forget the owner")
	}
}
