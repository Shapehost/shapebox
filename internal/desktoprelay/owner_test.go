package desktoprelay

import (
	"context"
	"testing"

	"github.com/shapehost/shapebox/internal/guestdesktop"
)

// An Open response read just before its connection ended must not record the
// ended connection as the stream's owner: its owner entries were already
// removed, so the record would never be cleaned and would send the stream's
// renewals and close to a dead connection.
func TestOwnerRecordedOnlyForLiveConnections(t *testing.T) {
	b := New(context.Background())
	current, draining, ended := &peer{}, &peer{}, &peer{}
	b.peers["node-a"] = current
	b.draining["node-a"] = []*peer{draining}
	open := Request{Open: &guestdesktop.Open{}}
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
