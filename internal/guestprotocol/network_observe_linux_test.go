//go:build linux

package guestprotocol

import (
	"context"
	"testing"
)

func TestNetworkObserveWireIsolation(t *testing.T) {
	q := rebindFixture()
	n, _ := rebindModel(q)
	query := NetworkObserveRequest{Version: 1, GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch}
	request := Request{Version: 1, ID: "observe", Op: "network_observe", NetworkObserve: &query}
	if r := Handle(request); r.Error == "" {
		t.Fatal("standalone enabled network observer")
	}
	r := n.handle(context.Background(), request, HandleContext)
	if r.NetworkState == nil || r.NetworkState.ValidateFor(query) != nil {
		t.Fatalf("typed observation missing %+v", r)
	}
	for _, op := range []string{"ready", "exec", "shutdown", "network_rebind", "file", "pty", "clock_sync"} {
		bad := request
		bad.Op = op
		if r := n.handle(context.Background(), bad, HandleContext); r.Error != "invalid_request" {
			t.Fatalf("mixed %s admitted", op)
		}
	}
	request.Android = &AndroidObserveRequest{}
	if r := n.handle(context.Background(), request, HandleContext); r.Error != "invalid_request" {
		t.Fatal("Android payload mixed with network observation")
	}
	request.Android = nil
	request.Network = &q
	if r := n.handle(context.Background(), request, HandleContext); r.Error != "invalid_request" {
		t.Fatal("mixed observe/rebind admitted")
	}
	manager := &shutdownTestPTY{}
	shutdown := shutdownTestCoordinator(t, manager, func(context.Context) error { return nil }, func(context.Context) error { return nil })
	mixed := shutdownOuter(shutdownFixture())
	mixed.NetworkObserve = &query
	if r := shutdown.handle(context.Background(), mixed, HandleContext); r.Error != "invalid_request" {
		t.Fatal("shutdown admitted network payload")
	}
}
