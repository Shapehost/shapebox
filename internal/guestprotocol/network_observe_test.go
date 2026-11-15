package guestprotocol

import (
	"context"
	"testing"
)

func TestNetworkObserveTracksRAMSequenceAndRejectsPartial(t *testing.T) {
	q := rebindFixture()
	n, m := rebindModel(q)
	query := NetworkObserveRequest{Version: 1, GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch}
	s, e := n.observe(context.Background(), query)
	if e != "" || s.ValidateFor(query) != nil || s.RebindSequence != 0 || s.Observed.Config != q.SourceConfig || m.applyCalls != 0 {
		t.Fatal("cold observation failed")
	}
	m.fail = true
	n.rebind(context.Background(), q)
	if s, e = n.observe(context.Background(), query); s != nil || e != "network_rebind_in_progress" {
		t.Fatal("partial network exposed as checkpointable")
	}
	m.fail = false
	n.rebind(context.Background(), q)
	s, e = n.observe(context.Background(), query)
	if e != "" || s.ValidateFor(query) != nil || s.RebindSequence != 1 || s.Observed.Config != q.TargetConfig {
		t.Fatal("RAM sequence not observed")
	}
	m.observation.Config = q.SourceConfig
	if s, e = n.observe(context.Background(), query); s != nil || e == "" {
		t.Fatal("current RAM binding drift accepted")
	}
	query.AgentEpoch = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, e = n.observe(context.Background(), query); e != "stale_incarnation" {
		t.Fatal("stale observer admitted")
	}
}
