package guestprotocol

import (
	"context"
	"errors"
	"time"
)

type NetworkObserveRequest struct {
	Version     int    `json:"version"`
	GuestBootID string `json:"guest_boot_id"`
	AgentEpoch  string `json:"agent_epoch"`
}

func (q NetworkObserveRequest) Valid() bool {
	return q.Version == 1 && shutdownBoot.MatchString(q.GuestBootID) && shutdownID.MatchString(q.AgentEpoch)
}

type NetworkState struct {
	Version        int                `json:"version"`
	GuestBootID    string             `json:"guest_boot_id"`
	AgentEpoch     string             `json:"agent_epoch"`
	RebindSequence uint64             `json:"rebind_sequence"`
	Observed       NetworkObservation `json:"observed"`
}

func (s NetworkState) ValidateFor(q NetworkObserveRequest) error {
	if !q.Valid() || s.Version != 1 || s.GuestBootID != q.GuestBootID || s.AgentEpoch != q.AgentEpoch || s.RebindSequence > 1024 || !s.Observed.Config.Valid() || !s.Observed.matches(s.Observed.Config) {
		return errors.New("invalid guest network observation")
	}
	return nil
}
func (n *networkCoordinator) observe(ctx context.Context, q NetworkObserveRequest) (*NetworkState, string) {
	if !q.Valid() {
		return nil, "invalid_network_observe"
	}
	if q.GuestBootID != n.boot || q.AgentEpoch != n.epoch {
		return nil, "stale_incarnation"
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pending != nil {
		return nil, "network_rebind_in_progress"
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return nil, "network_observe_unconfirmed"
	}
	o, e := n.backend.Observe(ctx)
	if e != nil || !o.Config.Valid() || !o.matches(o.Config) || (n.generation > 0 && (o.Config != n.current || o.IfIndex != n.index)) || ctx.Err() != nil {
		return nil, "network_observe_unconfirmed"
	}
	return &NetworkState{Version: 1, GuestBootID: n.boot, AgentEpoch: n.epoch, RebindSequence: n.generation, Observed: o}, ""
}
