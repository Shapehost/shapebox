//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"path/filepath"
	"time"
)

func (n *PersistentNetwork) checkpointGuestConfig(ctx context.Context) (guestprotocol.NetworkConfig, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.allocated || n.released {
		return guestprotocol.NetworkConfig{}, ErrRecoveryRequired
	}
	raw, e := n.net.ns(ctx, "", "/usr/sbin/ip", "-j", "link", "show")
	if e != nil {
		return guestprotocol.NetworkConfig{}, e
	}
	mac, e := poolGatewayMAC(raw)
	if e != nil {
		return guestprotocol.NetworkConfig{}, e
	}
	a := persistentPoolAddresses(n.claim.Slot)
	c := guestprotocol.NetworkConfig{Slot: n.claim.Slot, GuestCIDR: a.GuestCIDR, Gateway: a.Gateway, MAC: a.MAC, GatewayMAC: mac}
	if !c.Valid() || (n.claim.TapMAC != "" && mac != n.claim.TapMAC) {
		return guestprotocol.NetworkConfig{}, ErrRecoveryRequired
	}
	return c, nil
}
func (s *persistentSession) CheckpointNetwork(ctx context.Context) (*checkpoint.NetworkSnapshot, error) {
	if persistentNetworkMode(s.p) == "isolated_no_nic" {
		if s.network != nil {
			return nil, ErrRecoveryRequired
		}
		return nil, nil
	}
	if s.network == nil || !s.evidence.NetworkRebind || !persistentNetworkPassed(s.evidence.Network) || !s.evidence.Network.appliedLimitsMatch(s.p.RuntimeShape()) {
		return nil, ErrRecoveryRequired
	}
	if _, e := s.ownershipNetworkClaim(ctx); e != nil {
		return nil, e
	}
	cfg, e := s.network.checkpointGuestConfig(ctx)
	if e != nil {
		return nil, e
	}
	ready, e := guestRequest(ctx, s.vsock, guestprotocol.Request{Version: 1, ID: "checkpoint-network-ready", Op: "ready"})
	if e != nil || !checkpointNetworkReady(ready, "checkpoint-network-ready", s.evidence.GuestBootID) {
		return nil, ErrRecoveryRequired
	}
	q := guestprotocol.NetworkObserveRequest{Version: 1, GuestBootID: s.evidence.GuestBootID, AgentEpoch: ready.PTYAgentEpoch}
	r, e := guestRequest(ctx, s.vsock, guestprotocol.Request{Version: 1, ID: "checkpoint-network-observe", Op: "network_observe", NetworkObserve: &q})
	if e != nil || !checkpointNetworkReply(r, "checkpoint-network-observe") || r.Network != nil || r.NetworkState == nil || r.NetworkState.ValidateFor(q) != nil {
		return nil, ErrRecoveryRequired
	}
	state := r.NetworkState
	out := &checkpoint.NetworkSnapshot{AgentEpoch: q.AgentEpoch, RebindSequence: state.RebindSequence, Config: state.Observed.Config, IfIndex: state.Observed.IfIndex}
	if out.Config != cfg || !out.ValidFor("restricted_ipv4_egress") {
		return nil, ErrRecoveryRequired
	}
	return out, nil
}
func (s *persistentSession) prepareCheckpointNetwork(ctx context.Context, m checkpoint.Manifest, commandSHA string) error {
	if m.Network == nil || s.network == nil || s.restoreNetworkStage == nil {
		return ErrRecoveryRequired
	}
	cfg, e := s.network.checkpointGuestConfig(ctx)
	if e != nil {
		return e
	}
	q := guestprotocol.NetworkRebindRequest{Version: 1, ResumeOperationID: s.id, ResumeCommandSHA256: commandSHA, RuntimeID: s.id, GuestBootID: m.Source.GuestBootID, AgentEpoch: m.Network.AgentEpoch, Generation: m.Network.RebindSequence + 1, ClaimSHA256: s.restoreNetworkStage.ClaimSHA256, SourceConfig: m.Network.Config, TargetConfig: cfg}
	if !q.Valid() || cfg.GatewayMAC != s.restoreNetworkStage.GatewayMAC {
		return ErrRecoveryRequired
	}
	dir, e := checkpointDirectory(s.p.Workspace, "checkpoint-network")
	if e != nil {
		return e
	}
	s.restoreNetworkRequest = &q
	return writeExclusive(dir, s.id+".request.json", checkpointNetworkIntent{1, m.SHA256(), *s.restoreNetworkStage, q})
}
func (s *persistentSession) activateCheckpointNetwork(ctx context.Context, ready guestprotocol.Response, m checkpoint.Manifest) error {
	if s.restoreNetworkRequest == nil || s.restoreNetworkStage == nil || s.network == nil || m.Network == nil || !checkpointNetworkReady(ready, "persistent-ready", m.Source.GuestBootID) || ready.PTYAgentEpoch != m.Network.AgentEpoch {
		return ErrRecoveryRequired
	}
	q := *s.restoreNetworkRequest
	bounded, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	dir := filepath.Join(s.p.Workspace, "checkpoint-network")
	proof, e := checkpointRebindAndActivate(bounded, CheckpointNetworkEvidence{Version: 1, Stage: *s.restoreNetworkStage, Request: q}, m.Network.IfIndex,
		func(c context.Context) error { return s.network.VerifyClosedForRestore(c, *s.restoreNetworkStage) },
		func(c context.Context, q guestprotocol.Request) (guestprotocol.Response, error) {
			return guestRequest(c, s.vsock, q)
		},
		func(r guestprotocol.NetworkRebindResult) error { return writeExclusive(dir, s.id+".ack.json", r) },
		s.network.ActivateForRestore,
		func(p CheckpointNetworkEvidence) error { return writeExclusive(dir, s.id+".active.json", p) })
	if e != nil {
		return e
	}
	s.evidence.CheckpointNetwork = proof

	return nil
}

// Decode a pinned staged claim without changing phase. Both staged and active
// records contain the same immutable payload, so prepared ownership stays valid.
//
// It reads the whole pool, outside f.mu (a restore launch and a checkpoint
// capture run without it), so it takes the shared pool lock like every other
// in-process pool reader: the qualification history prune removes released
// qualification records under that lock, and an unlocked read could see one
// vanish between the listing and its read and refuse the restore. Lock order
// n.mu -> pool, as in Setup and Close. No caller holds the pool lock here:
// the restore path took and released it in SetupForRestorePreferringFreshSlot
// just before, and checkpoint capture never takes it.
func (s *persistentSession) stagedOwnershipNetworkClaim(ctx context.Context) (string, error) {
	if s.restoreNetworkStage == nil || s.network == nil {
		return "", ErrRecoveryRequired
	}
	n := s.network
	n.mu.Lock()
	defer n.mu.Unlock()
	lock, e := poolLock(ctx)
	if e != nil {
		return "", e
	}
	defer lock.Close()
	entries, e := readPool(s.p.networkWorkspace)
	if e != nil {
		return "", e
	}
	entry, ok := entries[s.id]
	owner, e := poolOwner()
	if e != nil {
		return "", e
	}
	if !ok || !entry.Staged || entry.Released || entry.Claim != n.claim || entry.Claim.Owner != owner || !n.staged || n.released || n.restoreStage() != *s.restoreNetworkStage {
		return "", ErrRecoveryRequired
	}
	raw, e := json.Marshal(entry.Claim)
	if e != nil {
		return "", e
	}
	return generationDigest(raw), nil
}
