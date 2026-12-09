package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"slices"
)

// CheckpointNetworkEvidence binds the closed host gate, exact RAM rebind, and
// activation. Packet policy evidence is separately required in Evidence.Network.
type CheckpointNetworkEvidence struct {
	Version         int                                `json:"version"`
	Stage           PersistentNetworkStage             `json:"stage"`
	Request         guestprotocol.NetworkRebindRequest `json:"request"`
	Acknowledgement guestprotocol.NetworkRebindResult  `json:"acknowledgement"`
	Activation      PersistentNetworkActivation        `json:"activation"`
}

func checkpointNetworkReady(r guestprotocol.Response, id, boot string) bool {
	return r.Version == 1 && r.ID == id && r.Error == "" && r.Exec == nil && r.Clock == nil && r.File == nil && r.PTY == nil && r.Discover == nil && r.Shutdown == nil && r.Network == nil && r.NetworkState == nil && r.NetworkBootID == boot && ownershipBoot.MatchString(boot) && operationPattern.MatchString(r.PTYAgentEpoch) && slices.Contains(r.Capabilities, guestprotocol.NetworkRebindCapability)
}
func checkpointNetworkResumeValid(c ResumeCommand, e Evidence) bool {
	if c.Manifest.Source.NetworkMode == "isolated_no_nic" {
		return e.CheckpointNetwork == nil
	}
	p := e.CheckpointNetwork
	if p == nil || c.Manifest.Network == nil || !e.NetworkRebind || !persistentNetworkPassed(e.Network) {
		return false
	}
	return checkpointNetworkProofValid(c, *p)
}
func checkpointNetworkRequestValid(c ResumeCommand, s PersistentNetworkStage, q guestprotocol.NetworkRebindRequest) bool {
	source := c.Manifest.Network
	if source == nil || !c.Valid() {
		return false
	}
	target := guestprotocol.NetworkConfig{Slot: q.TargetConfig.Slot, GuestCIDR: s.Config.GuestCIDR, Gateway: s.Config.Gateway, MAC: s.Config.MAC, GatewayMAC: s.GatewayMAC}
	return s.Version == 1 && s.OperationID == c.Identity.OperationID && digestPattern.MatchString(s.ClaimSHA256) && q.Valid() && q.ResumeOperationID == c.Identity.OperationID && q.ResumeCommandSHA256 == c.SHA256() && q.RuntimeID == c.Identity.OperationID && q.GuestBootID == c.Manifest.Source.GuestBootID && q.AgentEpoch == source.AgentEpoch && q.Generation == source.RebindSequence+1 && q.SourceConfig == source.Config && q.TargetConfig == target && s.Config == persistentPoolAddresses(q.TargetConfig.Slot).PersistentNetworkConfig && q.ClaimSHA256 == s.ClaimSHA256
}
func checkpointNetworkProofValid(c ResumeCommand, p CheckpointNetworkEvidence) bool {
	return p.Version == 1 && checkpointNetworkRequestValid(c, p.Stage, p.Request) && p.Acknowledgement.ValidateFor(p.Request) == nil && p.Acknowledgement.Observed.IfIndex == c.Manifest.Network.IfIndex && p.Activation.Version == 1 && p.Activation.Stage == p.Stage
}

func checkpointBackendNetwork(ctx context.Context, b persistentBackend, p Profile) (*checkpoint.NetworkSnapshot, error) {
	if persistentNetworkMode(p) == "isolated_no_nic" {
		return nil, nil
	}
	v, ok := b.(interface {
		CheckpointNetwork(context.Context) (*checkpoint.NetworkSnapshot, error)
	})
	if !ok {
		return nil, ErrRecoveryRequired
	}
	return v.CheckpointNetwork(ctx)
}

func checkpointNetworkReply(r guestprotocol.Response, id string) bool {
	return r.Version == 1 && r.ID == id && r.Error == "" && r.Exec == nil && r.Clock == nil && r.File == nil && r.PTY == nil && r.Discover == nil && r.Shutdown == nil && r.ShutdownBootID == "" && r.NetworkBootID == "" && r.PTYAgentEpoch == "" && len(r.Capabilities) == 0
}

// No activation can occur until an exact acknowledgement is durably published.
// Any ambiguous activation remains owned and must be drained by the caller.
func checkpointRebindAndActivate(ctx context.Context, p CheckpointNetworkEvidence, ifindex int, verify func(context.Context) error, call func(context.Context, guestprotocol.Request) (guestprotocol.Response, error), ack func(guestprotocol.NetworkRebindResult) error, activate func(context.Context, PersistentNetworkStage) (PersistentNetworkActivation, error), publish func(CheckpointNetworkEvidence) error) (*CheckpointNetworkEvidence, error) {
	if !p.Request.Valid() || ifindex < 1 || p.Stage.OperationID != p.Request.ResumeOperationID || p.Stage.ClaimSHA256 != p.Request.ClaimSHA256 {
		return nil, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if e := verify(ctx); e != nil {
		return nil, e
	}
	r, e := call(ctx, guestprotocol.Request{Version: 1, ID: p.Request.ResumeOperationID, Op: "network_rebind", Network: &p.Request})
	if e != nil {
		return nil, e
	}
	if !checkpointNetworkReply(r, p.Request.ResumeOperationID) || r.NetworkState != nil || r.Network == nil || r.Network.ValidateFor(p.Request) != nil || r.Network.Observed.IfIndex != ifindex {
		return nil, ErrRecoveryRequired
	}
	if e = ack(*r.Network); e != nil {
		return nil, e
	}
	p.Acknowledgement = *r.Network
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	p.Activation, e = activate(ctx, p.Stage)
	if e != nil {
		return nil, e
	}
	if p.Activation.Version != 1 || p.Activation.Stage != p.Stage {
		return nil, ErrRecoveryRequired
	}
	if e = publish(p); e != nil {
		return nil, e
	}
	return &p, nil
}
