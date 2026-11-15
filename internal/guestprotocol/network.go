package guestprotocol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

const NetworkRebindCapability = "network-rebind-v1"

// NetworkConfig describes only the fixed eth0 pool profile. DNS and IPv6 policy
// cannot be selected by a caller. GatewayMAC is observed by the trusted host.
type NetworkConfig struct {
	Slot       int    `json:"slot"`
	GuestCIDR  string `json:"guest_cidr"`
	Gateway    string `json:"gateway"`
	MAC        string `json:"mac"`
	GatewayMAC string `json:"gateway_mac"`
}

func (c NetworkConfig) Valid() bool {
	m, e := net.ParseMAC(c.GatewayMAC)
	return c.Slot >= 1 && c.Slot <= 32 && c.GuestCIDR == fmt.Sprintf("10.252.0.%d/30", c.Slot*4+2) && c.Gateway == fmt.Sprintf("10.252.0.%d", c.Slot*4+1) && c.MAC == fmt.Sprintf("06:00:fc:00:%02x:02", c.Slot) && e == nil && len(m) == 6 && m.String() == c.GatewayMAC && m[0]&1 == 0 && c.GatewayMAC != "00:00:00:00:00:00" && c.GatewayMAC != c.MAC
}

// Runtime/command/claim identities are echoed bindings, not independently
// authenticated control-plane authority. The assigned host vsock is the trust boundary.
type NetworkRebindRequest struct {
	Version             int    `json:"version"`
	ResumeOperationID   string `json:"resume_operation_id"`
	ResumeCommandSHA256 string `json:"resume_command_sha256"`
	RuntimeID           string `json:"runtime_id"`
	GuestBootID         string `json:"guest_boot_id"`
	AgentEpoch          string `json:"agent_epoch"`
	// Generation is the listener RAM rebind sequence, starting at one. It is
	// independent of control-plane machine generation (first resume may be two).
	Generation   uint64        `json:"generation"`
	ClaimSHA256  string        `json:"claim_sha256"`
	SourceConfig NetworkConfig `json:"source_config"`
	TargetConfig NetworkConfig `json:"target_config"`
}

func (q NetworkRebindRequest) Valid() bool {
	return q.Version == 1 && shutdownID.MatchString(q.ResumeOperationID) && shutdownHash.MatchString(q.ResumeCommandSHA256) && shutdownID.MatchString(q.RuntimeID) && shutdownBoot.MatchString(q.GuestBootID) && shutdownID.MatchString(q.AgentEpoch) && q.Generation > 0 && q.Generation <= 1024 && shutdownHash.MatchString(q.ClaimSHA256) && q.SourceConfig.Valid() && q.TargetConfig.Valid()
}
func (q NetworkRebindRequest) SHA256() string {
	b, _ := json.Marshal(q)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

type NetworkObservation struct {
	IfIndex      int           `json:"ifindex"`
	Config       NetworkConfig `json:"config"`
	Up           bool          `json:"up"`
	IPv6Disabled bool          `json:"ipv6_disabled"`
	DNS          string        `json:"dns"`
}

func (o NetworkObservation) matches(c NetworkConfig) bool {
	return o.IfIndex > 0 && o.Config == c && o.Up && o.IPv6Disabled && o.DNS == "1.1.1.1"
}

type NetworkRebindResult struct {
	Version       int                `json:"version"`
	RequestSHA256 string             `json:"request_sha256"`
	GuestBootID   string             `json:"guest_boot_id"`
	AgentEpoch    string             `json:"agent_epoch"`
	Generation    uint64             `json:"generation"`
	Observed      NetworkObservation `json:"observed"`
}

func (r NetworkRebindResult) ValidateFor(q NetworkRebindRequest) error {
	if !q.Valid() || r.Version != 1 || r.RequestSHA256 != q.SHA256() || r.GuestBootID != q.GuestBootID || r.AgentEpoch != q.AgentEpoch || r.Generation != q.Generation || !r.Observed.matches(q.TargetConfig) {
		return errors.New("invalid network rebind acknowledgement")
	}
	return nil
}

// Observe must reject extra addresses/routes/neighbors, not normalize them away.
// Apply must refuse a replaced eth0 and use only the fixed network profile.
type networkBackend interface {
	Observe(context.Context) (NetworkObservation, error)
	Apply(context.Context, int, NetworkConfig) error
}
type networkCoordinator struct {
	mu          sync.Mutex
	boot, epoch string
	backend     networkBackend
	generation  uint64
	current     NetworkConfig
	pending     *NetworkRebindRequest
	last        *NetworkRebindRequest
	index       int
}

func newNetworkCoordinator(boot, epoch string, backend networkBackend) *networkCoordinator {
	return &networkCoordinator{boot: boot, epoch: epoch, backend: backend}
}
func (n *networkCoordinator) rebind(ctx context.Context, q NetworkRebindRequest) (*NetworkRebindResult, string) {
	if !q.Valid() {
		return nil, "invalid_network_rebind"
	}
	if q.GuestBootID != n.boot || q.AgentEpoch != n.epoch {
		return nil, "stale_incarnation"
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return nil, "network_rebind_unconfirmed"
	}
	if n.pending != nil && *n.pending != q {
		return nil, "network_rebind_conflict"
	}
	if n.pending == nil && n.last != nil && *n.last == q {
		o, e := n.backend.Observe(ctx)
		if e != nil || o.IfIndex != n.index || !o.matches(q.TargetConfig) {
			return nil, "network_rebind_unconfirmed"
		}
		return n.result(q, o), ""
	}
	if n.pending == nil {
		if q.Generation != n.generation+1 || (n.generation > 0 && q.SourceConfig != n.current) {
			return nil, "network_rebind_conflict"
		}
		o, e := n.backend.Observe(ctx)
		if e != nil || !o.matches(q.SourceConfig) || (n.index != 0 && n.index != o.IfIndex) {
			return nil, "network_rebind_unconfirmed"
		}
		n.index = o.IfIndex
		n.pending = &q
	}
	// A partial operation retains the exact request in RAM. Only this request can
	// finish; neither reconnect nor process restart reconstructs authority from disk.
	if e := n.backend.Apply(ctx, n.index, q.TargetConfig); e != nil {
		return nil, "network_rebind_unconfirmed"
	}
	o, e := n.backend.Observe(ctx)
	if e != nil || o.IfIndex != n.index || !o.matches(q.TargetConfig) || ctx.Err() != nil {
		return nil, "network_rebind_unconfirmed"
	}
	n.generation = q.Generation
	n.current = q.TargetConfig
	n.last = &q
	n.pending = nil
	return n.result(q, o), ""
}
func (n *networkCoordinator) result(q NetworkRebindRequest, o NetworkObservation) *NetworkRebindResult {
	return &NetworkRebindResult{Version: 1, RequestSHA256: q.SHA256(), GuestBootID: n.boot, AgentEpoch: n.epoch, Generation: q.Generation, Observed: o}
}
