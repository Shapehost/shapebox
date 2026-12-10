package hostruntime

import (
	"fmt"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"path/filepath"
	"strings"
)

const persistentNetworkSlots = 32
const persistentNetworkRecords = 1024

type PersistentNetworkConfig struct {
	TapName   string `json:"tap_name"`
	GuestIP   string `json:"guest_ip"`
	Gateway   string `json:"gateway"`
	GuestCIDR string `json:"guest_cidr"`
	MAC       string `json:"mac"`
	DNSServer string `json:"dns_server"`
}
type poolAddresses struct {
	PersistentNetworkConfig
	GuestSubnet, TransitSubnet, HostIP, PeerIP string
}

func persistentPoolAddresses(slot int) poolAddresses {
	offset := slot * 4
	return poolAddresses{PersistentNetworkConfig: PersistentNetworkConfig{TapName: "tap0", GuestIP: fmt.Sprintf("10.252.0.%d", offset+2), Gateway: fmt.Sprintf("10.252.0.%d", offset+1), GuestCIDR: fmt.Sprintf("10.252.0.%d/30", offset+2), MAC: fmt.Sprintf("06:00:fc:00:%02x:02", slot), DNSServer: "1.1.1.1"}, GuestSubnet: fmt.Sprintf("10.252.0.%d/30", offset), TransitSubnet: fmt.Sprintf("10.253.0.%d/30", offset), HostIP: fmt.Sprintf("10.253.0.%d", offset+1), PeerIP: fmt.Sprintf("10.253.0.%d", offset+2)}
}
func validPoolIdentity(workspace, id, namespace string) bool {
	return filepath.IsAbs(workspace) && filepath.Clean(workspace) == workspace && operationPattern.MatchString(id) && validPoolNamespace(id, namespace)
}

// Use a valid host address outside this guest's /30. Its own broadcast address
// can be discarded by routing before reaching the firewall's spoof counter.
func persistentSpoofIP(slot int) string {
	return persistentPoolAddresses(slot%persistentNetworkSlots + 1).GuestIP
}

func validPoolNamespace(id, namespace string) bool {
	return namespace == "ac-persistent-"+id || namespace == "ac-qualification-"+id
}

// PersistentNetworkStage is a host-only closed-egress receipt. It does not attest
// guest reconfiguration or packet enforcement probes.
type PersistentNetworkStage struct {
	GatewayMAC  string                  `json:"gateway_mac,omitempty"`
	Version     int                     `json:"version"`
	OperationID string                  `json:"operation_id"`
	ClaimSHA256 string                  `json:"claim_sha256"`
	Config      PersistentNetworkConfig `json:"config"`
}
type PersistentNetworkActivation struct {
	Version int                    `json:"version"`
	Stage   PersistentNetworkStage `json:"stage"`
}

func persistentPreferredSlot(used map[int]bool, previous int) int {
	for i := 1; i <= persistentNetworkSlots; i++ {
		if i != previous && !used[i] {
			return i
		}
	}
	if previous > 0 && previous <= persistentNetworkSlots && !used[previous] {
		return previous
	}
	return 0
}

// poolPolicy derives the per-slot guest policy from the smoke policy by binding the
// slot guest address and MAC. It is portable so rule-level isolation tests run on
// every development platform; only installation is Linux-specific.
func poolPolicy(table, ingress, egress string, outer bool, a poolAddresses, limits runtimeprofile.NetworkLimits) string {
	policy := strings.NewReplacer("10.250.0.2", a.GuestIP, "06:00:0a:fa:00:02", a.MAC).Replace(networkPolicy(table, ingress, egress, outer, limits))
	if !outer {
		policy = strings.Replace(policy, "counter mac_spoof_drops { }", "counter mac_spoof_drops { }\n counter mac_spoof_ipv4_drops { }", 1)
		generic := fmt.Sprintf("iifname \"tap0\" ether saddr != %s counter name mac_spoof_drops drop", a.MAC)
		ipv4 := fmt.Sprintf("iifname \"tap0\" meta nfproto ipv4 ether saddr != %s counter name mac_spoof_drops counter name mac_spoof_ipv4_drops drop", a.MAC)
		policy = strings.Replace(policy, generic, ipv4+"\n "+generic, 1)
	}
	return policy
}

// poolNamespacePolicy is the complete VM-namespace ruleset for one slot: the
// slot's inet table and its ARP guard (guestARPPolicy), loaded by one nft
// transaction and bound together by NamespacePolicySHA256.
func poolNamespacePolicy(table, egress string, a poolAddresses, limits runtimeprofile.NetworkLimits) string {
	return guestNamespacePolicy(poolPolicy(table, "tap0", egress, false, a, limits), table, "tap0", a.GuestIP, a.MAC)
}

// HeldPersistentNetwork is the host side of one live persistent network
// allocation, exactly as the product's setup created it
// (network_pool_linux.go PersistentNetwork.setup) and its claim records it:
// the veth host end HostLink ("acpo" + the first 10 characters of the claim
// ID) with the recorded ifindex and the alias HostLinkAliasPrefix + claim ID,
// its one address HostIP/30, the host nftables table HostTable ("acpn_" + the
// first 12 characters) whose canonical digest is the recorded host policy,
// the namespace's table with the recorded namespace policy, and the routes
// on the host end (the transit subnet's kernel routes and GuestRoute). It is
// returned by InspectHeldPersistentNetwork only.
type HeldPersistentNetwork struct {
	ID                    string `json:"id"`
	Namespace             string `json:"namespace"`
	Slot                  int    `json:"slot"`
	HostLink              string `json:"host_link"`
	HostIfIndex           int    `json:"host_ifindex"`
	HostAddress           string `json:"host_address"`
	HostTable             string `json:"host_table"`
	HostPolicySHA256      string `json:"host_policy_sha256"`
	NamespacePolicySHA256 string `json:"namespace_policy_sha256"`
	GuestRoute            string `json:"guest_route"`
}

// StagedPersistentNetwork is one staged, never-activated pool allocation as
// the product's restore setup left it (the M5 r4 abandon mode w5ppp-i5: the
// transition launch staged it and its spawn guard refused). It is returned
// by InspectStagedPersistentNetwork only, and ReleaseStagedPersistentNetwork
// releases exactly that value.
type StagedPersistentNetwork struct {
	ID                    string `json:"id"`
	Namespace             string `json:"namespace"`
	Slot                  int    `json:"slot"`
	Owner                 string `json:"owner"`
	HostLink              string `json:"host_link"`
	HostIfIndex           int    `json:"host_ifindex"`
	HostAddress           string `json:"host_address"`
	HostTable             string `json:"host_table"`
	InnerIfIndex          int    `json:"inner_ifindex"`
	TapIfIndex            int    `json:"tap_ifindex"`
	TapMAC                string `json:"tap_mac"`
	NamespaceDevice       uint64 `json:"namespace_device"`
	NamespaceInode        uint64 `json:"namespace_inode"`
	HostPolicySHA256      string `json:"host_policy_sha256"`
	NamespacePolicySHA256 string `json:"namespace_policy_sha256"`
	// ClaimSHA256 is the SHA-256 of the staged record's claim, the stage's
	// ClaimSHA256 (PersistentNetworkStage).
	ClaimSHA256 string `json:"claim_sha256"`
}

// HeldHostLink is the host end name of claim id's veth (PersistentNetwork).
func HeldHostLink(id string) string {
	if len(id) < 10 {
		return ""
	}
	return "acpo" + id[:10]
}

// HeldHostTable is the host nftables table name of claim id.
func HeldHostTable(id string) string {
	if len(id) < 12 {
		return ""
	}
	return "acpn_" + id[:12]
}
