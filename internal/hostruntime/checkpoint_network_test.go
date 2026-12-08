package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"reflect"
	"strings"
	"testing"
)

func networkRestoreProofFixture() (ResumeCommand, CheckpointNetworkEvidence) {
	s, m, c := checkpointCommandFixture()
	source := guestprotocol.NetworkConfig{Slot: 1, GuestCIDR: "10.252.0.6/30", Gateway: "10.252.0.5", MAC: "06:00:fc:00:01:02", GatewayMAC: "06:11:22:33:44:55"}
	target := guestprotocol.NetworkConfig{Slot: 2, GuestCIDR: "10.252.0.10/30", Gateway: "10.252.0.9", MAC: "06:00:fc:00:02:02", GatewayMAC: "06:11:22:33:44:66"}
	s.Source.NetworkMode = "restricted_ipv4_egress"
	s.Network = &checkpoint.NetworkSnapshot{AgentEpoch: strings.Repeat("a", 32), IfIndex: 2, Config: source}
	m.Source = s.ManifestSource()
	m.Network = s.Network
	c.Manifest = m
	c.ManifestSHA256 = m.SHA256()
	stage := PersistentNetworkStage{Version: 1, OperationID: c.Identity.OperationID, ClaimSHA256: strings.Repeat("7", 64), GatewayMAC: target.GatewayMAC, Config: PersistentNetworkConfig{TapName: "tap0", GuestIP: "10.252.0.10", GuestCIDR: target.GuestCIDR, Gateway: target.Gateway, MAC: target.MAC, DNSServer: "1.1.1.1"}}
	q := guestprotocol.NetworkRebindRequest{Version: 1, ResumeOperationID: c.Identity.OperationID, ResumeCommandSHA256: c.SHA256(), RuntimeID: c.Identity.OperationID, GuestBootID: m.Source.GuestBootID, AgentEpoch: s.Network.AgentEpoch, Generation: 1, ClaimSHA256: stage.ClaimSHA256, SourceConfig: source, TargetConfig: target}
	ack := guestprotocol.NetworkRebindResult{Version: 1, RequestSHA256: q.SHA256(), GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, Generation: 1, Observed: guestprotocol.NetworkObservation{IfIndex: 2, Config: target, Up: true, IPv6Disabled: true, DNS: "1.1.1.1"}}
	return c, CheckpointNetworkEvidence{Version: 1, Stage: stage, Request: q, Acknowledgement: ack, Activation: PersistentNetworkActivation{Version: 1, Stage: stage}}
}
func networkPassedFixture() *NetworkEvidence {
	return &NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true, SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true, Counters: map[string]uint64{"private_drops": 2, "host_drops": 1, "other_drops": 1, "ip_spoof_drops": 1, "mac_spoof_drops": 1, "mac_spoof_ipv4_drops": 1, "ipv6_drops": 1, "inter_vm_drops": 1}}
}
func TestCheckpointNetworkProofExactBindings(t *testing.T) {
	c, p := networkRestoreProofFixture()
	e := Evidence{NetworkRebind: true, Network: networkPassedFixture(), CheckpointNetwork: &p}
	if !c.Valid() || !checkpointNetworkResumeValid(c, e) {
		t.Fatal("fixture")
	}
	raw, _ := json.Marshal(e)
	var decoded Evidence
	if json.Unmarshal(raw, &decoded) != nil || !checkpointNetworkResumeValid(c, decoded) {
		t.Fatal("durable proof roundtrip")
	}
	for _, change := range []func(*CheckpointNetworkEvidence){func(p *CheckpointNetworkEvidence) { p.Request.Generation++ }, func(p *CheckpointNetworkEvidence) { p.Request.SourceConfig = p.Request.TargetConfig }, func(p *CheckpointNetworkEvidence) { p.Request.ResumeCommandSHA256 = strings.Repeat("8", 64) }, func(p *CheckpointNetworkEvidence) { p.Stage.GatewayMAC = "06:11:22:33:44:77" }, func(p *CheckpointNetworkEvidence) { p.Acknowledgement.Observed.IfIndex++ }, func(p *CheckpointNetworkEvidence) { p.Activation.Stage.ClaimSHA256 = strings.Repeat("8", 64) }} {
		copy := p
		change(&copy)
		e.CheckpointNetwork = &copy
		if checkpointNetworkResumeValid(c, e) {
			t.Fatal("forged binding accepted")
		}
	}
	e.CheckpointNetwork = &p
	e.NetworkRebind = false
	if checkpointNetworkResumeValid(c, e) {
		t.Fatal("missing capability")
	}
	e.NetworkRebind = true
	e.Network.IPv6Denied = false
	if checkpointNetworkResumeValid(c, e) {
		t.Fatal("missing fresh policy proof")
	}
}
func TestCheckpointNetworkAckDurabilityPrecedesActivation(t *testing.T) {
	for _, failure := range []string{"none", "closed", "request", "wrong-ack", "wrong-ifindex", "mixed-response", "ack-fsync", "activate", "proof-fsync"} {
		t.Run(failure, func(t *testing.T) {
			_, p := networkRestoreProofFixture()
			var calls []string
			step := func(name string) error {
				calls = append(calls, name)
				if failure == name {
					return errors.New("injected")
				}
				return nil
			}
			result, e := checkpointRebindAndActivate(context.Background(), p, 2,
				func(context.Context) error { return step("closed") },
				func(_ context.Context, q guestprotocol.Request) (guestprotocol.Response, error) {
					if e := step("request"); e != nil {
						return guestprotocol.Response{}, e
					}
					ack := p.Acknowledgement
					if failure == "wrong-ack" {
						ack.Generation++
					}
					if failure == "wrong-ifindex" {
						ack.Observed.IfIndex++
					}
					r := guestprotocol.Response{Version: 1, ID: q.ID, Network: &ack}
					if failure == "mixed-response" {
						r.Capabilities = []string{"exec-v1"}
					}
					return r, nil
				},
				func(guestprotocol.NetworkRebindResult) error { return step("ack-fsync") },
				func(context.Context, PersistentNetworkStage) (PersistentNetworkActivation, error) {
					return p.Activation, step("activate")
				},
				func(CheckpointNetworkEvidence) error { return step("proof-fsync") })
			if failure == "none" {
				if e != nil || result == nil || !reflect.DeepEqual(calls, []string{"closed", "request", "ack-fsync", "activate", "proof-fsync"}) {
					t.Fatalf("order %v %v", calls, e)
				}
			} else {
				if e == nil || result != nil {
					t.Fatal("failure accepted")
				}
				if failure != "activate" && failure != "proof-fsync" {
					for _, call := range calls {
						if call == "activate" {
							t.Fatalf("gate opened without durable exact ACK: %v", calls)
						}
					}
				}
			}
		})
	}
}

func TestCheckpointNetworkFreshSlotPreferencePreservesCapacity(t *testing.T) {
	used := map[int]bool{}
	if persistentPreferredSlot(used, 1) != 2 {
		t.Fatal("did not prefer new address")
	}
	for i := 2; i <= persistentNetworkSlots; i++ {
		used[i] = true
	}
	if persistentPreferredSlot(used, 1) != 1 {
		t.Fatal("free source slot stranded")
	}
	used[1] = true
	if persistentPreferredSlot(used, 1) != 0 {
		t.Fatal("overallocated")
	}
}

func TestCheckpointNetworkReadyRequiresExactGuestIncarnation(t *testing.T) {
	c, _ := networkRestoreProofFixture()
	r := guestprotocol.Response{Version: 1, ID: "ready", Capabilities: []string{guestprotocol.NetworkRebindCapability}, NetworkBootID: c.Manifest.Source.GuestBootID, PTYAgentEpoch: c.Manifest.Network.AgentEpoch}
	if !checkpointNetworkReady(r, "ready", r.NetworkBootID) {
		t.Fatal("fixture")
	}
	for _, change := range []func(*guestprotocol.Response){func(r *guestprotocol.Response) { r.NetworkBootID = "" }, func(r *guestprotocol.Response) { r.PTYAgentEpoch = "" }, func(r *guestprotocol.Response) { r.Capabilities = nil }, func(r *guestprotocol.Response) { r.NetworkState = &guestprotocol.NetworkState{} }, func(r *guestprotocol.Response) { r.ID = "foreign" }} {
		copy := r
		change(&copy)
		if checkpointNetworkReady(copy, "ready", r.NetworkBootID) {
			t.Fatal("unqualified capability accepted")
		}
	}
}
