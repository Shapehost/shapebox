package guestpty

import (
	"encoding/json"
	"strings"
	"testing"
)

func testDiscovery() Discovery {
	return Discovery{Version: Version, ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("5", 64), NodeID: "node-lab", NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1}
}
func TestDiscoveryHashBindsEveryRuntimeIdentityField(t *testing.T) {
	original := testDiscovery()
	hash, err := original.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	mutations := []func(*Discovery){func(d *Discovery) { d.ProjectID = strings.Repeat("a", 32) }, func(d *Discovery) { d.MachineID = strings.Repeat("a", 32) }, func(d *Discovery) { d.AssignmentID = strings.Repeat("a", 32) }, func(d *Discovery) { d.StartOperationID = strings.Repeat("a", 32) }, func(d *Discovery) { d.StartCommandSHA256 = strings.Repeat("a", 64) }, func(d *Discovery) { d.NodeID = "other" }, func(d *Discovery) { d.NodeGenerationSHA256 = strings.Repeat("a", 64) }, func(d *Discovery) { d.MachineGeneration++ }, func(d *Discovery) { d.AssignmentEpoch++ }}
	for _, mutate := range mutations {
		changed := original
		mutate(&changed)
		other, err := changed.SHA256()
		if err != nil || other == hash {
			t.Fatal("discovery identity not bound", err)
		}
	}
	raw, err := original.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if json.Unmarshal(raw, &fields) != nil {
		t.Fatal("invalid canonical discovery")
	}
	if _, ok := fields["agent_epoch"]; ok {
		t.Fatal("discovery depends on an unknown epoch")
	}
	if len(fields) != 10 {
		t.Fatal("unexpected discovery fields")
	}
	for _, mutate := range []func(*Discovery){func(d *Discovery) { d.Version = 2 }, func(d *Discovery) { d.NodeID = "../node" }, func(d *Discovery) { d.AssignmentEpoch = 0 }, func(d *Discovery) { d.StartCommandSHA256 = "" }} {
		invalid := original
		mutate(&invalid)
		if invalid.Validate() == nil {
			t.Fatal("invalid discovery accepted")
		}
	}
}
func TestDiscoveryResultRequiresBoundHashCapabilityAndEpoch(t *testing.T) {
	request := testDiscovery()
	hash, _ := request.SHA256()
	result := DiscoveryResult{Version: Version, RequestSHA256: hash, AgentEpoch: strings.Repeat("a", 32), Capability: Capability}
	if result.ValidateFor(request) != nil {
		t.Fatal("valid discovery rejected")
	}
	for _, mutate := range []func(*DiscoveryResult){func(r *DiscoveryResult) { r.Version = 2 }, func(r *DiscoveryResult) { r.AgentEpoch = "" }, func(r *DiscoveryResult) { r.AgentEpoch = strings.Repeat("G", 32) }, func(r *DiscoveryResult) { r.Capability = "exec-v1" }, func(r *DiscoveryResult) { r.RequestSHA256 = strings.Repeat("0", 64) }} {
		invalid := result
		mutate(&invalid)
		if invalid.ValidateFor(request) == nil {
			t.Fatal("unbound discovery accepted")
		}
	}
}
