package serviceinstall

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestForwardingReplayRecordsBindPlanAndModes(t *testing.T) {
	p := fixturePlan()
	p.Config.ManagedIPv4Forwarding = true
	p.Forwarding = &ForwardingPlan{Unit: networkUnit(p)}
	p.Digest = planHash(p)
	config, err := json.Marshal(networkConfig{1, p.Config.Installer.DataDir, p.Digest})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []record{
		{Path: unitPath(networkUnitName), SHA256: hash([]byte(p.Forwarding.Unit)), Mode: 0644, UID: 0},
		{Path: networkConfigPath, SHA256: hash(config), Mode: 0600, UID: 0},
	} {
		t.Run(r.Path, func(t *testing.T) {
			if err := validateFileRecord(p, r); err != nil {
				t.Fatalf("owned forwarding record rejected: %v", err)
			}
			for _, mutate := range []func(*record){
				func(r *record) { r.SHA256 = "" },
				func(r *record) { r.SHA256 = strings.Repeat("9", 64) },
				func(r *record) { r.Mode ^= 0044 },
				func(r *record) { r.UID = UID },
			} {
				bad := r
				mutate(&bad)
				if validateFileRecord(p, bad) == nil {
					t.Fatal("weakened forwarding record accepted")
				}
			}
			legacy := p
			legacy.Forwarding = nil
			if validateFileRecord(legacy, r) == nil {
				t.Fatal("forwarding record accepted without opt-in plan")
			}
		})
	}
	for _, mutate := range []func(*Plan){
		func(p *Plan) { p.Digest = strings.Repeat("9", 64) },
		func(p *Plan) { p.Config.Installer.DataDir = "/var/lib/other" },
	} {
		changed := p
		mutate(&changed)
		if validateFileRecord(changed, record{Path: networkConfigPath, SHA256: hash(config), Mode: 0600}) == nil {
			t.Fatal("network config from different installation accepted")
		}
	}
}
