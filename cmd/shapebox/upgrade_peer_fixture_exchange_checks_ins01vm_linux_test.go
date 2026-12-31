//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestINS01PeerFixtureExchange(t *testing.T) {
	reg := ins01HealthFixture()
	a, b, w := ins01FixtureSamples(reg)
	out := serviceinstall.INS01RollbackResult{Plan: reg.Binding.PlanSHA256, Receipt: strings.Repeat("a", 64),
		Generation: reg.Generation, Inventory: strings.Repeat("c", 64), VerifiedAt: b.At.Add(-time.Millisecond),
		Confirmation: upgradegrant.RollbackHeartbeatConfirmation{Registration: reg, Invocation: w.invocation, AcceptedAt: w.heartbeat}}
	out.Runtime = serviceinstall.INS01RollbackRuntimeReport{Version: 1, PlanSHA256: out.Plan, ReceiptSHA256: out.Receipt, InventorySHA256: out.Inventory,
		Source:   serviceinstall.INS01RollbackRuntimeSample{GenerationSHA256: reg.SourceGeneration},
		Restored: serviceinstall.INS01RollbackRuntimeSample{GenerationSHA256: reg.Generation, NodeInvocation: w.invocation}}
	before, after := ins01FixtureJSON(t, a), ins01FixtureJSON(t, b)
	sample, err := ins01CheckedReadings(before, after, out, reg, w)
	if err != nil || sample == nil {
		t.Fatal("checked inventory")
	}
	for name, change := range map[string]func(*serviceinstall.INS01RollbackResult){
		"unbound runtime": func(v *serviceinstall.INS01RollbackResult) { v.Runtime.ReceiptSHA256 = v.Plan },
		"other service": func(v *serviceinstall.INS01RollbackResult) {
			v.Runtime.Restored.NodeInvocation = strings.Repeat("3", 32)
		},
		"generation":            func(v *serviceinstall.INS01RollbackResult) { v.Generation = reg.SourceGeneration },
		"plan":                  func(v *serviceinstall.INS01RollbackResult) { v.Plan = v.Inventory },
		"verified after sample": func(v *serviceinstall.INS01RollbackResult) { v.VerifiedAt = b.At.Add(time.Nanosecond) },
		"confirmed later":       func(v *serviceinstall.INS01RollbackResult) { v.Confirmation.AcceptedAt = b.At },
		"uncommitted":           func(v *serviceinstall.INS01RollbackResult) { v.Inventory = "" },
	} {
		changed := out
		change(&changed)
		if got, err := ins01CheckedReadings(before, after, changed, reg, w); err == nil || got != nil {
			t.Error(name)
		}
	}
	result := ins01ParentResult{Rollback: out, Review: strings.Repeat("e", 64), fixture: sample}
	wire := ins01FixtureJSON(t, result)
	if bytes.Contains(wire, []byte("Confirmation")) || bytes.Contains(wire, []byte("VerifiedAt")) ||
		bytes.Contains(wire, []byte("qualification")) || len(wire) >= 2048 {
		t.Fatal("private evidence in launch result")
	}
	testINS01FixtureExchange(t, a, b, result)
}
