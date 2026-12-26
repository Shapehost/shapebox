package upgradegrant

import (
	"strings"
	"testing"
)

func TestSettlementAck(t *testing.T) {
	node := strings.Repeat("a", 32)
	report := Terminal{
		Authorization: strings.Repeat("b", 64),
		Plan:          strings.Repeat("c", 64),
		Receipt:       strings.Repeat("d", 64),
		Outcome:       "completed",
	}
	ack := SettlementAck{Node: node, Report: report}
	if !ack.Matches(node, report) {
		t.Fatal("matching settlement refused")
	}
	other := strings.Repeat("e", 64)
	for name, change := range map[string]func(*SettlementAck){
		"node":          func(a *SettlementAck) { a.Node = other[:32] },
		"authorization": func(a *SettlementAck) { a.Report.Authorization = other },
		"plan":          func(a *SettlementAck) { a.Report.Plan = other },
		"receipt":       func(a *SettlementAck) { a.Report.Receipt = other },
		"outcome":       func(a *SettlementAck) { a.Report.Outcome = "rolled_back" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := ack
			change(&changed)
			if changed.Matches(node, report) || ack.Matches(changed.Node, changed.Report) {
				t.Fatal("accepted a different settlement")
			}
		})
	}
	pending := report
	pending.Receipt, pending.Outcome = "", ""
	for _, invalid := range []SettlementAck{
		{},
		{Node: strings.ToUpper(node), Report: report},
		{Node: node[:31], Report: report},
		{Node: node, Report: pending},
		{Node: node, Report: Terminal{Authorization: report.Authorization, Plan: report.Plan, Receipt: report.Receipt, Outcome: "node_unverified"}},
	} {
		if invalid.Matches(invalid.Node, invalid.Report) {
			t.Fatal("matching malformed evidence accepted")
		}
	}
}
