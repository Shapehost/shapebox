package nodeclient

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func settlementReportFixture() upgradegrant.Terminal {
	return upgradegrant.Terminal{
		Authorization: strings.Repeat("a", 64), Plan: strings.Repeat("b", 64),
		Receipt: strings.Repeat("c", 64), Outcome: "completed",
	}
}

func TestUpgradeSettlementRead(t *testing.T) {
	report := settlementReportFixture()
	generation := strings.Repeat("d", 64)
	body, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	read := upgradeSettlementRead{submitted: report}
	field := `"service_upgrade_settlement":` + string(body)
	echo := `"service_upgrade":` + string(body)
	raw := `{"id":"` + commandTestNode + `","sequence":7,"state":"Ready",` + field +
		`,"capabilities":{"host_generation_sha256":"` + generation + `",` + echo + `,"other":true}}`
	decode := func(s string) (upgradegrant.SettlementAck, bool) {
		return read.decode([]byte(s), commandTestNode, 7, generation)
	}
	if got, ok := decode(raw); !ok || !got.Matches(commandTestNode, report) {
		t.Fatal("missing explicit settlement")
	}
	for _, change := range [][2]string{
		{field + ",", ""},
		{field, `"linux_smoke_current":null,` + field},
		{field, `"inventory":"` + strings.Repeat("x", 64<<10) + `",` + field},
		{field, `"service_upgrade_settlement":null`},
		{field, field + "," + field},
		{field, `"ServiceUpgradeSettlement":null,` + field},
		{field, `"service_upgrade_settlement":{"outcome":"completed"}`},
		{`"outcome"`, `"extra":1,"outcome"`},
		{`"outcome"`, `"outcome":"completed","outcome"`},
		{`"receipt_sha256"`, `"Receipt_sha256"`},
		{report.Authorization, strings.Repeat("e", 64)},
		{report.Plan, strings.Repeat("e", 64)},
		{report.Receipt, strings.Repeat("e", 64)},
		{report.Outcome, "pending"},
		{`"id"`, `"ID":null,"id"`},
		{commandTestNode, strings.Repeat("f", 32)},
		{`"sequence":7`, `"sequence":6`},
		{`"sequence":7`, `"sequence":7,"sequence":7`},
		{`"Ready"`, `"Revoked"`},
		{`"capabilities"`, `"Capabilities":{},"capabilities"`},
		{generation, strings.Repeat("f", 64)},
		{echo, strings.Replace(echo, report.Receipt, strings.Repeat("f", 64), 1)},
		{echo, `"service-upgrade":null,` + echo},
		{echo, `"missing":null`},
		{`"other":true`, `"other":{"x":1,"x":1}`},
	} {
		altered := strings.Replace(raw, change[0], change[1], 1)
		if got, ok := decode(altered); altered == raw || ok || got != (upgradegrant.SettlementAck{}) {
			t.Errorf("accepted altered field %q", change[0])
		}
	}
}
