package nodeclient

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeHeartbeatEcho(t *testing.T) {
	u := upgradeHeartbeat{expected: upgradegrant.HeartbeatAck{Generation: strings.Repeat("a", 64), Pending: upgradegrant.Pending{Authorization: strings.Repeat("b", 64), Plan: strings.Repeat("c", 64)}}}
	raw, err := json.Marshal(map[string]any{"sequence": 7, "state": "Ready", "id": "node", "linux_smoke_current": true, "capabilities": map[string]any{"service_upgrade": u.expected.Pending, "host_generation_sha256": u.expected.Generation, "other": true}})
	if err != nil {
		t.Fatal(err)
	}
	var got heartbeatResponse
	if !u.decode(raw, &got) || got != (heartbeatResponse{true, "node", "Ready", 7}) {
		t.Fatal("missing echo")
	}
	for _, change := range [][2]string{
		{`"sequence":7`, `"sequence":7,"sequence":7`},
		{`"id"`, `"ID":"other","id"`},
		{`"service_upgrade"`, `"service-upgrade":{},"service_upgrade"`},
		{`"plan_sha256"`, `"plan_sha256":null,"plan_sha256"`},
		{u.expected.Generation, strings.Repeat("d", 64)},
		{u.expected.Pending.Authorization, strings.Repeat("e", 64)},
	} {
		if u.decode([]byte(strings.Replace(string(raw), change[0], change[1], 1)), &heartbeatResponse{}) {
			t.Fatal("accepted altered echo", change[0])
		}
	}
}
