package nodeclient

import (
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestRollbackHeartbeatEcho(t *testing.T) {
	h := rollbackHold{registration: upgradegrant.RollbackHeartbeatRegistration{Generation: strings.Repeat("a", 64)}, invocation: strings.Repeat("b", 32)}
	raw := `{"id":"node","state":"Ready","sequence":1,"capabilities":{"host_generation_sha256":"` + h.registration.Generation + `","service_invocation_id":"` + h.invocation + `"}}`
	var got heartbeatResponse
	if !h.decode([]byte(raw), &got) || got.Sequence != 1 || got.ID != "node" || got.State != "Ready" {
		t.Fatal("missing ordinary heartbeat echo")
	}
	for _, edit := range [][2]string{
		{`"id":`, `"id":"other","id":`},
		{`"sequence":`, `"Sequence":1,"sequence":`},
		{`"capabilities":`, `"Capabilities":{},"capabilities":`},
		{`"host_generation_sha256":`, `"service_upgrade":null,"host_generation_sha256":`},
		{`"service_invocation_id":`, `"service-invocation-id":`},
		{h.registration.Generation, strings.Repeat("c", 64)},
		{h.invocation, strings.Repeat("d", 32)},
	} {
		if h.decode([]byte(strings.Replace(raw, edit[0], edit[1], 1)), &heartbeatResponse{}) {
			t.Fatal("accepted altered echo", edit[0])
		}
	}
}
