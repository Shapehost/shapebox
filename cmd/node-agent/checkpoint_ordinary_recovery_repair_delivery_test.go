package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestOrdinaryRecoveryRepairDeliveryCLIRejectsExtraActions(t *testing.T) {
	exact := []string{"--config", "/missing/protected-node.json", "--repair", strings.Repeat("a", 32), "--command-sha256", strings.Repeat("b", 64)}
	for _, args := range [][]string{nil, {"--config", "/missing"}, append(append([]string{}, exact...), "--ensure-enrolled"), append(append([]string{}, exact...), "--heartbeat"), append(append([]string{}, exact...), "--phase", "resume"), append(append([]string{}, exact...), "extra")} {
		var out bytes.Buffer
		if e := ordinaryRecoveryRepairDeliveryCommand(args, &out); e == nil || out.Len() != 0 {
			t.Fatal("unsafe CLI invocation accepted")
		}
	}
}
