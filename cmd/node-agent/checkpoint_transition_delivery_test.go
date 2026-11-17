package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestTransitionRecoveryCommandRejectsOrdinaryActions(t *testing.T) {
	for _, args := range [][]string{
		{}, {"--config", "/missing", "--phase", "resume"},
		{"--config", "/missing", "--phase", "transition-terminal", "--operation", strings.Repeat("a", 32), "--command-sha256", strings.Repeat("b", 64), "--ensure-enrolled"},
		{"--config", "/missing", "--phase", "transition-disposal", "--operation", strings.Repeat("a", 32), "--command-sha256", strings.Repeat("b", 64), "--heartbeat"},
	} {
		var out bytes.Buffer
		if e := checkpointTransitionDeliveryCommand(args, &out); e == nil || out.Len() != 0 {
			t.Fatal("unsafe command accepted")
		}
	}
}
