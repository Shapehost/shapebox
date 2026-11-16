package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestHistoricalRecoveryCommandRejectsOrdinaryActions(t *testing.T) {
	for _, args := range [][]string{
		{}, {"--config", "/missing", "--phase", "resume"},
		{"--config", "/missing", "--phase", "resume-retirement", "--operation", strings.Repeat("a", 32), "--command-sha256", strings.Repeat("b", 64), "--ensure-enrolled"},
		{"--config", "/missing", "--phase", "resume-disposal", "--operation", strings.Repeat("a", 32), "--command-sha256", strings.Repeat("b", 64), "--heartbeat"},
	} {
		var out bytes.Buffer
		if e := checkpointRecoveryDeliveryCommand(args, &out); e == nil || out.Len() != 0 {
			t.Fatal("unsafe command accepted")
		}
	}
}
