package main

import (
	"bytes"
	"os"
	"testing"
)

func TestUpgradeProbeChildRejectsMalformedPID(t *testing.T) {
	for _, args := range [][]string{
		nil, {""}, {"0"}, {"1"}, {"-2"}, {"+2"}, {"02"}, {" 2"}, {"2\n"},
		{"0x10"}, {"2147483648"}, {"2", "/alternate.sock"},
	} {
		var out bytes.Buffer
		if err := upgradeProbeChild(args, &out); err != errUpgradeProbePID || out.Len() != 0 {
			t.Fatalf("args %q returned %v and %d bytes", args, err, out.Len())
		}
	}
}

func TestUpgradeProbeChildRejectsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to exercise root client refusal")
	}
	for _, pid := range []string{"2", "2147483647"} {
		var out bytes.Buffer
		if err := upgradeProbeChild([]string{pid}, &out); err != errUpgradeProbeIdentity || out.Len() != 0 {
			t.Fatalf("root probe with PID %s returned %v and %d bytes", pid, err, out.Len())
		}
	}
}
