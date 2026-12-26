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
		for _, command := range []string{"__stopped-helper-probe", "__upgrade-helper-generation", "__upgrade-helper-stopped-stack"} {
			var out bytes.Buffer
			if err := run(append([]string{command}, args...), &out); err != errUpgradeProbePID || out.Len() != 0 {
				t.Fatalf("%s args %q returned %v and %d bytes", command, args, err, out.Len())
			}
		}
	}
}

func TestUpgradeProbeChildRejectsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to exercise root client refusal")
	}
	for _, pid := range []string{"2", "2147483647"} {
		for _, command := range []string{"__stopped-helper-probe", "__upgrade-helper-generation", "__upgrade-helper-stopped-stack"} {
			var out bytes.Buffer
			if err := run([]string{command, pid}, &out); err != errUpgradeProbeIdentity || out.Len() != 0 {
				t.Fatalf("root %s with PID %s returned %v and %d bytes", command, pid, err, out.Len())
			}
		}
	}
}

func TestUpgradeProbeChallenge(t *testing.T) {
	const command = "__upgrade-helper-candidate-limits"
	const q = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
	for _, args := range [][]string{{command}, {command, "2"}, {command, "02", q}, {command, "2", "invalid"}, {command, "2", q, "extra"}, {"__upgrade-helper-stopped-stack", "2", q}} {
		var out bytes.Buffer
		if err := run(args, &out); err != errUpgradeProbePID || out.Len() != 0 {
			t.Fatal(args, err)
		}
	}
	if os.Geteuid() == 0 {
		var out bytes.Buffer
		if err := run([]string{command, "2", q}, &out); err != errUpgradeProbeIdentity || out.Len() != 0 {
			t.Fatal(err)
		}
	}
}
