package main

import (
	"bytes"
	"testing"
)

func TestInstallerRejectsAmbiguousOrApplyModes(t *testing.T) {
	for _, args := range [][]string{
		{"node", "install", "--apply", "--config", "/unused"},
		{"node", "install", "--apply-plan", "/unused", "--config", "/unused"},
		{"node", "install", "--plan-for-apply", "--config", "/unused"},
		{"node", "install", "--preflight", "--plan", "--config", "/unused", "--output", "/unused"},
		{"node", "install", "--preflight", "--config", "/unused", "--output", "/unused"},
		{"node", "install", "--plan", "--config", "/unused"},
	} {
		var output bytes.Buffer
		if err := run(args, &output); err == nil {
			t.Fatalf("accepted unsupported or ambiguous mode %v", args)
		}
		if output.Len() != 0 {
			t.Fatal("invalid request produced an observation")
		}
	}
}
