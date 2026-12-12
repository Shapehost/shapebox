package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestInstallerRejectsAmbiguousOrApplyModes(t *testing.T) {
	for _, args := range [][]string{
		{"node", "install", "--apply", "--config", "/unused"},
		{"node", "install", "--preflight", "--plan", "--config", "/unused", "--output", "/unused"},
		{"node", "install", "--preflight", "--config", "/unused", "--output", "/unused"},
		{"node", "install", "--plan", "--config", "/unused"},
		{"node", "install", "--config", "/unused"},
		{"node", "install", "--preflight"},
		{"node", "install", "--preflight", "--config", "/unused", "extra"},
	} {
		var output bytes.Buffer
		err := run(args, &output)
		if err == nil {
			t.Fatalf("accepted unsupported or ambiguous mode %v", args)
		}
		if err == errInventoryApplyRemoved {
			t.Fatalf("%v: answered with the removal message", args)
		}
		if output.Len() != 0 {
			t.Fatal("invalid request produced an observation")
		}
	}
}

// INS-44: the inventory-agent modes are removed. Every spelling of them,
// alone or with other flags, gets the fixed error naming service-plan and
// service-apply, before any configuration is read or the host observed.
func TestInstallerRemovedInventoryModesNameTheReplacement(t *testing.T) {
	for _, args := range [][]string{
		{"node", "install", "--apply-plan", "/unused"},
		{"node", "install", "--apply-plan=/unused"},
		{"node", "install", "-apply-plan", "/unused"},
		{"node", "install", "--apply-plan", "/unused", "--config", "/unused"},
		{"node", "install", "--plan-for-apply", "--config", "/unused", "--output", "/unused"},
		{"node", "install", "-plan-for-apply=true", "--config", "/unused", "--output", "/unused"},
		{"node", "install", "--config", "/unused", "--output", "/unused", "--plan-for-apply"},
		{"node", "install", "--preflight", "--config", "/unused", "--apply-plan", "/unused"},
	} {
		var output bytes.Buffer
		err := run(args, &output)
		if err != errInventoryApplyRemoved {
			t.Fatalf("%v: want the removal message, have %v", args, err)
		}
		if output.Len() != 0 {
			t.Fatalf("%v: produced output", args)
		}
	}
	msg := errInventoryApplyRemoved.Error()
	for _, want := range []string{"--plan-for-apply", "--apply-plan", "removed", "shapebox node service-plan", "shapebox node service-apply", "docs/runbooks/service-install.md"} {
		if !strings.Contains(msg, want) {
			t.Errorf("removal message lacks %q: %s", want, msg)
		}
	}
	// A value that merely looks like the flag, after "--", is not the flag.
	if removedInstallFlag([]string{"--preflight", "--", "--apply-plan"}) {
		t.Error("treated an argument after -- as a flag")
	}
}
