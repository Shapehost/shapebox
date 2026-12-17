package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestHostStackSanctionOptions(t *testing.T) {
	stack := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		flags string
		want  hostStackOptions
	}{
		{"", hostStackOptions{plan: "plan"}},
		{"--disarm", hostStackOptions{plan: "plan", disarm: true}},
		{"--disarm=false --expect-status armed --expect-stack-sha256 " + stack, hostStackOptions{plan: "plan", status: "armed", stack: stack}},
		{"--expect-stack-sha256=" + stack + " --expect-status=unchanged", hostStackOptions{plan: "plan", status: "unchanged", stack: stack}},
		{"--expect-status disarmed --expect-stack-sha256 " + stack + " --disarm", hostStackOptions{plan: "plan", disarm: true, status: "disarmed", stack: stack}},
	} {
		got, err := parseHostStackOptions(strings.Fields("--plan plan " + tc.flags))
		if err != nil || got != tc.want {
			t.Errorf("%s: got %+v, %v, want %+v", tc.flags, got, err, tc.want)
		}
	}
}

func TestHostStackSanctionRefusesBeforePlanLoad(t *testing.T) {
	stack := strings.Repeat("ab", 32)
	pin := "--expect-stack-sha256=" + stack
	arm := "--expect-status=armed " + pin
	for _, flags := range []string{
		"--expect-status=", "--expect-stack-sha256=", "--expect-status= --expect-stack-sha256=",
		"--expect-status=armed", pin, "--expect-status=disarmed " + pin,
		"--expect-status=replaced " + pin, "--disarm " + arm,
		"--disarm --expect-status=unchanged " + pin, "--disarm --expect-status=unbaselined " + pin,
		arm + " -expect-status=armed", arm + " " + pin,
		"--plan=other " + arm, "--disarm --disarm=false " + arm,
		arm[:len(arm)-1], arm + "0", "--expect-status=armed --expect-stack-sha256=" + strings.ToUpper(stack),
		arm + " extra",
	} {
		var out bytes.Buffer
		err := nodeHostStackSanction(strings.Fields("--plan missing "+flags), &out)
		if err == nil || !strings.HasPrefix(err.Error(), "host-stack-sanction requires --plan") || out.Len() != 0 {
			t.Errorf("%s: expected usage error and empty output, got %v, %q", flags, err, out.String())
		}
	}
}
