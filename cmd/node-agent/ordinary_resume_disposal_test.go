package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestOrdinaryDisposalCLIRejectsUnrelatedActions(t *testing.T) {
	exact := []string{"--config", "/missing/protected-node.json", "--operation", strings.Repeat("a", 32), "--command-sha256", strings.Repeat("b", 64)}
	for _, mode := range []string{"ordinary-resume-disposal-deliver", "ordinary-resume-disposal-progress", "ordinary-resume-disposal-repair-deliver"} {
		for _, args := range [][]string{nil, {"--config", "/missing"}, append(append([]string{}, exact...), "--ensure-enrolled"), append(append([]string{}, exact...), "--heartbeat"), append(append([]string{}, exact...), "--phase", "resume"), append(append([]string{}, exact...), "extra")} {
			var out bytes.Buffer
			if err := ordinaryResumeDisposalCommand(mode, args, &out); err == nil || out.Len() != 0 {
				t.Fatal("unscoped CLI invocation accepted", mode)
			}
		}
	}
	var out bytes.Buffer
	if err := ordinaryResumeDisposalCommand("ordinary-resume-disposal-deliver", append(exact, "--repair-operation", strings.Repeat("c", 32)), &out); err == nil {
		t.Fatal("ordinary delivery accepted repair selector")
	}
}
