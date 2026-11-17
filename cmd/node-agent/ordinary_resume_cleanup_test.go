package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestOrdinaryCleanupCLIRejectsUnrelatedActions(t *testing.T) {
	exact := []string{"--config", "/missing/protected-node.json", "--operation", strings.Repeat("a", 32), "--command-sha256", strings.Repeat("b", 64)}
	for _, mode := range []string{"ordinary-resume-cleanup-deliver", "ordinary-resume-cleanup-progress", "ordinary-resume-cleanup-repair-deliver"} {
		for _, args := range [][]string{nil, {"--config", "/missing"}, append(append([]string{}, exact...), "--ensure-enrolled"), append(append([]string{}, exact...), "--heartbeat"), append(append([]string{}, exact...), "--phase", "resume"), append(append([]string{}, exact...), "extra")} {
			var out bytes.Buffer
			if err := ordinaryResumeCleanupCommand(mode, args, &out); err == nil || out.Len() != 0 {
				t.Fatal("unscoped CLI invocation accepted", mode)
			}
		}
	}
	var out bytes.Buffer
	if err := ordinaryResumeCleanupCommand("ordinary-resume-cleanup-deliver", append(exact, "--repair-operation", strings.Repeat("c", 32)), &out); err == nil {
		t.Fatal("ordinary delivery accepted repair selector")
	}
}
