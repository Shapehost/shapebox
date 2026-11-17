package main

import (
	"io"
	"testing"
)

func TestTransitionEvidenceCLIExactSelection(t *testing.T) {
	for _, args := range [][]string{{}, {"--config", "/absent"}, {"--config", "/absent", "--input-file", "/absent", "--preparation", "a"}, {"--config", "/absent", "--input-file", "/absent", "extra"}} {
		if checkpointTransitionEvidenceCommand("checkpoint-transition-evidence", args, io.Discard) == nil {
			t.Fatal("accepted invalid evidence invocation")
		}
	}
	for _, args := range [][]string{{}, {"--config", "/absent"}, {"--config", "/absent", "--preparation", "a", "--evidence-sha256", "b", "--input-file", "/absent"}} {
		if checkpointTransitionEvidenceCommand("checkpoint-transition-accept", args, io.Discard) == nil {
			t.Fatal("accepted invalid acceptance invocation")
		}
	}
}
