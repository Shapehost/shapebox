package main

import (
	"io"
	"testing"
)

func TestTransitionLaunchRequiresExplicitInstalledSelection(t *testing.T) {
	for _, args := range [][]string{nil, {"--config", "/missing"}, {"--phase", "transition-resume"}, {"--config", "/missing", "--checkpoint", "wrong", "--command-sha256", "wrong"}} {
		if checkpointTransitionLaunchCommand(args, io.Discard) == nil {
			t.Fatal("invalid launch accepted", args)
		}
	}
}
