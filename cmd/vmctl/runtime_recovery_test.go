package main

import (
	"bytes"
	"testing"
)

func TestRuntimeRecoveryRequiresExplicitExactIdentity(t *testing.T) {
	for _, args := range [][]string{{}, {"--helper-config", "/missing"}, {"--operation", "x", "--command-sha", "x", "--recovery-id", "x"}, {"--helper-config", "/missing", "--operation", "x", "--command-sha", "x", "--recovery-id", "x", "extra"}} {
		var out bytes.Buffer
		if e := runtimeRecovery(args, &out); e == nil || out.Len() != 0 {
			t.Fatal("invalid operator request accepted", args)
		}
	}
}
