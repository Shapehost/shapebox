package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRetainedPeerCLIRejectsNormalActions(t *testing.T) {
	for _, action := range []string{"retained-stop-reconcile", "retained-delete-deliver"} {
		exact := []string{"--config", "/missing", "--operation", strings.Repeat("a", 32), "--command-sha256", strings.Repeat("b", 64), "--admission", strings.Repeat("c", 32)}
		for _, extra := range []string{"--ensure-enrolled", "--heartbeat", "--phase", "extra"} {
			var out bytes.Buffer
			if err := retainedPeerCommand(action, append(append([]string{}, exact...), extra), &out); err == nil || out.Len() != 0 {
				t.Fatal("unsafe extra action accepted")
			}
		}
	}
}
