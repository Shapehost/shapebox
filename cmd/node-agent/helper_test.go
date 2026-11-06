package main

import (
	"bytes"
	"testing"
)

func TestHelperCLIRejectsMixedCredentialModes(t *testing.T) {
	for _, args := range [][]string{{"helper"}, {"doctor"}, {"helper", "--helper-socket", "/unused"}, {"doctor", "--config", "/unused"}, {"doctor", "--helper-socket", "/unused", "--command", "id"}} {
		var out bytes.Buffer
		if err := helperCommand(args, &out); err == nil {
			t.Fatalf("accepted %v", args)
		}
		if out.Len() != 0 {
			t.Fatal("invalid command produced output")
		}
	}
}
