package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestReleaseCommandRequiresExplicitTrustAndTarget(t *testing.T) {
	for _, args := range [][]string{
		{}, {"install"}, {"verify"},
		{"verify", "--manifest", "/manifest", "--signature", "/sig", "--archive", "/archive", "--version", "v1.0.0", "--os", "linux", "--arch", "amd64"},
		{"extract", "--manifest", "/manifest", "--signature", "/sig", "--archive", "/archive", "--trusted-key", "/key", "--version", "v1.0.0", "--os", "linux", "--arch", "amd64"},
		{"verify", "--destination", "/unexpected"},
	} {
		var out bytes.Buffer
		if err := releaseCommand(args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("accepted invalid invocation %q", args)
		}
	}
}

func TestReleaseDispatchRejectsMissingKeyWithoutReceipt(t *testing.T) {
	var out bytes.Buffer
	err := run([]string{"release", "verify", "--manifest", "/manifest", "--signature", "/sig", "--archive", "/archive", "--trusted-key", "/nonexistent-release-key", "--version", "v1.0.0", "--os", "linux", "--arch", "amd64"}, &out)
	if err == nil || !strings.Contains(err.Error(), "trusted key rejected") || out.Len() != 0 {
		t.Fatalf("unexpected result: %v", err)
	}
}
