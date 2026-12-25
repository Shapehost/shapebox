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

func checkReleaseReviewPins(t *testing.T, args []string, commit, digest string, receipt []byte) {
	t.Helper()
	const source = "--expected-source-commit"
	const archive = "--expected-archive-sha256"
	var out bytes.Buffer
	if err := releaseCommand(append(args, source, commit, archive, digest), &out); err != nil || !bytes.Equal(out.Bytes(), receipt) {
		t.Fatalf("%s with matching review pins changed the receipt: %v", args[0], err)
	}
	for _, pins := range [][]string{
		{source, commit}, {archive, digest}, {source + "=", archive + "="},
		{source, commit, archive, digest, source, commit},
		{source, commit, archive, digest, archive, digest},
		{source, strings.Repeat("b", 40), archive, digest},
		{source, commit, archive, strings.Repeat("b", 64)},
	} {
		out.Reset()
		if err := releaseCommand(append(args, pins...), &out); err == nil || out.Len() != 0 {
			t.Fatalf("%s accepted invalid review pins %q", args[0], pins)
		}
	}
}
