package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

func TestRuntimeRecoveryRequiresExplicitExactIdentity(t *testing.T) {
	for _, args := range [][]string{{}, {"--helper-config", "/missing"}, {"--operation", "x", "--command-sha", "x", "--recovery-id", "x"}, {"--helper-config", "/missing", "--operation", "x", "--command-sha", "x", "--recovery-id", "x", "extra"}} {
		var out bytes.Buffer
		if e := runtimeRecovery(args, &out); e == nil || out.Len() != 0 {
			t.Fatal("invalid operator request accepted", args)
		}
	}
}

// TestRuntimeRecoveryEvidencePrintsTheDraft: the LNX-18 (b) draft command
// (N3) passes the exact identity through and prints the draft, nothing else.
func TestRuntimeRecoveryEvidencePrintsTheDraft(t *testing.T) {
	operation, command := strings.Repeat("a", 32), strings.Repeat("b", 64)
	called := 0
	previous := draftUnpinnedEvidence
	t.Cleanup(func() { draftUnpinnedEvidence = previous })
	draftUnpinnedEvidence = func(_ context.Context, op, sha string) (hostruntime.UnpinnedCreateEvidence, error) {
		called++
		if op != operation || sha != command {
			t.Errorf("draft called with %q %q", op, sha)
		}
		return hostruntime.UnpinnedCreateEvidence{Version: 1, Scope: "lnx18_unpinned_create_evidence", OperationID: op, CommandSHA256: sha, HostLinkIndex: 7}, nil
	}
	for _, args := range [][]string{{}, {"--operation", operation}, {"--command-sha", command}, {"--operation", operation, "--command-sha", command, "extra"}} {
		var out bytes.Buffer
		if e := runtimeRecoveryEvidence(args, &out); e == nil || out.Len() != 0 {
			t.Fatal("invalid evidence request accepted", args)
		}
	}
	if called != 0 {
		t.Fatal("draft observed for an invalid request")
	}
	if os.Geteuid() != 0 {
		t.Skip("the draft is a root operator action")
	}
	var out bytes.Buffer
	if e := runtimeRecoveryEvidence([]string{"--operation", operation, "--command-sha", command}, &out); e != nil || called != 1 {
		t.Fatal("draft", e, called)
	}
	var got hostruntime.UnpinnedCreateEvidence
	if e := json.Unmarshal(out.Bytes(), &got); e != nil || got.OperationID != operation || got.CommandSHA256 != command || got.HostLinkIndex != 7 || got.NoForeignObjects || got.Reviewer != "" {
		t.Fatalf("printed draft %s %v", out.String(), e)
	}
	draftUnpinnedEvidence = func(context.Context, string, string) (hostruntime.UnpinnedCreateEvidence, error) {
		return hostruntime.UnpinnedCreateEvidence{}, errors.New("refused")
	}
	out.Reset()
	if e := runtimeRecoveryEvidence([]string{"--operation", operation, "--command-sha", command}, &out); e == nil || out.Len() != 0 {
		t.Fatal("a refused draft printed output", e, out.String())
	}
}
