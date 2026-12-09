//go:build linux

package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestPublishedTransitionDrainFixture is run by the protected hostruntime
// fixture TestPublishedTransitionLifecycleDrain (CKP-114, M5 W6 M.3): an
// installed workspace whose one fleet owner ended in a typed transition
// cleanup and whose captures were published, as the helper publishes them.
// Each installed consumer of the drain verifier accepts it:
//   - the drain walk (drainedWorkspace);
//   - the r4 teardown plan's VerifyForwardingWorkspaceDrained
//     (forwardingWorkspaceDrained over the installed profile);
//   - shapebox `node network-recover` (RecoverIPv4Forwarding), whose drain is
//     forwardingRuntimeDrained over the installed profile.
//
// The typed pin's publication record is still checked by every consumer.
func TestPublishedTransitionDrainFixture(t *testing.T) {
	root := os.Getenv("AGENTS_CLOUD_PUBLISHED_DRAIN_ROOT")
	profile := os.Getenv("AGENTS_CLOUD_PUBLISHED_DRAIN_PROFILE")
	owner := os.Getenv("AGENTS_CLOUD_PUBLISHED_DRAIN_OWNER")
	typed := os.Getenv("AGENTS_CLOUD_PUBLISHED_DRAIN_TYPED")
	if root == "" {
		t.Skip("requires protected hostruntime fixture")
	}
	if !filepath.IsAbs(root) || !filepath.IsAbs(profile) || !regexpOperation.MatchString(owner) || !regexpOperation.MatchString(typed) {
		t.Fatal("invalid fixture")
	}
	// An absent profile means no installed workspace, which would pass
	// vacuously: the fixture's must be there.
	if _, err := os.Lstat(profile); err != nil {
		t.Fatal("fixture profile", err)
	}
	ctx := context.Background()
	runtimeHalf := forwardingRuntimeResidue(ctx) == nil
	if !runtimeHalf {
		t.Log("this host has runtime cgroup or namespace residue: forwardingRuntimeDrainedAt not run")
	}
	consumers := map[string]func() error{
		"drainedWorkspace":             func() error { return drainedWorkspace(ctx, root) },
		"forwardingWorkspaceDrainedAt": func() error { return forwardingWorkspaceDrainedAt(ctx, profile) },
	}
	if runtimeHalf {
		consumers["forwardingRuntimeDrainedAt"] = func() error { return forwardingRuntimeDrainedAt(ctx, profile) }
	}
	for name, run := range consumers {
		if err := run(); err != nil {
			t.Errorf("%s refused the published transition-cleaned workspace at egid %d: %v", name, os.Getegid(), err)
		}
	}
	if t.Failed() {
		return
	}
	path := filepath.Join(root, "fleet", owner, "checkpoint-artifacts", typed+".provenance.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, append(append([]byte(nil), original[:len(original)-1]...), ' ', '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	for name, run := range consumers {
		if err := run(); err == nil {
			t.Errorf("%s accepted a non-canonical typed-pin publication record", name)
		}
	}
	if err = os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	for name, run := range consumers {
		if err := run(); err != nil {
			t.Fatalf("%s refused the restored workspace: %v", name, err)
		}
	}
}
