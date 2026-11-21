//go:build linux

package serviceinstall

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDrainDispatchesTransitionCleanup: an owner with transition cleanup
// records is judged only by the transition verifier, which refuses records
// that are not a completed cleanup; an owner with both an ordinary and a
// transition cleanup refuses; transition directories without a resolved
// history still refuse as unresolved.
func TestDrainDispatchesTransitionCleanup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root required for protected workspace paths")
	}
	mk := func(t *testing.T, dirs ...string) string {
		root, err := os.MkdirTemp("/run", "agents-cloud-transition-drain-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(root) })
		ws := filepath.Join(root, "workspace")
		for _, d := range append([]string{"", "persistent-checkpoints"}, dirs...) {
			if err := os.MkdirAll(filepath.Join(ws, d), 0700); err != nil {
				t.Fatal(err)
			}
		}
		return ws
	}
	for name, dirs := range map[string][]string{
		"transition cleanup without completion":    {"checkpoint-transition-deletions"},
		"ordinary and transition cleanup together": {"checkpoint-transition-deletions", "ordinary-resume-cleanups"},
		"transition records, no cleanup":           {"checkpoint-transition-retirements"},
	} {
		t.Run(name, func(t *testing.T) {
			ws := mk(t, dirs...)
			err := drainedWorkspace(context.Background(), ws)
			if err == nil {
				t.Fatal("drain accepted unresolved transition records")
			}
			if name != "transition cleanup without completion" && !errors.Is(err, errCheckpointHistoryUnresolved) {
				t.Fatalf("not an unresolved history: %v", err)
			}
		})
	}
}

// TestTwoOwnerDrainFixture is run by the protected hostruntime fixture
// TestDrainFleetWithOrdinaryAndTransitionCleanedOwners: an installed workspace
// whose fleet holds an owner that ended in an ordinary checkpoint cleanup after
// a stopped resume (W3b's machine, settled by stop and checkpoint-delete) and
// an owner that ended in a typed transition cleanup. The drain accepts the
// whole workspace, and still refuses a look-alike in either owner.
func TestTwoOwnerDrainFixture(t *testing.T) {
	root := os.Getenv("AGENTS_CLOUD_TWO_OWNER_DRAIN_ROOT")
	ordinary := os.Getenv("AGENTS_CLOUD_TWO_OWNER_DRAIN_ORDINARY")
	transition := os.Getenv("AGENTS_CLOUD_TWO_OWNER_DRAIN_TRANSITION")
	if root == "" {
		t.Skip("requires protected hostruntime fixture")
	}
	if !filepath.IsAbs(root) || !regexpOperation.MatchString(ordinary) || !regexpOperation.MatchString(transition) {
		t.Fatal("invalid fixture")
	}
	fleet := filepath.Join(root, "fleet")
	if err := drainedWorkspace(context.Background(), root); err != nil {
		t.Fatal("two-owner workspace refused", err)
	}
	refuse := func(name string, apply, undo func() error) {
		t.Helper()
		if err := apply(); err != nil {
			t.Fatal(name, err)
		}
		if err := drainedWorkspace(context.Background(), root); err == nil {
			t.Fatal("accepted", name)
		}
		if err := undo(); err != nil {
			t.Fatal(name, err)
		}
		if err := drainedWorkspace(context.Background(), root); err != nil {
			t.Fatal("restored", name, err)
		}
	}
	for _, owner := range []string{ordinary, transition} {
		foreign := filepath.Join(fleet, owner, "checkpoint-captures", strings.Repeat("3f", 16))
		refuse("foreign capture in "+owner, func() error {
			if err := os.MkdirAll(foreign, 0700); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(foreign, "memory.bin"), []byte("retained"), 0600)
		}, func() error { return os.RemoveAll(foreign) })
	}
	// An ordinary resume cleanup beside the transition cleanup is unresolved.
	both := filepath.Join(fleet, transition, "ordinary-resume-cleanups")
	refuse("ordinary and transition cleanup in one owner", func() error { return os.Mkdir(both, 0700) }, func() error { return os.Remove(both) })
	// A route whose hash is not the ordinary owner's recorded command.
	routes, err := filepath.Glob(filepath.Join(fleet, "*.json"))
	if err != nil || len(routes) != 2 {
		t.Fatal("fixture routes", routes, err)
	}
	for _, route := range routes {
		original, err := os.ReadFile(route)
		if err != nil {
			t.Fatal(err)
		}
		var value map[string]string
		if err = json.Unmarshal(original, &value); err != nil {
			t.Fatal(err)
		}
		value["command_sha256"] = strings.Repeat("0", 64)
		changed, _ := json.Marshal(value)
		refuse("changed route hash "+filepath.Base(route), func() error { return os.WriteFile(route, changed, 0600) }, func() error { return os.WriteFile(route, original, 0600) })
		var exact map[string]string
		_ = json.Unmarshal(original, &exact)
		exact["owner"] = transition
		moved, _ := json.Marshal(exact)
		refuse("route under the other owner "+filepath.Base(route), func() error { return os.WriteFile(route, moved, 0600) }, func() error { return os.WriteFile(route, original, 0600) })
	}
	// A third owner with unverified checkpoint history.
	third := filepath.Join(fleet, strings.Repeat("5", 32))
	refuse("third unresolved owner", func() error { return os.MkdirAll(filepath.Join(third, "persistent-checkpoints"), 0700) }, func() error { return os.RemoveAll(third) })
}
