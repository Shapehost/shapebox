//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

type transitionPredecessorCrashInput struct {
	Directory string
	Profile   Profile
	Command   TransitionPredecessorDisposalCommand
	Boundary  string
}

func TestTransitionPredecessorCrashChild(t *testing.T) {
	path := os.Getenv("SHAPEBOX_TRANSITION_PREDECESSOR_CRASH")
	if path == "" {
		t.Skip("subprocess-only child")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in transitionPredecessorCrashInput
	if err = json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	owner := in.Command.Transition.Manifest.Source.DiskOwnerOperationID
	f := &PersistentFleet{ctx: context.Background(), p: in.Profile, dir: in.Directory, limits: FleetLimits{UIDBase: in.Profile.UID, GIDBase: in.Profile.GID}, managers: map[string]*PersistentManager{owner: {ctx: context.Background(), p: in.Profile}}}
	e := prepareTransitionPredecessorFixture(t, f, in.Command)
	_, err = f.disposeTransitionPredecessorCopy(context.Background(), e, func(stage string) error {
		if stage == in.Boundary {
			os.Exit(93)
		}
		return nil
	})
	t.Fatal("death boundary missed", err)
}
func TestTransitionPredecessorDisposalProcessDeath(t *testing.T) {
	for _, boundary := range []string{"intent_published", "after_unlink_root.ext4", "objects_absent", "receipt_published"} {
		t.Run(boundary, func(t *testing.T) {
			f, c := transitionPredecessorDiskFixture(t)
			m := f.managers[c.Transition.Manifest.Source.DiskOwnerOperationID]
			if m.lock != nil {
				m.lock.Close()
				m.lock = nil
			}
			in := transitionPredecessorCrashInput{f.dir, m.p, c, boundary}
			raw, _ := json.Marshal(in)
			path := filepath.Join(t.TempDir(), "predecessor-child.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			binary, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, binary, "-test.run=^TestTransitionPredecessorCrashChild$", "-test.v")
			child.Env = append(os.Environ(), "SHAPEBOX_TRANSITION_PREDECESSOR_CRASH="+path)
			output, err := child.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 93 {
				t.Fatalf("child missed boundary: %v %s", err, output)
			}
			e := prepareTransitionPredecessorFixture(t, f, c)
			result, err := f.DisposeTransitionPredecessorCopy(context.Background(), e)
			if err != nil || !result.ValidFor(c) {
				t.Fatal("death replay", err)
			}
			replay, found, err := f.LookupTransitionPredecessorDisposal(context.Background(), c)
			if err != nil || !found || replay.SHA256() != result.SHA256() {
				t.Fatal("death receipt lookup", err)
			}
		})
	}
}
