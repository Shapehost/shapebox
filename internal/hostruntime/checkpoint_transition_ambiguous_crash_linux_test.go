//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type transitionAmbiguousCrashInput struct {
	Directory string
	Profile   Profile
	Command   TransitionAmbiguousCommand
	Disposal  *TransitionAmbiguousDisposalCommand
	PublicKey string
	Boundary  string
}

func TestTransitionAmbiguousCrashChild(t *testing.T) {
	path := os.Getenv("SHAPEBOX_TRANSITION_AMBIGUOUS_CRASH")
	if path == "" {
		t.Skip("subprocess-only child")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in transitionAmbiguousCrashInput
	if err = json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	owner := in.Command.Execution.Request.Command.Manifest.Source.DiskOwnerOperationID
	f := &PersistentFleet{ctx: context.Background(), p: in.Profile, dir: in.Directory, limits: FleetLimits{UIDBase: in.Profile.UID, GIDBase: in.Profile.GID}, managers: map[string]*PersistentManager{owner: {ctx: context.Background(), p: in.Profile}}}
	hook := func(point string) error {
		if point == in.Boundary {
			os.Exit(93)
		}
		return nil
	}
	if in.Disposal == nil {
		e := prepareTransitionAmbiguousFixture(t, f, in.Command, in.PublicKey)
		armJournalDeath(t)
		_, err = f.executeTransitionAmbiguous(context.Background(), e, hook)
	} else {
		e := prepareTransitionAmbiguousDisposalFixture(t, f, *in.Disposal, in.PublicKey)
		armJournalDeath(t)
		_, err = f.disposeTransitionAmbiguousCopy(context.Background(), e, hook)
	}
	t.Fatalf("crash boundary not reached: %v", err)
}
func TestTransitionAmbiguousSubprocessCrashReplay(t *testing.T) {
	for _, kind := range []string{"quarantine", "disposal"} {
		boundaries := []string{"fence_published", "plan_published", "quarantine_renamed", "receipt_published", "ownership_committed"}
		if kind == "disposal" {
			boundaries = []string{"intent_published", "resources_absent", "drain_published", "after_unlink_jails/firecracker/55555555555555555555555555555555/root/checkpoint-memory.bin", "objects_absent", "receipt_published"}
		}
		for _, boundary := range boundaries {
			t.Run(kind+"/"+boundary, func(t *testing.T) {
				f, c, public := transitionAmbiguousFixture(t)
				var disposal *TransitionAmbiguousDisposalCommand
				if kind == "disposal" {
					e := prepareTransitionAmbiguousFixture(t, f, c, public)
					r, err := f.ExecuteTransitionAmbiguous(context.Background(), e)
					if err != nil {
						t.Fatal(err)
					}
					value := TransitionAmbiguousDisposalCommand{Version: 1, OperationID: strings.Repeat("8", 32), Retirement: r, IssuedAt: time.Now().UTC()}
					disposal = &value
				}
				m := f.managers[c.Execution.Request.Command.Manifest.Source.DiskOwnerOperationID]
				if m.lock != nil {
					m.lock.Close()
					m.lock = nil
				}
				in := transitionAmbiguousCrashInput{Directory: f.dir, Profile: m.p, Command: c, Disposal: disposal, PublicKey: public, Boundary: boundary}
				raw, err := json.Marshal(in)
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(t.TempDir(), "crash-input.json")
				if err = os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
				binary, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
				defer cancel()
				child := exec.CommandContext(ctx, binary, "-test.run=^TestTransitionAmbiguousCrashChild$", "-test.v")
				child.Env = append(os.Environ(), "SHAPEBOX_TRANSITION_AMBIGUOUS_CRASH="+path)
				output, err := child.CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 93 {
					t.Fatalf("child failed before crash boundary: %v %s", err, output)
				}
				if disposal == nil {
					e := prepareTransitionAmbiguousFixture(t, f, c, public)
					result, err := f.ExecuteTransitionAmbiguous(context.Background(), e)
					if err != nil || !result.ValidFor(c) {
						t.Fatal("crash quarantine repair", err)
					}
					e = prepareTransitionAmbiguousFixture(t, f, c, public)
					replay, err := f.ExecuteTransitionAmbiguous(context.Background(), e)
					if err != nil || replay.SHA256() != result.SHA256() {
						t.Fatal("durable quarantine replay", err)
					}
				} else {
					e := prepareTransitionAmbiguousDisposalFixture(t, f, *disposal, public)
					result, err := f.DisposeTransitionAmbiguousCopy(context.Background(), e)
					if err != nil || !result.ValidFor(*disposal) {
						t.Fatal("crash disposal repair", err)
					}
					replay, found, err := f.LookupTransitionAmbiguousDisposal(context.Background(), *disposal)
					if err != nil || !found || replay.SHA256() != result.SHA256() {
						t.Fatal("durable disposal lookup", err)
					}
				}
			})
		}
	}
}
