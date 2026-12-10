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

type transitionTerminalCrashInput struct {
	PublicKey string
	Directory string
	Profile   Profile
	Command   TransitionTerminalCommand
	Disposal  *TransitionDisposalCommand
	Boundary  string
}

func TestTransitionTerminalCrashChild(t *testing.T) {
	path := os.Getenv("SHAPEBOX_TRANSITION_TERMINAL_CRASH")
	if path == "" {
		t.Skip("subprocess-only child")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in transitionTerminalCrashInput
	if err = json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	owner := in.Command.Resume.Manifest.Source.DiskOwnerOperationID
	f := &PersistentFleet{ctx: context.Background(), p: in.Profile, dir: in.Directory, limits: FleetLimits{UIDBase: in.Profile.UID, GIDBase: in.Profile.GID}, managers: map[string]*PersistentManager{owner: {ctx: context.Background(), p: in.Profile}}}
	hook := func(point string) error {
		if point == in.Boundary {
			os.Exit(93)
		}
		return nil
	}
	if in.Disposal == nil {
		var e TransitionTerminalExecution
		if in.Command.RepairAuthorization != nil {
			e = prepareTransitionRepairFixture(t, f, in.Command, in.PublicKey)
		} else {
			e = prepareTransitionNeverFixture(t, f, in.Command)
		}
		armJournalDeath(t)
		_, err = f.executeTransitionNeverTerminal(context.Background(), e, hook)
	} else {
		e := prepareTransitionDisposalFixture(t, f, *in.Disposal)
		armJournalDeath(t)
		_, err = f.disposeTransitionCopy(context.Background(), e, hook)
	}
	t.Fatalf("crash boundary not reached: %v", err)
}
func TestTransitionTerminalSubprocessCrashReplay(t *testing.T) {
	for _, kind := range []string{"never", "disposal"} {
		boundaries := []string{"fence_published", "plan_published", "quarantine_renamed", "receipt_published", "ownership_committed"}
		if kind == "disposal" {
			boundaries = []string{"intent_published", "after_unlink_jails/firecracker/55555555555555555555555555555555/root/checkpoint-memory.bin", "objects_absent", "receipt_published"}
		}
		for _, boundary := range boundaries {
			t.Run(kind+"/"+boundary, func(t *testing.T) {
				f, c := transitionNeverFixture(t)
				var disposal *TransitionDisposalCommand
				if kind == "disposal" {
					e := prepareTransitionNeverFixture(t, f, c)
					retired, err := f.executeTransitionNeverTerminal(context.Background(), e, nil)
					if err != nil {
						t.Fatal(err)
					}
					value := TransitionDisposalCommand{Version: 1, OperationID: "88888888888888888888888888888888", Retirement: retired, IssuedAt: time.Now().UTC()}
					disposal = &value
				}
				m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
				if m.lock != nil {
					m.lock.Close()
					m.lock = nil
				}
				in := transitionTerminalCrashInput{Directory: f.dir, Profile: m.p, Command: c, Disposal: disposal, Boundary: boundary}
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
				child := exec.CommandContext(ctx, binary, "-test.run=^TestTransitionTerminalCrashChild$", "-test.v")
				child.Env = append(os.Environ(), "SHAPEBOX_TRANSITION_TERMINAL_CRASH="+path)
				output, err := child.CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 93 {
					t.Fatalf("child failed before crash boundary: %v %s", err, output)
				}
				if disposal == nil {
					e := prepareTransitionNeverFixture(t, f, c)
					result, err := f.executeTransitionNeverTerminal(context.Background(), e, nil)
					if err != nil || !result.ValidFor(c) {
						t.Fatal("crash repair", err)
					}
					replay, found, err := f.LookupTransitionTerminal(context.Background(), c)
					if err != nil || !found || replay.SHA256() != result.SHA256() {
						t.Fatal("durable terminal lookup", err)
					}
				} else {
					e := prepareTransitionDisposalFixture(t, f, *disposal)
					result, err := f.DisposeTransitionCopy(context.Background(), e)
					if err != nil || !result.ValidFor(*disposal) {
						t.Fatal("disposal crash repair", err)
					}
					replay, found, err := f.LookupTransitionDisposal(context.Background(), *disposal)
					if err != nil || !found || replay.SHA256() != result.SHA256() {
						t.Fatal("durable disposal lookup", err)
					}
				}
			})
		}
	}
}
