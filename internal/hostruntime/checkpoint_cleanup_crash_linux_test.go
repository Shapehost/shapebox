//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

type cleanupCrashInput struct {
	Profile Profile
	Limits  FleetLimits
	Target  CleanupDamageTarget
	Public  string
}

const cleanupCrashChild = "SHAPEBOX_TEST_CLEANUP_HOLD_CHILD"

func TestCleanupHoldCrashChild(t *testing.T) {
	if os.Getenv(cleanupCrashChild) != "1" {
		t.Skip("run by TestCheckpointCleanupDiagnosis")
	}
	var in cleanupCrashInput
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		t.Fatal(err)
	}
	f := &PersistentFleet{ctx: t.Context(), p: in.Profile, dir: filepath.Join(in.Profile.Workspace, "fleet"), limits: in.Limits, managers: map[string]*PersistentManager{}}
	_, _, err := f.inspectGrantedCleanupDamage(t.Context(), in.Target, in.Public, nil, func(_ context.Context, challenge string) (io.ReadCloser, error) {
		// Simulate process loss at the first possible contact with the issuer.
		// No deferred cleanup or in-memory activity gate can survive this point.
		fmt.Fprintln(os.Stdout, "cleanup-hold-published", challenge)
		return nil, syscall.Kill(os.Getpid(), syscall.SIGKILL)
	}, func(context.Context, Profile) (checkpoint.Compatibility, error) {
		t.Fatal("diagnosis before grant")
		return checkpoint.Compatibility{}, ErrInvalid
	})
	t.Fatal("did not crash at grant request", err)
}

func crashAfterCleanupHold(t *testing.T, f *PersistentFleet, target CleanupDamageTarget, public, path string) {
	t.Helper()
	raw, err := json.Marshal(cleanupCrashInput{f.p, f.limits, target, public})
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCleanupHoldCrashChild$", "-test.count=1")
	child.Env = append(os.Environ(), cleanupCrashChild+"=1")
	child.Stdin = bytes.NewReader(raw)
	out, err := child.CombinedOutput()
	if child.ProcessState == nil {
		t.Fatal("starting cleanup child", err)
	}
	status, ok := child.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("expected killed child: %v %s", err, out)
	}
	raw, err = os.ReadFile(path)
	var got cleanupHold
	if err != nil || decode(raw, &got) != nil || got.TargetSHA256 != snapshotHash(target) || !operationPattern.MatchString(got.Challenge) || !strings.Contains(string(out), "cleanup-hold-published "+got.Challenge+"\n") {
		t.Fatal("lost hold or challenge after helper death", err)
	}
}
