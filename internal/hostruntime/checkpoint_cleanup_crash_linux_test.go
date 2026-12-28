//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

type cleanupCrashInput struct {
	Profile Profile
	Limits  FleetLimits
	Target  CleanupDamageTarget
	Public  string
	Report  bool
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
	if in.Report {
		crashAfterReportPreparation(t, f, in.Target)
		return
	}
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

func crashAfterReportPreparation(t *testing.T, f *PersistentFleet, target CleanupDamageTarget) {
	t.Helper()
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	var pins cleanupRequestPins
	raw, err := f.prepareCleanupReport(t.Context(), target, signer.PublicKey(), nil, func(_ context.Context, body []byte) (io.ReadCloser, error) {
		if json.Unmarshal(body, &pins) != nil || pins != cleanupPins(target, pins.Challenge, "") {
			t.Fatal("unexpected report grant request")
		}
		c := target.Cleanup
		now := time.Now().UTC()
		q := CleanupInspection{Target: target, Challenge: pins.Challenge, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
		grant, err := signer.SignCheckpoint(executiongrant.CheckpointCleanupInspectionScope, q.GrantSHA256(pins.Challenge), c.NodeID, c.NodeGenerationSHA256, c.OperationID, now, q.ExpiresAt)
		if err != nil {
			return nil, err
		}
		reply, err := json.Marshal(grant)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(bytes.NewReader(reply)), nil
	}, func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return target.Suspended.Manifest.Compatibility, nil
	})
	if err != nil || len(raw) == 0 {
		t.Fatal("preparing report before helper death", err)
	}
	// The parent gets a digest, never the bytes needed for redelivery.
	fmt.Fprintf(os.Stdout, "cleanup-report-prepared %s %x\n", pins.Challenge, sha256.Sum256(raw))
	t.Fatal("did not crash before report delivery", syscall.Kill(os.Getpid(), syscall.SIGKILL))
}

func crashAfterCleanupHold(t *testing.T, f *PersistentFleet, target CleanupDamageTarget, public, path string, report bool) {
	t.Helper()
	raw, err := json.Marshal(cleanupCrashInput{f.p, f.limits, target, public, report})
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
	if err != nil || decode(raw, &got) != nil || got.TargetSHA256 != snapshotHash(target) || !operationPattern.MatchString(got.Challenge) {
		t.Fatal("lost hold or challenge after helper death", err)
	}
	if !report {
		if !strings.Contains(string(out), "cleanup-hold-published "+got.Challenge+"\n") {
			t.Fatal("lost published challenge after helper death")
		}
		return
	}
	restarted := &PersistentFleet{ctx: t.Context(), p: f.p, dir: f.dir, limits: f.limits, managers: map[string]*PersistentManager{}}
	workspace := filepath.Dir(filepath.Dir(path))
	before := strictDamageTree(t, workspace)
	lookups := 0
	recovered, err := restarted.recoverPendingCleanupReport(t.Context(), target, func(_ context.Context, body []byte) (io.ReadCloser, error) {
		lookups++
		want := fmt.Sprintf(`{"checkpoint_id":%q,"command_sha256":%q,"first_challenge":%q}`, target.Suspended.Manifest.CheckpointID, target.Cleanup.SHA256(), got.Challenge)
		if string(body) != want {
			t.Fatal("unexpected restart status query")
		}
		status, err := json.Marshal(cleanupProgress{got.Challenge, got.Challenge, "pending", false})
		if err != nil {
			return nil, err
		}
		return io.NopCloser(bytes.NewReader(status)), nil
	})
	witness := fmt.Sprintf("cleanup-report-prepared %s %x\n", got.Challenge, sha256.Sum256(recovered))
	if err != nil || lookups != 1 || len(recovered) == 0 || !strings.Contains(string(out), witness) {
		t.Fatal("recovered report differs from pre-crash bytes", err)
	}
	if !slices.Equal(before, strictDamageTree(t, workspace)) || len(restarted.checkpointActivities) != 0 || len(restarted.managers) != 0 {
		t.Fatal("post-crash report lookup changed workspace or leaked activity")
	}
}
