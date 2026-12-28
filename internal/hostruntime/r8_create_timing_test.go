package hostruntime

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Model the fresh (unprepared) branch of startPersistentSessionGuardedBoot.
// Keep the Go sequence independent of the Python reviewer's prefix table.
func r8CreateIntervals(t *testing.T, p Profile) []artifactInterval {
	t.Helper()
	steps := []artifactInterval{
		{step: artifactSetup, item: itemWorkspace},
		{step: artifactCopy, item: itemFirecracker},
		{step: artifactCopy, item: itemJailer},
		{step: artifactSetup, item: itemWorkspace},
	}
	for _, a := range bootArtifacts(p) {
		switch a.name {
		case "vmlinux":
			steps = append(steps, artifactInterval{step: artifactCopy, item: itemKernel})
		case "initrd":
			steps = append(steps, artifactInterval{step: artifactCopy, item: itemInitrd})
		case "root.ext4", "data.ext4":
			item, verify := itemRoot, artifactRootVerify
			if a.name == "data.ext4" {
				item, verify = itemData, artifactDataVerify
			}
			for _, step := range []artifactStep{artifactSetup, artifactClone, artifactSync, verify, artifactSetup, artifactSync} {
				steps = append(steps, artifactInterval{step: step, item: item})
			}
		default:
			t.Fatalf("unexpected boot artifact %q", a.name)
		}
	}
	return append(steps, artifactInterval{step: artifactSync, item: itemDirectories}, artifactInterval{step: artifactSetup, item: itemWorkspace})
}

func TestR8CreateTimingReview(t *testing.T) {
	python := os.Getenv("SHAPEBOX_TEST_PYTHON")
	if python == "" {
		t.Skip("set SHAPEBOX_TEST_PYTHON to an absolute Python 3 executable")
	}
	if !filepath.IsAbs(python) {
		t.Fatal("absolute Python executable required")
	}
	// Include zero-length work, sub-millisecond carries, exact ties and
	// distinct intervals whose integer millisecond readings coincide.
	patterns := []func(int) time.Duration{
		func(int) time.Duration { return 0 },
		func(int) time.Duration { return time.Millisecond - time.Nanosecond },
		func(int) time.Duration { return 2 * time.Millisecond },
		func(i int) time.Duration { return time.Duration(i+1) * 517 * time.Microsecond },
	}
	var events bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&events, nil))
	for _, p := range []Profile{{}, {Initrd: &Artifact{}}} {
		steps := r8CreateIntervals(t, p)
		for _, duration := range patterns {
			for stop := range steps {
				clock := &fakeClock{t: time.Now()}
				timer := (&LaunchStageMetrics{}).begin(false, clock.now)
				timer.logger = logger
				timer.enter("runtime_artifacts")
				ctx, cancel := context.WithDeadline(t.Context(), clock.now().Add(90*time.Second))
				timer.artifactBudget(ctx)
				for i, interval := range steps[:stop+1] {
					if i != 0 { // The timer already starts in workspace setup.
						timer.artifact(interval.step, interval.item)
					}
					clock.advance(duration(i))
				}
				timer.beforeCleanup()
				cancel()
				clock.advance(3 * time.Millisecond)
				timer.finish(ctx.Err())
			}
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-IB", "-W", "error", "testdata/r8_create_timing.py")
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Stdin = &events
	out, err := cmd.CombinedOutput()
	if err != nil || string(out) != "156 detailed, 156 legacy, 16 refused\n" {
		t.Fatalf("R8 timing review: %v\n%s", err, out)
	}
	t.Logf("Synthetic timer prefixes %s", out)
}
