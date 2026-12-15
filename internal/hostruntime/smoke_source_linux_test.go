//go:build linux

package hostruntime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"testing/synctest"
	"time"
)

func smokeSourcePair(t *testing.T) (Profile, *StorageEvidence) {
	t.Helper()
	dir := t.TempDir()
	image := func(name string) Artifact {
		data := []byte(name)
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return Artifact{Path: path, SHA256: generationDigest(data)}
	}
	return Profile{RootFS: image("root"), DataDisk: image("data")}, &StorageEvidence{
		Mode: "xfs_reflink_v1", ProbeBytes: 1 << 20, CloneVerified: true, IndependentWrites: true,
		ReopenedVerified: true, RootImageCloned: true, DataImageCloned: true,
	}
}

func TestSmokeSourceVerificationUsesRemainingRunBudget(t *testing.T) {
	p, storage := smokeSourcePair(t)
	synctest.Test(t, func(t *testing.T) {
		run, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		defer cancel()
		time.Sleep(46 * time.Second)
		clean, err := finishSmokeChecks(run, p, storage, func(cleanup context.Context) bool {
			// Model successful teardown with no time left for either hash
			// on the old shared deadline. No wall-clock sleep or disk load.
			start := time.Now()
			<-cleanup.Done()
			if elapsed := time.Since(start); elapsed != 15*time.Second {
				t.Fatalf("teardown budget = %s", elapsed)
			}
			return true
		})
		if !clean || err != nil || !storage.Passed() {
			t.Fatalf("valid sources rejected after independent teardown: clean=%t err=%v storage=%+v", clean, err, storage)
		}
	})
}

func TestSmokeSourceRunDeadlineDoesNotCancelCleanup(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(fmt.Sprintf("expired=%t", expired), func(t *testing.T) {
			p, storage := smokeSourcePair(t)
			synctest.Test(t, func(t *testing.T) {
				run, cancel := context.WithTimeout(t.Context(), 90*time.Second)
				defer cancel()
				if expired {
					// A sleep ending at the deadline can race the timer callback.
					<-run.Done()
					if run.Err() != context.DeadlineExceeded {
						t.Fatalf("expected deadline expiration, got %v", run.Err())
					}
				} else {
					cancel()
				}
				clean, err := finishSmokeChecks(run, p, storage, func(cleanup context.Context) bool {
					if cleanup.Err() != nil {
						t.Fatal("canceled run prevented teardown")
					}
					return true
				})
				if !clean || err == nil || storage.SourceImagesUnchanged || storage.Passed() {
					t.Fatalf("expired or canceled check: clean=%t err=%v storage=%+v", clean, err, storage)
				}
			})
		})
	}
}

func TestSmokeSourceRunExpiresDuringSuccessfulTeardown(t *testing.T) {
	p, storage := smokeSourcePair(t)
	synctest.Test(t, func(t *testing.T) {
		run, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		defer cancel()
		time.Sleep(85 * time.Second)
		clean, err := finishSmokeChecks(run, p, storage, func(cleanup context.Context) bool {
			if run.Err() != nil {
				t.Fatal("run expired before teardown")
			}
			time.Sleep(6 * time.Second)
			if run.Err() != context.DeadlineExceeded || cleanup.Err() != nil {
				t.Fatalf("run=%v cleanup=%v", run.Err(), cleanup.Err())
			}
			return true
		})
		if !clean || err == nil || storage.SourceImagesUnchanged || storage.Passed() {
			t.Fatalf("run expired during teardown: clean=%t err=%v storage=%+v", clean, err, storage)
		}
	})
}

func TestSmokeSourceVerificationFailsClosed(t *testing.T) {
	for _, change := range []string{"root", "data", "missing", "symlink", "empty", "oversized"} {
		t.Run(change, func(t *testing.T) {
			p, storage := smokeSourcePair(t)
			var err error
			switch change {
			case "root", "data":
				err = os.WriteFile(filepath.Join(filepath.Dir(p.RootFS.Path), change), []byte("edit"), 0600)
			case "missing":
				err = os.Remove(p.DataDisk.Path)
			case "symlink":
				link := p.DataDisk.Path + ".link"
				err = os.Symlink(p.DataDisk.Path, link)
				p.DataDisk.Path = link
			case "empty":
				err = os.Truncate(p.DataDisk.Path, 0)
			case "oversized":
				err = os.Truncate(p.DataDisk.Path, (512<<20)+1)
			}
			if err != nil {
				t.Fatal(err)
			}
			clean, err := finishSmokeChecks(t.Context(), p, storage, func(context.Context) bool { return true })
			if !clean || err == nil || storage.SourceImagesUnchanged || storage.Passed() {
				t.Fatalf("invalid source: clean=%t err=%v storage=%+v", clean, err, storage)
			}
		})
	}
}

func TestSmokeSourceRequiresTeardownAndClonedPair(t *testing.T) {
	for _, missing := range []string{"teardown", "root", "data"} {
		t.Run(missing, func(t *testing.T) {
			p, storage := smokeSourcePair(t)
			storage.RootImageCloned = missing != "root"
			storage.DataImageCloned = missing != "data"
			wantClean := missing != "teardown"
			clean, err := finishSmokeChecks(t.Context(), p, storage, func(context.Context) bool { return wantClean })
			if clean != wantClean || err != nil || storage.SourceImagesUnchanged || storage.Passed() {
				t.Fatalf("incomplete smoke: clean=%t err=%v storage=%+v", clean, err, storage)
			}
		})
	}
}

func TestSmokeSourceFailureReceiptReplay(t *testing.T) {
	p, f := fixture(t)
	images, storage := smokeSourcePair(t)
	images.DataDisk.SHA256 = images.RootFS.SHA256
	f.e.Storage = storage
	f.e.CleanupVerified, f.err = finishSmokeChecks(t.Context(), images, storage, func(context.Context) bool { return true })
	r, err := run(t.Context(), p, testID, f, fixedGeneration)
	if err != nil || r.Success || r.ErrorCode != "smoke_failed" || !r.Evidence.CleanupVerified || r.Evidence.Storage.SourceImagesUnchanged {
		t.Fatal(r, err)
	}
	again, err := run(t.Context(), p, testID, f, fixedGeneration)
	if err != nil || !reflect.DeepEqual(r, again) || f.calls != 1 {
		t.Fatal("failed receipt not replayed", err)
	}
}

type timedSmokeSourceRunner struct {
	*fakeRunner
	budget time.Duration
}

func (r *timedSmokeSourceRunner) Run(ctx context.Context, p Profile, id string) (Evidence, error) {
	deadline, _ := ctx.Deadline()
	r.budget = time.Until(deadline)
	time.Sleep(80 * time.Second)
	r.e.CleanupVerified, r.err = finishSmokeChecks(ctx, p, r.e.Storage, func(cleanup context.Context) bool {
		time.Sleep(3 * time.Second)
		return cleanup.Err() == nil
	})
	return r.fakeRunner.Run(ctx, p, id)
}

func TestSmokeSourceInheritsHelperDeadline(t *testing.T) {
	// Both runs take 83 seconds from journal intent to receipt. Only the
	// time spent before the intent (profile validation, etc.) differs.
	for _, tc := range []struct {
		preamble, budget time.Duration
		success          bool
		code             string
	}{
		{30 * time.Second, 90 * time.Second, true, ""},
		{38 * time.Second, 82 * time.Second, false, "smoke_failed"},
	} {
		t.Run(tc.preamble.String(), func(t *testing.T) {
			p, f := fixture(t)
			images, storage := smokeSourcePair(t)
			p.RootFS, p.DataDisk = images.RootFS, images.DataDisk
			f.e.Storage = storage
			runner := &timedSmokeSourceRunner{fakeRunner: f}
			synctest.Test(t, func(t *testing.T) {
				helper, cancel := context.WithTimeout(t.Context(), 120*time.Second)
				defer cancel()
				time.Sleep(tc.preamble)
				r, err := run(helper, p, testID, runner, fixedGeneration)
				if err != nil {
					t.Fatal(err)
				}
				if runner.budget != tc.budget || r.CompletedAt.Sub(r.StartedAt) != 83*time.Second {
					t.Fatalf("budget=%s receipt duration=%s", runner.budget, r.CompletedAt.Sub(r.StartedAt))
				}
				if !r.Evidence.CleanupVerified || r.Evidence.Storage.SourceImagesUnchanged != tc.success || r.Success != tc.success || r.ErrorCode != tc.code {
					t.Fatalf("unexpected receipt: %+v storage=%+v", r, r.Evidence.Storage)
				}
				again, err := run(t.Context(), p, testID, runner, fixedGeneration)
				if err != nil || !reflect.DeepEqual(r, again) || runner.calls != 1 {
					t.Fatal("fresh request did not replay the committed receipt", err)
				}
			})
		})
	}
}

// Successful cleanup is a prerequisite for fresh checks on both disks.
// Change data during teardown, keeping its length and timestamp intact.
func TestSmokeSourceChecksBothDisksAfterTeardown(t *testing.T) {
	p, storage := smokeSourcePair(t)
	info, err := os.Stat(p.DataDisk.Path)
	if err != nil {
		t.Fatal(err)
	}
	metrics := &GenerationMetrics{}
	_, err = metrics.Measure(t.Context(), "smoke", func(ctx context.Context) (GenerationObservation, error) {
		clean, check := finishSmokeChecks(ctx, p, storage, func(context.Context) bool {
			if err := os.WriteFile(p.DataDisk.Path, []byte("edit"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p.DataDisk.Path, info.ModTime(), info.ModTime()); err != nil {
				t.Fatal(err)
			}
			return true
		})
		if !clean {
			t.Fatal("lost teardown result")
		}
		return GenerationObservation{}, check
	})
	if err == nil || storage.SourceImagesUnchanged || storage.Passed() {
		t.Fatal("changed disk accepted")
	}
	checks := metrics.Snapshot().Artifacts[generationOperationIndex("smoke")]
	root, data := checks[rootDiskRole], checks[dataDiskRole]
	if root.Count != 1 || root.Bytes != 4 || root.Outcomes[0] != 1 || data.Count != 1 || data.Bytes != 4 || data.Outcomes[1] != 1 {
		t.Fatalf("expected complete root and data reads, got root=%+v data=%+v", root, data)
	}
}
