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
					time.Sleep(90 * time.Second)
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
