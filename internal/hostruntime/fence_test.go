package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"
)

func noFenceResidue(Profile) error { return nil }
func TestFenceReplayAfterProfileDriftAndRunDenial(t *testing.T) {
	p, f := fixture(t)
	first, e := fence(context.Background(), p, testID, noFenceResidue)
	if e != nil || !first.Valid() {
		t.Fatal(first, e)
	}
	p.UID++
	again, e := fence(context.Background(), p, testID, noFenceResidue)
	if e != nil || !reflect.DeepEqual(first, again) {
		t.Fatal("fence replay changed", e)
	}
	if _, e = lookup(context.Background(), p, testID); !errors.Is(e, ErrFenced) {
		t.Fatal(e)
	}
	if _, e = run(context.Background(), p, testID, f, fixedGeneration); !errors.Is(e, ErrFenced) || f.calls != 0 {
		t.Fatal("fenced operation launched", e)
	}
}
func TestFenceRejectsIncompleteAndConflictingHistory(t *testing.T) {
	for _, kind := range []string{"partial", "unfinished", "collision", "completed"} {
		t.Run(kind, func(t *testing.T) {
			p, f := fixture(t)
			dir := filepath.Join(p.Workspace, "operations")
			var e error
			if kind == "completed" || kind == "unfinished" || kind == "collision" {
				if _, e = run(context.Background(), p, testID, f, fixedGeneration); e != nil {
					t.Fatal(e)
				}
			} else {
				if e = os.Mkdir(dir, 0700); e != nil {
					t.Fatal(e)
				}
			}
			switch kind {
			case "partial":
				e = os.WriteFile(filepath.Join(dir, testID+".fence.json"), []byte("{"), 0600)
			case "unfinished":
				e = os.Remove(filepath.Join(dir, testID+".receipt.json"))
			case "collision":
				e = writeExclusive(dir, testID+".fence.json", FenceReceipt{Version: 1, Scope: "linux_smoke_fence", OperationID: testID, ProfileSHA256: profileHash(p), CreatedAt: time.Now().UTC()})
			}
			if e != nil {
				t.Fatal(e)
			}
			_, e = fence(context.Background(), p, testID, noFenceResidue)
			want := ErrRecoveryRequired
			if kind == "completed" {
				want = ErrOperationConflict
			}
			if !errors.Is(e, want) {
				t.Fatal(kind, e)
			}
		})
	}
}

func TestDelayedRunAndFenceSerialize(t *testing.T) {
	for iteration := 0; iteration < 20; iteration++ {
		p, f := fixture(t)
		var wg sync.WaitGroup
		wg.Add(2)
		start := make(chan struct{})
		var runErr, fenceErr error
		go func() { defer wg.Done(); <-start; _, runErr = run(context.Background(), p, testID, f, fixedGeneration) }()
		go func() { defer wg.Done(); <-start; _, fenceErr = fence(context.Background(), p, testID, noFenceResidue) }()
		close(start)
		wg.Wait()
		if runErr != nil && !errors.Is(runErr, ErrBusy) && !errors.Is(runErr, ErrFenced) {
			t.Fatal(runErr)
		}
		if fenceErr != nil && !errors.Is(fenceErr, ErrBusy) && !errors.Is(fenceErr, ErrOperationConflict) {
			t.Fatal(fenceErr)
		}
		_, e := lookup(context.Background(), p, testID)
		if errors.Is(e, ErrFenced) {
			if f.calls != 0 {
				t.Fatal("fenced attempt launched")
			}
			if _, e = run(context.Background(), p, testID, f, fixedGeneration); !errors.Is(e, ErrFenced) {
				t.Fatal(e)
			}
		} else if e == nil {
			if f.calls != 1 {
				t.Fatal("duplicate/missing launch")
			}
			if _, e = fence(context.Background(), p, testID, noFenceResidue); !errors.Is(e, ErrOperationConflict) {
				t.Fatal(e)
			}
		} else {
			t.Fatal("neither terminal receipt nor fence", e)
		}
	}
}
func TestFenceResidueBlocksBeforeJournalAllocation(t *testing.T) {
	p, _ := fixture(t)
	runs := filepath.Join(p.Workspace, "runs")
	if e := os.Mkdir(runs, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(runs, testID), 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := fence(context.Background(), p, testID, checkFenceResidue); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
	if _, e := os.Lstat(filepath.Join(p.Workspace, "operations")); !os.IsNotExist(e) {
		t.Fatal("allocated journal despite residue", e)
	}
}
