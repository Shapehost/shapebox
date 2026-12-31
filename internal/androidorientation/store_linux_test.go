//go:build linux

package androidorientation

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func testStore(t *testing.T) Store {
	t.Helper()
	return Store{t.TempDir() + "/private-display", uint32(os.Getuid())}
}
func TestRotationInvalidatesBeforeMutationAndRejectsOldLease(t *testing.T) {
	s := testStore(t)
	owner := strings.Repeat("a", 64)
	old, e := s.Init(context.Background(), owner, 720, 1280)
	if e != nil {
		t.Fatal(e)
	}
	next, e := s.Rotate(context.Background(), owner, old.Epoch, "landscape", func(w, h int) error {
		current, e := s.Current(owner)
		if e != nil || current.Epoch == old.Epoch || current.Ready || w != 1280 || h != 720 {
			t.Fatal("epoch not fenced first", current, e)
		}
		return nil
	})
	if e != nil || !next.Ready {
		t.Fatal(next, e)
	}
	ran := false
	if s.Lease(context.Background(), owner, old, func() error { ran = true; return nil }) == nil || ran {
		t.Fatal("old input allowed")
	}
	if e = s.Lease(context.Background(), owner, next, func() error { ran = true; return nil }); e != nil || !ran {
		t.Fatal(e)
	}
	if _, e = s.Rotate(context.Background(), owner, old.Epoch, "portrait", func(int, int) error { t.Fatal("stale mutation"); return nil }); e != ErrStaleEpoch {
		t.Fatal("stale rotation was not definitely refused", e)
	}
	for _, tc := range [][3]string{{owner, "", "portrait"}, {strings.Repeat("b", 64), old.Epoch, "portrait"}, {owner, old.Epoch, "invalid"}} {
		if _, e := s.Rotate(t.Context(), tc[0], tc[1], tc[2], func(int, int) error { t.Fatal("unexpected mutation"); return nil }); e != ErrInvalid {
			t.Fatal("misclassified invalid request", e)
		}
	}
	if current, e := s.Current(owner); e != nil || current != next {
		t.Fatal("refusal changed the display", current, e)
	}
}
func TestUncertainRotationStaysFencedUntilExplicitFreshEpoch(t *testing.T) {
	s := testStore(t)
	owner := strings.Repeat("a", 64)
	old, err := s.Init(context.Background(), owner, 720, 1280)
	if err != nil {
		t.Fatal(err)
	}
	pending, e := s.Rotate(context.Background(), owner, old.Epoch, "landscape", func(int, int) error { return ErrInvalid })
	if e == nil || pending.Ready {
		t.Fatal("uncertain success")
	}
	if s.Lease(context.Background(), owner, pending, func() error { t.Fatal("pending input"); return nil }) == nil {
		t.Fatal("pending lease")
	}
	fresh, e := s.Rotate(context.Background(), owner, pending.Epoch, "portrait", func(int, int) error { return nil })
	if e != nil || !fresh.Ready || fresh.Epoch == old.Epoch || fresh.Epoch == pending.Epoch {
		t.Fatal(fresh, e)
	}
}
func TestRotationWaitsForInputLeaseAndHonorsCancellation(t *testing.T) {
	s := testStore(t)
	owner := strings.Repeat("a", 64)
	old, err := s.Init(context.Background(), owner, 720, 1280)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.Lease(context.Background(), owner, old, func() error { close(entered); <-release; return nil })
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("lease failed before entry: %v", err)
	case <-time.After(time.Second):
		t.Fatal("lease did not enter")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, e := s.Rotate(ctx, owner, old.Epoch, "landscape", func(int, int) error { t.Fatal("concurrent rotation"); return nil }); e == nil {
		t.Fatal("lock timeout ignored")
	}
	close(release)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	current, _ := s.Current(owner)
	if current != old {
		t.Fatal("canceled lock changed epoch")
	}
}
func TestDisplayStateRejectsForeignFilesAndOwner(t *testing.T) {
	s := testStore(t)
	owner := strings.Repeat("a", 64)
	_, e := s.Init(context.Background(), owner, 720, 1280)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Current(strings.Repeat("b", 64)); e == nil {
		t.Fatal("foreign owner")
	}
	os.Chmod(s.root+"/state.json", 0644)
	if _, e = s.Current(owner); e == nil {
		t.Fatal("writable state policy")
	}
	os.Remove(s.root + "/state.json")
	os.Symlink("/etc/passwd", s.root+"/state.json")
	if _, e = s.Init(context.Background(), owner, 720, 1280); e == nil {
		t.Fatal("symlink adopted")
	}
}
