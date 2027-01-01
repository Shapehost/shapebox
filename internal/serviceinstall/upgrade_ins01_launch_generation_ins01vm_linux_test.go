//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func ins01TurnFixture(t *testing.T) (ins01GenerationPin, func() *os.File) {
	t.Helper()
	if os.Geteuid() != 0 || os.Getegid() != 0 || rootPath(os.TempDir(), true) != nil {
		t.Skip("requires the isolated root-owned Linux test directory")
	}
	name := t.TempDir()
	open := func() *os.File {
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	f := open()
	st, ok := ownerDirectoryStamp(f)
	if f.Close() != nil || !ok {
		t.Fatal("private directory")
	}
	return ins01GenerationPin{st.Dev, st.Ino}, open
}

func TestINS01LaunchGenerationReaders(t *testing.T) {
	pin, open := ins01TurnFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	owner := open()
	defer owner.Close()
	before, ok := ownerDirectoryStamp(owner)
	if !ok {
		t.Fatal("initial stamp")
	}
	var active, reads atomic.Int32
	done := make(chan error, 3)
	for range 3 {
		dir := open()
		go func() {
			done <- pin.read(ctx, dir, func() error {
				if active.Add(1) != 1 {
					return ErrRecoveryRequired
				}
				defer active.Add(-1)
				if unix.Flock(int(owner.Fd()), unix.LOCK_EX|unix.LOCK_NB) != unix.EWOULDBLOCK {
					return ErrRecoveryRequired
				}
				reads.Add(1)
				time.Sleep(8 * time.Millisecond)
				return nil
			})
		}()
	}
	for range 3 {
		if err := <-done; err != nil {
			t.Error("lost observation", err)
		}
	}
	after, ok := ownerDirectoryStamp(owner)
	if !ok || before != after || reads.Load() != 3 || active.Load() != 0 ||
		unix.Flock(int(owner.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		t.Fatal("shared sample, directory mutation or leaked lock")
	}
}

func TestINS01LaunchGenerationRefusal(t *testing.T) {
	pin, open := ins01TurnFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	held := open()
	if unix.Flock(int(held.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		t.Fatal("holder")
	}
	calls := 0
	sample := func() error { calls++; return nil }
	short, stop := context.WithTimeout(ctx, 25*time.Millisecond)
	defer stop()
	if pin.read(short, open(), sample) != ErrRecoveryRequired || !upgradeReviewExpired(short) || calls != 0 {
		t.Fatal("extended deadline or sampled a busy slot")
	}
	if held.Close() != nil {
		t.Fatal("release")
	}
	cancelled, end := context.WithCancel(ctx)
	end()
	stale := pin
	stale.ino++
	if stale.read(ctx, open(), sample) != ErrRecoveryRequired ||
		pin.read(cancelled, open(), sample) != ErrRecoveryRequired ||
		pin.read(context.Background(), open(), sample) != ErrRecoveryRequired || calls != 0 {
		t.Fatal("admitted a stale, cancelled or unbounded reader")
	}
	if pin.read(ctx, open(), func() error { calls++; return ErrRecoveryRequired }) != ErrRecoveryRequired || calls != 1 {
		t.Fatal("retried or swallowed a failed observation")
	}
	if pin.read(ctx, open(), sample) != nil || calls != 2 {
		t.Fatal("failed observation retained the lock")
	}
	if pin.read(ctx, open(), func() error { cancel(); return nil }) != ErrRecoveryRequired {
		t.Fatal("published after cancellation")
	}
}

func TestINS01LaunchGroupSampling(t *testing.T) {
	pin, open := ins01TurnFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	seen := 0
	reject := func() error { seen++; return os.ErrInvalid }
	if withUpgradeSample(ctx, reject) != os.ErrInvalid || seen != 1 {
		t.Fatal("unpaired callback changed")
	}
	if INS01RollbackPair {
		bad := context.WithValue(ctx, ins01GenerationKey{}, true)
		if withUpgradeSample(bad, reject) != ErrRecoveryRequired || seen != 1 {
			t.Fatal("malformed pin admitted")
		}
	}
	openPrivate := func(name string) (*os.File, error) {
		if name != ins01HealthPath {
			return nil, os.ErrInvalid
		}
		return open(), nil
	}
	if ins01PinnedSample(ctx, openPrivate, reject) != ErrRecoveryRequired || seen != 1 {
		t.Fatal("accepted missing pin")
	}
	ctx = context.WithValue(ctx, ins01GenerationKey{}, pin)
	// A second independent description must wait before it inspects
	// membership. Even a failed check runs just once after release.
	if err := ins01PinnedSample(ctx, openPrivate, func() error {
		step, stop := context.WithTimeout(ctx, 25*time.Millisecond)
		defer stop()
		if ins01PinnedSample(step, openPrivate, reject) != ErrRecoveryRequired ||
			!upgradeReviewExpired(step) || seen != 1 {
			return os.ErrInvalid
		}
		return nil
	}); err != nil {
		t.Fatal("overlapping membership and generation")
	}
	if ins01PinnedSample(ctx, openPrivate, reject) != ErrRecoveryRequired || seen != 2 {
		t.Fatal("failed membership check was retried or accepted")
	}
	_, other := ins01TurnFixture(t)
	replaced := func(string) (*os.File, error) { return other(), nil }
	if ins01PinnedSample(ctx, replaced, reject) != ErrRecoveryRequired || seen != 2 {
		t.Fatal("sampling directory changed")
	}
}
