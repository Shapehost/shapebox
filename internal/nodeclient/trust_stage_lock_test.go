package nodeclient

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestTrustStageDirectoryExclusion(t *testing.T) {
	config := t.TempDir()
	probe, err := os.Open(config)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	lock := func(op int) {
		t.Helper()
		if err := unix.Flock(int(probe.Fd()), op|unix.LOCK_NB); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := pinTrustStageDir(config)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	for _, mode := range []int{unix.LOCK_SH, unix.LOCK_EX} {
		lock(mode)
		if err := lockTrustStageDirectory(dir); !errors.Is(err, ErrTrustStageBusy) {
			t.Fatalf("expected contention, got %v", err)
		}
		lock(unix.LOCK_UN)
	}
	if err := lockTrustStageDirectory(dir); err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("expected exclusive ownership", err)
	}
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	lock(unix.LOCK_EX)
	if err := lockTrustStageDirectory(dir); !errors.Is(err, unix.EBADF) {
		t.Fatal("expected descriptor error", err)
	}
}
