//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// The ambiguous-launch matrices inject the observation step, so none of them
// reaches observeTransitionAmbiguous's helper liveness check. This pins it: a
// live process holding the recorded helper PID, whether this test binary or a
// child it started, is a refusal before the observation takes the network
// ownership lock or opens any recorded resource.
//
// The test holds that lock itself. An exited fixture PID therefore gets past
// the liveness check and stops at the lock with ErrBusy, while a live PID must
// stop earlier with ErrRecoveryRequired. Without the check, a live PID would
// also reach the lock and report ErrBusy.
func TestObserveTransitionAmbiguousRefusesLiveHelperPID(t *testing.T) {
	requirePoolTransactionLock(t)
	f, c, _ := transitionAmbiguousFixture(t)
	p := f.managers[c.Execution.Request.Command.Manifest.Source.DiskOwnerOperationID].p
	if !c.Valid() || c.Prepared.Helper.PID < 2000000000 {
		t.Fatal("fixture helper PID is not an exited fixture PID", c.Prepared.Helper.PID)
	}
	holdNetworkOwnershipLock(t)
	for _, quarantined := range []bool{false, true} {
		control := c
		if _, err := observeTransitionAmbiguousLocation(context.Background(), p, control, quarantined); !errors.Is(err, ErrBusy) {
			t.Fatalf("exited helper PID did not reach the ownership lock (quarantined=%v): %v", quarantined, err)
		}
		for _, pid := range liveFixturePIDs(t) {
			live := c
			live.Prepared.Helper.PID = pid
			if !live.Valid() {
				t.Fatalf("live helper PID %d makes the command invalid; the refusal would not reach the liveness check", pid)
			}
			if _, err := observeTransitionAmbiguousLocation(context.Background(), p, live, quarantined); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatalf("live helper PID %d accepted (quarantined=%v): %v", pid, quarantined, err)
			}
		}
	}
}

// holdNetworkOwnershipLock creates the helper's network ownership lock as the
// helper does (root, 0600) and holds it exclusively for the test.
func holdNetworkOwnershipLock(t *testing.T) {
	t.Helper()
	const path = "/run/agents-cloud-helper-network.lock"
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		t.Fatal(err)
	}
	lock := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil || st.Mode&0777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		lock.Close()
		t.Fatalf("existing %s is not a helper-owned 0600 lock: %v mode=%o uid=%d", path, err, st.Mode&0777, st.Uid)
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		t.Fatal("network ownership lock busy", err)
	}
	t.Cleanup(func() { lock.Close() })
}
