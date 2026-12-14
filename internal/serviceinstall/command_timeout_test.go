package serviceinstall

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestHelperStartWaitsForNotificationWithinApplyDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		begin := time.Now()
		ctx, cancel := commandContext(t.Context(), "/usr/bin/systemctl", "start", helperUnitName)
		defer cancel()
		// In R8 the helper needed 24 seconds to notify systemd.
		time.Sleep(24 * time.Second)
		if err := ctx.Err(); err != nil {
			t.Fatalf("helper start expired before readiness: %v", err)
		}
		<-ctx.Done()
		if elapsed := time.Since(begin); ctx.Err() != context.DeadlineExceeded || elapsed != 125*time.Second {
			t.Fatalf("helper start ended after %s with %v", elapsed, ctx.Err())
		}
	})
}

func TestHelperStartRespectsEarlierDeadlineAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		parent, cancelParent := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancelParent()
		start := time.Now()
		ctx, cancel := commandContext(parent, "/usr/bin/systemctl", "start", helperUnitName)
		defer cancel()
		<-ctx.Done()
		if elapsed := time.Since(start); elapsed != 5*time.Second || ctx.Err() != context.DeadlineExceeded {
			t.Fatalf("caller deadline lost: %s, %v", elapsed, ctx.Err())
		}
	})
	parent, cancelParent := context.WithCancel(t.Context())
	ctx, cancel := commandContext(parent, "/usr/bin/systemctl", "start", helperUnitName)
	defer cancel()
	cancelParent()
	if ctx.Err() != context.Canceled {
		t.Fatal("caller cancellation lost")
	}
}

func TestOnlySingleHelperStartGetsLongerTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, argv := range [][]string{
			{"/usr/bin/systemctl", "start", nodeUnitName},
			{"/usr/bin/systemctl", "start", networkUnitName},
			{"/usr/bin/systemctl", "start", helperUnitName, nodeUnitName},
			{"/usr/bin/systemctl", "enable", helperUnitName, nodeUnitName},
			{"/usr/bin/systemctl", "show", helperUnitName},
			{"/usr/bin/systemctl", "stop", helperUnitName},
			{"/usr/bin/systemctl", "daemon-reload"},
			{"/usr/bin/getent", "passwd", accountName},
			{"/usr/bin/systemd-analyze", "verify", unitPath(helperUnitName)},
			{"/another/systemctl", "start", helperUnitName},
		} {
			ctx, cancel := commandContext(t.Context(), argv[0], argv[1:]...)
			deadline, ok := ctx.Deadline()
			cancel()
			if !ok || time.Until(deadline) != 20*time.Second {
				t.Errorf("changed timeout for %q", argv)
			}
		}
	})
}
