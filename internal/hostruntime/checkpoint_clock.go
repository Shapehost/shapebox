package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"slices"
	"strconv"
	"strings"
	"time"
)

// guest-clock-sync-v1 is the explicit checkpoint layout policy. It corrects
// CLOCK_REALTIME through the owned guest agent; guest monotonic time is untouched.
// It is selected before capture, never retried as a fallback for failed load.
func checkpointClockReady(r guestprotocol.Response, id, expectedBoot string) bool {
	if r.Version != 1 || r.ID != id || r.Error != "" || r.Exec != nil || r.Clock != nil || r.File != nil || r.PTY != nil || r.Discover != nil || r.Shutdown != nil || !slices.Contains(r.Capabilities, "clock-sync-v1") {
		return false
	}
	pty := slices.Contains(r.Capabilities, "pty-v1")
	if pty != (r.PTYAgentEpoch != "") || (r.PTYAgentEpoch != "" && !operationPattern.MatchString(r.PTYAgentEpoch)) {
		return false
	}
	shutdown := slices.Contains(r.Capabilities, guestprotocol.ShutdownCapability)
	if shutdown != (r.ShutdownBootID != "") || (r.ShutdownBootID != "" && (expectedBoot == "" || r.ShutdownBootID != expectedBoot)) {
		return false
	}
	return true
}

func checkpointSyncClock(ctx context.Context, call func(context.Context, guestprotocol.Request) (guestprotocol.Response, error), now func() time.Time) error {
	sent := now()
	value := guestprotocol.ClockRequest{UnixSeconds: sent.Unix(), Nanoseconds: int32(sent.Nanosecond())}
	r, e := call(ctx, guestprotocol.Request{Version: 1, ID: "checkpoint-clock-sync", Op: "clock_sync", Clock: &value})
	if e != nil {
		return e
	}
	received := now()
	if r.Version != 1 || r.ID != "checkpoint-clock-sync" || r.Error != "" || r.Clock == nil || *r.Clock != value || r.Exec != nil || r.File != nil || r.PTY != nil || r.Discover != nil || r.Shutdown != nil || r.ShutdownBootID != "" || r.PTYAgentEpoch != "" || len(r.Capabilities) != 0 || received.Before(sent) || received.Sub(sent) > 3*time.Second {
		return ErrRecoveryRequired
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	// Read the guest's actual realtime clock, rather than treating the setter's
	// echoed value as independent evidence that the clock advanced correctly.
	rootUID, rootGID := uint32(0), uint32(0)
	r, e = call(ctx, guestprotocol.Request{Version: 1, ID: "checkpoint-clock-observe", Op: "exec", Exec: &guestprotocol.ExecRequest{Argv: []string{"/bin/busybox", "date", "+%s"}, UID: &rootUID, GID: &rootGID, Cwd: "/", Env: []string{}, TimeoutMS: 1000, MaxOutputBytes: 64}})
	if e != nil {
		return e
	}
	end := now()
	if r.Version != 1 || r.ID != "checkpoint-clock-observe" || r.Error != "" || r.Exec == nil || r.Exec.ExitCode != 0 || r.Exec.TimedOut || r.Exec.Canceled || r.Exec.Truncated || len(r.Exec.Stderr) != 0 || len(r.Exec.Stdout) > 16 || r.Clock != nil || r.File != nil || r.PTY != nil || r.Discover != nil || r.Shutdown != nil || r.ShutdownBootID != "" || r.PTYAgentEpoch != "" || len(r.Capabilities) != 0 || end.Before(sent) || end.Sub(sent) > 3*time.Second {
		return ErrRecoveryRequired
	}
	seconds, e := strconv.ParseInt(strings.TrimSpace(string(r.Exec.Stdout)), 10, 64)
	if e != nil || seconds < end.Add(-3*time.Second).Unix() || seconds > end.Add(3*time.Second).Unix() {
		return ErrRecoveryRequired
	}
	return ctx.Err()
}
