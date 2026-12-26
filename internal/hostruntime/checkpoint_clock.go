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
	if !guestProbeEnvelope(r, id) || r.Exec != nil || r.Clock != nil ||
		!slices.Contains(r.Capabilities, "clock-sync-v1") || !slices.Contains(r.Capabilities, "exec-v1") {
		return false
	}
	pty := slices.Contains(r.Capabilities, "pty-v1")
	if pty != (r.PTYAgentEpoch != "") || (r.PTYAgentEpoch != "" && !operationPattern.MatchString(r.PTYAgentEpoch)) {
		return false
	}
	// Optional coordinators advertise the boot they serve only on readiness.
	for capability, boot := range map[string]string{
		guestprotocol.ShutdownCapability:      r.ShutdownBootID,
		guestprotocol.NetworkRebindCapability: r.NetworkBootID,
		guestprotocol.AndroidCapability:       r.AndroidBootID,
	} {
		if slices.Contains(r.Capabilities, capability) != (boot != "") || (boot != "" && boot != expectedBoot) {
			return false
		}
	}
	if r.AndroidBootID == "" {
		return r.AndroidProfileSHA256 == ""
	}
	return digestPattern.MatchString(r.AndroidProfileSHA256)
}

// Keep the monotonic budget even if the host adjusts CLOCK_REALTIME.
// Round(0) strips the monotonic reading so a wall-clock reversal between
// the two replies cannot be hidden by Go's elapsed-time comparisons.
func checkpointClockSampleValid(sent, previous, sample time.Time) bool {
	const limit = 3 * time.Second
	return !sample.Before(previous) && sample.Sub(sent) <= limit &&
		!sample.Round(0).Before(previous.Round(0)) && sample.Round(0).Sub(sent.Round(0)) <= limit
}

func checkpointSyncClock(ctx context.Context, call func(context.Context, guestprotocol.Request) (guestprotocol.Response, error), now func() time.Time) error {
	sent := now()
	value := guestprotocol.ClockRequest{UnixSeconds: sent.Unix(), Nanoseconds: int32(sent.Nanosecond())}
	r, e := call(ctx, guestprotocol.Request{Version: 1, ID: "checkpoint-clock-sync", Op: "clock_sync", Clock: &value})
	if e != nil {
		return e
	}
	received := now()
	if !guestClockOrExecReply(r, "checkpoint-clock-sync") || r.Clock == nil || *r.Clock != value || r.Exec != nil || !checkpointClockSampleValid(sent, sent, received) {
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
	if !guestClockOrExecReply(r, "checkpoint-clock-observe") || r.Exec == nil || r.Exec.ExitCode != 0 || r.Exec.TimedOut || r.Exec.Canceled || r.Exec.Truncated || len(r.Exec.Stderr) != 0 || len(r.Exec.Stdout) > 16 || r.Clock != nil || !checkpointClockSampleValid(sent, received, end) {
		return ErrRecoveryRequired
	}
	seconds, e := strconv.ParseInt(strings.TrimSpace(string(r.Exec.Stdout)), 10, 64)
	if e != nil || seconds < end.Add(-3*time.Second).Unix() || seconds > end.Add(3*time.Second).Unix() {
		return ErrRecoveryRequired
	}
	return ctx.Err()
}
