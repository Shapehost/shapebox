package hostruntime

import (
	"strings"
	"testing"
	"time"
)

func recoveryProbeFixture() CheckpointRecoveryProbe {
	_, _, c := checkpointCommandFixture()
	c.MachineCommandSHA256 = strings.Repeat("9", 64)
	status := observationFixture()
	status.RuntimeProfile = &c.Manifest.Resources
	status.RuntimeProfileSHA256 = c.Manifest.Resources.SHA256()
	status.OperationID = c.Identity.OperationID
	status.CommandSHA256 = c.SHA256()
	status.ProfileSHA256 = c.ProfileSHA256
	status.StartedAt = c.IssuedAt.Add(time.Second)
	r := ResumeResult{Version: 1, Command: c, Status: status, Runtime: checkpointRuntimeFixture(c.Identity.OperationID, c.SHA256(), c.CurrentCompatibility.HostBootID), CompletedAt: status.StartedAt.Add(time.Second)}
	return CheckpointRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("8", 32), Resume: r, IssuedAt: r.CompletedAt, ExpiresAt: r.CompletedAt.Add(30 * time.Second)}
}
func TestCheckpointRecoveryProbeIdentityAndWindow(t *testing.T) {
	q := recoveryProbeFixture()
	if !q.ValidAt(q.IssuedAt) || q.SHA256() == "" {
		t.Fatal("invalid fixture")
	}
	if q.ValidAt(q.IssuedAt.Add(-time.Nanosecond)) || q.ValidAt(q.ExpiresAt) {
		t.Fatal("window not enforced")
	}
	for name, change := range map[string]func(*CheckpointRecoveryProbe){
		"missing machine command": func(q *CheckpointRecoveryProbe) { q.Resume.Command.MachineCommandSHA256 = "" },
		"foreign runtime":         func(q *CheckpointRecoveryProbe) { q.Resume.Runtime.CommandSHA256 = strings.Repeat("7", 64) },
		"future completion":       func(q *CheckpointRecoveryProbe) { q.IssuedAt = q.Resume.CompletedAt.Add(-time.Second) },
		"oversized":               func(q *CheckpointRecoveryProbe) { q.ExpiresAt = q.ExpiresAt.Add(time.Nanosecond) },
		"challenge":               func(q *CheckpointRecoveryProbe) { q.ChallengeID = "bad" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := q
			change(&bad)
			if bad.Valid() || bad.SHA256() != "" {
				t.Fatal("invalid accepted")
			}
		})
	}
	changed := q
	changed.Resume.Runtime.StartTicks++
	if !changed.Valid() || changed.SHA256() == q.SHA256() {
		t.Fatal("full receipt not bound")
	}
	r := CheckpointRecoveryProbeResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), PreparedSHA256: strings.Repeat("a", 64), LaunchedSHA256: strings.Repeat("b", 64), ObservedAt: q.IssuedAt, Classification: CheckpointRecoveryClassification}
	if !r.ValidFor(q) || r.ValidFor(changed) {
		t.Fatal("request binding")
	}
	for _, change := range []func(*CheckpointRecoveryProbeResult){func(r *CheckpointRecoveryProbeResult) { r.Classification = "stopped" }, func(r *CheckpointRecoveryProbeResult) { r.PreparedSHA256 = "" }, func(r *CheckpointRecoveryProbeResult) { r.LaunchedSHA256 = "" }, func(r *CheckpointRecoveryProbeResult) { r.ObservedAt = q.ExpiresAt }, func(r *CheckpointRecoveryProbeResult) { r.RequestSHA256 = strings.Repeat("c", 64) }} {
		bad := r
		change(&bad)
		if bad.ValidFor(q) {
			t.Fatal("invalid proof accepted")
		}
	}
}
