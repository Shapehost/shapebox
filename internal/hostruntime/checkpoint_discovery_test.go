package hostruntime

import (
	"strings"
	"testing"
	"time"
)

func TestCheckpointDiscoveryBindsAcceptedSourceAndFreshObservation(t *testing.T) {
	s, _, _ := checkpointCommandFixture()
	d := CheckpointDiscovery{Version: 1, CheckpointID: s.CheckpointID, ChallengeID: strings.Repeat("e", 32), Source: s.Source, Resources: s.Resources, IssuedAt: s.IssuedAt, ExpiresAt: s.IssuedAt.Add(time.Minute)}
	r := CheckpointDiscoveryResult{Version: 1, Discovery: d, RequestSHA256: d.SHA256(), Compatibility: s.Compatibility, ProfileSHA256: s.Source.ProfileSHA256, GuestBootID: s.Source.GuestBootID, ObservedAt: s.IssuedAt.Add(time.Second)}
	if !d.Valid() || !r.ValidFor(d) {
		t.Fatal("fixture")
	}
	for name, change := range map[string]func(*CheckpointDiscoveryResult){
		"profile":       func(r *CheckpointDiscoveryResult) { r.ProfileSHA256 = strings.Repeat("f", 64) },
		"boot":          func(r *CheckpointDiscoveryResult) { r.GuestBootID = "01234567-89ab-cdef-0123-456789abcdee" },
		"challenge":     func(r *CheckpointDiscoveryResult) { r.Discovery.ChallengeID = strings.Repeat("f", 32) },
		"expired":       func(r *CheckpointDiscoveryResult) { r.ObservedAt = d.ExpiresAt },
		"early":         func(r *CheckpointDiscoveryResult) { r.ObservedAt = d.IssuedAt.Add(-time.Nanosecond) },
		"compatibility": func(r *CheckpointDiscoveryResult) { r.Compatibility.HostBootID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := r
			change(&bad)
			if bad.ValidFor(d) {
				t.Fatal("accepted changed evidence")
			}
		})
	}
	d.ExpiresAt = d.ExpiresAt.Add(time.Nanosecond)
	if d.Valid() {
		t.Fatal("unbounded discovery")
	}
}
func TestCheckpointResumeMachineAuthorityHashOptionalButBound(t *testing.T) {
	_, _, c := checkpointCommandFixture()
	original := c.SHA256()
	c.MachineCommandSHA256 = strings.Repeat("e", 64)
	if !c.Valid() || c.SHA256() == original {
		t.Fatal("machine authority not bound")
	}
	c.MachineCommandSHA256 = "bad"
	if c.Valid() {
		t.Fatal("invalid hash")
	}
}
