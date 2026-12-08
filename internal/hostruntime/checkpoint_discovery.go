package hostruntime

import (
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// CheckpointDiscovery requests current helper-observed compatibility. Source
// profile and boot are already accepted control-plane observations, not tenant input.
type CheckpointDiscovery struct {
	ColdOrigin   *CheckpointColdOrigin `json:"cold_origin,omitempty"`
	Version      int                   `json:"version"`
	CheckpointID string                `json:"checkpoint_id"`
	ChallengeID  string                `json:"challenge_id"`
	Source       checkpoint.Source     `json:"source"`
	Resources    runtimeprofile.Shape  `json:"resources"`
	IssuedAt     time.Time             `json:"issued_at"`
	ExpiresAt    time.Time             `json:"expires_at"`
}

func (d CheckpointDiscovery) Valid() bool {
	s := d.Source
	s.SuspendCommandSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if s.SuspendCommandSHA256 == s.StartCommandSHA256 {
		s.SuspendCommandSHA256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	}
	return (d.ColdOrigin == nil || (d.ColdOrigin.Valid() && s.DiskOwnerOperationID == d.ColdOrigin.ColdOperationID && s.Generation >= d.ColdOrigin.ColdGeneration && s.ProfileSHA256 == d.ColdOrigin.TargetProfileSHA256)) && d.Version == 1 && operationPattern.MatchString(d.CheckpointID) && operationPattern.MatchString(d.ChallengeID) && d.Source.SuspendCommandSHA256 == "" && s.Valid() && d.Resources.Valid() && d.Resources.SHA256() == s.RuntimeProfileSHA256 && checkpointTime(d.IssuedAt) && checkpointTime(d.ExpiresAt) && d.ExpiresAt.After(d.IssuedAt) && d.ExpiresAt.Sub(d.IssuedAt) <= 60*time.Second
}
func (d CheckpointDiscovery) SHA256() string {
	if !d.Valid() {
		return ""
	}
	d.IssuedAt = d.IssuedAt.UTC()
	d.ExpiresAt = d.ExpiresAt.UTC()
	return snapshotHash(d)
}

type CheckpointDiscoveryResult struct {
	Network       *checkpoint.NetworkSnapshot `json:"network,omitempty"`
	Version       int                         `json:"version"`
	Discovery     CheckpointDiscovery         `json:"discovery"`
	RequestSHA256 string                      `json:"request_sha256"`
	Compatibility checkpoint.Compatibility    `json:"compatibility"`
	ProfileSHA256 string                      `json:"profile_sha256"`
	GuestBootID   string                      `json:"guest_boot_id"`
	ObservedAt    time.Time                   `json:"observed_at"`
}

func (r CheckpointDiscoveryResult) ValidFor(d CheckpointDiscovery) bool {
	return r.Network.ValidFor(d.Source.NetworkMode) && d.Valid() && r.Version == 1 && r.Discovery.SHA256() == d.SHA256() && r.RequestSHA256 == d.SHA256() && r.Compatibility.Valid() && r.ProfileSHA256 == d.Source.ProfileSHA256 && r.GuestBootID == d.Source.GuestBootID && checkpointTime(r.ObservedAt) && !r.ObservedAt.Before(d.IssuedAt) && r.ObservedAt.Before(d.ExpiresAt)
}
