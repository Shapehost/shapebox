package hostruntime

import (
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// SuspendCommand is immutable authority input, not evidence of a checkpoint.
// Its own hash slot is empty; ManifestSource binds the resulting command hash.
type SuspendCommand struct {
	Network       *checkpoint.NetworkSnapshot `json:"network,omitempty"`
	ColdOrigin    *CheckpointColdOrigin       `json:"cold_origin,omitempty"`
	Version       int                         `json:"version"`
	CheckpointID  string                      `json:"checkpoint_id"`
	Source        checkpoint.Source           `json:"source"`
	Compatibility checkpoint.Compatibility    `json:"compatibility"`
	Resources     runtimeprofile.Shape        `json:"resources"`
	IssuedAt      time.Time                   `json:"issued_at"`
}

func checkpointTime(t time.Time) bool {
	_, offset := t.Zone()
	return !t.IsZero() && t.Year() >= 1970 && t.Year() <= 9999 && offset == 0
}
func (c SuspendCommand) Valid() bool {
	s := c.Source
	s.SuspendCommandSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if s.SuspendCommandSHA256 == s.StartCommandSHA256 {
		s.SuspendCommandSHA256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	}
	return c.Network.ValidFor(s.NetworkMode) && (c.ColdOrigin == nil || (c.ColdOrigin.Valid() && s.DiskOwnerOperationID == c.ColdOrigin.ColdOperationID && s.Generation >= c.ColdOrigin.ColdGeneration && s.ProfileSHA256 == c.ColdOrigin.TargetProfileSHA256)) && c.Version == 1 && operationPattern.MatchString(c.CheckpointID) && c.Source.SuspendCommandSHA256 == "" && s.Valid() && c.Compatibility.Valid() && c.Resources.Valid() && c.Resources.SHA256() == s.RuntimeProfileSHA256 && checkpointTime(c.IssuedAt)
}
func (c SuspendCommand) Canonical() SuspendCommand { c.IssuedAt = c.IssuedAt.UTC(); return c }
func (c SuspendCommand) SHA256() string {
	c = c.Canonical()
	if !c.Valid() {
		return ""
	}
	return snapshotHash(c)
}
func (c SuspendCommand) ManifestSource() checkpoint.Source {
	s := c.Source
	s.SuspendCommandSHA256 = c.SHA256()
	return s
}

type ResumeCommand struct {
	RetryOwnership       *checkpoint.Ownership     `json:"retry_ownership,omitempty"`
	MachineCommandSHA256 string                    `json:"machine_command_sha256,omitempty"`
	ProfileSHA256        string                    `json:"profile_sha256"`
	Version              int                       `json:"version"`
	Manifest             checkpoint.Manifest       `json:"manifest"`
	ManifestSHA256       string                    `json:"manifest_sha256"`
	Identity             checkpoint.ResumeIdentity `json:"identity"`
	CurrentCompatibility checkpoint.Compatibility  `json:"current_compatibility"`
	IssuedAt             time.Time                 `json:"issued_at"`
}

func (c ResumeCommand) Valid() bool {
	if c.Version == 2 {
		o := c.RetryOwnership
		if o == nil || !o.ValidFor(c.Manifest) || o.Phase != "resume_retryable" || o.SourceExit == nil || len(o.RetiredAttempts) == 0 || c.Identity.CommandSHA256 != "" {
			return false
		}
		identity := c.Identity
		identity.CommandSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		if !checkpoint.ResumeIdentityValidFor(identity, c.Manifest, o.RetiredAttempts, *o.SourceExit) {
			return false
		}
		legacy := c
		legacy.Version = 1
		legacy.RetryOwnership = nil
		legacy.Identity.MachineGeneration = c.Manifest.Source.Generation + 1
		legacy.Identity.PreviousRetirementSHA256 = ""
		return legacy.Valid() && !c.IssuedAt.Before(o.RetiredAttempts[len(o.RetiredAttempts)-1].RetiredAt)
	}
	if c.RetryOwnership != nil || c.Identity.PreviousRetirementSHA256 != "" {
		return false
	}
	m := c.Manifest
	r := c.Identity
	return c.Version == 1 && (c.MachineCommandSHA256 == "" || digestPattern.MatchString(c.MachineCommandSHA256)) && digestPattern.MatchString(c.ProfileSHA256) && m.Valid() && c.ManifestSHA256 == m.SHA256() && r.CommandSHA256 == "" && operationPattern.MatchString(r.OperationID) && r.OperationID != m.Source.StartOperationID && r.OperationID != m.Source.SuspendOperationID && r.OperationID != m.Source.DiskOwnerOperationID && operationPattern.MatchString(r.AssignmentID) && r.AssignmentID != m.Source.AssignmentID && r.AssignmentEpoch == 1 && r.MachineGeneration >= 2 && r.MachineGeneration <= 1024 && r.MachineGeneration == m.Source.Generation+1 && r.NodeGenerationSHA256 == m.Source.NodeGenerationSHA256 && c.CurrentCompatibility.Valid() && c.CurrentCompatibility == m.Compatibility && checkpointTime(c.IssuedAt) && !c.IssuedAt.Before(m.CreatedAt)
}
func (c ResumeCommand) Canonical() ResumeCommand {
	c.IssuedAt = c.IssuedAt.UTC()
	c.Manifest = c.Manifest.Canonical()
	return c
}
func (c ResumeCommand) SHA256() string {
	c = c.Canonical()
	if !c.Valid() {
		return ""
	}
	return snapshotHash(c)
}
func (c ResumeCommand) ResumeIdentity() checkpoint.ResumeIdentity {
	r := c.Identity
	r.CommandSHA256 = c.SHA256()
	return r
}

type SuspendResult struct {
	Version     int                  `json:"version"`
	Command     SuspendCommand       `json:"command"`
	Manifest    checkpoint.Manifest  `json:"manifest"`
	SourceExit  checkpoint.ExitProof `json:"source_exit"`
	CompletedAt time.Time            `json:"completed_at"`
}

func checkpointRuntimeMatches(r checkpoint.RuntimeIdentity, operation, hash, boot string) bool {
	return r.OperationID == operation && r.CommandSHA256 == hash && r.HostBootID == boot && r.PID > 1 && r.StartTicks > 0 && r.CgroupDevice > 0 && r.CgroupInode > 0
}
func (r SuspendResult) ValidFor(c SuspendCommand) bool {
	m := r.Manifest
	e := r.SourceExit
	return c.Valid() && r.Version == 1 && r.Command.Valid() && r.Command.SHA256() == c.SHA256() && m.Valid() && m.CheckpointID == c.CheckpointID && m.Source == c.ManifestSource() && m.Network.Equal(c.Network) && m.Compatibility == c.Compatibility && m.Resources == c.Resources && !m.CreatedAt.Before(c.IssuedAt) && checkpointRuntimeMatches(e.Runtime, c.Source.StartOperationID, c.Source.StartCommandSHA256, c.Compatibility.HostBootID) && digestPattern.MatchString(e.ReceiptSHA256) && checkpointTime(e.ExitedAt) && !e.ExitedAt.Before(m.CreatedAt) && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(e.ExitedAt)
}
func (r SuspendResult) ValidateFor(c SuspendCommand) error {
	if !r.ValidFor(c) {
		return ErrInvalid
	}
	return nil
}

type ResumeResult struct {
	Version     int                        `json:"version"`
	Command     ResumeCommand              `json:"command"`
	Status      PersistentStatus           `json:"status"`
	Runtime     checkpoint.RuntimeIdentity `json:"runtime"`
	CompletedAt time.Time                  `json:"completed_at"`
}

func (r ResumeResult) ValidFor(c ResumeCommand) bool {
	s := r.Status
	m := c.Manifest
	if !c.Valid() || r.Version != 1 || !r.Command.Valid() || r.Command.SHA256() != c.SHA256() || !s.ValidObservation() || s.State != "running" || !s.StartedSuccessfully() || s.OperationID != c.Identity.OperationID || s.CommandSHA256 != c.SHA256() || s.NetworkMode != m.Source.NetworkMode || s.GuestBootID != m.Source.GuestBootID || s.RuntimeProfile == nil || *s.RuntimeProfile != m.Resources || s.RuntimeProfileSHA256 != m.Source.RuntimeProfileSHA256 || s.ProfileSHA256 != c.ProfileSHA256 || !checkpointTime(s.StartedAt) || s.StartedAt.Before(c.IssuedAt) || !checkpointTime(r.CompletedAt) || r.CompletedAt.Before(s.StartedAt) {
		return false
	}
	return checkpointNetworkResumeValid(c, s.Evidence) && checkpointRuntimeMatches(r.Runtime, c.Identity.OperationID, c.SHA256(), c.CurrentCompatibility.HostBootID)
}
func (r ResumeResult) ValidateFor(c ResumeCommand) error {
	if !r.ValidFor(c) {
		return ErrInvalid
	}
	return nil
}
