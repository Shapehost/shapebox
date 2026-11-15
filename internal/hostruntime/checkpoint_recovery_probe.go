package hostruntime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

const CheckpointRecoveryClassification = "dead_resume_recovery_required"

// CheckpointRecoveryProbe authorizes observation only. It conveys neither exit
// evidence nor permission to stop, adopt, resume, or collect a runtime.
type CheckpointRecoveryProbe struct {
	Version     int          `json:"version"`
	ChallengeID string       `json:"challenge_id"`
	Resume      ResumeResult `json:"resume"`
	IssuedAt    time.Time    `json:"issued_at"`
	ExpiresAt   time.Time    `json:"expires_at"`
}

func (q CheckpointRecoveryProbe) Valid() bool {
	return q.Version == 1 && operationPattern.MatchString(q.ChallengeID) &&
		digestPattern.MatchString(q.Resume.Command.MachineCommandSHA256) && q.Resume.ValidFor(q.Resume.Command) &&
		checkpointTime(q.IssuedAt) && checkpointTime(q.ExpiresAt) && !q.IssuedAt.Before(q.Resume.CompletedAt) &&
		q.ExpiresAt.After(q.IssuedAt) && q.ExpiresAt.Sub(q.IssuedAt) <= 30*time.Second
}
func (q CheckpointRecoveryProbe) ValidAt(now time.Time) bool {
	return q.Valid() && !now.Before(q.IssuedAt) && now.Before(q.ExpiresAt)
}
func (q CheckpointRecoveryProbe) SHA256() string {
	if !q.Valid() {
		return ""
	}
	raw, err := json.Marshal(q)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(append([]byte("agents-cloud/checkpoint-recovery-probe/v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

// CheckpointRecoveryProbeResult is an authenticated helper observation, not a
// graceful stop receipt. Consumers must still fence the current CP incarnation.
type CheckpointRecoveryProbeResult struct {
	Version        int                     `json:"version"`
	Probe          CheckpointRecoveryProbe `json:"probe"`
	RequestSHA256  string                  `json:"request_sha256"`
	PreparedSHA256 string                  `json:"prepared_sha256"`
	LaunchedSHA256 string                  `json:"launched_sha256"`
	ObservedAt     time.Time               `json:"observed_at"`
	Classification string                  `json:"classification"`
}

func (r CheckpointRecoveryProbeResult) ValidFor(q CheckpointRecoveryProbe) bool {
	return q.Valid() && r.Version == 1 && r.Probe.SHA256() == q.SHA256() && r.RequestSHA256 == q.SHA256() &&
		digestPattern.MatchString(r.PreparedSHA256) && digestPattern.MatchString(r.LaunchedSHA256) &&
		checkpointTime(r.ObservedAt) && q.ValidAt(r.ObservedAt) && r.Classification == CheckpointRecoveryClassification
}
