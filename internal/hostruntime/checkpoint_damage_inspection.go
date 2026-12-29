package hostruntime

import (
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

// CheckpointDamageInspection is the input to a read-only evidence check.
// It is not a wire envelope. Hash individual bounded observations so a
// full history never needs to fit inside one probe or fence message.
type CheckpointDamageInspection struct {
	Fence     CheckpointDamageFenceResult
	History   []CheckpointDamageObservation
	Policy    checkpoint.DamagePolicy
	Challenge string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

func (c CheckpointDamageInspection) SHA256() string {
	if len(c.History) == 0 || len(c.History) > 64 || !c.Policy.Valid() || c.Policy != c.Policy.WithDefaults() ||
		!operationPattern.MatchString(c.Challenge) || !checkpointTime(c.IssuedAt) || !checkpointTime(c.ExpiresAt) ||
		c.IssuedAt.Before(c.Fence.CompletedAt) || !c.ExpiresAt.After(c.IssuedAt) || c.ExpiresAt.Sub(c.IssuedAt) > 30*time.Second {
		return ""
	}
	receipt := c.Fence.SHA256()
	if receipt == "" {
		return ""
	}
	cmd := c.Fence.Command
	resume := cmd.Resume()
	seen := map[string]bool{c.Challenge: true}
	hashes := make([]string, len(c.History))
	for i, o := range c.History {
		id := o.Probe.ChallengeID
		hashes[i] = o.SHA256()
		if hashes[i] == "" || seen[id] || o.Probe.Resume.SHA256() != resume.SHA256() || checkpoint.DamageJournalHold(o.Diagnosis) ||
			i > 0 && !o.Diagnosis.ObservedAt.After(c.History[i-1].Diagnosis.ObservedAt) {
			return ""
		}
		seen[id] = true
	}
	if hashes[len(hashes)-1] != cmd.Observation.SHA256() {
		return ""
	}
	return checkpointPrelaunchHash("shapebox/checkpoint-damage-inspection/v1", struct {
		FenceSHA256  string                  `json:"fence_sha256"`
		Observations []string                `json:"observations"`
		Policy       checkpoint.DamagePolicy `json:"policy"`
		Challenge    string                  `json:"challenge"`
		IssuedAt     time.Time               `json:"issued_at"`
		ExpiresAt    time.Time               `json:"expires_at"`
	}{receipt, hashes, c.Policy, c.Challenge, c.IssuedAt, c.ExpiresAt})
}

// VerifyGrant takes the helper's own outstanding challenge and trusted
// identity. A successful check alone cannot authorize any mutation.
func (c CheckpointDamageInspection) VerifyGrant(public, node, generation, challenge string, g executiongrant.Grant, now time.Time) error {
	cmd := c.Fence.Command
	r := cmd.Resume()
	if challenge != c.Challenge || node != r.Manifest.Source.NodeID || generation != r.Identity.NodeGenerationSHA256 ||
		g.Payload.IssuedAt.Before(c.IssuedAt) || now.Before(g.Payload.IssuedAt) || g.Payload.ExpiresAt.After(c.ExpiresAt) || !now.Before(g.Payload.ExpiresAt) {
		return executiongrant.ErrInvalid
	}
	hash := c.SHA256()
	if hash == "" {
		return executiongrant.ErrInvalid
	}
	return executiongrant.VerifyCheckpointFor(public, g, executiongrant.CheckpointDamageEvidenceScope, hash, node, generation, cmd.OperationID, now)
}
